/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 bmax121. All Rights Reserved.
 *
 * Deep copy of the clean SELinux policy, in the spirit of KernelSU's
 * ksu_dup_sepolicy()/backup_sepolicy: serialize the (still stock) live policy
 * with security_read_policy(), rebuild a fully independent policydb from the
 * blob with policydb_read(), restore the serialized length and load the initial
 * SIDs into our own sidtab.  policydb_read() rebuilds every inner table
 * (symtabs, val_to_struct maps, avtabs, hashtabs, ebitmaps, cond lists), so the
 * copy owns all of its pointers and needs no fixup loops -- unlike a shallow
 * struct copy, which would share them with the live policy.
 *
 * The copy is consumed through the ss/ wrappers below (policydb + sidtab passed
 * explicitly), so the same code serves every supported kernel; no fake
 * struct selinux_state is involved.
 *
 * AOSP Android config bits: policydb_write() (called inside
 * security_read_policy()) is hooked by patch/android/sepolicy_flags.c, which
 * ORs android_netlink_route/getneigh into the serialized config -- the same fix
 * KernelSU applies by patching the blob's config word at offset 20.
 *
 * NOTE: we deliberately do NOT use security_load_policy() for the copy -- it
 * starts an async sidtab-conversion workqueue that cannot be safely cancelled
 * and wedges the workqueue pool, freezing the system.
 */

#include <selinux_sepolicy.h>
#include <selinux_hide.h> /* lookup_name_with_suffix */

#include <ktypes.h>
#include <common.h>
#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <hook.h>
#include <predata.h>
#include <kputils.h>
#include <baselib.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/rcupdate.h>
#include <kp_spinlock.h>
#include <asm/current.h>
#include <asm/atomic.h>
#include <asm/cmpxchg.h>
#include <uapi/asm-generic/errno.h>
#include <security/selinux/include/security.h>
#include <security/selinux/include/avc.h>
#include <selinux_hide.h>

/* ---- constants ---- */

#define KP_POLICY_POLICYDB_OFFSET (sizeof(void *)) /* struct selinux_policy { sidtab*, policydb, ... } */
/* Heap allocations for the copy (KernelSU uses kmemdup/vmalloc the same way).
 * Generous margins: kernel code writes the structs at its own compiled offsets
 * and the real structs may be larger than the layouts declared below. */
#define KP_BACKUP_POLICY_SIZE 0x8000 /* standalone policydb + wrapper */
#define KP_BACKUP_SIDTAB_SIZE 0x4000 /* struct sidtab (hash roots etc.) */
#define KP_GFP_KERNEL 0xcc0u /* __GFP_RECLAIM | __GFP_IO | __GFP_FS */
#define KP_CONTEXT_PAYLOAD_LIMIT 4096

/* ---- SELinux ss/ structures (layouts from the kpm selinux_hook module) ---- */

struct policy_file
{
    char *data;
    size_t len;
};

struct flex_array;
struct hashtab;

struct symtab
{
    struct hashtab *table;
    u32 nprim;
};

enum
{
    SELINUX_EBITMAP_NODE_SIZE = 64,
    SELINUX_EBITMAP_UNIT_BITS = sizeof(unsigned long) * 8,
    SELINUX_EBITMAP_UNIT_NUMS = (SELINUX_EBITMAP_NODE_SIZE - sizeof(void *) - sizeof(u32)) /
                                sizeof(unsigned long),
};

struct ebitmap_node
{
    struct ebitmap_node *next;
    unsigned long maps[SELINUX_EBITMAP_UNIT_NUMS];
    u32 startbit;
};

struct ebitmap
{
    struct ebitmap_node *node;
    u32 highbit;
};

struct mls_level
{
    u32 sens;
    struct ebitmap cat;
};

struct mls_range
{
    struct mls_level level[2];
};

struct context
{
    u32 user;
    u32 role;
    u32 type;
    u32 len;
    struct mls_range range;
    char *str;
    u32 hash;
};

struct constraint_expr
{
    u32 expr_type;
    u32 attr;
    u32 op;
    struct ebitmap names;
    struct type_set *type_names;
    struct constraint_expr *next;
};

struct constraint_node
{
    u32 permissions;
    struct constraint_expr *expr;
    struct constraint_node *next;
};

struct common_datum
{
    u32 value;
    struct symtab permissions;
};

struct class_datum
{
    u32 value;
    char *comkey;
    struct common_datum *comdatum;
    struct symtab permissions;
    struct constraint_node *constraints;
    struct constraint_node *validatetrans;
    char default_user;
    char default_role;
    char default_type;
    char default_range;
};

struct role_datum
{
    u32 value;
    u32 bounds;
    struct ebitmap dominates;
    struct ebitmap types;
};

struct role_trans
{
    u32 role;
    u32 type;
    u32 tclass;
    u32 new_role;
    struct role_trans *next;
};

struct filename_trans
{
    u32 stype;
    u32 ttype;
    u16 tclass;
    const char *name;
};

struct role_allow
{
    u32 role;
    u32 new_role;
    struct role_allow *next;
};

struct type_datum
{
    u32 value;
    u32 bounds;
    unsigned char primary;
    unsigned char attribute;
};

struct user_datum
{
    u32 value;
    u32 bounds;
    struct ebitmap roles;
    struct mls_range range;
    struct mls_level dfltlevel;
};

struct level_datum
{
    struct mls_level *level;
    unsigned char isalias;
};

struct cat_datum
{
    u32 value;
    unsigned char isalias;
};

struct range_trans
{
    u32 source_type;
    u32 target_type;
    u32 target_class;
};

struct cond_bool_datum
{
    u32 value;
    int state;
};

struct cond_node;

struct type_set
{
    struct ebitmap types;
    struct ebitmap negset;
    u32 flags;
};

struct ocontext
{
    union
    {
        char *name;
        struct
        {
            u8 protocol;
            u16 low_port;
            u16 high_port;
        } port;
        struct
        {
            u32 addr;
            u32 mask;
        } node;
        struct
        {
            u32 addr[4];
            u32 mask[4];
        } node6;
        struct
        {
            u64 subnet_prefix;
            u16 low_pkey;
            u16 high_pkey;
        } ibpkey;
        struct
        {
            char *dev_name;
            u8 port;
        } ibendport;
    } u;
    union
    {
        u32 sclass;
        u32 behavior;
    } v;
    struct context context[2];
    u32 sid[2];
    struct ocontext *next;
};

struct genfs
{
    char *fstype;
    struct ocontext *head;
    struct genfs *next;
};

struct avtab_key
{
    u16 source_type;
    u16 target_type;
    u16 target_class;
    u16 specified;
};

#define AVTAB_ALLOWED 0x0001
#define AVTAB_AUDITALLOW 0x0002
#define AVTAB_AUDITDENY 0x0004
#define AVTAB_XPERMS_ALLOWED 0x0100
#define AVTAB_XPERMS_AUDITALLOW 0x0200
#define AVTAB_XPERMS_DONTAUDIT 0x0400

struct avtab_extended_perms
{
    u8 specified;
    u8 driver;
    struct extended_perms_data perms;
};

struct avtab_datum
{
    union
    {
        u32 data;
        struct avtab_extended_perms *xperms;
    } u;
};

struct avtab_node
{
    struct avtab_key key;
    struct avtab_datum datum;
    struct avtab_node *next;
};

struct avtab
{
    struct flex_array *htable;
    u32 nel;
    u32 nslot;
    u32 mask;
};

#define SYM_COMMONS 0
#define SYM_CLASSES 1
#define SYM_ROLES 2
#define SYM_TYPES 3
#define SYM_USERS 4
#define SYM_BOOLS 5
#define SYM_LEVELS 6
#define SYM_CATS 7
#define SYM_NUM 8
#define OCON_ISID 0
#define OCON_FS 1
#define OCON_PORT 2
#define OCON_NETIF 3
#define OCON_NODE 4
#define OCON_FSUSE 5
#define OCON_NODE6 6
#define OCON_IBPKEY 7
#define OCON_IBENDPORT 8
#define OCON_NUM 9

struct policydb
{
    int mls_enabled;
    int android_netlink_route;
    int android_netlink_getneigh;
    struct symtab symtab[SYM_NUM];
    struct flex_array *sym_val_to_name[SYM_NUM];
    struct class_datum **class_val_to_struct;
    struct role_datum **role_val_to_struct;
    struct user_datum **user_val_to_struct;
    struct flex_array *type_val_to_struct_array;
    struct avtab te_avtab;
    struct role_trans *role_tr;
    struct ebitmap filename_trans_ttypes;
    struct hashtab *filename_trans;
    struct cond_bool_datum **bool_val_to_struct;
    struct avtab te_cond_avtab;
    struct cond_node *cond_list;
    struct role_allow *role_allow;
    struct ocontext *ocontexts[OCON_NUM];
    struct genfs *genfs;
    struct hashtab *range_tr;
    struct flex_array *type_attr_map_array;
    struct ebitmap policycaps;
    struct ebitmap permissive_map;
    size_t len;
    unsigned int policyvers;
    unsigned int reject_unknown : 1;
    unsigned int allow_unknown : 1;
    u16 process_class;
    u32 process_trans_perms;
};

/* sidtab entry (only the leading fields are used: sid + context). */
struct sidtab_entry
{
    u32 sid;
    struct context context;
    struct hlist_node hash;
    struct sidtab_entry *next;
};

/* ---- vmalloc with the GKI *_noprof fallback ---- */

void *kp_vmalloc(unsigned long size)
{
    if (kfunc(vmalloc)) return kfunc(vmalloc)(size);
    if (kfunc(vmalloc_noprof)) return kfunc(vmalloc_noprof)(size);
    return NULL;
}

void kp_vfree(const void *addr)
{
    if (kfunc(vfree)) kfunc(vfree)(addr);
}

typedef void *(*kp_kmalloc_fn)(size_t, gfp_t);
typedef void (*kp_kfree_fn)(const void *);

static kp_kmalloc_fn kp_payload_kmalloc;
static kp_kfree_fn kp_payload_kfree;
static bool kp_payload_resolved;

static void kp_payload_resolve(void)
{
    if (kp_payload_resolved) return;
    kp_payload_resolved = true;

    kp_payload_kmalloc = (kp_kmalloc_fn)lookup_name_with_suffix("__kmalloc");
    if (!kp_payload_kmalloc) kp_payload_kmalloc = (kp_kmalloc_fn)lookup_name_with_suffix("__kmalloc_noprof");
    if (!kp_payload_kmalloc) kp_payload_kmalloc = (kp_kmalloc_fn)lookup_name_with_suffix("kmalloc");
    kp_payload_kfree = (kp_kfree_fn)lookup_name_with_suffix("kfree");
    log_boot("selinux_sepolicy: payload allocator: %s, free: %s\n",
             kp_payload_kmalloc ? "kmalloc" : "vmalloc", kp_payload_kfree ? "kfree" : "none");
}

static void *kp_payload_alloc(size_t size, gfp_t gfp, bool *via_vmalloc)
{
    kp_payload_resolve();
    if (kp_payload_kmalloc && kp_payload_kfree) {
        *via_vmalloc = false;
        return kp_payload_kmalloc(size, gfp);
    }
    *via_vmalloc = true;
    return kp_vmalloc(size);
}

static void kp_payload_free(void *p, bool via_vmalloc)
{
    if (!p) return;
    if (via_vmalloc) kp_vfree(p);
    else if (kp_payload_kfree) kp_payload_kfree(p);
}

void kp_kernel_str_free(void *p)
{
    static bool warned;

    if (!p) return;
    kp_payload_resolve();
    if (kp_payload_kfree) {
        kp_payload_kfree(p);
        return;
    }
    if (!warned) {
        warned = true;
        logkfw("selinux_sepolicy: kfree unresolved, kernel strings cannot be released\n");
    }
}

/* ---- resolved symbols ---- */

typedef int (*policydb_read_fn)(struct policydb *p, struct policy_file *fp);
typedef int (*policydb_load_isids_fn)(struct policydb *p, void *s);
typedef void (*policydb_destroy_fn)(struct policydb *p);
static policydb_read_fn kp_policydb_read;
static policydb_load_isids_fn kp_policydb_load_isids;
static policydb_destroy_fn kp_policydb_destroy;

/* 6.4+ ss/ internals used by the *_with_policy wrappers. */
typedef int (*string_to_context_struct_fn)(struct policydb *pol, void *sidtab, char *scontext,
                                           struct context *ctx, u32 def_sid);
typedef int (*sidtab_context_to_sid_fn)(void *s, struct context *context, u32 *out_sid);
typedef struct sidtab_entry *(*sidtab_search_entry_fn)(void *s, u32 sid);
typedef int (*sidtab_sid2str_get_fn)(void *s, struct sidtab_entry *entry, char **out, u32 *out_len);
typedef void (*sidtab_sid2str_put_fn)(void *s, struct sidtab_entry *entry, char *str, u32 str_len);
typedef int (*context_struct_to_string_fn)(struct policydb *p, struct context *context, char **scontext,
                                           u32 *scontext_len);
typedef struct sidtab_entry *(*sidtab_search_core_fn)(void *s, u32 sid, int force);
typedef void (*context_struct_compute_av_fn)(struct policydb *policydb, struct context *scontext,
                                             struct context *tcontext, u16 tclass, struct av_decision *avd,
                                             struct extended_perms *xperms);

static string_to_context_struct_fn kp_string_to_context_struct;
static sidtab_context_to_sid_fn kp_sidtab_context_to_sid;
static sidtab_search_entry_fn kp_sidtab_search_entry;
static sidtab_sid2str_get_fn kp_sidtab_sid2str_get;
static sidtab_sid2str_put_fn kp_sidtab_sid2str_put;
static context_struct_to_string_fn kp_context_struct_to_string;
static sidtab_search_core_fn kp_sidtab_search_core;
static context_struct_compute_av_fn kp_context_struct_compute_av;

/* ---- state ---- */

static bool g_backup_ready;
static void *g_backup_policy; /* our own struct selinux_policy-equivalent (heap) */
static bool g_backup_allow_unknown;
static bool g_query_hooks_ready;

static bool selinux_sepolicy_supported(void)
{
    return selinux_hide_is_supported();
}

int security_context_to_sid_fn(const char *context, int len, u32 *sid, gfp_t gfp);

static struct policydb *kp_backup_policydb(void);
static void *kp_backup_sidtab(void);
static struct sidtab_entry *kp_sidtab_lookup(void *sidtab, u32 sid);
int selinux_sepolicy_snapshot(void);
static int kp_context_to_sid_with_policy(const char *scontext, u32 scontext_len, u32 *out_sid, u32 def_sid,
                                         gfp_t gfp, bool record_sync);
static int kp_sid_to_context_with_policy(u32 sid, char **scontext, u32 *scontext_len);
static void kp_compute_av_user_with_policy(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);

#define KP_CLEAN_EVAL_SLOTS 32

static struct {
    void *task;
    u32 depth;
    int mode;
} clean_eval_slots[KP_CLEAN_EVAL_SLOTS];
static atomic_t g_clean_eval_active = ATOMIC_INIT(0);

static bool kp_clean_eval_enter(int mode)
{
    int i;

    if (atomic_read(&g_clean_eval_active) > 0) {
        for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
            if (__atomic_load_n(&clean_eval_slots[i].task, __ATOMIC_RELAXED) == current) {
                clean_eval_slots[i].depth++;
                clean_eval_slots[i].mode = mode;
                return true;
            }
        }
    }
    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (cmpxchg(&clean_eval_slots[i].task, NULL, current) == NULL) {
            clean_eval_slots[i].mode = mode;
            clean_eval_slots[i].depth = 1;
            atomic_inc(&g_clean_eval_active);
            return true;
        }
    }
    return false;
}

static void kp_clean_eval_leave(void)
{
    int i;

    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (__atomic_load_n(&clean_eval_slots[i].task, __ATOMIC_RELAXED) != current) continue;
        if (clean_eval_slots[i].depth > 1) {
            clean_eval_slots[i].depth--;
        } else {
            clean_eval_slots[i].depth = 0;
            clean_eval_slots[i].mode = KP_CLEAN_EVAL_NONE;
            __atomic_store_n(&clean_eval_slots[i].task, NULL, __ATOMIC_RELEASE);
            atomic_dec(&g_clean_eval_active);
        }
        return;
    }
}

static int kp_clean_eval_mode(void)
{
    int i;

    if (!atomic_read(&g_clean_eval_active))
        return KP_CLEAN_EVAL_NONE;

    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (__atomic_load_n(&clean_eval_slots[i].task, __ATOMIC_RELAXED) == current &&
            clean_eval_slots[i].depth)
            return clean_eval_slots[i].mode;
    }
    return KP_CLEAN_EVAL_NONE;
}

static bool kp_clean_eval_active(void)
{
    return kp_clean_eval_mode() != KP_CLEAN_EVAL_NONE;
}

int selinux_sepolicy_clean_eval_enter(int mode)
{
    return kp_clean_eval_enter(mode) ? 0 : -EAGAIN;
}

void selinux_sepolicy_clean_eval_leave(void)
{
    kp_clean_eval_leave();
}

bool selinux_sepolicy_query_hooks_ready(void)
{
    return g_query_hooks_ready;
}

/* ---- lazy sidtab sync queue ----
 * Valid contexts resolved for uid >= 10000 are answered in 1x time from the
 * clean snapshot; newly created clean SIDs are queued here and flushed into the
 * live sidtab when /sys/fs/selinux/ss/sidtab_hash_stats is read.  This keeps
 * context/access queries single-pass (no 2x/4x timing side channel) while
 * preserving exact live sidtab_hash_stats growth for valid contexts. */
#define KP_SID_SYNC_MAX 256
#define KP_SID_SYNC_STR 512
#define KP_SEEN_SID_WORDS 128

struct kp_sid_sync_slot
{
    u16 len;
    char str[KP_SID_SYNC_STR];
};

static struct kp_sid_sync_slot *g_sync_ring;
static u32 g_sync_head;
static u32 g_sync_tail;
static u32 g_sync_count;
static DEFINE_SPINLOCK(g_sync_lock);
static u64 g_seen_sids[KP_SEEN_SID_WORDS];
static u32 g_init_max_sid = 31;
static u32 g_overflow_max_sid;

static bool kp_sid_already_seen(u32 sid)
{
    if (sid <= g_init_max_sid) return true;
    if (sid < KP_SEEN_SID_WORDS * 64) {
        u32 idx = sid >> 6;
        u64 bit = 1ULL << (sid & 63);
        return (__atomic_load_n(&g_seen_sids[idx], __ATOMIC_RELAXED) & bit) != 0;
    }
    return sid <= __atomic_load_n(&g_overflow_max_sid, __ATOMIC_RELAXED);
}

static bool kp_pop_pending_sid_sync(char *out, u16 *out_len)
{
    unsigned long flags;
    bool ok = false;

    if (!g_sync_ring) return false;
    flags = kp_private_spin_lock(&g_sync_lock);
    if (g_sync_count > 0) {
        struct kp_sid_sync_slot *slot = &g_sync_ring[g_sync_head];
        u16 len = slot->len;
        if (len > 0 && len < KP_SID_SYNC_STR) {
            lib_memcpy(out, slot->str, len);
            out[len] = '\0';
            *out_len = len;
            ok = true;
        }
        g_sync_head = (g_sync_head + 1) % KP_SID_SYNC_MAX;
        g_sync_count--;
    }
    kp_private_spin_unlock(&g_sync_lock, flags);
    return ok;
}

static void kp_record_new_sid_sync(u32 sid, const char *s, size_t len)
{
    char evicted[KP_SID_SYNC_STR];
    u16 evicted_len = 0;
    bool have_evicted = false;
    bool is_new = false;
    unsigned long flags;

    if (!g_sync_ring || !s || !len || len >= KP_SID_SYNC_STR) return;
    if (kp_sid_already_seen(sid)) return;

    flags = kp_private_spin_lock(&g_sync_lock);
    if (sid < KP_SEEN_SID_WORDS * 64) {
        u32 idx = sid >> 6;
        u64 bit = 1ULL << (sid & 63);
        if ((g_seen_sids[idx] & bit) == 0) {
            g_seen_sids[idx] |= bit;
            is_new = true;
        }
    } else if (sid > g_overflow_max_sid) {
        g_overflow_max_sid = sid;
        is_new = true;
    }

    if (is_new) {
        if (selinux_hide_query_log_level() >= 2)
            logkfi("selinux_sepolicy: queue sync sid=%u ctx='%s'\n", sid, s);
        if (g_sync_count == KP_SID_SYNC_MAX) {
            struct kp_sid_sync_slot *old = &g_sync_ring[g_sync_head];
            evicted_len = old->len;
            if (evicted_len > 0 && evicted_len < KP_SID_SYNC_STR) {
                lib_memcpy(evicted, old->str, evicted_len);
                evicted[evicted_len] = '\0';
                have_evicted = true;
            }
            g_sync_head = (g_sync_head + 1) % KP_SID_SYNC_MAX;
            g_sync_count--;
        }
        {
            struct kp_sid_sync_slot *slot = &g_sync_ring[g_sync_tail];
            slot->len = (u16)len;
            lib_memcpy(slot->str, s, len);
            slot->str[len] = '\0';
            g_sync_tail = (g_sync_tail + 1) % KP_SID_SYNC_MAX;
            g_sync_count++;
        }
    }
    kp_private_spin_unlock(&g_sync_lock, flags);

    if (have_evicted && !kp_clean_eval_active()) {
        u32 live_sid = SECSID_NULL;
        (void)security_context_to_sid_fn(evicted, (int)evicted_len, &live_sid, KP_GFP_KERNEL);
    }
}

void selinux_sepolicy_flush_sidtab_sync(void)
{
    char buf[KP_SID_SYNC_STR];
    u16 len = 0;

    if (kp_clean_eval_active()) return;
    while (kp_pop_pending_sid_sync(buf, &len)) {
        u32 live_sid = SECSID_NULL;
        int rc = security_context_to_sid_fn(buf, (int)len, &live_sid, KP_GFP_KERNEL);
        if (selinux_hide_query_log_level() >= 2)
            logkfi("selinux_sepolicy: sync '%s' len=%u -> rc=%d live_sid=%u\n", buf, (unsigned)len, rc, live_sid);
    }
}

/* ---- >= 5.0 services.c query redirects ---- */

static void kp_handle_context_to_sid(hook_fargs7_t *a, const char *scontext, u32 scontext_len,
                                     u32 *out_sid, u32 def_sid, gfp_t gfp, int force)
{
    int mode = kp_clean_eval_mode();

    if (!mode || !g_backup_ready || force) return;

    if (mode == KP_CLEAN_EVAL_SETPROCATTR) {
        u32 tmp_sid = SECSID_NULL;
        int rc = kp_context_to_sid_with_policy(scontext, scontext_len, &tmp_sid, def_sid, gfp, false);
        if (rc) {
            a->skip_origin = 1;
            a->ret = (uint64_t)(long)rc;
        }
        return;
    }

    if (mode == KP_CLEAN_EVAL_QUERY) {
        int rc = kp_context_to_sid_with_policy(scontext, scontext_len, out_sid, def_sid, gfp, true);
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)rc;
    }
}

static void before_context_to_sid_core_state(hook_fargs7_t *a, void *u)
{
    kp_handle_context_to_sid(a, (const char *)a->arg1, (u32)a->arg2, (u32 *)a->arg3,
                             (u32)a->arg4, (gfp_t)a->arg5, (int)a->arg6);
}

static void before_context_to_sid_core_nostate(hook_fargs6_t *a, void *u)
{
    kp_handle_context_to_sid((hook_fargs7_t *)a, (const char *)a->arg0, (u32)a->arg1, (u32 *)a->arg2,
                             (u32)a->arg3, (gfp_t)a->arg4, (int)a->arg5);
}

static void before_context_to_sid_state(hook_fargs5_t *a, void *u)
{
    kp_handle_context_to_sid((hook_fargs7_t *)a, (const char *)a->arg1, (u32)a->arg2, (u32 *)a->arg3,
                             SECSID_NULL, (gfp_t)a->arg4, 0);
}

static void before_context_to_sid_nostate(hook_fargs4_t *a, void *u)
{
    kp_handle_context_to_sid((hook_fargs7_t *)a, (const char *)a->arg0, (u32)a->arg1, (u32 *)a->arg2,
                             SECSID_NULL, (gfp_t)a->arg3, 0);
}

static void kp_handle_sid_to_context(hook_fargs6_t *a, u32 sid, char **scontext, u32 *scontext_len,
                                     int force, int only_invalid)
{
    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready) return;
    if (force || only_invalid) return;
    a->skip_origin = 1;
    a->ret = (uint64_t)(long)kp_sid_to_context_with_policy(sid, scontext, scontext_len);
}

static void before_sid_to_context_core_state(hook_fargs6_t *a, void *u)
{
    kp_handle_sid_to_context(a, (u32)a->arg1, (char **)a->arg2, (u32 *)a->arg3,
                             (int)a->arg4, (int)a->arg5);
}

static void before_sid_to_context_core_nostate(hook_fargs5_t *a, void *u)
{
    kp_handle_sid_to_context((hook_fargs6_t *)a, (u32)a->arg0, (char **)a->arg1, (u32 *)a->arg2,
                             (int)a->arg3, (int)a->arg4);
}

static void before_sid_to_context_state(hook_fargs4_t *a, void *u)
{
    kp_handle_sid_to_context((hook_fargs6_t *)a, (u32)a->arg1, (char **)a->arg2, (u32 *)a->arg3, 0, 0);
}

static void before_sid_to_context_nostate(hook_fargs3_t *a, void *u)
{
    kp_handle_sid_to_context((hook_fargs6_t *)a, (u32)a->arg0, (char **)a->arg1, (u32 *)a->arg2, 0, 0);
}

static void before_compute_av_user_state(hook_fargs5_t *a, void *u)
{
    struct av_decision *avd = (struct av_decision *)a->arg4;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready || !avd) return;
    kp_compute_av_user_with_policy((u32)a->arg1, (u32)a->arg2, (u16)a->arg3, avd);
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    a->skip_origin = 1;
}

static void before_compute_av_user_nostate(hook_fargs4_t *a, void *u)
{
    struct av_decision *avd = (struct av_decision *)a->arg3;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready || !avd) return;
    kp_compute_av_user_with_policy((u32)a->arg0, (u32)a->arg1, (u16)a->arg2, avd);
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    a->skip_origin = 1;
}

static void before_context_struct_compute_av(hook_fargs6_t *a, void *u)
{
    if (!kp_clean_eval_active() || !g_backup_ready) return;
    void *clean = kp_backup_policydb();
    if (!is_bad_address(clean)) {
        if (selinux_hide_query_log_level() >= 2)
            logkfi("query redirect compute_av: policydb %llx -> %llx\n", a->arg0, (unsigned long)clean);
        a->arg0 = (uint64_t)clean;
    }
}

/* string_to_context_struct(policydb, sidtab, scontext, ctx, def_sid): same
 * redirect so contextExists probes resolve against the clean snapshot. */
static void before_string_to_context_struct(hook_fargs5_t *a, void *u)
{
    if (kp_clean_eval_active() && g_backup_ready) {
        void *clean = kp_backup_policydb();
        if (!is_bad_address(clean)) {
            if (selinux_hide_query_log_level() >= 2)
                logkfi("query redirect string_to_context_struct: policydb %llx -> %llx\n", a->arg0,
                       (unsigned long)clean);
            a->arg0 = (uint64_t)clean;
        }
    }
}

/* context_struct_to_string(policydb, context, scontext, scontext_len): on <= 5.4
 * kernels, redirect policydb during /context queries so canonicalization reads
 * the same clean snapshot as string_to_context_struct. */
static void before_context_struct_to_string(hook_fargs4_t *a, void *u)
{
    if (kp_clean_eval_mode() == KP_CLEAN_EVAL_QUERY && g_backup_ready) {
        void *clean = kp_backup_policydb();
        if (!is_bad_address(clean)) {
            if (selinux_hide_query_log_level() >= 2)
                logkfi("query redirect context_struct_to_string: policydb %llx -> %llx\n", a->arg0,
                       (unsigned long)clean);
            a->arg0 = (uint64_t)clean;
        }
    }
}

/* ---- KernelSU-style deep copy of the clean policy ----
 * Mirror of KernelSU's ksu_dup_sepolicy(): the copy is fully independent, so
 * every pointer it holds belongs to it (that is what makes it a deep copy --
 * a struct copy would share the live policy's tables).  Steps:
 *   1. security_read_policy() serializes the (still stock) live policy; the
 *      policydb_write() hook in patch/android/sepolicy_flags.c has already
 *      fixed the AOSP android_netlink_route/getneigh config bits in the blob
 *      (KernelSU patches the same word by hand at offset 20).
 *   2. policydb_read() rebuilds a standalone policydb from the blob into a
 *      zeroed heap block laid out as
 *      struct selinux_policy { struct sidtab *sidtab; struct policydb; ... }.
 *   3. the serialized length is restored (KernelSU forces policydb.len too:
 *      the reparse can compute a different value).
 *   4. policydb_load_isids() populates our own sidtab with the initial SIDs, so
 *      sid <-> context queries answer from the copy (KernelSU gives
 *      backup_sepolicy a fresh sidtab the same way).
 *
 * Unlike security_load_policy() this starts no sidtab-conversion workqueue and
 * never touches the live policy, so it cannot wedge a workqueue pool.
 */

/* Snapshot cleanliness probe: the serialized policy is scanned for
 * root-manager artifacts.  The "clean" copy must be the boot policy, so if
 * these names are already present the snapshot was taken after the manager
 * reloaded the policy -- the feature would then be hiding nothing. */
static int kp_blob_count(const unsigned char *blob, size_t len, const char *needle)
{
    size_t n = lib_strlen(needle);
    int count = 0;

    if (!n || len < n) return 0;
    for (size_t i = 0; i + n <= len && count < 999; i++) {
        if (blob[i] == (unsigned char)needle[0] && lib_memcmp(blob + i, needle, n) == 0) count++;
    }
    return count;
}

static inline bool kp_is_ascii_alpha(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* Token-delimited search: require non-alphabetic bytes on both sides so short
 * root markers do not false-positive inside stock compound SELinux type names
 * (e.g. "ksu" inside Xiaomi HyperOS "vendor_frameworksutils_launcher" or
 * "xposed" inside "exposed"), while still matching exact symbols and
 * underscore-delimited names such as "ksu", "ksu_file", and "magisk_file". */
static int kp_blob_count_token(const unsigned char *blob, size_t len, const char *needle)
{
    size_t n = lib_strlen(needle);
    int count = 0;

    if (!n || len < n) return 0;
    for (size_t i = 0; i + n <= len && count < 999; i++) {
        if (blob[i] != (unsigned char)needle[0]) continue;
        if (i > 0 && kp_is_ascii_alpha(blob[i - 1])) continue;
        if (i + n < len && kp_is_ascii_alpha(blob[i + n])) continue;
        if (lib_memcmp(blob + i, needle, n) == 0) count++;
    }
    return count;
}

/* Names that only appear in a policy once a root manager patched it (the same
 * set the on-device detectors probe for).  Explicit calls on purpose: an array
 * of string pointers inside kpimg is not relocated at load time, so its entries
 * would still hold link addresses and dereferencing them oopses. */
static bool kp_blob_is_clean(const void *blob, size_t len)
{
    int n;

    n = kp_blob_count_token(blob, len, "magisk");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'magisk' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "magiskpolicy");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'magiskpolicy' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "ksu");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'ksu' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "ksud");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'ksud' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "kernelsu");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'kernelsu' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "apatch");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'apatch' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "supolicy");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'supolicy' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "lsposed");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'lsposed' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "droidspaces");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'droidspaces' x%d\n", n);
        return false;
    }
    n = kp_blob_count_token(blob, len, "xposed");
    if (n) {
        log_boot("selinux_sepolicy: policy blob carries 'xposed' x%d\n", n);
        return false;
    }
    return true;
}

typedef int (*security_read_policy_compat_fn)(void *state, void **data, size_t *len);
typedef int (*security_read_policy_2arg_fn)(void **data, size_t *len);
typedef void *(*kp_vmalloc_user_fn)(unsigned long size);

static security_read_policy_compat_fn kp_security_read_policy_compat;
static unsigned long kp_sepolicy_state_addr;
static bool kp_sepolicy_read_logged;

/* ---- < 5.10 security_read_policy overflow guard ----
 *
 * On legacy kernels (< 5.10, e.g. 4.19), security_load_policy() stores the raw
 * input length in policydb.len while policydb_read() adds missing self-bits in
 * type_attr_map_array (+12 bytes per empty attribute in secilc policies).
 * security_read_policy() allocates vmalloc_user(policydb.len) and calls
 * policydb_write(), whose put_entry() lacks bounds checks on 4.14/4.19 and
 * writes past the vmalloc guard page (or fails -EINVAL on 5.4).
 *
 * Redirect policydb_write() into a generously sized vmalloc_user buffer when
 * inside security_read_policy(), retrying once outside policy_rwlock if the
 * initial cached capacity is missing or too small.
 */

#define KP_READ_GUARD_SLOTS 8
#define KP_READ_GUARD_MIN_SLACK (256u << 10)
#define KP_READ_GUARD_MAX_IN_LEN (32u << 20)

struct kp_read_guard_slot
{
    void *task;
    uint64_t raw_args[3];
    void **data_ptr;
    size_t *len_ptr;
    void *big_buf;
    size_t big_cap;
    char *orig_fp_data;
    size_t orig_fp_len;
    size_t written;
    size_t need_cap;
    bool active;
    bool two_arg;
    bool swapped;
    bool overflowed;
};

static DEFINE_SPINLOCK(g_read_guard_lock);
static struct kp_read_guard_slot g_read_guard_slots[KP_READ_GUARD_SLOTS];
static size_t g_read_guard_last_cap;
static kp_vmalloc_user_fn kp_vmalloc_user_sym;
static bool g_read_guard_installed;
static bool g_read_guard_expand_logged;

static void *kp_alloc_user_blob(unsigned long size)
{
    void *p;

    if (kp_vmalloc_user_sym) return kp_vmalloc_user_sym(size);
    p = kp_vmalloc(size);
    if (p) lib_memset(p, 0, size);
    return p;
}

static void kp_read_guard_free(const void *addr)
{
    if (!addr) return;
    if (kfunc(kvfree)) kfunc(kvfree)(addr);
    else kp_vfree(addr);
}

static struct kp_read_guard_slot *kp_find_read_guard_slot(void *task)
{
    unsigned long flags;
    struct kp_read_guard_slot *found = NULL;

    flags = kp_private_spin_lock(&g_read_guard_lock);
    for (int i = 0; i < KP_READ_GUARD_SLOTS; i++) {
        if (g_read_guard_slots[i].active && g_read_guard_slots[i].task == task) {
            found = &g_read_guard_slots[i];
            break;
        }
    }
    kp_private_spin_unlock(&g_read_guard_lock, flags);
    return found;
}

static bool kp_read_guard_bind_out_ptrs(struct kp_read_guard_slot *s, const struct policy_file *fp)
{
    void **dp;
    size_t *lp;

    if (s->data_ptr && s->len_ptr) return true;

    /* Standard 4.19-5.4 3-arg ABI: (struct selinux_state *, void **data, size_t *len) */
    dp = (void **)(uintptr_t)s->raw_args[1];
    lp = (size_t *)(uintptr_t)s->raw_args[2];
    if (!is_bad_address(dp) && !is_bad_address(lp) && *dp == fp->data && *lp == fp->len) {
        s->data_ptr = dp;
        s->len_ptr = lp;
        s->two_arg = false;
        return true;
    }

    /* LTO-folded or 2-arg ABI: (void **data, size_t *len) */
    dp = (void **)(uintptr_t)s->raw_args[0];
    lp = (size_t *)(uintptr_t)s->raw_args[1];
    if (!is_bad_address(dp) && !is_bad_address(lp) && *dp == fp->data && *lp == fp->len) {
        s->data_ptr = dp;
        s->len_ptr = lp;
        s->two_arg = true;
        return true;
    }

    return false;
}

static void before_security_read_policy_guard(hook_fargs3_t *a, void *u)
{
    unsigned long flags;
    size_t hint_cap;
    void *buf = NULL;

    flags = kp_private_spin_lock(&g_read_guard_lock);
    hint_cap = g_read_guard_last_cap;
    kp_private_spin_unlock(&g_read_guard_lock, flags);

    if (hint_cap > 0) buf = kp_alloc_user_blob(hint_cap);

    flags = kp_private_spin_lock(&g_read_guard_lock);
    for (int i = 0; i < KP_READ_GUARD_SLOTS; i++) {
        if (!g_read_guard_slots[i].active) {
            struct kp_read_guard_slot *s = &g_read_guard_slots[i];
            s->active = true;
            s->task = current;
            s->raw_args[0] = a->arg0;
            s->raw_args[1] = a->arg1;
            s->raw_args[2] = a->arg2;
            s->data_ptr = NULL;
            s->len_ptr = NULL;
            s->two_arg = false;
            s->big_buf = buf;
            s->big_cap = buf ? hint_cap : 0;
            s->orig_fp_data = NULL;
            s->orig_fp_len = 0;
            s->written = 0;
            s->need_cap = 0;
            s->swapped = false;
            s->overflowed = false;
            buf = NULL;
            break;
        }
    }
    kp_private_spin_unlock(&g_read_guard_lock, flags);

    if (buf) kp_vfree(buf);
}

static void before_policydb_write_guard(hook_fargs2_t *a, void *u)
{
    struct policy_file *fp = (struct policy_file *)(uintptr_t)a->arg1;
    struct kp_read_guard_slot *s;
    size_t slack, need;

    if (is_bad_address(fp) || !fp->data || !fp->len || fp->len > KP_READ_GUARD_MAX_IN_LEN) return;

    s = kp_find_read_guard_slot(current);
    if (!s) return;

    /* Verify the caller's (data_ptr, len_ptr) against fp before intercepting,
     * so an unexpected LTO-folded signature never dereferences bogus pointers. */
    if (!kp_read_guard_bind_out_ptrs(s, fp)) return;

    slack = fp->len >> 1;
    if (slack < KP_READ_GUARD_MIN_SLACK) slack = KP_READ_GUARD_MIN_SLACK;
    need = fp->len + slack;
    if (need < fp->len) return;

    if (!s->big_buf || s->big_cap < need) {
        s->need_cap = need;
        s->swapped = false;
        a->skip_origin = 1;
        a->ret = (uint64_t)(int64_t)(-EAGAIN);
        return;
    }

    /* Store state in the per-task slot rather than a->local: hook_wrap chains
     * share a single hook_fargs instance, and android/sepolicy_flags.c uses
     * a->local.data0 on the same policydb_write hook chain. */
    s->orig_fp_data = fp->data;
    s->orig_fp_len = fp->len;
    s->swapped = true;
    fp->data = (char *)s->big_buf;
    fp->len = s->big_cap;
}

static void after_policydb_write_guard(hook_fargs2_t *a, void *u)
{
    struct policy_file *fp = (struct policy_file *)(uintptr_t)a->arg1;
    struct kp_read_guard_slot *s;
    char *orig_data;
    size_t orig_len, written;

    if (is_bad_address(fp)) return;
    s = kp_find_read_guard_slot(current);
    if (!s || !s->swapped) return;

    orig_data = s->orig_fp_data;
    orig_len = s->orig_fp_len;
    s->swapped = false;

    if ((int)a->ret != 0) {
        fp->data = orig_data;
        fp->len = orig_len;
        return;
    }

    written = (size_t)(fp->data - (char *)s->big_buf);
    if (written <= orig_len) {
        lib_memcpy(orig_data, s->big_buf, written);
        fp->data = orig_data + written;
        fp->len = orig_len - written;
        s->overflowed = false;
    } else {
        s->written = written;
        s->overflowed = true;
        fp->data = orig_data;
        fp->len = orig_len;
    }
}

static void after_security_read_policy_guard(hook_fargs3_t *a, void *u)
{
    struct kp_read_guard_slot *s;
    void *orig_ptr;
    unsigned long flags;

    s = kp_find_read_guard_slot(current);
    if (!s) return;
    orig_ptr = wrap_get_origin_func(a);

    for (int tries = 0; tries < 2 && (int)a->ret == -EAGAIN && s->need_cap > 0 && s->data_ptr && s->len_ptr; tries++) {
        size_t cap = s->need_cap;
        void *new_buf;

        s->need_cap = 0;
        s->overflowed = false;
        s->written = 0;
        if (*s->data_ptr) {
            kp_read_guard_free(*s->data_ptr);
            *s->data_ptr = NULL;
        }
        *s->len_ptr = 0;
        if (s->big_buf) {
            kp_vfree(s->big_buf);
            s->big_buf = NULL;
            s->big_cap = 0;
        }

        new_buf = kp_alloc_user_blob(cap);
        if (!new_buf) {
            a->ret = (uint64_t)(int64_t)(-ENOMEM);
            break;
        }
        s->big_buf = new_buf;
        s->big_cap = cap;

        flags = kp_private_spin_lock(&g_read_guard_lock);
        if (cap > g_read_guard_last_cap) g_read_guard_last_cap = cap;
        kp_private_spin_unlock(&g_read_guard_lock, flags);

        if (s->two_arg) {
            security_read_policy_2arg_fn orig_fn2 = (security_read_policy_2arg_fn)orig_ptr;
            a->ret = (uint64_t)(int64_t)orig_fn2(s->data_ptr, s->len_ptr);
        } else {
            security_read_policy_compat_fn orig_fn3 = (security_read_policy_compat_fn)orig_ptr;
            a->ret = (uint64_t)(int64_t)orig_fn3((void *)(uintptr_t)s->raw_args[0], s->data_ptr, s->len_ptr);
        }
    }

    if ((int)a->ret == 0 && s->overflowed && s->big_buf && s->data_ptr && s->len_ptr) {
        if (*s->data_ptr) kp_read_guard_free(*s->data_ptr);
        *s->data_ptr = s->big_buf;
        *s->len_ptr = s->written;
        s->big_buf = NULL;
        if (!g_read_guard_expand_logged) {
            g_read_guard_expand_logged = true;
            log_boot("selinux_sepolicy: expanded read buffer to %zu bytes to prevent policydb_write overflow\n",
                     s->written);
        }
    } else if (s->big_buf) {
        kp_vfree(s->big_buf);
        s->big_buf = NULL;
    }

    flags = kp_private_spin_lock(&g_read_guard_lock);
    s->task = NULL;
    s->raw_args[0] = 0;
    s->raw_args[1] = 0;
    s->raw_args[2] = 0;
    s->data_ptr = NULL;
    s->len_ptr = NULL;
    s->two_arg = false;
    s->big_cap = 0;
    s->orig_fp_data = NULL;
    s->orig_fp_len = 0;
    s->written = 0;
    s->need_cap = 0;
    s->swapped = false;
    s->overflowed = false;
    s->active = false;
    kp_private_spin_unlock(&g_read_guard_lock, flags);
}

static void kp_install_read_guard(void)
{
    unsigned long read_addr, write_addr;
    hook_err_t rerr, werr;

    if (g_read_guard_installed || kver >= VERSION(5, 10, 0)) return;
    read_addr = lookup_name_with_suffix("security_read_policy");
    write_addr = lookup_name_with_suffix("policydb_write");
    if (!read_addr || !write_addr) return;

    kp_vmalloc_user_sym = (kp_vmalloc_user_fn)lookup_name_with_suffix("vmalloc_user");

    /* Install policydb_write guard before android_sepolicy_flags_fix() so our
     * before handler swaps fp->data first and sepolicy_flags patches the
     * expanded buffer before our after handler copies/hands it off. */
    werr = hook_wrap2((void *)write_addr, before_policydb_write_guard, after_policydb_write_guard, NULL);
    if (werr != HOOK_NO_ERR) {
        log_boot("selinux_sepolicy: hook policydb_write guard rc=%d\n", werr);
        return;
    }
    rerr = hook_wrap3((void *)read_addr, before_security_read_policy_guard, after_security_read_policy_guard, NULL);
    if (rerr != HOOK_NO_ERR) {
        hook_unwrap((void *)write_addr, before_policydb_write_guard, after_policydb_write_guard);
        log_boot("selinux_sepolicy: hook security_read_policy guard rc=%d\n", rerr);
        return;
    }
    g_read_guard_installed = true;
    log_boot("selinux_sepolicy: installed policydb_write overflow guard (kver %x)\n", kver);
}

static int kp_sepolicy_read(void **data, size_t *len)
{
    bool without_state = selinux_hide_is_without_sepolicy_state_version();

    if (!kfunc(security_read_policy)) {
        kfunc(security_read_policy) = (typeof(kfunc(security_read_policy)))lookup_name_with_suffix(
            "security_read_policy");
        if (!kfunc(security_read_policy)) return -ENOENT;
    }

    if (!kp_sepolicy_read_logged) {
        kp_sepolicy_read_logged = true;
        log_boot("selinux_sepolicy: security_read_policy: %s ABI (kver %x)\n",
                 without_state ? "plain 2-arg" : "state 3-arg", kver);
    }

    if (without_state) return kfunc(security_read_policy)(data, len);

    if (!kp_sepolicy_state_addr) kp_sepolicy_state_addr = lookup_name_with_suffix("selinux_state");
    if (!kp_sepolicy_state_addr) {
        logkfw("selinux_sepolicy: selinux_state not found, the policy cannot be serialized\n");
        return -ENOENT;
    }
    if (!kp_security_read_policy_compat)
        kp_security_read_policy_compat = (security_read_policy_compat_fn)(uintptr_t)kfunc(security_read_policy);
    return kp_security_read_policy_compat((void *)kp_sepolicy_state_addr, data, len);
}

/* ---- policy-load capture ----
 *
 * Android loads the policy more than once: first-stage init loads the platform
 * policy, second-stage init the full one (vendor/odm included), and only then
 * do the root managers reload it with their patches.  Snapshotting at
 * post-fs-data can therefore copy an EARLIER epoch (e.g. the platform-only
 * policy, which lacks vendor types such as msd_daemon) -- an "oracle" detector
 * asks the policy about contexts the device must know, gets "unknown" and
 * concludes the policy was swapped.
 *
 * So instead of guessing a time, keep the last blob whose scan is clean and
 * stop replacing it once a marker-carrying load shows up: at boot that yields
 * the full platform policy, and the manager's later reload cannot overwrite it.
 */
static void *g_clean_blob;      /* last marker-free policy blob (as loaded) */
static size_t g_clean_blob_len;
static u32 g_clean_policyload;  /* number of clean policy loads seen */
static bool g_clean_locked;     /* a marker-carrying load was seen */

static void kp_log_blob_diag(const char *tag, const void *blob, size_t len);

#define KP_POLICYDB_MAGIC 0xf97cff8cU

static bool kp_blob_looks_valid(const void *blob, size_t len)
{
    u32 magic = 0;

    if (!blob || len < 4096 || len > (16u << 20)) return false;
    lib_memcpy(&magic, blob, sizeof(magic));
    return magic == KP_POLICYDB_MAGIC;
}

static bool kp_blob_config_word(const void *blob, size_t len, u32 *config)
{
    u32 magic = 0, slen = 0;
    size_t off;

    if (!blob || !config || len < 32) return false;
    lib_memcpy(&magic, blob, sizeof(magic));
    if (magic != KP_POLICYDB_MAGIC) return false;
    lib_memcpy(&slen, (const char *)blob + 4, sizeof(slen));
    if (!slen || slen > 64) return false;
    off = 8 + (size_t)slen + sizeof(u32);
    if (off + sizeof(u32) > len) return false;
    lib_memcpy(config, (const char *)blob + off, sizeof(*config));
    return true;
}

static void kp_capture_policy_load(uint64_t ret)
{
    void *data = NULL;
    size_t len = 0;
    void *copy;
    int rc;

    if ((int)ret != 0 || g_clean_locked) return;

    /* Never read the hooked function's arguments: security_load_policy's ABI
     * differs across versions and LTO can fold it (on 6.12-android16 arg0 is
     * not the blob pointer, and dereferencing it oopsed).  Serialize whatever
     * is active now instead -- right after a successful load that is exactly
     * the policy that was just installed. */
    rc = kp_sepolicy_read(&data, &len);
    if (rc == -ENOENT) return;
    if (rc || !data || !len) {
        if (data) kp_read_guard_free(data);
        return;
    }
    if (!kp_blob_looks_valid(data, len)) {
        logkfw("selinux_sepolicy: serialized policy rejected (len %zu), ignoring this load\n", len);
        kp_read_guard_free(data);
        return;
    }

    if (!kp_blob_is_clean(data, len)) {
        g_clean_locked = true;
        log_boot("selinux_sepolicy: loaded policy len %zu carries root markers, keeping the %zu byte clean blob\n",
                 len, g_clean_blob_len);
        kp_log_blob_diag("rejected", data, len);
    } else {
        copy = kp_vmalloc(len);
        if (copy) {
            lib_memcpy(copy, data, len);
            if (g_clean_blob) kp_vfree(g_clean_blob);
            g_clean_blob = copy;
            g_clean_blob_len = len;
            g_clean_policyload++;
            log_boot("selinux_sepolicy: captured clean policy blob from a load (len %zu, load #%u)\n",
                     len, g_clean_policyload);
        }
    }
    kp_read_guard_free(data);
}

/* >= 6.4: only the return value is used, see above. */
static void after_security_load_policy_3(hook_fargs3_t *a, void *u)
{
    kp_capture_policy_load(a->ret);
}

/* < 6.4: same, ABI differences cannot hurt us. */
static void after_security_load_policy_4(hook_fargs4_t *a, void *u)
{
    kp_capture_policy_load(a->ret);
}

static bool g_load_hook_installed;

/* Idempotent: installed from the boot-time init so the platform policy loads
 * (first and second stage init) are seen; the post-fs-data init calls it too
 * in case the boot-time call could not resolve the symbol yet. */
static void kp_install_load_hook(void)
{
    unsigned long addr;

    if (!selinux_sepolicy_supported()) return;
    kp_install_read_guard();
    if (g_load_hook_installed) return;
    addr = lookup_name_with_suffix("security_load_policy");
    if (!addr) return;
    if (selinux_hide_is_without_sepolicy_state_version())
        hook_wrap3((void *)addr, NULL, after_security_load_policy_3, NULL);
    else
        hook_wrap4((void *)addr, NULL, after_security_load_policy_4, NULL);
    g_load_hook_installed = true;
    log_boot("selinux_sepolicy: hooked security_load_policy @ %llx\n", addr);
}

/* Called as early as possible (before_rest_init): the policy is loaded by
 * userspace init shortly after, so the capture hook must already be in place. */
int selinux_sepolicy_boot_init(void)
{
    if (!selinux_sepolicy_supported()) return -EOPNOTSUPP;
    kp_install_load_hook();
    return 0;
}

static void kp_log_blob_diag(const char *tag, const void *blob, size_t len)
{
    u32 vers = len >= 20 ? *(u32 *)((const char *)blob + 16) : 0;

    log_boot("selinux_sepolicy: %s scan (len %zu, vers %u)\n", tag, len, vers);
    log_boot("selinux_sepolicy:   device names: msd_daemon=%d msd_app=%d app_zygote=%d dex2oat=%d adbroot=%d\n",
             kp_blob_count(blob, len, "msd_daemon"), kp_blob_count(blob, len, "msd_app"),
             kp_blob_count(blob, len, "app_zygote"), kp_blob_count(blob, len, "dex2oat"),
             kp_blob_count(blob, len, "adbroot"));
    log_boot("selinux_sepolicy:   root names: magisk=%d ksu=%d apatch=%d lsposed=%d xposed=%d droidspaces=%d\n",
             kp_blob_count_token(blob, len, "magisk"), kp_blob_count_token(blob, len, "ksu"),
             kp_blob_count_token(blob, len, "apatch"), kp_blob_count_token(blob, len, "lsposed"),
             kp_blob_count_token(blob, len, "xposed"), kp_blob_count_token(blob, len, "droidspaces"));
}

static bool g_snapshot_dirty;

static void kp_probe_one(const char *ctx, int *hits)
{
    u32 sid = 0;
    int rc = kp_context_to_sid_with_policy(ctx, lib_strlen(ctx), &sid, SECSID_NULL, KP_GFP_KERNEL, false);

    if (!rc) {
        (*hits)++;
        logkfw("selinux_sepolicy: snapshot resolves %s -> sid %u; it already carries a manager "
               "domain, hiding it is ineffective\n",
               ctx, sid);
    }
}

static void kp_probe_snapshot_domains(void)
{
    int hits = 0;

    if (!g_backup_ready) return;
    /* Do not probe u:r:su:s0: stock Android 16/17 / OEM policies may ship a
     * base 'su' type on user builds.  APatch and Magisk both use 'magisk'. */
    kp_probe_one("u:r:ksu:s0", &hits);
    kp_probe_one("u:r:magisk:s0", &hits);
    kp_probe_one("u:r:lsposed:s0", &hits);
    if (hits)
        g_snapshot_dirty = true;
    else
        log_boot("selinux_sepolicy: snapshot answers no manager domain (clean)\n");
}

bool selinux_sepolicy_snapshot_dirty(void)
{
    return g_snapshot_dirty;
}

static int kp_dup_sepolicy(void)
{
    struct policy_file fp;
    struct policydb *pdb;
    void *data = NULL;
    void *pol;
    void *sidtab;
    size_t len = 0;
    bool owned = false;
    int rc;

    if (!kfunc(security_read_policy) || !kp_policydb_read || !kp_policydb_load_isids) {
        log_boot("selinux_sepolicy: security_read_policy/policydb_read/policydb_load_isids not resolved\n");
        return -ENOENT;
    }

    if (g_clean_blob && g_clean_blob_len) {
        /* The load path captured the full platform policy before any manager
         * patched it: parse THAT, not whatever is live now. */
        data = g_clean_blob;
        len = g_clean_blob_len;
        log_boot("selinux_sepolicy: using the captured clean policy blob (%zu bytes)\n", len);
    } else {
        rc = kp_sepolicy_read(&data, &len);
        if (rc || !data || !len) {
            log_boot("selinux_sepolicy: security_read_policy failed rc=%d\n", rc);
            if (data) kp_read_guard_free(data);
            return rc ? rc : -EINVAL;
        }
        if (!kp_blob_looks_valid(data, len)) {
            logkfw("selinux_sepolicy: serialized policy rejected (len %zu), no snapshot\n", len);
            kp_read_guard_free(data);
            return -EINVAL;
        }
        owned = true;
        /* No load was captured: this is whatever policy is live now, so report
         * whether it is still free of root markers. */
        log_boot("selinux_sepolicy: live blob scan (len %zu), clean=%d\n", len, kp_blob_is_clean(data, len));
    }

    /* policydb_read()/policydb_load_isids() require zero-initialized targets
     * with room for the real structs, which may be larger than the layouts we
     * declare below; hence the generous heap blocks. */
    pol = kp_vmalloc(KP_BACKUP_POLICY_SIZE);
    sidtab = kp_vmalloc(KP_BACKUP_SIDTAB_SIZE);
    if (!pol || !sidtab) {
        log_boot("selinux_sepolicy: copy allocation failed\n");
        rc = -ENOMEM;
        goto out_free;
    }
    lib_memset(pol, 0, KP_BACKUP_POLICY_SIZE);
    lib_memset(sidtab, 0, KP_BACKUP_SIDTAB_SIZE);

    pdb = (struct policydb *)((char *)pol + KP_POLICY_POLICYDB_OFFSET);
    fp.data = data;
    fp.len = len;
    rc = kp_policydb_read(pdb, &fp);
    if (rc) {
        log_boot("selinux_sepolicy: policydb_read failed rc=%d\n", rc);
        goto out_free;
    }

    {
        u32 config = 0;

        if (kp_blob_config_word(data, len, &config))
            g_backup_allow_unknown = (config & 0x4) != 0;
        else
            logkfw("selinux_sepolicy: policy header unparsable, assuming deny_unknown\n");
    }

    rc = kp_policydb_load_isids(pdb, sidtab);
    if (rc) {
        log_boot("selinux_sepolicy: policydb_load_isids failed rc=%d\n", rc);
        if (kp_policydb_destroy) kp_policydb_destroy(pdb);
        goto out_free;
    }

    *(void **)pol = sidtab; /* policy->sidtab @0 */
    g_backup_policy = pol;

    if (!g_sync_ring) {
        g_sync_ring = kp_vmalloc(KP_SID_SYNC_MAX * sizeof(struct kp_sid_sync_slot));
        if (g_sync_ring)
            lib_memset(g_sync_ring, 0, KP_SID_SYNC_MAX * sizeof(struct kp_sid_sync_slot));
    }
    if (selinux_hide_is_new_version()) {
        void *unlabeled = kp_sidtab_lookup(sidtab, 64);
        u32 i, max_isid = 0;
        for (i = 1; i < 64; i++) {
            void *e = kp_sidtab_lookup(sidtab, i);
            if (e && e != unlabeled) max_isid = i;
        }
        if (max_isid) g_init_max_sid = max_isid;
    }

    g_backup_ready = true;
    log_boot("selinux_sepolicy: deep copy ready (blob len %zu, allow_unknown %d, init_sid<=%u, pdb %llx, sidtab %llx)\n",
             len, g_backup_allow_unknown, g_init_max_sid, (unsigned long)pdb, (unsigned long)sidtab);
    kp_probe_snapshot_domains();
    rc = 0;
    goto out;

out_free:
    if (pol) kp_vfree(pol);
    if (sidtab) kp_vfree(sidtab);
out:
    if (owned && data) kp_read_guard_free(data);
    return rc;
}

int selinux_sepolicy_snapshot(void)
{
    if (!selinux_sepolicy_supported()) return -EOPNOTSUPP;
    if (g_backup_ready) return 0;
    return kp_dup_sepolicy();
}

bool selinux_sepolicy_backup_ready(void)
{
    return g_backup_ready;
}

/* ---- query helpers against the deep copy ---- */

static struct policydb *kp_backup_policydb(void)
{
    if (is_bad_address(g_backup_policy)) return NULL;
    return (struct policydb *)((char *)g_backup_policy + KP_POLICY_POLICYDB_OFFSET);
}

static void *kp_backup_sidtab(void)
{
    if (is_bad_address(g_backup_policy)) return NULL;
    return *(void **)g_backup_policy;
}

/* ---- query helpers against the backup policy ---- */

static int kp_context_to_sid_with_policy(const char *scontext, u32 scontext_len, u32 *out_sid, u32 def_sid,
                                         gfp_t gfp, bool record_sync)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    struct context context;
    char stack_buf[128];
    char *scontext2;
    size_t orig_len = 0;
    bool via_vmalloc = false;
    bool need_sync = false;
    int rc;

    if (!policydb || !sidtab || !out_sid || !scontext || !scontext_len) return -EINVAL;
    if (!kp_string_to_context_struct || !kp_sidtab_context_to_sid) return -ENOSYS;
    if (scontext_len >= KP_CONTEXT_PAYLOAD_LIMIT) return -EINVAL;

    if (scontext_len < sizeof(stack_buf)) {
        scontext2 = stack_buf;
    } else {
        scontext2 = kp_payload_alloc(scontext_len + 1, gfp, &via_vmalloc);
        if (!scontext2) return -ENOMEM;
    }
    lib_memcpy(scontext2, scontext, scontext_len);
    scontext2[scontext_len] = '\0';
    if (record_sync) orig_len = lib_strlen(scontext2);

    rcu_read_lock();
    rc = kp_string_to_context_struct(policydb, sidtab, scontext2, &context, def_sid);
    if (!rc) {
        rc = kp_sidtab_context_to_sid(sidtab, &context, out_sid);
        if (!rc && record_sync && !kp_sid_already_seen(*out_sid))
            need_sync = true;
    }
    rcu_read_unlock();

    if (need_sync)
        kp_record_new_sid_sync(*out_sid, scontext, orig_len);

    if (scontext2 != stack_buf)
        kp_payload_free(scontext2, via_vmalloc);
    return rc;
}

static struct sidtab_entry *kp_sidtab_lookup(void *sidtab, u32 sid)
{
    if (kp_sidtab_search_entry) return kp_sidtab_search_entry(sidtab, sid);
    if (kp_sidtab_search_core) return kp_sidtab_search_core(sidtab, sid, 0);
    return NULL;
}

static int kp_sid_to_context_with_policy(u32 sid, char **scontext, u32 *scontext_len)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    struct sidtab_entry *entry;
    int rc;

    if (scontext) *scontext = NULL;
    *scontext_len = 0;
    if (!policydb || !sidtab) return -EINVAL;

    rcu_read_lock();
    entry = kp_sidtab_lookup(sidtab, sid);
    if (!entry) {
        rcu_read_unlock();
        return -EINVAL;
    }

    if (kp_sidtab_sid2str_get) {
        rc = kp_sidtab_sid2str_get(sidtab, entry, scontext, scontext_len);
        if (rc != -ENOENT) {
            rcu_read_unlock();
            return rc;
        }
    }
    if (!kp_context_struct_to_string) {
        rcu_read_unlock();
        return -EINVAL;
    }
    rc = kp_context_struct_to_string(policydb, &entry->context, scontext, scontext_len);
    if (!rc && scontext && kp_sidtab_sid2str_put)
        kp_sidtab_sid2str_put(sidtab, entry, *scontext, *scontext_len);
    rcu_read_unlock();
    return rc;
}

static void kp_compute_av_user_with_policy(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    struct sidtab_entry *se, *te;
    struct context *scontext, *tcontext;

    if (!policydb || !sidtab || !kp_context_struct_compute_av) return;
    if (!kp_sidtab_search_entry && !kp_sidtab_search_core) return;

    avd->allowed = 0;
    avd->auditallow = 0;
    avd->auditdeny = 0xffffffff;
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    avd->flags = 0;

    rcu_read_lock();
    se = kp_sidtab_lookup(sidtab, ssid);
    if (!se) goto out;
    scontext = &se->context;

    te = kp_sidtab_lookup(sidtab, tsid);
    if (!te) goto out;
    tcontext = &te->context;

    if (unlikely(!tclass)) {
        if (g_backup_allow_unknown) avd->allowed = 0xffffffff;
        goto out;
    }

    kp_context_struct_compute_av(policydb, scontext, tcontext, tclass, avd, NULL);
out:
    rcu_read_unlock();
}

/* ---- public query dispatch ---- */

int selinux_sepolicy_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp)
{
    if (!g_backup_ready) return -ENOSYS;
    return kp_context_to_sid_with_policy(scontext, scontext_len, out_sid, SECSID_NULL, gfp, false);
}

int selinux_sepolicy_sid_to_context(u32 sid, char **scontext, u32 *scontext_len)
{
    if (!g_backup_ready || !selinux_hide_is_new_version()) return -ENOSYS;
    return kp_sid_to_context_with_policy(sid, scontext, scontext_len);
}

int selinux_sepolicy_context_str_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp)
{
    if (!g_backup_ready) return -ENOSYS;
    return kp_context_to_sid_with_policy(scontext, lib_strlen(scontext), out_sid, SECSID_NULL, gfp, false);
}

void selinux_sepolicy_compute_av_user(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd)
{
    if (!g_backup_ready || !selinux_hide_is_new_version()) return;
    kp_compute_av_user_with_policy(ssid, tsid, tclass, avd);
}

u32 selinux_sepolicy_clean_policyload(void)
{
    return kver >= VERSION(6, 10, 0) ? 1 : 0;
}

u32 selinux_sepolicy_clean_seq(void)
{
    return kver >= VERSION(6, 10, 0) ? 4 : 0;
}

int selinux_sepolicy_clean_deny_unknown(void)
{
    if (!g_backup_ready) return 1;
    return g_backup_allow_unknown ? 0 : 1;
}

/* ---- init ---- */

int selinux_sepolicy_init(void)
{
    static bool g_inited;
    unsigned long addr;

    if (!selinux_sepolicy_supported()) {
        log_boot("selinux_sepolicy: requires kernel >= 4.19 (kver %x)\n", kver);
        return -EOPNOTSUPP;
    }
    if (g_inited) return 0;
    g_inited = true;

    kp_policydb_read = (policydb_read_fn)lookup_name_with_suffix("policydb_read");
    kp_policydb_load_isids = (policydb_load_isids_fn)lookup_name_with_suffix("policydb_load_isids");
    kp_policydb_destroy = (policydb_destroy_fn)lookup_name_with_suffix("policydb_destroy");

    kp_string_to_context_struct = (string_to_context_struct_fn)lookup_name_with_suffix("string_to_context_struct");
    kp_sidtab_context_to_sid = (sidtab_context_to_sid_fn)lookup_name_with_suffix("sidtab_context_to_sid");
    kp_sidtab_search_entry = (sidtab_search_entry_fn)lookup_name_with_suffix("sidtab_search_entry");
    kp_sidtab_sid2str_get = (sidtab_sid2str_get_fn)lookup_name_with_suffix("sidtab_sid2str_get");
    kp_sidtab_sid2str_put = (sidtab_sid2str_put_fn)lookup_name_with_suffix("sidtab_sid2str_put");
    kp_context_struct_to_string = (context_struct_to_string_fn)lookup_name_with_suffix("context_struct_to_string");
    kp_sidtab_search_core = (sidtab_search_core_fn)lookup_name_with_suffix("sidtab_search_core");
    kp_context_struct_compute_av = (context_struct_compute_av_fn)lookup_name_with_suffix("context_struct_compute_av");
    kp_payload_resolve();

    if (!selinux_hide_is_new_version()) {
        bool av_ok = false, str2ctx_ok = false;

        addr = lookup_name_with_suffix("context_struct_compute_av");
        if (addr && hook_wrap6((void *)addr, before_context_struct_compute_av, NULL, NULL) == HOOK_NO_ERR) {
            av_ok = true;
            log_boot("selinux_sepolicy: hooked context_struct_compute_av @ %llx\n", addr);
        }
        addr = lookup_name_with_suffix("string_to_context_struct");
        if (addr && hook_wrap5((void *)addr, before_string_to_context_struct, NULL, NULL) == HOOK_NO_ERR) {
            str2ctx_ok = true;
            log_boot("selinux_sepolicy: hooked string_to_context_struct @ %llx\n", addr);
        }
        addr = lookup_name_with_suffix("context_struct_to_string");
        if (addr && hook_wrap4((void *)addr, before_context_struct_to_string, NULL, NULL) == HOOK_NO_ERR)
            log_boot("selinux_sepolicy: hooked context_struct_to_string @ %llx\n", addr);
        g_query_hooks_ready = av_ok && str2ctx_ok;
        log_boot("selinux_sepolicy: query_hooks_ready=%d (legacy av=%d str2ctx=%d)\n",
                 g_query_hooks_ready, av_ok, str2ctx_ok);
    } else {
        bool ctx2sid_ok = false, sid2ctx_ok = false, av_ok = false;
        bool nostate = selinux_hide_is_without_sepolicy_state_version();

        addr = lookup_name_with_suffix("security_context_to_sid_core");
        if (addr) {
            hook_err_t err = nostate
                ? hook_wrap6((void *)addr, before_context_to_sid_core_nostate, NULL, NULL)
                : hook_wrap7((void *)addr, before_context_to_sid_core_state, NULL, NULL);
            if (err == HOOK_NO_ERR) {
                ctx2sid_ok = true;
                log_boot("selinux_sepolicy: hooked security_context_to_sid_core @ %llx\n", addr);
            }
        } else {
            addr = lookup_name_with_suffix("security_context_to_sid");
            if (addr) {
                hook_err_t err = nostate
                    ? hook_wrap4((void *)addr, before_context_to_sid_nostate, NULL, NULL)
                    : hook_wrap5((void *)addr, before_context_to_sid_state, NULL, NULL);
                if (err == HOOK_NO_ERR) {
                    ctx2sid_ok = true;
                    log_boot("selinux_sepolicy: hooked security_context_to_sid @ %llx\n", addr);
                }
            }
        }

        addr = lookup_name_with_suffix("security_sid_to_context_core");
        if (addr) {
            hook_err_t err = nostate
                ? hook_wrap5((void *)addr, before_sid_to_context_core_nostate, NULL, NULL)
                : hook_wrap6((void *)addr, before_sid_to_context_core_state, NULL, NULL);
            if (err == HOOK_NO_ERR) {
                sid2ctx_ok = true;
                log_boot("selinux_sepolicy: hooked security_sid_to_context_core @ %llx\n", addr);
            }
        } else {
            addr = lookup_name_with_suffix("security_sid_to_context");
            if (addr) {
                hook_err_t err = nostate
                    ? hook_wrap3((void *)addr, before_sid_to_context_nostate, NULL, NULL)
                    : hook_wrap4((void *)addr, before_sid_to_context_state, NULL, NULL);
                if (err == HOOK_NO_ERR) {
                    sid2ctx_ok = true;
                    log_boot("selinux_sepolicy: hooked security_sid_to_context @ %llx\n", addr);
                }
            }
        }

        addr = lookup_name_with_suffix("security_compute_av_user");
        if (addr) {
            hook_err_t err = nostate
                ? hook_wrap4((void *)addr, before_compute_av_user_nostate, NULL, NULL)
                : hook_wrap5((void *)addr, before_compute_av_user_state, NULL, NULL);
            if (err == HOOK_NO_ERR) {
                av_ok = true;
                log_boot("selinux_sepolicy: hooked security_compute_av_user @ %llx\n", addr);
            }
        }

        g_query_hooks_ready = ctx2sid_ok && sid2ctx_ok && av_ok &&
            kp_string_to_context_struct && kp_sidtab_context_to_sid &&
            (kp_sidtab_search_entry || kp_sidtab_search_core) &&
            kp_context_struct_to_string && kp_context_struct_compute_av;
        log_boot("selinux_sepolicy: query_hooks_ready=%d (ctx2sid=%d sid2ctx=%d av=%d)\n",
                 g_query_hooks_ready, ctx2sid_ok, sid2ctx_ok, av_ok);
    }

    /* Capture policy blobs as they are loaded, so the clean copy comes from the
     * full platform policy and not from an earlier (or later, patched) epoch. */
    kp_install_load_hook();

    log_boot("selinux_sepolicy: read=%llx str2ctx=%llx sidtab2sid=%llx search=%llx\n",
             (unsigned long)kfunc(security_read_policy), (unsigned long)kp_string_to_context_struct,
             (unsigned long)kp_sidtab_context_to_sid, (unsigned long)kp_sidtab_search_entry);
    log_boot("selinux_sepolicy: sid2str=%llx ctx2str=%llx search_core=%llx compute_av=%llx\n",
             (unsigned long)kp_sidtab_sid2str_get, (unsigned long)kp_context_struct_to_string,
             (unsigned long)kp_sidtab_search_core, (unsigned long)kp_context_struct_compute_av);
    return 0;
}
