/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * In-memory AVC policy engine for avc_mode:
 *   - Evaluates module allow rules (stock types, stock/custom attributes,
 *     wildcards, self, and virtual new types) on AVC denials without
 *     modifying policydb or incrementing policyload.
 *   - Supports privileged labeling of registered virtual types via deferred
 *     SELinux SIDs (security_context_to_sid_force).
 */

#include <avc_policy.h>
#include <accctl.h>
#include <hook.h>
#include <pgtable.h>
#include <common.h>
#include <ktypes.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <kputils.h>
#include <kp_spinlock.h>
#include <symbol.h>
#include <baselib.h>
#include <log.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/security.h>
#include <linux/sched.h>
#include <asm/current.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/scdefs.h>
#include <security/selinux/include/security.h>

#define KP_AVC_MAX_VTYPES 128
#define KP_AVC_MAX_ATTRS 64
#define KP_AVC_MAX_ATTR_TYPES 4096
#define KP_AVC_MAX_RULES 2048
#define KP_AVC_MAX_RULES_BATCH 512
#define KP_AVC_TYPE_NAME_MAX 64
#define KP_SID_CACHE_SIZE 512
#define KP_SID_CACHE_MASK (KP_SID_CACHE_SIZE - 1)

struct kp_avc_vtype
{
    u64 hash;
    char name[KP_AVC_TYPE_NAME_MAX];
};

struct kp_avc_attr
{
    u64 name_hash;
    u64 *hashes; /* sorted ascending */
    u32 count;
};

struct kp_sid_cache_entry
{
    u32 sid;
    u32 valid;
    u64 type_hash;
};

static spinlock_t avc_policy_lock;
static struct kp_avc_vtype avc_vtypes[KP_AVC_MAX_VTYPES];
static u32 avc_nr_vtypes = 0;

static struct kp_avc_attr avc_attrs[KP_AVC_MAX_ATTRS];
static u32 avc_nr_attrs = 0;

static struct kp_avc_rule avc_rules[KP_AVC_MAX_RULES];
static u32 avc_nr_rules = 0;

static struct kp_sid_cache_entry sid_cache[KP_SID_CACHE_SIZE];

/* Resolved SELinux symbols */
typedef int (*sid_to_ctx_nostate_fn)(u32 sid, char **scontext, u32 *scontext_len);
typedef int (*sid_to_ctx_state_fn)(void *state, u32 sid, char **scontext, u32 *scontext_len);
typedef int (*ctx_to_sid_force_nostate_fn)(const char *scontext, u32 scontext_len, u32 *sid);
typedef int (*ctx_to_sid_force_state_fn)(void *state, const char *scontext, u32 scontext_len, u32 *sid);
typedef void (*cred_getsecid_fn)(const struct cred *c, u32 *secid);
typedef void (*kfree_fn)(const void *p);

struct kp_security_class_mapping
{
    const char *name;
    const char *perms[33];
};

static unsigned long avc_selinux_state_addr = 0;
static unsigned long avc_sid_to_ctx_addr = 0;
static unsigned long avc_ctx_to_sid_force_addr = 0;
static const struct kp_security_class_mapping *avc_secclass_map = 0;
static cred_getsecid_fn avc_cred_getsecid = 0;
static kfree_fn avc_kfree = 0;
static u32 avc_init_sid = SECSID_NULL;
static u16 avc_process_tclass = 2; /* SECCLASS_PROCESS default */
static u64 avc_enforcer_hashes[4] = { 0 };
static bool avc_syms_resolved = false;

static inline bool kp_selinux_has_state_arg(void)
{
    return kver >= VERSION(4, 18, 0) && kver < VERSION(6, 4, 0);
}

static u64 kp_fnv1a64(const char *data, u32 len)
{
    u64 h = 0xcbf29ce484222325ULL;
    for (u32 i = 0; i < len; i++) {
        h ^= (u8)data[i];
        h *= 0x100000001b3ULL;
    }
    return h ? h : 1ULL;
}

static bool kp_extract_type_from_ctx(const char *ctx, u32 len, const char **out_start, u32 *out_len)
{
    if (!ctx || len == 0) return false;

    /* Trim trailing NUL / newline / CR / spaces */
    while (len > 0 && (ctx[len - 1] == '\0' || ctx[len - 1] == '\n' || ctx[len - 1] == '\r' || ctx[len - 1] == ' ')) {
        len--;
    }
    if (len == 0) return false;

    u32 colons = 0;
    u32 start = 0;
    u32 end = len;
    for (u32 i = 0; i < len; i++) {
        if (ctx[i] == '\0') {
            end = i;
            break;
        }
        if (ctx[i] == ':') {
            colons++;
            if (colons == 2) {
                start = i + 1;
            } else if (colons == 3) {
                end = i;
                break;
            }
        }
    }
    if (colons < 2 || end <= start) return false;
    u32 tlen = end - start;
    if (tlen == 0 || tlen >= KP_AVC_TYPE_NAME_MAX) return false;

    *out_start = ctx + start;
    *out_len = tlen;
    return true;
}

static void kp_avc_resolve_syms(void)
{
    if (avc_syms_resolved) return;
    avc_syms_resolved = true;

    avc_selinux_state_addr = kallsyms_lookup_name_by_suffix("selinux_state");
    avc_sid_to_ctx_addr = kallsyms_lookup_name_by_suffix("security_sid_to_context_force");
    if (!avc_sid_to_ctx_addr) {
        avc_sid_to_ctx_addr = kallsyms_lookup_name_by_suffix("security_sid_to_context");
    }
    avc_ctx_to_sid_force_addr = kallsyms_lookup_name_by_suffix("security_context_to_sid_force");
    avc_secclass_map = (const struct kp_security_class_mapping *)kallsyms_lookup_name_by_suffix("secclass_map");
    avc_cred_getsecid = (cred_getsecid_fn)kallsyms_lookup_name_by_suffix("security_cred_getsecid");
    avc_kfree = (kfree_fn)kallsyms_lookup_name_by_suffix("kfree");

    avc_enforcer_hashes[0] = kp_fnv1a64("init", 4);
    avc_enforcer_hashes[1] = kp_fnv1a64("servicemanager", 14);
    avc_enforcer_hashes[2] = kp_fnv1a64("hwservicemanager", 16);
    avc_enforcer_hashes[3] = kp_fnv1a64("vndservicemanager", 17);

    if (avc_secclass_map) {
        for (u32 i = 0; i < 256 && avc_secclass_map[i].name; i++) {
            if (lib_strcmp(avc_secclass_map[i].name, "process") == 0) {
                avc_process_tclass = (u16)(i + 1);
                break;
            }
        }
    }

    u32 isid = SECSID_NULL;
    if (security_secctx_to_secid("u:r:init:s0", 11, &isid) == 0 && isid != SECSID_NULL) {
        avc_init_sid = isid;
    }

    log_boot("avc_policy: state=%llx sid2ctx=%llx ctx2sid_force=%llx secclass_map=%llx cred_secid=%llx init_sid=%u proc_cls=%u has_state=%d\n",
             avc_selinux_state_addr, avc_sid_to_ctx_addr, avc_ctx_to_sid_force_addr,
             (unsigned long)avc_secclass_map, (unsigned long)avc_cred_getsecid,
             avc_init_sid, avc_process_tclass, kp_selinux_has_state_arg());
}

static int kp_call_sid_to_ctx(u32 sid, char **ctx, u32 *len)
{
    if (!avc_sid_to_ctx_addr) return -ENOSYS;
    if (kp_selinux_has_state_arg()) {
        if (!avc_selinux_state_addr) return -ENOSYS;
        return ((sid_to_ctx_state_fn)avc_sid_to_ctx_addr)((void *)avc_selinux_state_addr, sid, ctx, len);
    }
    return ((sid_to_ctx_nostate_fn)avc_sid_to_ctx_addr)(sid, ctx, len);
}

int kp_avc_security_context_to_sid_force(const char *ctx, u32 len, u32 *out_sid)
{
    kp_avc_resolve_syms();
    if (!avc_ctx_to_sid_force_addr) return -ENOSYS;
    if (kp_selinux_has_state_arg()) {
        if (!avc_selinux_state_addr) return -ENOSYS;
        return ((ctx_to_sid_force_state_fn)avc_ctx_to_sid_force_addr)((void *)avc_selinux_state_addr, ctx, len,
                                                                      out_sid);
    }
    return ((ctx_to_sid_force_nostate_fn)avc_ctx_to_sid_force_addr)(ctx, len, out_sid);
}

static bool kp_sid_cache_lookup(u32 sid, u64 *out_hash)
{
    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    struct kp_sid_cache_entry *e = &sid_cache[sid & KP_SID_CACHE_MASK];
    bool hit = (e->valid && e->sid == sid);
    if (hit) *out_hash = e->type_hash;
    kp_private_spin_unlock(&avc_policy_lock, flags);
    return hit;
}

static void kp_sid_cache_store(u32 sid, u64 type_hash)
{
    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    struct kp_sid_cache_entry *e = &sid_cache[sid & KP_SID_CACHE_MASK];
    e->sid = sid;
    e->type_hash = type_hash;
    e->valid = 1;
    kp_private_spin_unlock(&avc_policy_lock, flags);
}

static u64 kp_sid_to_type_hash(u32 sid, bool nonblocking)
{
    if (sid == SECSID_NULL) return 0;

    u64 h = 0;
    if (kp_sid_cache_lookup(sid, &h)) return h;
    if (nonblocking) return 0;

    char *ctx = NULL;
    u32 ctx_len = 0;
    int rc = kp_call_sid_to_ctx(sid, &ctx, &ctx_len);
    if (rc != 0 || !ctx) {
        static int err_logged = 0;
        if (err_logged < 5) {
            err_logged++;
            logkfw("avc_policy: sid2ctx(sid=%u) failed rc=%d ctx=%llx\n", sid, rc, (u64)ctx);
        }
        return 0;
    }

    const char *tstart = NULL;
    u32 tlen = 0;
    if (kp_extract_type_from_ctx(ctx, ctx_len, &tstart, &tlen)) {
        h = kp_fnv1a64(tstart, tlen);
    } else {
        static int parse_logged = 0;
        if (parse_logged < 5) {
            parse_logged++;
            logkfw("avc_policy: extract failed sid=%u len=%u ctx='%s'\n", sid, ctx_len, ctx);
        }
    }
    if (avc_kfree) {
        avc_kfree(ctx);
    } else {
        kfree(ctx);
    }

    if (h) {
        kp_sid_cache_store(sid, h);
    }
    return h;
}

static bool kp_attr_contains_locked(u32 attr_idx, u64 type_hash)
{
    if (attr_idx >= avc_nr_attrs || !type_hash) return false;
    const struct kp_avc_attr *a = &avc_attrs[attr_idx];
    if (!a->hashes || a->count == 0) return false;

    u32 lo = 0;
    u32 hi = a->count;
    while (lo < hi) {
        u32 mid = lo + ((hi - lo) >> 1);
        u64 v = a->hashes[mid];
        if (v == type_hash) return true;
        if (v < type_hash)
            lo = mid + 1;
        else
            hi = mid;
    }
    return false;
}

bool kp_avc_policy_has_rules(void)
{
    return __atomic_load_n(&avc_nr_rules, __ATOMIC_ACQUIRE) > 0;
}

bool kp_avc_policy_has_vtypes(void)
{
    return __atomic_load_n(&avc_nr_vtypes, __ATOMIC_ACQUIRE) > 0;
}

bool kp_avc_policy_is_vtype_ctx(const char *ctx, u32 len)
{
    const char *tstart = NULL;
    u32 tlen = 0;
    if (!kp_extract_type_from_ctx(ctx, len, &tstart, &tlen)) return false;

    u64 h = kp_fnv1a64(tstart, tlen);
    bool found = false;

    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < avc_nr_vtypes; i++) {
        if (avc_vtypes[i].hash == h && lib_strlen(avc_vtypes[i].name) == tlen &&
            lib_strncmp(avc_vtypes[i].name, tstart, tlen) == 0) {
            found = true;
            break;
        }
    }
    kp_private_spin_unlock(&avc_policy_lock, flags);
    return found;
}

u32 kp_avc_policy_match(u32 ssid, u32 tsid, u16 tclass, bool nonblocking)
{
    if (!kp_avc_policy_has_rules()) return 0;

    u64 sh = kp_sid_to_type_hash(ssid, nonblocking);
    u64 th = (tsid == ssid) ? sh : kp_sid_to_type_hash(tsid, nonblocking);
    if (!sh || !th) return 0;

    u32 allowed = 0;
    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < avc_nr_rules; i++) {
        const struct kp_avc_rule *r = &avc_rules[i];
        if (r->tclass != 0 && r->tclass != tclass) continue;

        /* Match source */
        if (r->flags & KP_AVC_RULE_F_SRC_ATTR) {
            if (!kp_attr_contains_locked((u32)r->src, sh)) continue;
        } else if (r->src != 0 && r->src != sh) {
            continue;
        }

        /* Match target */
        if (r->flags & KP_AVC_RULE_F_TGT_SELF) {
            if (th != sh) continue;
        } else if (r->flags & KP_AVC_RULE_F_TGT_ATTR) {
            if (!kp_attr_contains_locked((u32)r->tgt, th)) continue;
        } else if (r->tgt != 0 && r->tgt != th) {
            continue;
        }

        allowed |= r->perms;
        if (allowed == 0xffffffffu) break;
    }
    kp_private_spin_unlock(&avc_policy_lock, flags);
    return allowed;
}

int kp_avc_policy_enable(void)
{
    kp_avc_resolve_syms();
    return 0;
}

u32 kp_avc_policy_init_sid(void)
{
    if (avc_init_sid == SECSID_NULL) {
        u32 isid = SECSID_NULL;
        if (security_secctx_to_secid("u:r:init:s0", 11, &isid) == 0 && isid != SECSID_NULL) {
            avc_init_sid = isid;
        }
    }
    return avc_init_sid;
}

u16 kp_avc_policy_process_tclass(void)
{
    return avc_process_tclass;
}

u16 kp_avc_policy_inode_mode_to_sclass(u16 i_mode)
{
    const char *cname = "file";
    switch (i_mode & 0170000u) {
    case 0140000u:
        cname = "sock_file";
        break;
    case 0120000u:
        cname = "lnk_file";
        break;
    case 0100000u:
        cname = "file";
        break;
    case 0060000u:
        cname = "blk_file";
        break;
    case 0040000u:
        cname = "dir";
        break;
    case 0020000u:
        cname = "chr_file";
        break;
    case 0010000u:
        cname = "fifo_file";
        break;
    default:
        cname = "file";
        break;
    }
    if (avc_secclass_map) {
        for (u32 i = 0; i < 256 && avc_secclass_map[i].name; i++) {
            if (lib_strcmp(avc_secclass_map[i].name, cname) == 0) {
                return (u16)(i + 1);
            }
        }
    }
    return 0;
}

bool kp_avc_policy_is_trusted_enforcer(void)
{
    if (!avc_cred_getsecid || task_struct_offset.cred_offset < 0) return false;
    struct cred *cred = *(struct cred **)((uintptr_t)current + task_struct_offset.cred_offset);
    if (!cred || is_bad_address(cred)) return false;

    u32 csid = SECSID_NULL;
    avc_cred_getsecid(cred, &csid);
    if (csid == SECSID_NULL) return false;

    u64 ch = kp_sid_to_type_hash(csid, false);
    if (!ch) return false;

    for (u32 i = 0; i < 4; i++) {
        if (ch == avc_enforcer_hashes[i]) return true;
    }
    return false;
}

void kp_avc_policy_disable(void)
{
    /* Keep loaded rules in memory in case avc_mode is re-enabled; matching is
     * already gated on avc_mode_enabled. */
}

static long kp_avc_op_clear(void)
{
    u64 *to_free[KP_AVC_MAX_ATTRS];
    u32 free_cnt = 0;

    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < avc_nr_attrs; i++) {
        if (avc_attrs[i].hashes) {
            to_free[free_cnt++] = avc_attrs[i].hashes;
            avc_attrs[i].hashes = NULL;
        }
        avc_attrs[i].count = 0;
        avc_attrs[i].name_hash = 0;
    }
    avc_nr_attrs = 0;
    __atomic_store_n(&avc_nr_vtypes, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&avc_nr_rules, 0, __ATOMIC_RELEASE);
    lib_memset(sid_cache, 0, sizeof(sid_cache));
    kp_private_spin_unlock(&avc_policy_lock, flags);

    for (u32 i = 0; i < free_cnt; i++) {
        kvfree(to_free[i]);
    }
    return 0;
}

static long kp_avc_op_add_vtype(const char __user *uname)
{
    char name[KP_AVC_TYPE_NAME_MAX];
    lib_memset(name, 0, sizeof(name));
    long copied = compat_strncpy_from_user(name, uname, sizeof(name));
    if (copied <= 0) return -EINVAL;
    name[sizeof(name) - 1] = '\0';
    u32 len = (u32)lib_strlen(name);
    if (len == 0 || len >= KP_AVC_TYPE_NAME_MAX) return -EINVAL;

    for (u32 i = 0; i < len; i++) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return -EINVAL;
    }

    u64 h = kp_fnv1a64(name, len);
    long rc = 0;

    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < avc_nr_vtypes; i++) {
        if (avc_vtypes[i].hash == h && lib_strcmp(avc_vtypes[i].name, name) == 0) {
            goto out;
        }
    }
    if (avc_nr_vtypes >= KP_AVC_MAX_VTYPES) {
        rc = -ENOSPC;
        goto out;
    }
    avc_vtypes[avc_nr_vtypes].hash = h;
    lib_memcpy(avc_vtypes[avc_nr_vtypes].name, name, (size_t)len + 1);
    __atomic_store_n(&avc_nr_vtypes, avc_nr_vtypes + 1, __ATOMIC_RELEASE);
out:
    kp_private_spin_unlock(&avc_policy_lock, flags);
    if (rc == 0) {
        logkfi("avc_policy: registered vtype '%s' hash=%llx (total=%u)\n", name, h, avc_nr_vtypes);
    }
    return rc;
}

static void kp_sort_u64(u64 *arr, u32 n)
{
    /* Heap sort: O(n log n) worst-case, O(1) stack space (safe in kernel). */
    for (u32 start = n / 2; start > 0; start--) {
        u32 root = start - 1;
        while ((root * 2 + 1) < n) {
            u32 child = root * 2 + 1;
            if (child + 1 < n && arr[child] < arr[child + 1]) child++;
            if (arr[root] < arr[child]) {
                u64 tmp = arr[root];
                arr[root] = arr[child];
                arr[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
    for (u32 end = n; end > 1; end--) {
        u64 tmp = arr[end - 1];
        arr[end - 1] = arr[0];
        arr[0] = tmp;
        u32 root = 0;
        u32 lim = end - 1;
        while ((root * 2 + 1) < lim) {
            u32 child = root * 2 + 1;
            if (child + 1 < lim && arr[child] < arr[child + 1]) child++;
            if (arr[root] < arr[child]) {
                u64 t = arr[root];
                arr[root] = arr[child];
                arr[child] = t;
                root = child;
            } else {
                break;
            }
        }
    }
}

static long kp_avc_op_add_attr(u64 name_hash, const u64 __user *uhashes, u32 count)
{
    if (!name_hash || count == 0 || count > KP_AVC_MAX_ATTR_TYPES) return -EINVAL;

    u64 *buf = memdup_user(uhashes, (size_t)count * sizeof(u64));
    if (!buf || IS_ERR(buf)) return buf ? PTR_ERR(buf) : -ENOMEM;

    kp_sort_u64(buf, count);

    u64 *old_buf = NULL;
    long attr_idx = -ENOSPC;

    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < avc_nr_attrs; i++) {
        if (avc_attrs[i].name_hash == name_hash) {
            old_buf = avc_attrs[i].hashes;
            avc_attrs[i].hashes = buf;
            avc_attrs[i].count = count;
            attr_idx = (long)i;
            goto out;
        }
    }
    if (avc_nr_attrs < KP_AVC_MAX_ATTRS) {
        u32 idx = avc_nr_attrs++;
        avc_attrs[idx].name_hash = name_hash;
        avc_attrs[idx].hashes = buf;
        avc_attrs[idx].count = count;
        attr_idx = (long)idx;
    }
out:
    kp_private_spin_unlock(&avc_policy_lock, flags);

    if (attr_idx < 0) {
        kvfree(buf);
    } else if (old_buf) {
        kvfree(old_buf);
    }
    return attr_idx;
}

static long kp_avc_op_add_rules(const struct kp_avc_rule __user *urules, u32 count)
{
    if (count == 0 || count > KP_AVC_MAX_RULES_BATCH) return -EINVAL;

    struct kp_avc_rule *batch = memdup_user(urules, (size_t)count * sizeof(struct kp_avc_rule));
    if (!batch || IS_ERR(batch)) return batch ? PTR_ERR(batch) : -ENOMEM;

    long added = 0;
    unsigned long flags = kp_private_spin_lock(&avc_policy_lock);
    for (u32 i = 0; i < count; i++) {
        struct kp_avc_rule *in = &batch[i];
        if ((in->flags & KP_AVC_RULE_F_SRC_ATTR) && in->src >= avc_nr_attrs) continue;
        if ((in->flags & KP_AVC_RULE_F_TGT_ATTR) && in->tgt >= avc_nr_attrs) continue;
        if (in->perms == 0) continue;

        bool merged = false;
        for (u32 j = 0; j < avc_nr_rules; j++) {
            struct kp_avc_rule *ex = &avc_rules[j];
            if (ex->src == in->src && ex->tgt == in->tgt && ex->tclass == in->tclass && ex->flags == in->flags) {
                ex->perms |= in->perms;
                merged = true;
                added++;
                break;
            }
        }
        if (!merged) {
            if (avc_nr_rules >= KP_AVC_MAX_RULES) break;
            avc_rules[avc_nr_rules] = *in;
            __atomic_store_n(&avc_nr_rules, avc_nr_rules + 1, __ATOMIC_RELEASE);
            added++;
        }
    }
    kp_private_spin_unlock(&avc_policy_lock, flags);

    kvfree(batch);
    logkfi("avc_policy: loaded %ld rules (total rules=%u attrs=%u vtypes=%u)\n",
           added, avc_nr_rules, avc_nr_attrs, avc_nr_vtypes);
    return added;
}

static long kp_avc_op_resolve_class(const char __user *uname)
{
    char name[KP_AVC_TYPE_NAME_MAX];
    lib_memset(name, 0, sizeof(name));
    long copied = compat_strncpy_from_user(name, uname, sizeof(name));
    if (copied <= 0) return -EINVAL;
    name[sizeof(name) - 1] = '\0';
    if (!name[0] || !avc_secclass_map) return 0;

    for (u32 i = 0; i < 256 && avc_secclass_map[i].name; i++) {
        if (lib_strcmp(avc_secclass_map[i].name, name) == 0) {
            return (long)(i + 1);
        }
    }
    return 0;
}

static long kp_avc_op_resolve_perm(u16 tclass, const char __user *uname)
{
    if (!tclass || !avc_secclass_map) return 0;
    char name[KP_AVC_TYPE_NAME_MAX];
    lib_memset(name, 0, sizeof(name));
    long copied = compat_strncpy_from_user(name, uname, sizeof(name));
    if (copied <= 0) return -EINVAL;
    name[sizeof(name) - 1] = '\0';
    if (!name[0]) return -EINVAL;

    u32 ncls = 0;
    while (ncls < 256 && avc_secclass_map[ncls].name) ncls++;
    if (tclass > ncls) return 0;

    const struct kp_security_class_mapping *m = &avc_secclass_map[tclass - 1];
    for (u32 i = 0; i < 32 && m->perms[i]; i++) {
        if (lib_strcmp(m->perms[i], name) == 0) {
            return (long)(i + 1);
        }
    }
    return 0;
}

long kp_avc_policy_sc(long op, long arg2, long arg3, long arg4)
{
    kp_avc_resolve_syms();

    switch (op) {
    case KP_AVC_OP_CLEAR:
        return kp_avc_op_clear();
    case KP_AVC_OP_ADD_VTYPE:
        return kp_avc_op_add_vtype((const char __user *)arg2);
    case KP_AVC_OP_ADD_ATTR:
        return kp_avc_op_add_attr((u64)arg2, (const u64 __user *)arg3, (u32)arg4);
    case KP_AVC_OP_ADD_RULES:
        return kp_avc_op_add_rules((const struct kp_avc_rule __user *)arg2, (u32)arg3);
    case KP_AVC_OP_STATS:
        return ((long)avc_nr_vtypes << 24) | ((long)avc_nr_attrs << 16) | (long)avc_nr_rules;
    case KP_AVC_OP_RESOLVE_CLASS:
        return kp_avc_op_resolve_class((const char __user *)arg2);
    case KP_AVC_OP_RESOLVE_PERM:
        return kp_avc_op_resolve_perm((u16)arg2, (const char __user *)arg3);
    default:
        return -EINVAL;
    }
}
KP_EXPORT_SYMBOL(kp_avc_policy_sc);
