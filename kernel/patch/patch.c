#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <hook.h>
#include <accctl.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <syscall.h>
#include <module.h>
#include <predata.h>
#include <symbol.h>
#include <linux/string.h>

void print_bootlog()
{
    const char *log = get_boot_log();
    char buf[1024];
    int off = 0;
    char c;
    for (int i = 0; (c = log[i]); i++) {
        if (c == '\n') {
            buf[off++] = c;
            buf[off] = '\0';

            printk("KP %s", buf);
            off = 0;
        } else {
            buf[off++] = log[i];
        }
    }
}

void before_panic(hook_fargs12_t *args, void *udata)
{
    printk("==== Start KernelPatch for Kernel panic ====\n");
    print_bootlog();
    printk("==== End KernelPatch for Kernel panic ====\n");
}

void linux_misc_symbol_init();
void linux_libs_symbol_init();
void hotpatch_symbol_init();

int resolve_struct();
#ifndef KPM_ONLY
int task_observer();
#endif
int hotpatch_init();
int bypass_kcfi();
#ifndef KPM_ONLY
int bypass_selinux();
#endif
int resolve_pt_regs();
int supercall_install();
void module_init();
#ifndef KPM_ONLY
/* Capture SELinux policy loads from the boot path: the platform policy is
 * loaded by init long before post-fs-data, so the hook must be in place now. */
int selinux_sepolicy_boot_init();
#endif
void syscall_init();
#ifndef KPM_ONLY
void syscall_dispatch_init();
#endif
int kstorage_init();
#ifndef KPM_ONLY
int su_compat_init();
// int selinux_hide_init();
#endif

#if defined(ANDROID) && !defined(KPM_ONLY)
int android_user_init();
int android_sepolicy_flags_fix();
#endif


static void before_rest_init(hook_fargs4_t *args, void *udata)
{
    int rc = 0;
    log_boot("entering init ...\n");

    if ((rc = hotpatch_init())) goto out;
    log_boot("hotpatch_init done: %d\n", rc);

    if ((rc = bypass_kcfi())) goto out;
    log_boot("bypass_kcfi done: %d\n", rc);

#ifndef KPM_ONLY
    /* Must precede su_compat_init so its hook_syscalln_gated calls
     * register with the global dispatcher instead of patching the table. */
    syscall_dispatch_init();
#endif

    if ((rc = resolve_struct())) goto out;
    log_boot("resolve_struct done: %d\n", rc);

#ifndef KPM_ONLY
    if ((rc = bypass_selinux())) goto out;
    log_boot("bypass_selinux done: %d\n", rc);

    if ((rc = task_observer())) goto out;
    log_boot("task_observer done: %d\n", rc);
#endif

    rc = supercall_install();
    log_boot("supercall_install done: %d\n", rc);

    rc = kstorage_init();
    log_boot("kstorage_init done: %d\n", rc);

#ifndef KPM_ONLY
    rc = su_compat_init();
    log_boot("su_compat_init done: %d\n", rc);

    log_boot("selinux_sepolicy_boot_init: %d\n", selinux_sepolicy_boot_init());
#endif

    rc = resolve_pt_regs();
    log_boot("resolve_pt_regs done: %d\n", rc);

#if defined(ANDROID) && !defined(KPM_ONLY)
    rc = android_sepolicy_flags_fix();
    log_boot("android_sepolicy_flags_fix done: %d\n", rc);

    rc = android_user_init();
    log_boot("android_user_init done: %d\n", rc);
#endif

out:
    return;
}

static int extra_event_load_kpm(const patch_extra_item_t *extra, const char *args, const void *data, void *udata)
{
    const char *event = (const char *)udata;

    if (!event) return 0;

    if (extra->type == EXTRA_TYPE_KPM) {
        if (!strcmp(event, extra->event) || (!extra->event[0] && !strcmp(event, EXTRA_EVENT_KPM_DEFAULT))) {
            int rc = load_module(data, extra->con_size, args, event, 0);
            log_boot("load kpm: %s, event: %s, rc: %d\n", extra->name, event, rc);
        }
    }
    return 0;
}

void extra_event_init_args(const char *event, const char *args)
{
    if (!event) return;
    log_boot("event: %s\n", event);
    notify_modules_event(event, args, 0);
    on_each_extra_item(extra_event_load_kpm, (void *)event);
}
KP_EXPORT_SYMBOL(extra_event_init_args);

void extra_event_init(const char *event)
{
    extra_event_init_args(event, 0);
}
KP_EXPORT_SYMBOL(extra_event_init);

static void before_kernel_init(hook_fargs4_t *args, void *udata)
{
    extra_event_init(EXTRA_EVENT_PRE_KERNEL_INIT);
}

static void after_kernel_init(hook_fargs4_t *args, void *udata)
{
    extra_event_init(EXTRA_EVENT_POST_KERNEL_INIT);
}

int patch()
{
    linux_libs_symbol_init();
    linux_misc_symbol_init();
    hotpatch_symbol_init();
    module_init();
    syscall_init();

    hook_err_t rc = 0;

    unsigned long panic_addr = patch_config->panic;
    logkd("panic addr: %llx\n", panic_addr);
    if (panic_addr) {
        rc = hook_wrap12((void *)panic_addr, before_panic, 0, 0);
        log_boot("hook panic rc: %d\n", rc);
    }
    if (rc) return rc;

    extra_event_init(EXTRA_EVENT_PAGING_INIT);

    // rest_init or cgroup_init
    unsigned long init_addr = patch_config->rest_init;
    if (!init_addr) init_addr = patch_config->cgroup_init;
    if (init_addr) {
        rc = hook_wrap4((void *)init_addr, before_rest_init, 0, (void *)init_addr);
        log_boot("hook rest_init rc: %d\n", rc);
    }
    if (rc) return rc;

    // kernel_init
    unsigned long kernel_init_addr = patch_config->kernel_init;
    if (kernel_init_addr) {
        rc = hook_wrap4((void *)kernel_init_addr, before_kernel_init, after_kernel_init, 0);
        log_boot("hook kernel_init rc: %d\n", rc);
    }

    return rc;
}
