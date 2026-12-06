/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2024 bmax121. All Rights Reserved.
 */

#include <user_event.h>
#include <userd.h>
#include <baselib.h>
#include <log.h>
#include <predata.h>
#include <sucompat.h>
#include <selinux_hide.h>
#ifdef ANDROID
extern int android_is_safe_mode;
extern int android_is_fastbootd_requested;
extern int android_boot_completed;
#endif

int report_user_event(const char *event, const char *args)
{
    const char *safe_event = event ? event : "";
    const char *safe_args = args ? args : "";

    #ifdef ANDROID
    if (lib_strcmp(safe_event, "post-fs-data") == 0 && lib_strcmp(safe_args, "before") == 0) {
        log_boot("post-fs-data: loading ap package config ...\n");
        load_ap_package_config();
        sucompat_init();
        if (android_is_safe_mode) {
            log_boot("post-fs-data: safe mode, skip ap KPM loading\n");
        } else {
            load_ap_kpm_modules();
        }
        // selinux_hide is driven by the post-fs-data before/after events in
        // place of the SELinux policy-load phase

    }
    if (lib_strcmp(safe_event, "post-fs-data") == 0){
        selinux_hide_post_fs_data(safe_args);
    }
    if (lib_strcmp(safe_event, "boot-completed") == 0) {
        #ifdef ANDROID
        android_boot_completed = 1;
        android_is_fastbootd_requested = 0;
        #endif
    }
    if (lib_strcmp(safe_event, "uid_listener") == 0 && lib_strcmp(safe_args, "package-list-updated") == 0) {
        int trust_rc = refresh_trusted_manager_state();
        log_boot("boot-completed: trusted manager refresh rc=%d\n", trust_rc);
    }
    #endif
    logki("user report event: %s, args: %s\n", safe_event, safe_args);
    extra_event_init_args(safe_event, safe_args);
    return 0;
}
