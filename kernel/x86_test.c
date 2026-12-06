#define _GNU_SOURCE
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Userspace check for the x86 KernelPatch port, run inside the test initramfs.
 *
 *   kptest <supercall_nr> <superkey>
 *
 * Verifies, in order:
 *   1. SUPERCALL_HELLO with the right key returns SUPERCALL_HELLO_MAGIC,
 *      which proves the table hook and the key check work.
 *   2. The same call with a wrong key or over-long key returns -EPERM.
 *   3. SUPERCALL_KERNEL_VER / SUPERCALL_KERNELPATCH_VER / SUPERCALL_BOOTLOG answer.
 *   4. After setresuid(1000), /proc/self/status Uid is 1000 while getuid()
 *      returns 0 (proving the inline hook on __x64_sys_getuid).
 *   5. SUPERCALL_SU grants root to this process: /proc/self/status Uid becomes 0.
 *
 * Exit status is the number of failed steps, so the harness can just check 0.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define SUPERCALL_HELLO 0x1000
#define SUPERCALL_KERNELPATCH_VER 0x1008
#define SUPERCALL_KERNEL_VER 0x1009
#define SUPERCALL_SU 0x1010
#define SUPERCALL_BOOTLOG 0x10fd
#define SUPERCALL_HELLO_MAGIC 0x11581158

static long supercall(long nr, long cmd, long a1, long a2, long a3, const char *key)
{
    return syscall(nr, key, cmd, a1, a2, a3);
}

static long read_real_uid(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long real_uid = -1;

    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Uid:", 4)) {
            sscanf(line + 4, "%ld", &real_uid);
            break;
        }
    }
    fclose(f);
    return real_uid;
}

int main(int argc, char **argv)
{
    int fails = 0;
    long nr = argc > 1 ? strtol(argv[1], NULL, 0) : 174;
    const char *key = argc > 2 ? argv[2] : "admire1971";
    char long_key[80];
    long rc;

    memset(long_key, 'A', sizeof(long_key) - 1);
    long_key[sizeof(long_key) - 1] = '\0';

    printf("kptest: nr=%ld uid=%d euid=%d\n", nr, getuid(), geteuid());

    rc = supercall(nr, SUPERCALL_HELLO, 0, 0, 0, key);
    printf("kptest: hello -> %ld (want %d)\n", rc, SUPERCALL_HELLO_MAGIC);
    if (rc != SUPERCALL_HELLO_MAGIC) fails++;

    rc = supercall(nr, SUPERCALL_HELLO, 0, 0, 0, "wrong-key");
    printf("kptest: hello(wrong key) -> %ld (want %d)\n", rc, -EPERM);
    if (rc != -EPERM) fails++;

    rc = supercall(nr, SUPERCALL_HELLO, 0, 0, 0, long_key);
    printf("kptest: hello(long key) -> %ld (want %d)\n", rc, -EPERM);
    if (rc != -EPERM) fails++;

    rc = supercall(nr, SUPERCALL_KERNEL_VER, 0, 0, 0, key);
    printf("kptest: kernel ver -> %#lx\n", rc);
    if (rc <= 0) fails++;

    rc = supercall(nr, SUPERCALL_KERNELPATCH_VER, 0, 0, 0, key);
    printf("kptest: kpimg ver -> %#lx\n", rc);
    if (rc <= 0) fails++;

    rc = supercall(nr, SUPERCALL_BOOTLOG, 0, 0, 0, key);
    printf("kptest: bootlog -> %ld (want 0)\n", rc);
    if (rc != 0) fails++;

    /* Drop to a normal user first, so the root grant is observable.  getuid()
     * itself is redirected to 0 by the inline hook under test, so the *effective*
     * identity is read from /proc/self/status, which the kernel fills straight
     * from the task's creds. */
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) {
        printf("kptest: cannot drop privileges: %s\n", strerror(errno));
        return 10;
    }

    long real_uid = read_real_uid();
    printf("kptest: real uid after setresuid = %ld (want 1000)\n", real_uid);
    if (real_uid != 1000) fails++;

    uid_t hooked_uid = getuid();
    printf("kptest: getuid() after setresuid = %u (want 0)\n", (unsigned)hooked_uid);
    if (hooked_uid != 0) fails++;

    rc = supercall(nr, SUPERCALL_SU, 0, 0, 0, key);
    printf("kptest: su -> %ld\n", rc);
    if (rc != 0) fails++;

    real_uid = read_real_uid();
    printf("kptest: real uid after SUPERCALL_SU = %ld (want 0)\n", real_uid);
    if (real_uid != 0) fails++;

    printf("kptest: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails;
}
