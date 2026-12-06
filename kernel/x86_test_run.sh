#!/bin/bash
# Final acceptance run for the x86-64 port.
#
# Boots the patched kernel at 1, 2 and 4 CPUs (nokaslr) plus 2 CPUs with KASLR
# enabled, using the userspace test initramfs, and reports per configuration:
# the hotpatch route actually taken, the supercall verdicts, and uid escalation.
#
# Usage: x86_test_run.sh <patched-bzImage> [initramfs]
set -u
IMG="${1:?usage: x86_test_run.sh <bzImage> [initramfs]}"
here=$(cd "$(dirname "$0")" && pwd)
if [ $# -ge 2 ]; then
    IR="$2"
else
    IR=/tmp/initramfs_test.cpio.gz
    "$here/x86_test_initramfs.sh" "$IR" || exit 1
fi

run_case() {
    local n="$1"
    local extra="$2"
    local label="$3"
    echo "=== -smp $n ($label)"
    local out
    out=$(timeout 75 qemu-system-x86_64 -machine q35,accel=tcg -cpu max -m 2048 -smp "$n" \
            -kernel "$IMG" -initrd "$IR" \
            -append "console=ttyS0 rdinit=/init $extra" \
            -nographic -no-reboot 2>&1)

    echo "$out" | grep -aE 'hotpatch (ok|FAILED)' | head -1
    echo "$out" | grep -aE 'kptest: (PASS|FAIL)' | head -1
    echo "$out" | grep -aE 'kptest: real uid after SUPERCALL_SU' | head -1

    if ! echo "$out" | grep -qa 'kptest: PASS'; then
        echo "!! no PASS at -smp $n ($label)"
        return 1
    fi
    if echo "$out" | grep -qaE 'NX-protected|Call Trace|kernel panic|hotpatch FAILED'; then
        echo "!! kernel-level failure at -smp $n ($label)"
        return 1
    fi
    return 0
}

fail=0
for n in 1 2 4; do
    run_case "$n" "nokaslr" "nokaslr" || fail=1
done
run_case 2 "" "kaslr" || fail=1

[ "$fail" = 0 ] && echo "=== ALL CONFIGURATIONS PASS" || echo "=== FAILURES PRESENT"
exit "$fail"
