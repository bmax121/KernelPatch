#!/bin/bash
# Build an initramfs that runs the x86 port's userspace test automatically.
# Usage: x86_test_initramfs.sh [out]
set -eu
OUT="${1:-/tmp/initramfs_test.cpio.gz}"
ROOT=/tmp/ird_test
SRC=$(cd "$(dirname "$0")" && pwd)

gcc -static -O2 -Wall -Wextra -o /tmp/kptest "$SRC/x86_test.c"

rm -rf "$ROOT"
mkdir -p "$ROOT"
cd "$ROOT"
gzip -dc "$SRC/initramfs.cpio.gz" | cpio -idm 2>/dev/null

cp /tmp/kptest bin/kptest
chmod +x bin/kptest

cat > init <<'EOF'
#!/bin/sh
/bin/mount -t proc proc /proc
/bin/mount -t sysfs sysfs /sys
/bin/mount -t devtmpfs devtmpfs /dev

echo '=== KP_X86_TEST_BEGIN ==='
/bin/kptest 174 admire1971
echo "=== kptest exit: $? ==="
dmesg | grep 'KP ' | tail -20
echo '=== KP_X86_TEST_END ==='

exec /bin/sh
EOF
chmod +x init

find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$OUT"
echo "built $OUT ($(stat -c%s "$OUT") bytes)"
