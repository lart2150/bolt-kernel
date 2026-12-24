#!/bin/bash
# One-time prepare of the TiVo Bolt kernel tree (stblinux-3.14-1.16) for out-of-tree module builds.
# Builds the toolchain image if missing, applies patches/, configures, modules_prepare.
set -e
cd "$(dirname "$0")"
REPO=$PWD
. ./env.sh

[ -f $KTREE/Makefile ] || git submodule update --init stblinux
# host networking: under WSL the DNS stub isn't reachable from the default bridge
$DOCKER image inspect "$IMAGE" >/dev/null 2>&1 || \
  $DOCKER build --network host --build-arg UARCH=$UARCH -t "$IMAGE" docker/

# until this run succeeds the tree counts as unprepared: kbuild.sh refuses to use it
STAMP=$(tree_stamp)
OLD=$(cat $KTREE/.bolt-host 2>/dev/null) || OLD=
rm -f $KTREE/.bolt-host

# tivo-layout: TiVo struct padding (request/request_queue/task_struct); cifs-no-keys: device has no KEYS
for p in patches/*.patch; do
  if patch -d $KTREE -p1 -R -s -f --dry-run < "$p" >/dev/null 2>&1; then
    echo "$(basename "$p") already applied"
  else
    patch -d $KTREE -p1 -N --no-backup-if-mismatch < "$p" || {
      echo "$(basename "$p") doesn't apply. If it changed since the last prepare, revert the files it touches in stblinux/ first."; exit 1; }
  fi
done

# the prepared tree holds host binaries and compiler- and config-dependent output: clean it unless the
# last successful prepare used the same host arch, toolchain image, config and patches
CLEAN=
[ "$OLD" = "$STAMP" ] || CLEAN="make mrproper"

$DOCKER run --rm --user $(id -u):$(id -g) -e HOME=/tmp -e CROSS_COMPILE=$CROSS_COMPILE \
    -v "$REPO":/kbuild "$IMAGE" bash -c "
  set -e; cd /kbuild/$KTREE; export ARCH=arm HOME=/tmp
  $CLEAN
  quiet() { \"\$@\" >/tmp/log 2>&1 || { cat /tmp/log; echo \"FAILED: \$*\"; exit 1; }; }
  quiet make -j\$(nproc) brcmstb_defconfig
  cat /kbuild/config/bolt_fragment.config >> .config
  quiet make -j\$(nproc) olddefconfig
  make -j\$(nproc) modules_prepare
  cp /kbuild/symvers/Module.symvers.device ./Module.symvers
  echo PREPARED: \$(sed -n 's/.*\"\(.*\)\"/\1/p' include/generated/utsrelease.h) with \$(\${CROSS_COMPILE}gcc --version | head -1)
"
echo "$STAMP" > $KTREE/.bolt-host
