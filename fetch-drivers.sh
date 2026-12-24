#!/bin/bash
# Copy the in-tree driver sources we build as modules from the stblinux submodule into mod/ (git ignores the copies).
# Only our own parts are tracked: the Makefiles of cifscrypto, usbserial, usbserial_layoutcheck and xpad, and
# mod/xpad/xpad-out-queue.patch, which is applied to xpad.c here.
# Usage: ./fetch-drivers.sh [-f]     a copy that was edited locally is kept, unless -f
set -e
cd "$(dirname "$0")"
K=stblinux/linux
FORCE=; [ "$1" = -f ] && FORCE=1
[ -f $K/Makefile ] || git submodule update --init stblinux
kept=0

# put <source> <destination>
put() {
  mkdir -p "$(dirname "$2")"
  if [ -e "$2" ] && ! cmp -s "$1" "$2" && [ -z "$FORCE" ]; then
    echo "kept $2: it differs from the source (-f overwrites it)"; kept=$((kept + 1))
  else
    cmp -s "$1" "$2" || cp "$1" "$2"
  fi
}
# copy <module dir> <kernel dir> <file>...
copy() { local d=$1 s=$2 f; shift 2; for f; do put "$K/$s/$f" "mod/$d/$f"; done; }

for fs in cifs fuse; do
  copy $fs fs/$fs Makefile $(cd $K/fs/$fs && ls *.[ch])
done
copy cifscrypto crypto md4.c md5.c hmac.c arc4.c ecb.c cmac.c
copy usbserial drivers/usb/serial ch341.c cp210x.c ftdi_sio.c ftdi_sio.h ftdi_sio_ids.h pl2303.c pl2303.h
copy usbserial drivers/usb/class cdc-acm.c cdc-acm.h
copy usbserial_layoutcheck drivers/usb/serial generic.c
copy xpad drivers/input ff-memless.c joydev.c
copy xpad drivers/leds led-class.c led-core.c leds.h

tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
patch -s -o "$tmp" $K/drivers/input/joystick/xpad.c mod/xpad/xpad-out-queue.patch
chmod 644 "$tmp"
put "$tmp" mod/xpad/xpad.c

[ $kept = 0 ] || { echo "$kept file(s) kept"; exit 1; }
echo "mod/{cifs,fuse,cifscrypto,usbserial,usbserial_layoutcheck,xpad}: sources in place"
