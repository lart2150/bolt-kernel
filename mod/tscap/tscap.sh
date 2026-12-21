#!/bin/sh
# Load tscap.ko with Nexus thunk addresses (order must match enum F in tscap.c). bcmdriver unified16.2, Bolt 21.x.
S="__SYM061582 __SYM057609 __SYM058906 __SYM056956 __SYM062208 __SYM057822 __SYM056882
   __SYM052343 __SYM060476 __SYM057182 __SYM061902 __SYM054795 __SYM053337 __SYM054148 __SYM055095
   __SYM061401 __SYM062602 __SYM055249 __SYM062395 __SYM061985 __SYM052612 __SYM059759 __SYM059046 __SYM052854 __SYM062244"
L=""
for s in $S; do
  a=$(awk -v s="$s" '$3==s && $4=="[bcmdriver]" {print "0x"$1; exit}' /proc/kallsyms)
  [ -n "$a" ] || { echo "missing $s"; exit 1; }
  L="$L${L:+,}$a"
done
echo "fa=$L"
# usage: tscap.sh [tscap.ko] [module params, e.g. bufmb=200 for a 40 s full-rate capture]
KO=${1:-/root/tscap.ko}; [ $# -gt 0 ] && shift
insmod "$KO" fa=$L "$@"
