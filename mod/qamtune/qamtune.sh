#!/bin/sh
# Load qamtune.ko with Nexus thunk addresses from /proc/kallsyms (bcmdriver unified16.2 names, Bolt 21.x).
# GetConfiguration=__SYM052544 GetDefaultQamSettings=__SYM061487 TuneQam=__SYM054169
# GetQamStatus=__SYM058414 Untune=__SYM054693 MxL603 tuneQam impl=__SYM004675
a() { awk -v s="$1" '$3==s && $4=="[bcmdriver]" {print "0x"$1; exit}' /proc/kallsyms; }
G=$(a __SYM052544) D=$(a __SYM061487) T=$(a __SYM054169) S=$(a __SYM058414) U=$(a __SYM054693) M=$(a __SYM004675)
for v in "$G" "$D" "$T" "$S" "$U" "$M"; do [ -n "$v" ] || { echo "symbol missing"; exit 1; }; done
echo "getcfg=$G defqam=$D tune=$T status=$S untune=$U mxltune=$M"
insmod "${1:-/root/qamtune.ko}" a_getcfg=$G a_defqam=$D a_tuneqam=$T a_qamstatus=$S a_untune=$U a_mxltune=$M
