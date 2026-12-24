# bolt-kernel

Build environment for **out-of-tree loadable kernel modules** for the TiVo Bolt
(kernel `3.14.28-1.16`, ARMv7 Brahma-B15). Produces `.ko`s that pass the box's
`vermagic` + `modversions` checks *and* match its struct layouts.

```
vermagic = 3.14.28-1.16 SMP mod_unload modversions ARMv7 p2v8
```

## Tested live

Built with this toolchain (gcc 4.8.3, x86_64 cross) and loaded on a Bolt:

| Module(s) | Test | Result |
|---|---|---|
| hello, chrdev_demo | load, run, unload | OK. chrdev registers major 253 |
| fuse | sshfs suite: 8M read and 16M write md5, 300-file metadata, rename/symlink/chmod/truncate, 4 parallel readers, mmap, remount, rmmod | all pass |
| md4 md5 hmac arc4 ecb cmac + cifs | SMB 3.0 mount of a Samba share: 16M read/write md5, 200 small files, rename, parallel readers, umount, rmmod | all pass |
| ff-memless, led_class, xpad, joydev | wired Xbox 360 pad: input events, ring LED, strong/weak rumble, 200-update rumble stress, jstest | all pass |
| uartsniff | eBay Bolt: passive logger on ttyS1 (`/dev/avr` serial-crypto MCU) during a phone home; 937 records, decoded with mini-kernel `tools/uartb_decode.py` | OK (2026-12-20) |
| ptrace (`ptrace_on`) | eBay Bolt: strace TRACEME + SEIZE attach/detach, gdb attach, `starti`, sw breakpoint, `stepi` | OK (2026-12-20) |
| peek | eBay + main Bolt: read GPIO, BSC, SUN_TOP fuse-mirror blocks. Unimplemented registers, main Bolt with TiVo running: 4,622 bus errors handled, including 0xf040a20c and the XPT block that had each panicked the eBay Bolt; rmmod | OK. Timeouts (a block without a clock) not tested |
| gpiowatch | eBay + main Bolt: mapped all 4 front LEDs, IR, Ethernet link, find button, AVR reset, tuner TS lines | OK |
| ledblink, ledprobe | eBay Bolt: drove green/yellow/white/red LEDs (aon0 bits 11/13/15/16), verified by eye | OK (first modules that write HW) |
| bsc | eBay + main Bolt: BSC bases from bcmdriver's coreOffset table; scans of A–D; `e!` reads of the MN88436 measurement registers | OK |
| bscsniff (+ `tools/bscsniff_decode.py`) | main Bolt (VOX, antenna): passive tuner-bus logging; decoded the MxL603 frequency. During channel changes it misses 20-45% of the transfers (measured with i2clog) | OK, incomplete |
| i2clog (+ `tools/i2clog.py`) | main Bolt (VOX): 110 s with live TV and channel changes, 8,760 transfers, 0 dropped, 0 errors. bscsniff ran alongside: the 5,616 transfers both logged had the same data, and it saw none that i2clog didn't. off, rmmod | OK |
| qamtune | eBay Bolt: QAM (64/256), 8-VSB and MxL241 OOB tunes; main Bolt (VOX, antenna): 8-VSB on all 4 tuners | OK |
| tscap | main Bolt: 4 OTA carriers at once for 10 min, 0 drops, ffprobe-clean; eBay Bolt: 4 x DOCSIS, 4 x 256-QAM and 4 x OTA for 30 min | OK |
| nxlog (+ `tools/nxlog.py`) | main Bolt (VOX): 4 min at ~1,800 calls/s with channel changes, pause and a recording; 0 records lost; off, rmmod. Prefix filter: 95 s of `--only Frontend_` with channel changes, tightened with `--skip` while logging | OK |
| dbgauth | eBay + main Bolt: ARM debug ID/auth (cp14/cp15 reads); DBGAUTHSTATUS=0xaa on both | OK |

### Probe modules (ported from mini-kernel)

- **`mod/uartsniff`**: wraps one 8250 port's `serial_in`/`serial_out` (default `line=1`). Bolt kallsyms
  has **text symbols only** (no `serial8250_reg`), so the port comes from the exported
  `serial8250_get_port()`. It refuses to hook unless both pointers are known 8250 accessors, as a
  layout check. Read `/proc/uartsniff` (16-byte raw records); `echo clear >` resets it.
- **`mod/ptrace`**: TiVo's `sys_ptrace` is `mvn r0,#0; bx lr`. The module carries the stock 3.14
  sys_ptrace, ptrace_attach/traceme/check_attach and the freeze helpers, and patches
  `sys_call_table[26]`. It finds `tasklist_lock` (data, not in kallsyms) by decoding `kill_pgrp`'s
  movw/movt + `bl _raw_read_lock` (`0xc0616040`), and BUILD_BUG_ONs the `task_struct`
  ptraced/ptrace_entry offsets (0x1f0/0x1f8, from the device's `exit_ptrace`). rmmod restores the stub.
- **`mod/peek`**: `/proc/peek` read-only phys register reader, 0xf0000000–0xf1ffffff. An unimplemented register shows as `--------`
  instead of panicking the box: while it reads, peek takes over the bus-error entries of the kernel's fault table and handles the
  aborts of its own reads. The table's address is decoded from `do_DataAbort`, and peek doesn't load if it isn't what we expect.
  A read that the bus never answers would still hang.
- **`mod/gpiowatch`**: 10 ms sampler of the 7 GPIO banks (DATA/IODIR), logs edges. Bank table from bcmdriver (Magnum order;
  TiVo's own numbering uses address order, see tivo-image `bolt/gpio-map.md`). `ignore=1,106` silences free-running pins.
- **`mod/ledblink`**, **`mod/ledprobe`**: read-modify-write of aon0 DATA bits only (LEDs: 11 green, 13 yellow, 15 white, 16 red).
  ledprobe allows only {9,15,16} and refuses non-outputs; that check caught a misread IODIR once.
- **`mod/bsc`**: read-only I2C scanner for BSC A–E (`f040a300` + {0, 0xcf80, 0xd000, 0x100, 0x200}). Bus E = Nexus tuner bus,
  refused unless `e!`.
- **`mod/bscsniff`**: passive logger of the transfers on a Nexus-owned BSC channel, by polling its registers. `busy=1` (no sleep,
  CPU1, ≤10 s) catches nearly all of them on a quiet box, but only 72-78% during channel changes on the VOX; sleep mode is lighter
  and lasts up to 120 s but caught only 55-78% there. Transfers of which only
  one end was seen are decoded too. Timing uses ktime. To log everything, use `i2clog` (below).
- **`mod/dbgauth`**: prints DBGDIDR/DBGAUTHSTATUS via cp14/cp15 MRC (read-only).

### Tuning and TS capture (through TiVo's Nexus driver)

Both modules call `bcmdriver.ko`'s own functions. Its symbol names are scrambled (`__SYMnnnnnn`), so load them with their
`.sh`, which looks the addresses up in `/proc/kallsyms`. The names are for the unified16.2 bcmdriver in Bolt 21.x software;
the scripts stop if one they need is missing. **A bad argument can hit a Nexus assert, which panics the box**, so
stick to the commands documented at the top of each source file.

- **`mod/qamtune`**: `/proc/qamtune` tunes the MxL603/MN88436 frontends (`tune <i> <hz> [256|64]`, `vsb <i> <hz>`) and reads
  their status, plus the MxL241 out-of-band demod (`oob*`). **Never `oobuntune`**: OOB status stays frozen until a reboot.
- **`mod/tscap`**: captures the transport stream of up to 4 tuners at once. `start <slot> <ib> <secs> [pid..]` on
  `/proc/tscap`, then read `/proc/tscap_live<slot>`; `/proc/tscap_status` shows rates and drops. Tuner 0/1/2/3 = input band
  0/1/2/10. The default parser bands (14/13/12/11) are clean. Bands 7 and 15 mix in junk packets that come from tuner 3, so
  they are refused unless `junkpb=1`. TiVo may retune its live-TV tuner during a long capture.

```bash
sh qamtune.sh /root/qamtune.ko && echo "vsb 2 503000000" > /proc/qamtune      # tuner 2 to RF 19
sh tscap.sh /root/tscap.ko && echo "start 2 2 60" > /proc/tscap && cat /proc/tscap_live2 > rf19.ts
```

### Logging TiVo's own Nexus calls

**`mod/nxlog`** wraps the ioctl handler of `/dev/nexus`, which is how every TiVo program reaches Nexus, and records each call:
time, process, function, arguments, result, duration. `tools/nxlog.py` adds the names on the PC, from TiVo's own `libnexus.so`
(1,626 calls). It doesn't see calls made inside the kernel, such as qamtune's and tscap's. Arguments of security, SAGE, key
slot and HDCP calls are never recorded. Loading it hooks nothing until `on`, and rmmod is refused until `off` succeeds.

```bash
tools/nxlog.py names /path/to/libnexus.so                      # once
ssh BOX insmod /root/nxlog.ko
tools/nxlog.py setup | ssh BOX 'while read -r l; do echo "$l" > /proc/nxlog; done'
ssh BOX 'for p in /proc/[0-9]*; do echo "${p#/proc/} $(tr "\0" " " < $p/cmdline)"; done' > procs.txt
ssh BOX 'echo on > /proc/nxlog; cat /proc/nxlog' | tools/nxlog.py decode --procs procs.txt --skip 'GetStatus|GetBuffer'
ssh BOX 'cat /proc/nxlog_stat' | tools/nxlog.py stat          # busiest calls
ssh BOX 'echo off > /proc/nxlog && rmmod nxlog'
```

The log is a 2 MB buffer in RAM (16,384 calls, about 9 s of an idle TiVo without the mutes), so keep a reader attached. `setup --quiet` mutes the
routine polling too, which leaves about 8 calls/s: 30 minutes or more in the buffer, a few MB per hour on disk.

To log only some calls, give `setup` a list of name prefixes. The box then leaves out the rest, so the buffer lasts far longer
(they are still counted in `nxlog_stat`). `NEXUS_` can be left out, `*` stands for anything, and `--skip` wins over `--only`.
It can be changed while logging: each `setup` replaces the filter of the one before.

```bash
tools/nxlog.py names --only Frontend_,I2c_                     # what would that match?
tools/nxlog.py setup --only Frontend_ --skip 'Frontend_Get,*Status' | ssh BOX 'while read -r l; do echo "$l" > /proc/nxlog; done'
```

### Logging Nexus's I2C transfers

**`mod/i2clog`** wraps the I2C read and write functions inside `bcmdriver.ko`, so it records every transfer the tuner drivers make:
time, duration, chip, bytes, error code. Unlike bscsniff it doesn't poll: nothing is missed, there is no time limit and it costs
next to no CPU. It sees driver calls, not the wire: retries inside a call and `mod/bsc`'s own transfers don't show up. Like nxlog it
hooks nothing until `on`, and rmmod is refused until `off` succeeds. It checks the driver's code and every pointer first, and
refuses if anything isn't as in the unified16.2 driver. After a standby Nexus may have removed the
hooks: `i2clog_stat` says so, and another `on` puts them back.

```bash
ssh BOX 'insmod /root/i2clog.ko && echo on > /proc/i2clog && cat /proc/i2clog' | tools/i2clog.py    # live
ssh BOX 'cat /proc/i2clog_stat; echo off > /proc/i2clog && rmmod i2clog'
```

To compare the two on the same traffic (both use the same clock):

```bash
ssh BOX 'echo on > /proc/i2clog; insmod /root/bscsniff.ko busy=1 secs=8; sleep 9; echo off > /proc/i2clog
         cat /proc/i2clog > /dev/shm/i2c.bin; cat /proc/bscsniff > /dev/shm/bsc.bin; rmmod bscsniff'
tools/i2clog.py i2c.bin --vs bsc.bin
```

The buffer holds 32,768 transfers (2 MB): about 4 s at full bus speed, 7 minutes or more of an idle TiVo.

cifs sometimes logs `CIFS VFS: SMB response too long (65616 bytes)` against a modern Samba. The
earlier gcc 4.9.2 builds do the same, and data is unaffected.

Not load-tested: cuse and the USB-serial drivers (ch341, pl2303, ftdi_sio, cp210x, cdc-acm).
`./fetch-drivers.sh` copies the sources of the fuse, cifs, crypto, USB-serial and xpad modules from the submodule
into `mod/`. Only our Makefiles and the xpad output-queue patch are tracked here.

## Layout

| Path | What |
|---|---|
| `stblinux/` | submodule: Broadcom stblinux-3.14 @ tag `stblinux-3.14-1.16` (kernel under `linux/`) |
| `docker/Dockerfile` | Ubuntu 14.10 toolchain, **gcc 4.8.3**, the device kernel's version. `UARCH=amd64` gives the cross build, `UARCH=armhf` the native one |
| `env.sh` | picks `UARCH`/`CROSS_COMPILE` by `uname -m`; uses `sudo docker` only if plain `docker` doesn't work |
| `config/bolt_fragment.config` | appended to `brcmstb_defconfig` — every line is there to match the device's struct layouts |
| `patches/tivo-layout.patch` | pads `struct request` / `request_queue` / `task_struct` to the TiVo offsets |
| `patches/cifs-no-keys.patch` | drops cifs's `select KEYS` (device kernel has no keyring) |
| `symvers/Module.symvers.device` | the device's full export CRC table (5845 symbols), extracted from the kernel Image |
| `prepare.sh` | one-time: build image, apply patch, configure, `modules_prepare` |
| `kbuild.sh <dir>` | build a module dir against the prepared tree |
| `verify.py <ko>` | vermagic + CRC + undefined-symbol go/no-go against the device table |
| `fetch-drivers.sh` | copies the in-tree drivers we build as modules into `mod/` (untracked) and applies `mod/xpad/xpad-out-queue.patch` |
| `mod/hello/` | smoke-test module |
| `mod/offsets/` | `offsetof`/`sizeof` probe, for comparing struct layouts with the device |

## Usage

Works on **x86_64** (cross) or **armv7l** (native, e.g. a Pi 4 booted 32-bit). Needs docker,
`patch`, python3 and ARM binutils for `verify.py` (`apt install binutils-arm-linux-gnueabihf`).

```bash
git clone --recurse-submodules --shallow-submodules https://github.com/lart2150/bolt-kernel.git
cd bolt-kernel
./prepare.sh                     # once (or after re-checking-out stblinux)
./kbuild.sh mod/hello            # -> mod/hello/hello.ko
./verify.py mod/hello/hello.ko   # WILL LOAD ON BOLT: YES
```

`prepare.sh` builds in place inside `stblinux/linux`, so the submodule is dirty
afterwards (ignored via `.gitmodules`). The prepared tree is tied to the host arch, toolchain
image, config fragment, patches and symvers that prepared it: `kbuild.sh` refuses to build if any of them changed,
and re-running `prepare.sh` cleans the tree and prepares it again.

## Toolchain

The device kernel banner says `gcc version 4.8.3 (GCC)`. Ubuntu 14.10 (utopic) shipped gcc 4.8.3,
both as a native armhf compiler and as an `arm-linux-gnueabihf` cross compiler, and both are still
on old-releases.ubuntu.com. Docker 29 can't pull the `ubuntu:14.10` image (v1 manifest), so the
Dockerfile starts from Ubuntu's 14.10 core rootfs tarball. Its sha256 comes from SHA256SUMS signed
by the Ubuntu CD Image key `C598 6B4F 1257 FFA8 6632 CBA7 4618 1433 FBB7 5451`.

Rebuilding the stock modules TiVo ships (cdc-acm, ftdi_sio, evdev) and comparing `.text` to the
device's own binaries:

| | gcc 4.9.2 (jessie) | Linaro 4.9.4 | **utopic 4.8.3** |
|---|---|---|---|
| cdc-acm | 55.5% | 50.4% | **97.8%** |
| ftdi_sio | 59.7% (+160 B) | 44.3% (+148 B) | **94.6% (same size)** |
| evdev | 37.0% | 36.0% | **65.6%** |

(The percentages are the device's instruction words matched in order.) Struct layouts don't depend
on the compiler; the `offsetof`/`sizeof` probe is byte-identical across all three.

The x86_64 cross build and the armv7l native build produce byte-identical `.text` for every
module, so it doesn't matter which host you build on.

Build speed, Ryzen 9 7900X under WSL vs Pi 4: a full prepare takes 6 s vs 52 s, and a clean
`cifs.ko` 1.9 s vs 25 s. Container startup alone is about 9 s on the Pi.

## Loading

The stock busybox has no `insmod`/`rmmod`; use a separate userland
(e.g. an Alpine chroot). The module name is the object name, not the filename.

## Why the config looks the way it does

**A CRC match is not layout proof.** modversions CRCs only cover exported function
signatures, so a module can load cleanly and still read the wrong struct offsets
(the first fuse build hit `task->cred` at 0x2a4 instead of 0x2ac → EACCES). The
fragment was derived by diffing the device Image against our vmlinux (symbols,
function sizes, offset-by-offset disassembly). Highlights:

- `DEBUG_SPINLOCK`, `DEBUG_RT_MUTEXES`, `DEBUG_ATOMIC_SLEEP` on (spinlock / preempt_count size)
- stack protector on (`task_struct.stack_canary`)
- LPAE, CGROUPS, DETECT_HUNG_TASK, LED class/triggers, DEBUG_FS, BSG, USB_MON, IPV6_SIT, XFRM off
- NETFILTER / NF_CONNTRACK / NET_SCHED / CLS_ACT / IPV6 on (`sk_buff` layout)
- `KEYS` off — the device has no keyring
- `HZ_100` — the device ticks at 100 Hz, `brcmstb_defconfig` at 1000. No layout effect, but `HZ` constants are
  compiled in: cifs built at 1000 had every timeout 10x too long

What remains after the config are TiVo source changes (struct padding), covered by
`tivo-layout.patch`. The extra TiVo fields are padding only — their semantics aren't known.

**Not covered:** the proprietary modules (`tv_bcmdriver`, `bcmdriver`, …) export
scrambled symbol names, so their inter-module APIs aren't in `Module.symvers.device`.
Everything exported by vmlinux is.
