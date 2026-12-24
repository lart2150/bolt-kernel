#!/usr/bin/env python3
"""Decode the Nexus call log of bolt-kernel mod/nxlog.

  nxlog.py names libnexus.so              build the ioctl -> function table (once; needs arm-linux-gnueabihf-objdump)
  nxlog.py names [--only LIST] [--skip LIST]   show the names in the table, to see what a filter for setup matches
  nxlog.py setup [--quiet] [--only LIST] [--skip LIST]
                                          print the commands that tell the module each call's argument size, and which
                                          structs to record for the calls decoded below, and
                                          mute the callback polling. Send each line to /proc/nxlog:
      nxlog.py setup | ssh BOX 'while read -r l; do echo "$l" > /proc/nxlog; done'
      --quiet         also mute the routine polling (section reads, live buffer draining, captions): ~1300 calls/s of
                      an idle TiVo become ~8. That includes PidChannel_Open, so leave it out to see which PIDs are used
      --only LIST     log just the calls in the list, on the box itself, so that the rest doesn't fill its buffer
      --skip LIST     don't log these; wins over --only
                      LIST = name prefixes with commas between them. NEXUS_ can be left out, * stands for anything:
                      --only Frontend_,I2c_ --skip 'Frontend_Get,*Status'. Every setup replaces the filter of the one before,
                      also while logging. Muted calls are still counted in /proc/nxlog_stat
  nxlog.py decode [log.bin|-] [options]   print the log; "-" or nothing = stdin, so it can follow a live `cat /proc/nxlog`
      --procs FILE    "pid name" lines (see README), to show program names instead of pids
      --only RE / --skip RE   function names to show / to leave out, of those that were logged (regular expressions)
  nxlog.py stat [stat.txt|-] [-n 30]      the busiest calls from /proc/nxlog_stat, plus any still running

The table is written next to this script (nexus_calls.json) and isn't tracked: it comes from TiVo's libnexus.so.
"""
import argparse, fnmatch, json, os, re, struct, subprocess, sys

TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'nexus_calls.json')
REC = struct.Struct('<QIIIiII16s8I12I')
TIMED, ARGS, DEREF, LOST = 1, 2, 4, 8
assert REC.size == 128

REGS = {f'r{i}': i for i in range(13)} | {'sl': 10, 'fp': 11, 'ip': 12, 'sp': 13, 'lr': 14, 'pc': 15}

def reglist(t):
    out = []
    for p in t.replace(' ', '').split(','):
        a, _, b = p.partition('-')
        out += range(REGS[a], REGS[b] + 1) if b else [REGS[a]]
    return out

def stub(code, word):
    """Follow one libnexus stub (straight-line code): yield (ioctl number, {block word: width}, has a return value)."""
    reg = {13: 0}                       # register -> address on the stack, relative to sp at entry
    r1 = None; mem = {}                 # address -> width of every explicit store
    def addr(b, off): return reg[REGS[b]] + off if REGS[b] in reg else None
    for i, x in enumerate(code):
        op, _, rest = x.partition('\t'); rest = rest.split(';')[0].strip()
        if op == 'push': reg[13] -= 4 * len(reglist(rest.strip('{}'))); continue
        if m := re.match(r'(str)(b|h|d)?(?:eq|ne)?$', op):
            m2 = re.match(r'(\w+), (?:\w+, )?\[(\w+)(?:, #(-?\d+))?\](!)?$', rest)
            if m2:
                ad = addr(m2[2], int(m2[3] or 0)); w = {'b': 1, 'h': 2}.get(m[2], 4)
                if ad is not None:
                    if m2[1] != 'lr': mem[ad] = w
                    if m[2] == 'd': mem[ad + 4] = 4
                    if m2[4]: reg[REGS[m2[2]]] = ad
            continue
        if m := re.match(r'stm(ib|ia|db)?$', op):
            m2 = re.match(r'(\w+)(!)?, \{(.*)\}$', rest); l = reglist(m2[3]); ad = addr(m2[1], 0)
            if ad is not None:
                start = ad + {'ib': 4, 'db': -4 * len(l)}.get(m[1], 0)
                for k in range(len(l)): mem[start + 4 * k] = 4
                if m2[2]: reg[REGS[m2[1]]] = ad + (-4 if m[1] == 'db' else 4) * len(l)
            continue
        if op.startswith('bl') and '<ioctl@plt>' in x:
            if r1 and r1 >> 16 == 0x65 and 2 in reg:
                blk = reg[2]; ret = False
                for y in code[i + 1:i + 9]:
                    m = re.match(r'ldr\w*\t\w+, \[(\w+)(?:, #(-?\d+))?\]', y)
                    if m and addr(m[1], int(m[2] or 0)) == blk: ret = True
                args = {(a - blk) // 4: w for a, w in mem.items() if blk <= a < min(blk + 32, 0)}
                yield r1, args, ret and 0 not in args
            elif r1 and r1 >> 16 == 0x65: yield r1, {}, False
        dst = re.match(r'(\w+)', rest)
        if not dst or dst[1] not in REGS or op[:3] in ('cmp', 'tst', 'cmn', 'teq') or op[0] == 'b': continue
        d = REGS[dst[1]]
        m = re.match(r'\w+, (\w+)(?:, #(\d+))?$', rest)
        if op in ('add', 'sub', 'mov') and m and m[1] in REGS and REGS[m[1]] in reg:
            reg[d] = reg[REGS[m[1]]] + (int(m[2] or 0) if op != 'sub' else -int(m[2] or 0))
        elif d != 13: reg.pop(d, None)
        if d == 1:
            if op == 'ldr' and (m := re.search(r'\[pc.*; ([0-9a-f]+)', x)): r1 = word.get(int(m[1], 16))
            elif op in ('movw', 'mov') and (m := re.match(r'r1, #(\d+)', rest)): r1 = int(m[1])
            elif op == 'movt' and r1 is not None: r1 |= int(rest.split('#')[1]) << 16
            else: r1 = None

def build_names(lib):
    """ioctl number -> [function, {block word: width}, has a return value]. The library is stripped, so code past the end
    of an exported function (by its symbol size) belongs to some static function: those calls are named by number."""
    run = lambda *c: subprocess.run(c, capture_output=True, text=True, check=True).stdout
    size = {}
    for l in run('arm-linux-gnueabihf-nm', '-D', '-S', lib).splitlines():
        p = l.split()
        if len(p) == 4 and p[2] in 'TW': size[int(p[0], 16) & ~1] = (int(p[1], 16), p[3].split('@')[0])
    word, body, cur, end = {}, [], None, 0
    for l in run('arm-linux-gnueabihf-objdump', '-d', lib).splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\t([0-9a-f]{8})\s+(.*)', l)
        if not m: continue
        ad = int(m[1], 16); word[ad] = int(m[2], 16)
        if ad in size: end = ad + size[ad][0]; cur = []; body.append((size[ad][1], cur))
        elif cur is None or ad >= end and (not body or body[-1][0] is not None): cur = []; body.append((None, cur))
        elif body[-1][0] is None and re.match(r'push\t.*lr|str\tlr, \[sp', m[3]): cur = []; body.append((None, cur))
        cur.append(m[3])
    table = {}
    for name, code in body:
        for nr, args, ret in stub(code, word):
            if name or nr not in table: table[nr] = [name or f'internal_{nr:#x}', args, ret]
    return table

# decoded calls: name -> (argument word to dereference or None, formatter(a, x)). Layouts: tivo-image bolt/qam-tune.md,
# bolt/ts-capture-plan.md. a[0] is the return value; x is the start of the struct that argument points to.
MHZ = lambda hz: f'{hz / 1e6:g} MHz'
KNOWN = {
    'NEXUS_Frontend_TuneVsb': (2, lambda a, x: f'fe={a[1]:#x} {MHZ(x[1])}'),
    'NEXUS_Frontend_TuneQam': (2, lambda a, x: f'fe={a[1]:#x} {MHZ(x[2])} {({2: "64", 4: "256"}).get(x[0], x[0])}QAM'),
    'NEXUS_Frontend_TuneOutOfBand': (2, lambda a, x: f'fe={a[1]:#x} {MHZ(x[1])} {x[3]} sym/s'),
    'NEXUS_ParserBand_SetSettings': (2, lambda a, x: f'PB {a[1]} ' + (f'input band {x[1]}' if x[0] == 0 else f'source type {x[0]}')
                                     + (' all-pass' if x[8] & 0xff else '')),
    'NEXUS_PidChannel_Open': (None, lambda a, x: f'PB {a[1]} PID {a[2]:#x}'),
}

# what an idle TiVo does all the time: podapp reading PSIP/PSI, myworld draining the live buffers and captions
ROUTINE = re.compile(r'NEXUS_(Message_\w+|PidChannel_(Get\w+|Open|Close)|Platform_P_StartCallbacks|VideoInput_ReadClosedCaption\d+|'
                     r'Recpump_(GetIndexBuffer|IndexReadComplete|GetDataBuffer|DataReadComplete|GetStatus))$')

def load():
    try: return {int(k, 16): [n, {int(i): w for i, w in a.items()}, r] for k, (n, a, r) in json.load(open(TABLE)).items()}
    except FileNotFoundError: sys.exit(f'no {TABLE}: run "nxlog.py names <libnexus.so>" first')

def matching(table, lst):
    """The call numbers whose name begins with one of the comma-separated prefixes. One that matches nothing is a typo."""
    out = set()
    for p in filter(None, (p.strip() for p in lst.split(','))):
        hit = {k for k, v in table.items() if fnmatch.fnmatchcase(v[0], p + '*') or fnmatch.fnmatchcase(v[0], 'NEXUS_' + p + '*')}
        if not hit: sys.exit(f'no call matches {p!r} (upper and lower case matter). See "nxlog.py names"')
        out |= hit
    if not out: sys.exit('empty --only or --skip list')
    return out

def chosen(table, o):
    """The calls picked by --only and --skip"""
    keep = set(table) if o.only is None else matching(table, o.only)
    if o.skip is not None: keep -= matching(table, o.skip)
    if not keep: sys.exit('--skip leaves nothing to log')
    return keep

def lines(cmd, nrs):
    """The module takes up to 2000 characters at a time"""
    nrs = sorted(nrs)
    for i in range(0, len(nrs), 180): yield ' '.join([cmd, *(f'{k:#x}' for k in nrs[i:i + 180])])

def records(f):
    buf = b''
    while True:
        d = f.read1(1 << 16) if hasattr(f, 'read1') else f.read(1 << 16)
        if not d: break
        buf += d
        n = len(buf) // 128 * 128
        yield from REC.iter_unpack(buf[:n])
        buf = buf[n:]

def fmt(v): return str(v) if v < 4096 else f'{v:#x}'

def decode(o):
    table = load(); procs = {}
    if o.procs:
        for l in open(o.procs):
            p = l.split(None, 1)
            if len(p) == 2 and p[0].isdigit(): procs[int(p[0])] = os.path.basename(p[1].split()[0])
    only, skip = (re.compile(r) if r else None for r in (o.only, o.skip))
    t0 = None
    for r in records(sys.stdin.buffer if o.file == '-' else open(o.file, 'rb')):
        ns, tgid, pid, nr, ret, us, fl, comm = r[:8]; a, x = r[8:16], r[16:28]
        t0 = t0 or ns
        name, words, hasret = table.get(nr, [f'{nr:#x}', {}, False])
        a = [v & {1: 0xff, 2: 0xffff}.get(words.get(i), 0xffffffff) for i, v in enumerate(a)]
        if fl & LOST: print('           ... records lost here ...')
        if only and not only.search(name) or skip and skip.search(name): continue
        k = KNOWN.get(name)
        if not fl & ARGS: args = '' if nr in table and not words else 'not recorded'
        elif k and (k[0] is None or fl & DEREF): args = k[1](a, x)
        else: args = ', '.join(fmt(a[i]) for i in sorted(words))
        res = ''
        if fl & TIMED:
            if ret: res = f' -> ioctl error {ret}'
            elif fl & ARGS and hasret: res = f' -> {fmt(a[0])}'
            res += f'  ({us} us)'
        who = f'{procs.get(tgid, tgid)}/{comm.split(bytes(1))[0].decode(errors="replace")}'
        print(f'{(ns - t0) / 1e9:10.4f} {who:<32.32} {name.replace("NEXUS_", "", 1)}({args}){res}', flush=True)

def stat(o):
    table = load(); rows = []
    for l in (sys.stdin if o.file == '-' else open(o.file)):
        p = l.split()
        if l.startswith('hooked'): print(l.strip())
        elif l.startswith('active'): print(f'running: pid {p[2]} {table.get(int(p[3], 16), [p[3]])[0]} for {p[4]} ms')
        elif l.startswith('0x'): rows.append((int(p[1]), int(p[2]), int(p[3]), int(p[0], 16), ' '.join(p[4:])))
    rows.sort(reverse=True)
    print(f'{sum(r[0] for r in rows)} calls to {len(rows)} functions\n{"calls":>9} {"avg us":>8} {"max us":>9}  function')
    for n, tot, mx, nr, note in rows[:o.n]:
        print(f'{n:9} {tot / n:8.0f} {mx:9}  {table.get(nr, ["?"])[0]} {nr:#x} {note}')

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
sp = ap.add_subparsers(dest='cmd', required=True)
p = sp.add_parser('names'); p.add_argument('lib', nargs='?')
for a in ('--only', '--skip'): p.add_argument(a)
p = sp.add_parser('setup'); p.add_argument('--quiet', action='store_true')
for a in ('--only', '--skip'): p.add_argument(a)
p = sp.add_parser('decode'); p.add_argument('file', nargs='?', default='-')
for a in ('--procs', '--only', '--skip'): p.add_argument(a)
p = sp.add_parser('stat'); p.add_argument('file', nargs='?', default='-'); p.add_argument('-n', type=int, default=30)
o = ap.parse_args()
try:
    if o.cmd == 'names' and not o.lib:
        t = load(); keep = chosen(t, o)
        for k in sorted(keep, key=lambda k: t[k][0]): print(f'{k:#x} {t[k][0]}')
        print(f'{len(keep)} of {len(t)} calls', file=sys.stderr)
    elif o.cmd == 'names':
        t = build_names(o.lib)
        json.dump({f'{k:#x}': v for k, v in sorted(t.items())}, open(TABLE, 'w'), indent=0)
        print(f'{len(t)} calls -> {TABLE}')
    elif o.cmd == 'setup':
        t = load(); nr = {v[0]: k for k, v in t.items()}; by = {}
        for k, (name, args, ret) in sorted(t.items()):
            n = max([i + 1 for i in args] + [1 if ret else 0])
            if n: by.setdefault(n, []).append(f'{k:#x}')
        for n, l in sorted(by.items()):
            for i in range(0, len(l), 180): print('words', n, *l[i:i + 180])
        for name, (w, _) in KNOWN.items():
            if w is not None and name in nr: print(f'deref {nr[name]:#x} {w}')
        # callback plumbing in every Nexus process: 0x656405 blocks for seconds, the others poll about 10 times a second each
        print('notime 0x656405')
        if o.only is None:
            print('unmute'); print('mute 0x656405 0x656412 0x656401')
            if o.skip is not None: print(*lines('mute', matching(t, o.skip)), sep='\n')
        else:                   # one "only", which drops the previous filter, then the rest of a long list
            first, *more = lines('only', chosen(t, o))
            print(first, *(l.replace('only', 'unmute', 1) for l in more), sep='\n')
        if o.quiet: print(*lines('mute', {k for k, v in t.items() if ROUTINE.match(v[0])}), sep='\n')
    else: {'decode': decode, 'stat': stat}[o.cmd](o)
except (BrokenPipeError, KeyboardInterrupt): sys.stderr.close()
