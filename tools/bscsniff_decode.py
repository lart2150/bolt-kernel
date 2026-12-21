#!/usr/bin/env python3
"""Decode /proc/bscsniff raw records (bolt-kernel mod/bscsniff).
Record (72 B, LE): s64 ns; u32 kind (1 start, 2 finish); u32 ca, cnt, ctl, en; u32 d[8]; u32 pad[3].
CTL low 2 bits = DTF: 0 write, 1 read, 3 write-then-read (repeated start). CNT: bits 0-5 = count 1
(write count, or read count for a pure read), bits 6-11 = count 2 (read count for write-then-read).
Data registers are 32-bit (CTLHI 0x40), bytes packed little-endian.
usage: bscsniff_decode.py capture.bin [--summary]
"""
import struct, sys
from collections import Counter

def recs(path):
    d = open(path, 'rb').read()
    for i in range(0, len(d) - 71, 72):
        ns, kind, ca, cnt, ctl, en, *rest = struct.unpack_from('<qIIIII8I3I', d, i)
        yield ns, kind, ca, cnt, ctl, en, rest[:8]

def unpack(words, n):
    b = b''.join(struct.pack('<I', w) for w in words)
    return b[:n]

def main():
    path = sys.argv[1]; summary = '--summary' in sys.argv
    rs = list(recs(path))
    if not rs: print('no records'); return
    t0 = rs[0][0]; pending = None; xfers = []
    for ns, kind, ca, cnt, ctl, en, d in rs:
        if kind == 1:
            pending = (ns, ca, cnt, ctl, d)
        elif kind == 2 and pending:
            sns, ca, cnt, ctl, din = pending
            dtf = ctl & 3; c1 = cnt & 0x3f; c2 = (cnt >> 6) & 0x3f
            addr = (ca >> 1) & 0x7f
            wn, rn = {0: (c1, 0), 1: (0, c1), 3: (c1, c2)}.get(dtf, (c1, c2))
            wb = unpack(din, wn); rb = unpack(d, rn) if not (en & 4) else b''
            xfers.append((sns - t0, addr, dtf, wb, rb, bool(en & 4), (ns - sns) / 1e3))
            pending = None
    print(f'{len(rs)} records, {len(xfers)} complete transfers, span {(rs[-1][0]-t0)/1e9:.2f} s')
    c = Counter((x[1], x[2]) for x in xfers)
    print('by address/type:', ', '.join(f'0x{a:02x} {"W R ? WR".split()[t]}:{n}' for (a, t), n in sorted(c.items())))
    if summary: return
    kinds = {0: 'W ', 1: 'R ', 3: 'WR'}
    for t, a, dtf, wb, rb, nak, us in xfers:
        s = f'{t/1e9:9.4f} 0x{a:02x} {kinds.get(dtf, "??")}'
        if wb: s += ' w[' + wb.hex(' ') + ']'
        if rb: s += ' r[' + rb.hex(' ') + ']'
        if nak: s += ' NAK'
        print(s + f'  ({us:.0f} us)')

main()
