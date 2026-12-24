#!/usr/bin/env python3
"""Decode /proc/bscsniff raw records (bolt-kernel mod/bscsniff).
Record (72 B, LE): s64 ns; u32 kind; u32 ca, cnt, ctl, en; u32 d[8]; u32 in[3].
kind: 1 start (d = bytes out), 2 finish (d = bytes in), 3 late finish (done flag missed, so no ACK information);
+0x100 = in[] holds the first 12 bytes out, which older captures don't have. +0x200 = the module was held up while copying the
registers, so they may belong to the next transfer: such a record is ignored.
CTL low 2 bits = DTF: 0 write, 1 read, 3 write-then-read (repeated start). CNT: bits 0-5 = count 1
(write count, or read count for a pure read), bits 6-11 = count 2 (read count for write-then-read).
Data registers are 32-bit (CTLHI 0x40), bytes packed little-endian.

Transfers of which only one end was seen are printed too: "w[?? x2]" = 2 bytes written that weren't captured,
"no start"/"no finish" = the end that was missed, "ack?" = whether the chip answered is unknown.
usage: bscsniff_decode.py capture.bin [--summary]
"""
import struct, sys
from collections import Counter

START, FINISH, LATE, HAS_IN, STALE = 1, 2, 3, 0x100, 0x200
NAMES = {0: 'W', 1: 'R', 3: 'WR'}

def recs(path):
    d = open(path, 'rb').read()
    for i in range(0, len(d) - 71, 72):
        ns, kind, ca, cnt, ctl, en, *rest = struct.unpack_from('<qIIIII8I3I', d, i)
        yield ns, kind, (ca, cnt, ctl), en, rest[:8], rest[8:]

def unpack(words, n):
    return b''.join(struct.pack('<I', w) for w in words)[:n]

class Xfer:
    """One transfer. wb / rb = bytes written / read, None if they weren't captured; wn / rn = how many there were."""
    def __init__(self, cfg, start=None, fin=None):
        ca, cnt, ctl = cfg
        self.addr = (ca >> 1) & 0x7f
        self.dtf = ctl & 3
        c1, c2 = cnt & 0x3f, (cnt >> 6) & 0x3f
        self.wn, self.rn = {0: (c1, 0), 1: (0, c1), 3: (c1, c2)}.get(self.dtf, (c1, c2))
        self.start = start[0] if start else None
        self.end = fin[0] if fin else None
        self.t = self.start if start else self.end
        self.nak = False
        self.ack_known = False
        self.wb = unpack(start[4], self.wn) if start else None
        self.rb = None
        if fin:
            ns, kind, cfg, en, d, din = fin
            late = kind & 0xff == LATE
            self.ack_known = not late
            self.nak = not late and bool(en & 4)
            if self.wb is None and kind & HAS_IN and self.wn <= 12: self.wb = unpack(din, self.wn)
            # no done flag after far longer than a transfer takes: the driver gave up on it (or it was a very slow one). The data
            # registers may be left over from an earlier read
            gave_up = late and start and ns - self.start > 500_000 + 40_000 * (self.wn + self.rn)
            if not self.nak and not gave_up: self.rb = unpack(d, self.rn)
        if not self.wn: self.wb = b''
        if not self.rn: self.rb = b''

    whole = property(lambda s: s.start is not None and s.end is not None)
    has_data = property(lambda s: s.nak or (s.wb is not None and s.rb is not None))

    def text(self, t0):
        s = f'{(self.t - t0)/1e9:9.4f} 0x{self.addr:02x} {NAMES.get(self.dtf, "??"):2}'
        for name, b, n in (('w', self.wb, self.wn), ('r', self.rb, self.rn)):
            if b: s += f' {name}[{b.hex(" ")}]'
            elif b is None and not (name == 'r' and self.nak): s += f' {name}[?? x{n}]'
        if self.nak: s += ' NAK'
        if self.whole: s += f'  ({(self.end - self.start)/1e3:.0f} us)'
        else: s += '  (no finish)' if self.end is None else '  (no start)'
        return s if self.ack_known else s + ' ack?'

def same(start, fin):
    """Are these the two ends of one transfer? Same address, length and type, and the same bytes out if the finish has them"""
    if start[2] != fin[2]: return False
    if not fin[1] & HAS_IN: return True
    n = min(Xfer(fin[2]).wn, 12)
    return unpack(start[4], n) == unpack(fin[5], n)

def transfers(rs):
    """Pair starts with finishes."""
    out = []; pending = None
    for r in rs:
        if r[1] & STALE: continue
        if r[1] & 0xff == START:
            if pending: out.append(Xfer(pending[2], start=pending))
            pending = r
            continue
        if pending and same(pending, r):
            out.append(Xfer(r[2], start=pending, fin=r))
        elif r[1] & 0xff == LATE:  # read too late: the registers were already set up for the next transfer
            if pending: out.append(Xfer(pending[2], start=pending))
        else:
            if pending: out.append(Xfer(pending[2], start=pending))
            out.append(Xfer(r[2], fin=r))
        pending = None
    if pending: out.append(Xfer(pending[2], start=pending))
    return out

def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if len(args) != 1: sys.exit(__doc__)
    rs = list(recs(args[0]))
    if not rs: print('no records'); return
    t0 = rs[0][0]; xs = transfers(rs)
    print(f'{len(rs)} records, {len(xs)} transfers seen: {sum(x.whole for x in xs)} from start to finish, '
          f'{sum(x.has_data for x in xs)} with all their data, span {(rs[-1][0]-t0)/1e9:.2f} s'
          + (f', {stale} unreliable records ignored' if (stale := sum(bool(r[1] & STALE) for r in rs)) else ''))
    c = Counter((x.addr, x.dtf) for x in xs)
    print('by address/type:', ', '.join(f'0x{a:02x} {NAMES.get(t, "??")}:{n}' for (a, t), n in sorted(c.items())))
    if '--summary' in sys.argv: return
    for x in xs: print(x.text(t0))

if __name__ == '__main__':
    main()
