#!/usr/bin/env python3
"""Decode the I2C log of bolt-kernel mod/i2clog.

  i2clog.py [log.bin|-] [--summary]    print the log; "-" or nothing = stdin, so it can follow a live `cat /proc/i2clog`
  i2clog.py log.bin --vs sniff.bin     compare with a /proc/bscsniff capture made at the same time (same clock): how many of
                                       the driver's transfers did the poller catch, and did it see any that the driver didn't make?

Record (64 B, LE): s64 ns; u32 us, rc, sub, pid; u16 len; u8 op, chip; u8 d[36]. op: 1 write, 3 read (sub = register address,
sent first), 2 write, 4 read without one, 0 = 36 more bytes of the call before; +0x80 = transfers were dropped just before.
"""
import argparse, bisect, os, struct, sys
from collections import Counter

REC = struct.Struct('<qIIIIHBB36s')
assert REC.size == 64
MORE, WRITE, WRITE_NA, READ, READ_NA, LOST = 0, 1, 2, 3, 4, 0x80
NO_ACK = 0x110001

class Call:
    def __init__(self, r):
        self.ns, self.us, self.rc, self.sub, self.pid, self.len, op, self.chip, self.data = r
        self.op = op & 0x7f; self.lost = bool(op & LOST)

    def done(self):
        """Cut the padding. A call longer than the module keeps stays short; a failed read has no data."""
        self.data = b'' if self.rc and self.read else self.data[:self.len]
        return self

    read = property(lambda s: s.op in (READ, READ_NA))

    def wire(self):
        """What goes over the bus: [(is a read, number of bytes, the bytes we know)], a register address being a 1-byte write"""
        sub = bytes([self.sub & 0xff]) if self.op in (WRITE, READ) else b''
        if not self.read: return [(False, len(sub) + self.len, sub + self.data)]
        return ([(False, 1, sub)] if sub else []) + [(True, self.len, self.data)]

    def text(self, t0):
        s = f'{(self.ns - t0)/1e9:9.4f} 0x{self.chip:02x} {"WR" if self.op == READ else "R " if self.read else "W "}'
        for rd, n, b in self.wire():
            if b: s += f' {"r" if rd else "w"}[{b.hex(" ")}{f" +{n - len(b)} more" if n > len(b) else ""}]'
        if self.rc: s += ' NAK' if self.rc == NO_ACK else f' error 0x{self.rc:x}'
        return s + f'  ({self.us} us)'

def calls(f):
    cur = None
    while True:
        b = f.read(REC.size)
        if len(b) < REC.size: break
        r = REC.unpack(b)
        if r[6] & 0x7f == MORE:
            if cur: cur.data += r[8]
            if cur and len(cur.data) < cur.len: continue
            if cur: yield cur.done()
            cur = None
            continue
        if cur: yield cur.done()        # longer than the module keeps
        cur = Call(r)
        # hand it on at once unless more of it is coming, so that following a live log doesn't lag one call behind
        if cur.len <= len(cur.data) or (cur.rc and cur.read): yield cur.done(); cur = None
    if cur: yield cur.done()

def compare(log, sniff):
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import bscsniff_decode as bs
    xs = bs.transfers(list(bs.recs(sniff))); cs = list(calls(log))
    if not xs or not cs: sys.exit('nothing to compare: one of the logs is empty')
    lo, hi = max(xs[0].t, cs[0].ns), min(xs[-1].t, cs[-1].ns)
    if lo >= hi: sys.exit('the two logs were not made at the same time')
    # The driver makes one call at a time and a transfer starts and ends within its call, so its time says which call it belongs
    # to. (x.t is the start, or the finish if the start was missed.) The 5 us is for the time it takes to log it
    cs.sort(key=lambda c: c.ns); starts = [c.ns for c in cs]
    of = {}
    for k, x in enumerate(xs):
        i = bisect.bisect_right(starts, x.t) - 1
        if i >= 0 and x.t <= cs[i].ns + cs[i].us * 1000 + 5000: of.setdefault(i, []).append(k)
    got = Counter(); used = set(); total = 0
    for i, c in enumerate(cs):
        if not lo <= c.ns <= hi: continue
        mine = [k for k in of.get(i, []) if xs[k].addr == c.chip]
        for rd, n, b in c.wire():
            if n > 32:                  # several transfers on the bus: claim them all
                got['long'] += 1; used.update(mine)
                continue
            m = next((k for k in mine if k not in used and xs[k].dtf == int(rd)), None)
            # if the chip didn't answer to the register address, the driver never started the read
            if m is None and c.rc and rd and c.op == READ: continue
            total += 1
            if m is None: got['missed'] += 1; continue
            used.add(m); x = xs[m]; seen = x.rb if rd else x.wb
            if c.rc: got['failed'] += 1
            elif seen is None: got['nodata'] += 1
            elif seen == b: got['same'] += 1
            else: got['differ'] += 1
    # a retry inside a call, or someone else on the bus. Transfers at the very edges may belong to calls outside the window
    extra = [x for k, x in enumerate(xs) if k not in used and lo + 500000 <= x.t <= hi - 500000]
    n = total
    print(f'{(hi - lo)/1e9:.2f} s in common, {n} transfers made by the driver (i2clog). bscsniff:')
    for k, t in (('same', 'caught, same data'), ('failed', 'caught, failed on the bus (no data to compare)'), ('nodata', 'seen, but the data was missed'),
                 ('missed', 'not seen at all'), ('differ', 'caught, but DIFFERENT data')):
        if got[k] or k in ('same', 'missed'): print(f'  {got[k]:7} {100*got[k]/max(n, 1):5.1f}%  {t}')
    if got['long']: print(f'  {got["long"]} calls of over 32 bytes were left out: the driver splits them')
    print(f'  {len(extra)} transfers seen only by bscsniff (retries within a call, or someone else on the bus)')
    if any(c.lost for c in cs): print('  warning: i2clog lost records too (its buffer was full)')
    for x in extra[:10]: print('    only bscsniff:', x.text(lo))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('log', nargs='?', default='-'); ap.add_argument('--summary', action='store_true')
    ap.add_argument('--vs', metavar='SNIFF')
    a = ap.parse_args()
    f = sys.stdin.buffer if a.log == '-' else open(a.log, 'rb')
    if a.vs: return compare(f, a.vs)
    t0 = None; n = Counter(); bad = Counter(); lost = 0; last = 0
    for c in calls(f):
        if t0 is None: t0 = c.ns
        last = c.ns; lost += c.lost
        n[c.chip, 'WR' if c.op == READ else 'R' if c.read else 'W'] += 1; bad[c.chip] += bool(c.rc)
        if a.summary: continue
        if c.lost: print('--- transfers lost here: the buffer was full ---')
        print(c.text(t0), flush=a.log == '-')
    if t0 is None: print('no records'); return
    out = sys.stdout if a.summary else sys.stderr
    print(f'{sum(n.values())} calls in {(last - t0)/1e9:.2f} s, {sum(bad.values())} failed' + (f', records lost in {lost} place(s)' if lost else ''), file=out)
    print('by address/type:', ', '.join(f'0x{ad:02x} {k}:{v}' for (ad, k), v in sorted(n.items())), file=out)

if __name__ == '__main__':
    try: main()
    except (BrokenPipeError, KeyboardInterrupt): sys.stderr.close()
