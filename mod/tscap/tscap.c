/*
 * tscap: capture TS from Bolt tuners we tuned ourselves (mod/qamtune) or that tivoapp tuned, through TiVo's
 * kernel-mode Nexus (bcmdriver.ko unified16.2). Plan + all offsets: tivo-image bolt/ts-capture-plan.md; the
 * multi-tuner design: tivo-image bolt/ts-multi-stream.md.
 * Thunk addresses come in as one ulong array param (order = enum F below), resolved from /proc/kallsyms by tscap.sh.
 * Polls only (no Nexus callbacks) and tears down every object it opened. Never touches parser bands 0..3 (tivoapp's).
 *
 * Multi-tuner live streaming (v2): NSLOT independent slots, each with its own parser band (default PB 14/13/12/11, pbs= param),
 * recpump, page ring, kthread ("tscapN") and reader /proc/tscap_liveN.
 *   echo "start <slot> <ib> <secs> [pid..]" > /proc/tscap   start a stream in the background (no pids = all-pass,
 *                                  <=8 pids, <=86400 s); returns once the recpump runs (or failed: see cat /proc/tscap)
 *   cat /proc/tscap_live<slot>                               read it; closing the reader ends that stream, and a
 *                                  stream with no reader for 10 s ends itself
 *   echo "stop [slot]"            > /proc/tscap   end one stream, or all of them
 *   cat /proc/tscap_status                         one line per slot: state, rate, bytes, drops, ring use
 *   Tuner -> input band on the MxL603 Bolts (OG and VOX): tuner 0/1/2/3 -> IB 0/1/2/10.
 *   e.g. ssh box 'echo "start 2 2 600" > /proc/tscap && cat /proc/tscap_live2' > /dev/shm/t2.ts
 *
 * Single-tuner commands (v1, unchanged; use slot 0's buffer and slot 0's band (PB 14) by default, refused while slot 0 streams):
 *   echo "ibstat"                 > /proc/tscap   InputBand_GetStatus 0..12 twice, 1 s apart (read-only)
 *   echo "pbget <pb>"             > /proc/tscap   dump ParserBandSettings (read-only)
 *   echo "pat <ib> [pb]"          > /proc/tscap   PID 0 section filter on a private band, <=1.5 s
 *   echo "ts <ib> <bytes> [pb]"   > /proc/tscap   all-pass recpump capture -> /proc/tscap_ts (<= buffer, <=90 s)
 *   echo "tsp <ib> <secs> <pid>.." > /proc/tscap   PID-filtered recpump (<=8 pids, <=120 s, slot 0 band) -> /proc/tscap_ts
 *   echo "sect <ib> <pid> <secs> [pb]" > /proc/tscap  every section on one PID -> /proc/tscap_ts
 *   echo "stream <ib> <secs> [pid..]" > /proc/tscap  = start on slot 0, but blocks until the stream ends (v1 compat;
 *                                  read /proc/tscap_live or /proc/tscap_live0); a signal to the writer stops it
 *   echo "free [slot]"            > /proc/tscap   release idle slots' buffer pages
 *   cat /proc/tscap                                result text of the last command
 * Buffer: bufmb= module param = ring size PER SLOT (default 16, 4..256 MiB), highmem pages allocated on a slot's first
 * use (no big vmalloc, so Nexus' vmalloc space is untouched). Live streams drained over ssh peak at tens of KB, so 16 is
 * plenty there; only the one-shot ts/tsp capture needs a big one (40 s of a 38.8 Mbit/s carrier = bufmb=200).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/sched.h>
#include <linux/string.h>

enum F { IB_STAT, PB_GET, PB_SET, PC_DEF, PC_OPEN, PC_CLOSE, PB_APIDX,
	 MS_DEF, MS_OPEN, MS_DEFSTART, MS_START, MS_GETBUF, MS_READC, MS_STOP, MS_CLOSE,
	 RP_DEFOPEN, RP_OPEN, RP_DEFADD, RP_ADD, RP_START, RP_GETBUF, RP_READC, RP_STOP, RP_REMALL, RP_CLOSE, NF };
static unsigned long fa[NF];
static int nfa;
module_param_array(fa, ulong, &nfa, 0444);

#define ANY_ID 0xfefefefe
#define PB_SZ 80
#define MAXPIDS 8
#define NSLOT 4
/*
 * Private parser bands. Measured on the VOX 2026-12-21 (all-pass from IB 0, 3 MB each): PB 4-6 and 8-14 clean;
 * PB 15 adds ~0.9% junk 188-byte packets (no 0x47) and PB 7 ~20%, on top of the real stream; PB 16+ have no legacy
 * input (SetSettings rc=2). 0..3 are tivoapp's. So only 4-6 and 8-14 are allowed. The junk comes from tuner 3's stream
 * (IB 10): it stops when that tuner loses its signal, whatever input band PB 7/15 are set to (VOX, 2026-12-23).
 */
#define PB_OK_MASK 0x7f70u	/* bits 4,5,6,8..14 */
static unsigned slot_pb[NSLOT] = { 14, 13, 12, 11 };
static int nslot_pb;
module_param_array_named(pbs, slot_pb, uint, &nslot_pb, 0444);	/* parser band per slot */
#define V1_PB (slot_pb[0])	/* v1 one-shot commands default to slot 0's band */
static int junkpb;	/* research only: 1 = also allow PB 7 and 15 (the junk-injecting bands) */
module_param(junkpb, int, 0444);
static int pb_ok(unsigned pb) { return pb < 32 && ((PB_OK_MASK | (junkpb ? 0x8080u : 0)) >> pb & 1); }

typedef int (*f_ret_p1)(unsigned, void *);		/* IB_STAT, PB_SET, PB_APIDX */
typedef void (*f_v_p1)(unsigned, void *);		/* PB_GET */
typedef void (*f_v_ptr)(void *);			/* *_DEF*, PC_CLOSE, MS_STOP, MS_CLOSE, RP_STOP, RP_REMALL, RP_CLOSE */
typedef void *(*f_pcopen)(unsigned, unsigned, void *);
typedef void *(*f_msopen)(void *);
typedef void (*f_msdefstart)(void *, void *);
typedef int (*f_h_p)(void *, void *);			/* MS_START */
typedef int (*f_getbuf)(void *, const void **, size_t *);
typedef int (*f_readc)(void *, size_t);
typedef void *(*f_rpopen)(unsigned, void *);
typedef int (*f_rpadd)(void *, void *, void *);
typedef int (*f_h)(void *);				/* RP_START */
#define FN(t, i) ((t)fa[i])

/* text buffers: the global command result and one log per slot */
struct rbuf { char *b; size_t n, cap; };
static void rpf(struct rbuf *r, const char *fmt, ...)
{
	va_list a;
	if (!r->b || r->n >= r->cap - 1) return;
	va_start(a, fmt);
	r->n += vscnprintf(r->b + r->n, r->cap - r->n, fmt, a);
	va_end(a);
}
static struct rbuf gres;
#define rp(...) rpf(&gres, __VA_ARGS__)

static DEFINE_MUTEX(tc_mutex);		/* serialises commands (never held while a stream runs) */
static unsigned bufmb = 16;
module_param(bufmb, uint, 0444);	/* ring / capture buffer per slot, MiB (4..256) */

/* each stream gets a generation; a live reader attaches to the first one it sees and gets EOF when a newer one
 * starts, so two streams never splice into one reader. live_cur (under lock) is the open reader, if any. */
struct live_ctx { unsigned long deadline; unsigned gen; };

/*
 * One slot = one concurrent stream. The ring has one writer (the slot's kthread, or a v1 command under tc_mutex)
 * and one reader (/proc/tscap_liveN, never takes tc_mutex). used/wofs/rofs only change under lock; the data copies
 * happen outside it (writer only touches free space, reader only filled space). live_mutex keeps buf_free() from
 * freeing pages under a reader that is still draining leftover data.
 */
struct slot {
	int id;
	unsigned pb;
	struct page **pg; unsigned npg; size_t cap;
	size_t tslen;				/* v1 one-shot capture length (slot 0) */
	spinlock_t lock;
	struct mutex live_mutex;
	wait_queue_head_t wq;
	size_t used, wofs, rofs, hiwat;
	u64 in, out, drop;
	unsigned dropev, ph, rph;		/* rph: reader phase, bytes read mod 188 */
	int dropping, streaming, stop_req;
	unsigned gen;
	atomic_t live_open;
	struct live_ctx *live_cur;
	struct task_struct *task;		/* stream kthread; parks after the stream ends until reaped */
	struct completion setup_done, done;
	int setup_rc;
	unsigned ib, secs, pids[MAXPIDS];
	int npid;
	unsigned long t0;
	struct rbuf log;			/* setup log + summary of the latest stream */
	char last[256];				/* summary line of the latest stream */
	u8 save[256], pcs[256], ros[256], ads[256], tmp[256];	/* Nexus settings scratch (all structs < 256 B) */
};
static struct slot slots[NSLOT];

static int buf_alloc(struct slot *s)
{
	unsigned want, i;
	if (s->pg) return 0;
	if (bufmb < 4) bufmb = 4;
	if (bufmb > 256) bufmb = 256;
	want = bufmb << (20 - PAGE_SHIFT);
	s->pg = vzalloc(want * sizeof(*s->pg));
	if (!s->pg) return -ENOMEM;
	for (i = 0; i < want; i++) {
		s->pg[i] = alloc_page(GFP_HIGHUSER | __GFP_NOWARN | __GFP_NORETRY);	/* fail softly, never OOM-kill */
		if (!s->pg[i]) break;
	}
	s->npg = i; s->cap = (size_t)s->npg << PAGE_SHIFT;
	if (!s->npg) { vfree(s->pg); s->pg = NULL; s->cap = 0; return -ENOMEM; }	/* never leave pg set with cap 0 */
	if (s->npg < want) pr_warn("tscap: slot %d: only %u of %u buffer pages\n", s->id, s->npg, want);
	return 0;
}

/* a capture would discard (or splice into) data an attached reader of an older stream hasn't drained yet */
static int live_busy(struct slot *s)
{
	int b;
	spin_lock(&s->lock); b = s->live_cur && s->live_cur->gen && s->used; spin_unlock(&s->lock);
	return b;
}

/* the slot's kthread is still streaming or tearing down */
static int slot_running(struct slot *s) { return s->task && !completion_done(&s->done); }

/* forget any live-stream data (a live reader then sees nothing to drain) */
static void ring_reset(struct slot *s)
{
	mutex_lock(&s->live_mutex);
	spin_lock(&s->lock); s->used = s->wofs = s->rofs = s->hiwat = 0; spin_unlock(&s->lock);
	mutex_unlock(&s->live_mutex);
}

static void buf_free(struct slot *s)
{
	unsigned i;
	if (!s->pg) return;
	mutex_lock(&s->live_mutex);
	for (i = 0; i < s->npg; i++) __free_page(s->pg[i]);
	vfree(s->pg); s->pg = NULL; s->npg = 0; s->cap = 0; s->tslen = 0;
	spin_lock(&s->lock); s->used = s->wofs = s->rofs = 0; spin_unlock(&s->lock);
	mutex_unlock(&s->live_mutex);
}

static void buf_write(struct slot *s, size_t pos, const void *src, size_t n)
{
	while (n) {
		size_t off = pos & (PAGE_SIZE - 1), k = min(n, (size_t)PAGE_SIZE - off);
		void *d = kmap_atomic(s->pg[pos >> PAGE_SHIFT]);
		memcpy((u8 *)d + off, src, k);
		kunmap_atomic(d);
		src = (const u8 *)src + k; pos += k; n -= k;
	}
}

/*
 * Stream-mode sink. Recpump output is whole 188-byte packets from the start, so ph = bytes-in mod 188 tracks
 * packet alignment. If the ring is full, drop the rest of the chunk, then resume at a packet boundary once a
 * quarter of the ring is free again (so the reader always sees whole packets; CC counters show the gap).
 */
static void ring_put(struct slot *s, const u8 *src, size_t n)
{
	while (n) {
		size_t room, k, t, first;
		spin_lock(&s->lock); room = s->cap - s->used; spin_unlock(&s->lock);
		if (s->dropping) {
			size_t sk = (188 - s->ph) % 188;
			if (room < s->cap / 4) sk = n;
			if (sk > n) sk = n;
			s->drop += sk; s->ph = (s->ph + sk) % 188; src += sk; n -= sk;
			if (n && s->ph == 0) s->dropping = 0;
			continue;
		}
		k = min(n, room);
		t = (s->ph + k) % 188;	/* bytes of an unfinished packet after this write */
		if (k < n || (t && room - k < 188 - t)) {	/* ring full: leave out a packet whose end might not fit */
			k = t <= k ? k - t : 0;
			s->dropping = 1; s->dropev++;
		}
		if (!k) continue;
		first = min(k, s->cap - s->wofs);
		buf_write(s, s->wofs, src, first);
		if (k > first) buf_write(s, 0, src + first, k - first);
		spin_lock(&s->lock);
		s->used += k; s->wofs += k; if (s->wofs >= s->cap) s->wofs -= s->cap;
		if (s->used > s->hiwat) s->hiwat = s->used;
		spin_unlock(&s->lock);
		s->in += k; s->ph = (s->ph + k) % 188; src += k; n -= k;
	}
}

/* append up to n bytes to the one-shot capture; returns bytes stored */
static size_t buf_put(struct slot *s, const void *src, size_t n)
{
	if (n > s->cap - s->tslen) n = s->cap - s->tslen;
	buf_write(s, s->tslen, src, n);
	s->tslen += n;
	return n;
}

static void buf_get(struct slot *s, size_t pos, void *dst, size_t n)
{
	while (n) {
		size_t off = pos & (PAGE_SIZE - 1), k = min(n, (size_t)PAGE_SIZE - off);
		void *p = kmap_atomic(s->pg[pos >> PAGE_SHIFT]);
		memcpy(dst, (u8 *)p + off, k);
		kunmap_atomic(p);
		dst = (u8 *)dst + k; pos += k; n -= k;
	}
}

static void hexdump(struct rbuf *r, const u8 *p, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) rpf(r, "%02x%s", p[i], (i % 32 == 31) ? "\n" : " ");
	if (n % 32) rpf(r, "\n");
}

static void do_ibstat(void)
{
	static u32 a[13][16], b[13][16];
	int i, j;
	memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
	for (i = 0; i <= 12; i++) FN(f_ret_p1, IB_STAT)(i, a[i]);
	msleep(1000);
	for (i = 0; i <= 12; i++) FN(f_ret_p1, IB_STAT)(i, b[i]);
	for (i = 0; i <= 12; i++) {
		rp("ib%-2d", i);
		for (j = 0; j < 4; j++) rp("  w%d %08x->%08x (%+d)", j, a[i][j], b[i][j], (int)(b[i][j] - a[i][j]));
		rp("\n");
	}
}

static int pb_get(unsigned pb, u8 *s) { memset(s, 0, 256); FN(f_v_p1, PB_GET)(pb, s); return 0; }

static int pb_is_default(const u8 *s)
{
	return *(u32 *)(s + 0) == 2 && *(u32 *)(s + 4) == 0 && *(u32 *)(s + 12) == 0 && s[32] == 0;
}

/* configure a private band; saves the original into save[]. Nonzero = band untouched (refused) or SetSettings failed */
static int pb_setup(struct rbuf *r, unsigned pb, unsigned ib, int allpass, u8 *save, u8 *s)
{
	int rc;
	if (!pb_ok(pb)) { rpf(r, "refusing parser band %u (allowed: 4-6, 8-14; 0..3 are tivoapp's, 7/15 inject junk)\n", pb); return -1; }
	pb_get(pb, save);
	if (!pb_is_default(save)) { rpf(r, "pb%u not at defaults, refusing:\n", pb); hexdump(r, save, PB_SZ); return -1; }
	memcpy(s, save, 256);
	*(u32 *)(s + 0) = 0;		/* eInputBand */
	*(u32 *)(s + 4) = ib;
	s[32] = allpass ? 1 : 0;
	rc = FN(f_ret_p1, PB_SET)(pb, s);
	rpf(r, "pb%u SetSettings(ib=%u allPass=%d) rc=%d\n", pb, ib, allpass, rc);
	if (rc) FN(f_ret_p1, PB_SET)(pb, save);	/* put back whatever it half-applied */
	return rc;
}

static void pb_restore(struct rbuf *r, unsigned pb, u8 *save)
{
	int rc = FN(f_ret_p1, PB_SET)(pb, save);
	rpf(r, "pb%u restored rc=%d\n", pb, rc);
}

static void parse_pat(const u8 *p, size_t n)
{
	unsigned tid = p[0], len = ((p[1] & 0x0f) << 8) | p[2], i;
	if (n < 8 || tid != 0) { rp("section table_id=%02x len=%zu (not PAT)\n", tid, n); return; }
	rp("PAT tsid=%u ver=%u progs:", (p[3] << 8) | p[4], (p[5] >> 1) & 0x1f);
	for (i = 8; i + 4 <= 3 + len - 4 && i + 4 <= n; i += 4) {
		unsigned pn = (p[i] << 8) | p[i + 1], pid = ((p[i + 2] & 0x1f) << 8) | p[i + 3];
		rp(" %u:0x%x", pn, pid);
	}
	rp("\n");
}

/* ---- v1 one-shot commands: run under tc_mutex, use slot 0's buffer and scratch, refused while slot 0 runs ---- */

static void do_pat(unsigned ib, unsigned pb)
{
	struct slot *S = &slots[0];
	static u8 ms[256], mss[256];
	void *pc = NULL, *m = NULL;
	unsigned long end;
	int rc, got = 0;
	if (pb_setup(&gres, pb, ib, 0, S->save, S->tmp)) return;
	memset(S->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(S->pcs);
	pc = FN(f_pcopen, PC_OPEN)(pb, 0, S->pcs);
	rp("PidChannel_Open(pb%u, pid 0) = %p\n", pb, pc);
	if (!pc) goto out;
	memset(ms, 0, sizeof(ms)); FN(f_v_ptr, MS_DEF)(ms);
	m = FN(f_msopen, MS_OPEN)(ms);
	rp("Message_Open = %p\n", m);
	if (!m) goto out;
	memset(mss, 0, sizeof(mss)); FN(f_msdefstart, MS_DEFSTART)(m, mss);
	*(void **)(mss + 0) = pc;
	rc = FN(f_h_p, MS_START)(m, mss);
	rp("Message_Start rc=%d\n", rc);
	if (rc) goto close_m;
	end = jiffies + msecs_to_jiffies(1500);
	while (time_before(jiffies, end)) {
		const void *buf = NULL; size_t sz = 0;
		rc = FN(f_getbuf, MS_GETBUF)(m, &buf, &sz);
		if (rc) { rp("GetBuffer rc=%d\n", rc); break; }
		if (sz && buf) {
			size_t n = sz > 1024 ? 1024 : sz;
			rp("section(s): %zu bytes\n", sz);
			parse_pat(buf, n);
			hexdump(&gres, buf, n > 256 ? 256 : n);
			FN(f_readc, MS_READC)(m, sz);
			got = 1; break;
		}
		msleep(50);
	}
	if (!got) rp("no PAT in 1.5 s (DOCSIS, empty or not routed)\n");
	FN(f_v_ptr, MS_STOP)(m);
close_m:
	FN(f_v_ptr, MS_CLOSE)(m);
out:
	if (pc) FN(f_v_ptr, PC_CLOSE)(pc);
	pb_restore(&gres, pb, S->save);
}

static void ts_stats(struct slot *S)
{
	static u32 cnt[8192];
	size_t i, bad = 0, pk = 0;
	int j, shown = 0;
	memset(cnt, 0, sizeof(cnt));
	for (i = 0; i + 188 <= S->tslen; i += 188) {
		u8 h[3];
		buf_get(S, i, h, 3);
		if (h[0] != 0x47) { bad++; continue; }
		pk++; cnt[((h[1] & 0x1f) << 8) | h[2]]++;
	}
	rp("captured %zu bytes: %zu packets with sync, %zu without\nPIDs (count):", S->tslen, pk, bad);
	for (j = 0; j < 8192 && shown < 64; j++) if (cnt[j]) { rp(" 0x%x:%u", j, cnt[j]); shown++; }
	rp("\n");
}

static void do_ts(unsigned ib, size_t want, unsigned pb)
{
	struct slot *S = &slots[0];
	void *pc = NULL, *r = NULL;
	unsigned apidx = 0;
	unsigned long end, t0;
	int rc, started = 0;
	if (buf_alloc(S)) { rp("buffer alloc failed\n"); return; }
	if (want > S->cap) want = S->cap;
	S->tslen = 0; ring_reset(S);
	if (pb_setup(&gres, pb, ib, 1, S->save, S->tmp)) return;
	rc = FN(f_ret_p1, PB_APIDX)(pb, &apidx);
	rp("GetAllPassPidChannelIndex rc=%d idx=%u\n", rc, apidx);
	if (rc) goto out;
	memset(S->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(S->pcs);
	*(s32 *)(S->pcs + 4) = apidx;
	pc = FN(f_pcopen, PC_OPEN)(pb, 0x1fff, S->pcs);
	rp("PidChannel_Open(pb%u, 0x1fff, idx %u) = %p\n", pb, apidx, pc);
	if (!pc) goto out;
	memset(S->ros, 0, 256); FN(f_v_ptr, RP_DEFOPEN)(S->ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, S->ros);
	rp("Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	memset(S->ads, 0, 256); FN(f_v_ptr, RP_DEFADD)(S->ads);
	rc = FN(f_rpadd, RP_ADD)(r, pc, S->ads);
	rp("Recpump_AddPidChannel rc=%d\n", rc);
	if (rc) goto close_r;
	rc = FN(f_h, RP_START)(r);
	rp("Recpump_Start rc=%d\n", rc);
	if (rc) goto rem_r;
	started = 1;
	/* 10 s + 1 s per 3 MB wanted, <= 90 s (a full 38.8 Mbit/s carrier fills ~4.85 MB/s) */
	t0 = jiffies;
	end = jiffies + msecs_to_jiffies(min_t(unsigned long, 90000, 10000 + want / 3000));
	while (S->tslen < want && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 64 && S->tslen < want; k++) {	/* drain until empty, then sleep 2-3 ms */
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			buf_put(S, buf, min(sz, want - S->tslen));
			FN(f_readc, RP_READC)(r, sz);	/* consume all, even if we kept less */
		}
		usleep_range(2000, 3000);
	}
	rp("ts: %zu of %zu bytes in %u ms\n", S->tslen, want, jiffies_to_msecs(jiffies - t0));
	if (started) FN(f_v_ptr, RP_STOP)(r);
rem_r:
	FN(f_v_ptr, RP_REMALL)(r);
close_r:
	FN(f_v_ptr, RP_CLOSE)(r);
out:
	if (pc) FN(f_v_ptr, PC_CLOSE)(pc);
	pb_restore(&gres, pb, S->save);
	if (S->tslen) ts_stats(S); else rp("no data captured\n");
}

/* collect every section on <pid> for <secs> into the page buffer (sections are 4-byte padded, as GetBuffer returns them) */
static void do_sect(unsigned ib, unsigned pid, unsigned secs, unsigned pb)
{
	struct slot *S = &slots[0];
	static u8 ms[256], mss[256];
	void *pc = NULL, *m = NULL;
	unsigned long end;
	int rc, nsec = 0;
	if (secs > 120) secs = 120;
	if (buf_alloc(S)) { rp("buffer alloc failed\n"); return; }
	S->tslen = 0; ring_reset(S);
	if (pb_setup(&gres, pb, ib, 0, S->save, S->tmp)) return;
	memset(S->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(S->pcs);
	pc = FN(f_pcopen, PC_OPEN)(pb, pid, S->pcs);
	rp("PidChannel_Open(pb%u, pid 0x%x) = %p\n", pb, pid, pc);
	if (!pc) goto out;
	memset(ms, 0, sizeof(ms)); FN(f_v_ptr, MS_DEF)(ms);
	*(u32 *)(ms + 0) = 0x10000;	/* bufferSize 64 KB */
	m = FN(f_msopen, MS_OPEN)(ms);
	rp("Message_Open = %p\n", m);
	if (!m) goto out;
	memset(mss, 0, sizeof(mss)); FN(f_msdefstart, MS_DEFSTART)(m, mss);
	*(void **)(mss + 0) = pc;
	rc = FN(f_h_p, MS_START)(m, mss);
	rp("Message_Start rc=%d\n", rc);
	if (rc) goto close_m;
	end = jiffies + msecs_to_jiffies(secs * 1000);
	while (time_before(jiffies, end) && S->tslen + 0x10000 < S->cap) {
		const void *buf = NULL; size_t sz = 0;
		rc = FN(f_getbuf, MS_GETBUF)(m, &buf, &sz);
		if (rc) { rp("GetBuffer rc=%d\n", rc); break; }
		if (sz && buf) {
			buf_put(S, buf, sz); nsec++;
			FN(f_readc, MS_READC)(m, sz);
			continue;
		}
		msleep(20);
	}
	rp("collected %zu bytes in %d reads over <=%u s\n", S->tslen, nsec, secs);
	FN(f_v_ptr, MS_STOP)(m);
close_m:
	FN(f_v_ptr, MS_CLOSE)(m);
out:
	if (pc) FN(f_v_ptr, PC_CLOSE)(pc);
	pb_restore(&gres, pb, S->save);
}

/* PID-filtered recpump capture: up to 8 explicit PIDs (no allPass) for <= secs, into the page buffer */
static void do_tsp(unsigned ib, unsigned secs, const unsigned *pids, int npid, unsigned pb)
{
	struct slot *S = &slots[0];
	void *pc[MAXPIDS] = { NULL }, *r = NULL;
	unsigned long end;
	int rc, i, started = 0, added = 0;
	if (secs > 120) secs = 120;
	if (buf_alloc(S)) { rp("buffer alloc failed\n"); return; }
	S->tslen = 0; ring_reset(S);
	if (pb_setup(&gres, pb, ib, 0, S->save, S->tmp)) return;
	for (i = 0; i < npid; i++) {
		memset(S->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(S->pcs);
		pc[i] = FN(f_pcopen, PC_OPEN)(pb, pids[i], S->pcs);
		rp("PidChannel_Open(pb%u, 0x%x) = %p\n", pb, pids[i], pc[i]);
		if (!pc[i]) goto out;
	}
	memset(S->ros, 0, 256); FN(f_v_ptr, RP_DEFOPEN)(S->ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, S->ros);
	rp("Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	for (i = 0; i < npid; i++) {
		memset(S->ads, 0, 256); FN(f_v_ptr, RP_DEFADD)(S->ads);
		rc = FN(f_rpadd, RP_ADD)(r, pc[i], S->ads);
		if (rc) { rp("Recpump_AddPidChannel(0x%x) rc=%d\n", pids[i], rc); goto rem_r; }
		added++;
	}
	rc = FN(f_h, RP_START)(r);
	rp("Recpump_Start rc=%d (%d pids)\n", rc, added);
	if (rc) goto rem_r;
	started = 1;
	end = jiffies + msecs_to_jiffies(secs * 1000);
	while (S->tslen < S->cap && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 64 && S->tslen < S->cap; k++) {
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			buf_put(S, buf, sz);
			FN(f_readc, RP_READC)(r, sz);
		}
		usleep_range(2000, 3000);
	}
	if (started) FN(f_v_ptr, RP_STOP)(r);
rem_r:
	FN(f_v_ptr, RP_REMALL)(r);
	FN(f_v_ptr, RP_CLOSE)(r);
out:
	for (i = 0; i < npid; i++) if (pc[i]) FN(f_v_ptr, PC_CLOSE)(pc[i]);
	pb_restore(&gres, pb, S->save);
	if (S->tslen) ts_stats(S); else rp("no data captured\n");
}

/* ---- v2 live streams: one kthread per slot ---- */

/*
 * Stream thread: all-pass (npid == 0) or up to 8 PIDs on the slot's band, for <= secs, into the slot ring that
 * /proc/tscap_liveN drains concurrently. Ends at the time limit, on "stop", when the live reader closes, after 10 s
 * with no reader, or at rmmod. Everything it opens it closes before signalling done; then it parks until reaped
 * (kthread_stop by the next start on this slot or by module exit), so the task pointer is always valid.
 */
static int stream_thread(void *arg)
{
	struct slot *s = arg;
	struct rbuf *L = &s->log;
	void *pc[MAXPIDS] = { NULL }, *r = NULL;
	unsigned long end;
	unsigned apidx = 0, ms = 0;
	int rc, i, k, nch = s->npid ? s->npid : 1, started = 0, added = 0, pbset = 0, noreader = 0;
	const char *why = "";

	if (pb_setup(L, s->pb, s->ib, !s->npid, s->save, s->tmp)) goto out;
	pbset = 1;
	if (!s->npid) {
		rc = FN(f_ret_p1, PB_APIDX)(s->pb, &apidx);
		rpf(L, "GetAllPassPidChannelIndex rc=%d idx=%u\n", rc, apidx);
		if (rc) goto out;
		memset(s->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(s->pcs);
		*(s32 *)(s->pcs + 4) = apidx;
		pc[0] = FN(f_pcopen, PC_OPEN)(s->pb, 0x1fff, s->pcs);
		rpf(L, "PidChannel_Open(pb%u, 0x1fff, idx %u) = %p\n", s->pb, apidx, pc[0]);
		if (!pc[0]) goto out;
	} else for (i = 0; i < s->npid; i++) {
		memset(s->pcs, 0, 256); FN(f_v_ptr, PC_DEF)(s->pcs);
		pc[i] = FN(f_pcopen, PC_OPEN)(s->pb, s->pids[i], s->pcs);
		rpf(L, "PidChannel_Open(pb%u, 0x%x) = %p\n", s->pb, s->pids[i], pc[i]);
		if (!pc[i]) goto out;
	}
	memset(s->ros, 0, 256); FN(f_v_ptr, RP_DEFOPEN)(s->ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, s->ros);
	rpf(L, "Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	for (i = 0; i < nch; i++) {
		memset(s->ads, 0, 256); FN(f_v_ptr, RP_DEFADD)(s->ads);
		rc = FN(f_rpadd, RP_ADD)(r, pc[i], s->ads);
		if (rc) { rpf(L, "Recpump_AddPidChannel #%d rc=%d\n", i, rc); goto rem_r; }
		added++;
	}
	rc = FN(f_h, RP_START)(r);
	rpf(L, "slot %d: Recpump_Start rc=%d (ib %u, pb %u, %s, %d channel(s))\n", s->id, rc, s->ib, s->pb,
	    s->npid ? "pids" : "all-pass", added);
	if (rc) goto rem_r;
	started = 1;
	spin_lock(&s->lock); s->gen++; s->streaming = 1; spin_unlock(&s->lock);
	s->t0 = jiffies;
	s->setup_rc = 0;
	complete(&s->setup_done);
	wake_up_interruptible(&s->wq);
	end = s->t0 + msecs_to_jiffies(s->secs * 1000);
	while (time_before(jiffies, end) && !s->stop_req && !kthread_should_stop()) {
		u64 before = s->in;
		if (!atomic_read(&s->live_open) && time_after(jiffies, s->t0 + msecs_to_jiffies(10000))) { noreader = 1; break; }
		for (k = 0; k < 64; k++) {	/* drain until empty */
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			ring_put(s, buf, sz);
			FN(f_readc, RP_READC)(r, sz);
		}
		if (s->in != before) wake_up_interruptible(&s->wq);
		usleep_range(3000, 5000);	/* 2.3 MB recpump buffer = ~0.5 s at a full 38.8 Mbit/s carrier */
	}
	ms = jiffies_to_msecs(jiffies - s->t0);
	why = kthread_should_stop() ? "rmmod/reap" : s->stop_req ? "stop/reader close" :
	      noreader ? "no reader for 10 s" : "time limit";
	FN(f_v_ptr, RP_STOP)(r);
rem_r:
	FN(f_v_ptr, RP_REMALL)(r);
	FN(f_v_ptr, RP_CLOSE)(r);
out:
	for (i = 0; i < nch; i++) if (pc[i]) FN(f_v_ptr, PC_CLOSE)(pc[i]);
	if (pbset) pb_restore(L, s->pb, s->save);
	spin_lock(&s->lock); s->streaming = 0; spin_unlock(&s->lock);
	wake_up_interruptible(&s->wq);
	if (started) {
		snprintf(s->last, sizeof(s->last),
			 "stream: slot %d ib %u, %u ms, %llu bytes buffered (%llu KB/s), %llu dropped in %u overrun(s), "
			 "ring high-water %zu of %zu KB, ended by %s\n",
			 s->id, s->ib, ms, s->in, ms ? div_u64(s->in, ms) : 0, s->drop, s->dropev, s->hiwat >> 10,
			 s->cap >> 10, why);
		rpf(L, "%s", s->last);
	} else {
		snprintf(s->last, sizeof(s->last), "slot %d: setup failed (see log)\n", s->id);
		s->setup_rc = -EIO;
		complete(&s->setup_done);
	}
	complete_all(&s->done);	/* stays done: slot_running() tests it after a "stream" writer has waited on it */
	for (;;) {			/* park until reaped */
		set_current_state(TASK_INTERRUPTIBLE);
		if (kthread_should_stop()) break;
		schedule();
	}
	__set_current_state(TASK_RUNNING);
	return 0;
}

/* reap a finished slot thread; -EBUSY if it is still running */
static int slot_reap(struct slot *s)
{
	if (!s->task) return 0;
	if (slot_running(s)) return -EBUSY;
	kthread_stop(s->task);
	s->task = NULL;
	return 0;
}

/* start a background stream on slot s (tc_mutex held); returns 0 once the recpump runs */
static int slot_start(struct slot *s, unsigned ib, unsigned secs, const unsigned *pids, int npid)
{
	struct task_struct *t;
	if (slot_reap(s)) { rp("slot %d busy: a stream is running (stop %d first)\n", s->id, s->id); return -EBUSY; }
	if (live_busy(s)) { rp("slot %d busy: a reader is still draining the previous stream\n", s->id); return -EBUSY; }
	if (buf_alloc(s) || !s->cap) { rp("slot %d: buffer alloc failed\n", s->id); return -ENOMEM; }
	ring_reset(s);
	s->tslen = 0; s->in = s->out = s->drop = 0; s->dropev = 0; s->ph = 0; s->rph = 0; s->dropping = 0; s->stop_req = 0;
	s->ib = ib; s->secs = secs > 86400 ? 86400 : secs; s->npid = npid;
	memcpy(s->pids, pids, npid * sizeof(*pids));
	s->log.n = 0; s->log.b[0] = 0; s->last[0] = 0;
	reinit_completion(&s->setup_done); reinit_completion(&s->done);
	s->setup_rc = -EIO;
	t = kthread_run(stream_thread, s, "tscap%d", s->id);
	if (IS_ERR(t)) { rp("slot %d: kthread_run failed %ld\n", s->id, PTR_ERR(t)); return PTR_ERR(t); }
	s->task = t;
	wait_for_completion(&s->setup_done);
	rp("%s", s->log.b);
	return s->setup_rc;
}

static void slot_status(struct seq_file *m, struct slot *s)
{
	size_t used, hiwat; int st, rdr; u64 in, out, drop;
	spin_lock(&s->lock);
	used = s->used; hiwat = s->hiwat; st = s->streaming; in = s->in; out = s->out; drop = s->drop;
	spin_unlock(&s->lock);
	rdr = atomic_read(&s->live_open);
	if (st) {
		unsigned ms = jiffies_to_msecs(jiffies - s->t0);
		seq_printf(m, "slot %d pb %u: streaming ib %u %s, %u/%u s, in %llu out %llu (%llu KB/s), dropped %llu in %u, "
			   "queued %zu KB, high-water %zu of %zu KB, reader %s\n", s->id, s->pb, s->ib,
			   s->npid ? "pids" : "all-pass", ms / 1000, s->secs, in, out, ms ? div_u64(in, ms) : 0, drop,
			   s->dropev, used >> 10, hiwat >> 10, s->cap >> 10, rdr ? "yes" : "no");
	} else {
		seq_printf(m, "slot %d pb %u: %s, buffer %zu KB, queued %zu KB, reader %s; last: %s", s->id, s->pb,
			   slot_running(s) ? "starting/stopping" : "idle", s->cap >> 10, used >> 10, rdr ? "yes" : "no",
			   s->last[0] ? s->last : "-\n");
	}
}

/* pids after <skip> words; -1 if one is bad, there are more than MAXPIDS, or anything else follows */
static int parse_pids(const char *s, int skip, unsigned *p)
{
	int np = 0, off = 0, i;
	unsigned v;
	for (i = 0; i < skip; i++) {
		if (sscanf(s, " %*s%n", &off) < 0 || !off) return -1;
		s += off; off = 0;
	}
	while (sscanf(s, " %i%n", &v, &off) == 1) { if (np == MAXPIDS || v > 0x1fff) return -1; p[np++] = v; s += off; }
	return *skip_spaces(s) ? -1 : np;
}

/* optional slot number after a command word: -1 = none given, -EINVAL = not a slot ("stop x" must not mean "stop all") */
static int parse_slot(char *buf, const char *cmd)
{
	unsigned v;
	char *s = strim(skip_spaces(buf) + strlen(cmd));
	if (!*s) return -1;
	return kstrtouint(s, 0, &v) || v >= NSLOT ? -EINVAL : (int)v;
}

static int v1_busy(void)
{
	if (slot_running(&slots[0]) || live_busy(&slots[0])) {
		rp("busy: slot 0 (its band and buffer are the v1 ones) is streaming or a reader is still draining it\n");
		return 1;
	}
	return 0;
}

static ssize_t tc_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char buf[128], cmd[16];
	unsigned a = 0, b = 0, c = 0, p[MAXPIDS];
	int n, i, only, ret = len;
	if (len >= sizeof(buf)) return -EINVAL;
	if (copy_from_user(buf, ubuf, len)) return -EFAULT;
	buf[len] = 0;
	n = sscanf(buf, "%15s %u %u %u", cmd, &a, &b, &c);
	if (n < 1) return -EINVAL;
	if (!strcmp(cmd, "stop")) {		/* no tc_mutex: a v1 stream command may be holding it */
		only = parse_slot(buf, cmd);
		if (only == -EINVAL) return -EINVAL;
		for (i = 0; i < NSLOT; i++) if (only < 0 || only == i) slots[i].stop_req = 1;
		return len;
	}
	if (!strcmp(cmd, "sect")) n = 1 + sscanf(buf, "%*s %u %i %u", &a, &b, &c);	/* pid may be hex, as we print them */
	if ((!strcmp(cmd, "pbget") && (n < 2 || a > 23)) ||
	    ((!strcmp(cmd, "pat") || !strcmp(cmd, "ts") || !strcmp(cmd, "sect") || !strcmp(cmd, "tsp") ||
	      !strcmp(cmd, "stream")) && (n < 2 || a > 12)) ||
	    (!strcmp(cmd, "start") && (n < 4 || a >= NSLOT || b > 12 || !c)) ||
	    (!strcmp(cmd, "sect") && n >= 3 && b > 0x1fff)) {
		mutex_lock(&tc_mutex); gres.n = 0; gres.b[0] = 0;
		rp("rejected: slot 0..%d, pb 0..23, ib 0..12, pid 0..0x1fff, secs > 0\n", NSLOT - 1);
		mutex_unlock(&tc_mutex);
		return -EINVAL;
	}
	mutex_lock(&tc_mutex);
	gres.n = 0; gres.b[0] = 0;
	if (!strcmp(cmd, "start")) {
		int np = parse_pids(buf, 4, p);
		if (np < 0) { rp("start: pids must be numbers <= 0x1fff, at most %d\n", MAXPIDS); ret = -EINVAL; }
		else if (slot_start(&slots[a], b, c, p, np)) ret = -EIO;
	}
	else if (!strcmp(cmd, "stream") && n >= 3) {	/* v1 compat: slot 0, blocks until the stream ends */
		struct slot *s = &slots[0];
		int np = parse_pids(buf, 3, p);
		if (np < 0) { rp("stream: pids must be numbers <= 0x1fff, at most %d\n", MAXPIDS); ret = -EINVAL; }
		else if (slot_start(s, a, b, p, np)) ret = -EIO;
		else {
			mutex_unlock(&tc_mutex);
			if (wait_for_completion_interruptible(&s->done)) {
				s->stop_req = 1;
				wait_for_completion(&s->done);
			}
			mutex_lock(&tc_mutex);
			gres.n = 0; gres.b[0] = 0;
			rp("%s", s->log.b);
		}
	}
	else if (!strcmp(cmd, "free")) {
		only = parse_slot(buf, cmd);
		if (only == -EINVAL) { rp("free: slot must be 0..%d\n", NSLOT - 1); ret = -EINVAL; }
		else for (i = 0; i < NSLOT; i++) {
			struct slot *s = &slots[i];
			if (only >= 0 && only != i) continue;
			if (slot_reap(s) || live_busy(s)) { rp("slot %d busy, kept\n", i); continue; }
			buf_free(s);
			rp("slot %d buffer freed\n", i);
		}
	}
	else if (!strcmp(cmd, "ibstat")) do_ibstat();
	else if (!strcmp(cmd, "pbget") && n >= 2) { static u8 s[256]; pb_get(a, s); rp("pb%u settings:\n", a); hexdump(&gres, s, PB_SZ); }
	else if ((!strcmp(cmd, "pat") || !strcmp(cmd, "ts") || !strcmp(cmd, "sect") || !strcmp(cmd, "tsp")) && v1_busy())
		ret = -EBUSY;
	else if (!strcmp(cmd, "pat") && n >= 2) do_pat(a, n >= 3 ? b : V1_PB);
	else if (!strcmp(cmd, "ts") && n >= 3) do_ts(a, b, n >= 4 ? c : V1_PB);
	else if (!strcmp(cmd, "sect") && n >= 4) { unsigned d = V1_PB; sscanf(buf, "%*s %*u %*u %*u %u", &d); do_sect(a, b, c, d); }
	else if (!strcmp(cmd, "tsp") && n >= 4) {
		int np = parse_pids(buf, 3, p);
		if (np > 0) do_tsp(a, b, p, np, V1_PB); else { rp("tsp: need 1..%d pids, each a number <= 0x1fff\n", MAXPIDS); ret = -EINVAL; }
	}
	else rp("usage: start <slot> <ib> <secs> [pid..] | stop [slot] | stream <ib> <secs> [pid..] | free [slot] | "
		"ibstat | pbget <pb> | pat <ib> [pb] | ts <ib> <bytes> [pb] | sect <ib> <pid> <secs> [pb] | "
		"tsp <ib> <secs> <pid>...\n");
	mutex_unlock(&tc_mutex);
	return ret;
}

static int tc_show(struct seq_file *m, void *v) { seq_write(m, gres.b, gres.n); return 0; }
static int tc_open(struct inode *i, struct file *f) { return single_open_size(f, tc_show, NULL, 20000); }
static const struct file_operations tc_fops = {
	.owner = THIS_MODULE, .open = tc_open, .read = seq_read, .llseek = seq_lseek,
	.release = single_release, .write = tc_write,
};

static int st_show(struct seq_file *m, void *v)
{
	int i;
	for (i = 0; i < NSLOT; i++) slot_status(m, &slots[i]);
	return 0;
}
static int st_open(struct inode *i, struct file *f) { return single_open(f, st_show, NULL); }
static const struct file_operations st_fops = {
	.owner = THIS_MODULE, .open = st_open, .read = seq_read, .llseek = seq_lseek, .release = single_release,
};

static ssize_t ts_read(struct file *f, char __user *ubuf, size_t len, loff_t *ppos)
{
	struct slot *S = &slots[0];
	ssize_t n;
	mutex_lock(&tc_mutex);
	if (!S->pg || *ppos >= S->tslen) { mutex_unlock(&tc_mutex); return 0; }
	n = min_t(size_t, len, S->tslen - *ppos);
	n = min_t(size_t, n, PAGE_SIZE - (*ppos & (PAGE_SIZE - 1)));	/* one page per read() chunk */
	{
		struct page *p = S->pg[*ppos >> PAGE_SHIFT];
		void *v = kmap(p);
		if (copy_to_user(ubuf, (u8 *)v + (*ppos & (PAGE_SIZE - 1)), n)) n = -EFAULT; else *ppos += n;
		kunmap(p);
	}
	mutex_unlock(&tc_mutex);
	return n;
}
static const struct file_operations ts_fops = { .owner = THIS_MODULE, .read = ts_read, .llseek = default_llseek };

/* /proc/tscap_live<N>: one reader per slot; blocks for data while a stream runs, EOF once it ended and is drained.
 * Opened before the stream starts, it waits up to 10 s for one. Closing it stops the stream. */
struct live_file { struct slot *s; struct live_ctx c; };

static int live_open_f(struct inode *i, struct file *f)
{
	struct slot *s = PDE_DATA(i);
	struct live_file *lf;
	if (atomic_xchg(&s->live_open, 1)) return -EBUSY;
	lf = kzalloc(sizeof(*lf), GFP_KERNEL);
	if (!lf) { atomic_set(&s->live_open, 0); return -ENOMEM; }
	lf->s = s;
	lf->c.deadline = jiffies + msecs_to_jiffies(10000);	/* wait this long for a stream to start */
	f->private_data = lf;
	spin_lock(&s->lock); s->live_cur = &lf->c; spin_unlock(&s->lock);
	return nonseekable_open(i, f);
}

static int live_release(struct inode *i, struct file *f)
{
	struct live_file *lf = f->private_data;
	struct slot *s = lf->s;
	spin_lock(&s->lock);
	if (s->streaming && lf->c.gen == s->gen) s->stop_req = 1;	/* only stop the stream this reader belongs to */
	s->live_cur = NULL;
	spin_unlock(&s->lock);
	kfree(lf);
	atomic_set(&s->live_open, 0);
	return 0;
}

static ssize_t live_read(struct file *f, char __user *ubuf, size_t len, loff_t *ppos)
{
	struct live_file *lf = f->private_data;
	struct slot *s = lf->s;
	struct live_ctx *c = &lf->c;
	ssize_t done = 0;
	size_t want;
	/*
	 * Whole packets: the ring holds a packet-aligned byte stream from the stream start (the writer only ever stops
	 * or resumes at packet boundaries), so rph = bytes read mod 188 is the reader's phase. A read of >= 188 bytes
	 * returns a length that ends on a packet boundary, so `socat -b 1316 ... UDP-SENDTO:` sends 7-packet datagrams.
	 * Only the tail of a finished stream may come back partial.
	 */
	for (;;) {
		size_t used; int st; unsigned g;
		spin_lock(&s->lock);
		used = s->used; st = s->streaming; g = s->gen;
		if (st && !c->gen) c->gen = g;			/* attach to the first stream seen */
		want = min(len, used);
		if (len >= 188) {				/* end on a packet boundary; not one yet = wait */
			size_t adj = (s->rph + want) % 188;
			want = adj <= want ? want - adj : 0;
		}
		spin_unlock(&s->lock);
		if (c->gen && g != c->gen) return 0;		/* a newer stream started: EOF, never splice */
		if (want) break;
		if (used && !st) { want = min(len, used); break; }	/* partial tail of a finished stream */
		if (!st && (c->gen || time_after(jiffies, c->deadline))) return 0;
		if (wait_event_interruptible_timeout(s->wq, s->used != used || s->streaming != st,
						     msecs_to_jiffies(100)) < 0)
			return -ERESTARTSYS;
	}
	mutex_lock(&s->live_mutex);
	while ((size_t)done < want && s->pg) {
		size_t used, rofs, n;
		struct page *p; void *v;
		spin_lock(&s->lock); used = s->used; rofs = s->rofs; spin_unlock(&s->lock);
		if (!used) break;
		n = min3(want - (size_t)done, used, (size_t)(PAGE_SIZE - (rofs & (PAGE_SIZE - 1))));
		p = s->pg[rofs >> PAGE_SHIFT];
		v = kmap(p);
		n -= copy_to_user(ubuf + done, (u8 *)v + (rofs & (PAGE_SIZE - 1)), n);
		kunmap(p);
		if (!n) { if (!done) done = -EFAULT; break; }
		spin_lock(&s->lock);
		s->used -= n; s->rofs += n; if (s->rofs >= s->cap) s->rofs -= s->cap;
		s->out += n; s->rph = (s->rph + n) % 188;
		spin_unlock(&s->lock);
		done += n;
	}
	mutex_unlock(&s->live_mutex);
	return done;
}
static const struct file_operations live_fops = {
	.owner = THIS_MODULE, .open = live_open_f, .read = live_read, .release = live_release, .llseek = no_llseek,
};

static void tc_cleanup(void)
{
	int i;
	char name[16];
	for (i = 0; i < NSLOT; i++) slots[i].stop_req = 1;
	/* proc entries first: their removal waits for in-flight writes, so no "start" can create a thread after the
	 * kthread_stop loop below (and a start mid-setup gets its setup_done before its thread is stopped) */
	for (i = 0; i < NSLOT; i++) { snprintf(name, sizeof(name), "tscap_live%d", i); remove_proc_entry(name, NULL); }
	remove_proc_entry("tscap_live", NULL);
	remove_proc_entry("tscap_status", NULL);
	remove_proc_entry("tscap_ts", NULL);
	remove_proc_entry("tscap", NULL);
	for (i = 0; i < NSLOT; i++) if (slots[i].task) { kthread_stop(slots[i].task); slots[i].task = NULL; }
	for (i = 0; i < NSLOT; i++) { buf_free(&slots[i]); kfree(slots[i].log.b); }
	kfree(gres.b);
}

static int __init tc_init(void)
{
	int i;
	char name[16];
	if (nfa != NF) { pr_err("tscap: need %d addresses in fa=, got %d (use tscap.sh)\n", NF, nfa); return -EINVAL; }
	if (nslot_pb && nslot_pb != NSLOT) { pr_err("tscap: pbs= needs %d bands\n", NSLOT); return -EINVAL; }
	for (i = 0; i < NSLOT; i++) {
		int j;
		if (!pb_ok(slot_pb[i])) { pr_err("tscap: pbs: band %u not allowed (4-6, 8-14)\n", slot_pb[i]); return -EINVAL; }
		for (j = 0; j < i; j++)
			if (slot_pb[j] == slot_pb[i]) { pr_err("tscap: pbs: band %u twice\n", slot_pb[i]); return -EINVAL; }
	}
	for (i = 0; i < NF; i++) if (!fa[i] || fa[i] < MODULES_VADDR) { pr_err("tscap: fa[%d] bad\n", i); return -EINVAL; }
	gres.cap = 16384; gres.b = kzalloc(gres.cap, GFP_KERNEL);
	if (!gres.b) return -ENOMEM;
	for (i = 0; i < NSLOT; i++) {
		struct slot *s = &slots[i];
		s->id = i; s->pb = slot_pb[i];
		spin_lock_init(&s->lock);
		mutex_init(&s->live_mutex);
		init_waitqueue_head(&s->wq);
		atomic_set(&s->live_open, 0);
		init_completion(&s->setup_done); init_completion(&s->done);
		s->log.cap = 2048; s->log.b = kzalloc(s->log.cap, GFP_KERNEL);
		if (!s->log.b) { while (i--) kfree(slots[i].log.b); kfree(gres.b); return -ENOMEM; }
	}
	proc_create("tscap", 0600, NULL, &tc_fops);
	proc_create("tscap_ts", 0400, NULL, &ts_fops);
	proc_create("tscap_status", 0444, NULL, &st_fops);
	proc_create_data("tscap_live", 0400, NULL, &live_fops, &slots[0]);	/* v1 name = slot 0 */
	for (i = 0; i < NSLOT; i++) {
		snprintf(name, sizeof(name), "tscap_live%d", i);
		proc_create_data(name, 0400, NULL, &live_fops, &slots[i]);
	}
	pr_info("tscap: ready (%d slots, bufmb=%u per slot)\n", NSLOT, bufmb);
	return 0;
}
static void __exit tc_exit(void) { tc_cleanup(); }
module_init(tc_init);
module_exit(tc_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt TS capture via Nexus (bcmdriver) thunks, multi-tuner live streaming");
