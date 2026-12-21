/*
 * tscap: capture a little TS from a Bolt tuner we tuned ourselves (mod/qamtune), through TiVo's kernel-mode Nexus
 * (bcmdriver.ko unified16.2). Plan + all offsets: tivo-image bolt/ts-capture-plan.md.
 * Thunk addresses come in as one ulong array param (order = enum F below), resolved from /proc/kallsyms by tscap.sh.
 * Everything runs synchronously in the procfs write (process context), polls (no Nexus callbacks), and tears down
 * every object it opened before returning. Never touches parser bands 0..3 (tivoapp's).
 *
 *   echo "ibstat"                 > /proc/tscap   InputBand_GetStatus 0..12 twice, 1 s apart (read-only)
 *   echo "pbget <pb>"             > /proc/tscap   dump ParserBandSettings (read-only)
 *   echo "pat <ib> [pb]"          > /proc/tscap   PID 0 section filter on private band (default 23), <=1.5 s
 *   echo "ts <ib> <bytes> [pb]"   > /proc/tscap   all-pass recpump capture -> /proc/tscap_ts (max 16 MB, <=10 s)
 *   echo "tsp <ib> <secs> <pid>.." > /proc/tscap   PID-filtered recpump (<=8 pids, <=120 s, band 15) -> /proc/tscap_ts
 *   echo "stream <ib> <secs> [pid..]" > /proc/tscap  live capture (no pids = all-pass, <=8 pids, <=86400 s, band 15)
 *                                  through the page buffer as a ring; read it concurrently from /proc/tscap_live:
 *     ssh box 'echo "stream 1 600" > /proc/tscap & cat /proc/tscap_live' > /dev/shm/x.ts
 *   echo "stop"                   > /proc/tscap   end a running stream (closing tscap_live also ends it)
 *   echo "free"                   > /proc/tscap   release the capture buffer pages
 *   Capture buffer: bufmb= module param (default 16, 4..256 MiB), highmem pages allocated on first use (no big
 *   vmalloc, so Nexus' vmalloc space is untouched). 40 s of a full 38.8 Mbit/s carrier needs bufmb=200.
 *   cat /proc/tscap                                result text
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

enum F { IB_STAT, PB_GET, PB_SET, PC_DEF, PC_OPEN, PC_CLOSE, PB_APIDX,
	 MS_DEF, MS_OPEN, MS_DEFSTART, MS_START, MS_GETBUF, MS_READC, MS_STOP, MS_CLOSE,
	 RP_DEFOPEN, RP_OPEN, RP_DEFADD, RP_ADD, RP_START, RP_GETBUF, RP_READC, RP_STOP, RP_REMALL, RP_CLOSE, NF };
static unsigned long fa[NF];
static int nfa;
module_param_array(fa, ulong, &nfa, 0444);

#define ANY_ID 0xfefefefe
#define PB_SZ 80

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

static DEFINE_MUTEX(tc_mutex);
static char *res;			/* result text, PAGE*4 */
static size_t reslen;
static size_t tslen;			/* bytes captured into the page buffer */
static unsigned bufmb = 16;
module_param(bufmb, uint, 0444);	/* capture buffer, MiB (4..256) */
static struct page **pg; static unsigned npg; static size_t cap;

static int buf_alloc(void)
{
	unsigned want, i;
	if (pg) return 0;
	if (bufmb < 4) bufmb = 4;
	if (bufmb > 256) bufmb = 256;
	want = bufmb << (20 - PAGE_SHIFT);
	pg = vzalloc(want * sizeof(*pg));
	if (!pg) return -ENOMEM;
	for (i = 0; i < want; i++) {
		pg[i] = alloc_page(GFP_HIGHUSER | __GFP_NOWARN | __GFP_NORETRY);	/* fail softly, never OOM-kill */
		if (!pg[i]) break;
	}
	npg = i; cap = (size_t)npg << PAGE_SHIFT;
	if (!npg) { vfree(pg); pg = NULL; cap = 0; return -ENOMEM; }	/* never leave pg set with cap == 0 */
	if (npg < want) pr_warn("tscap: only %u of %u buffer pages\n", npg, want);
	return 0;
}

/*
 * Live stream ring (stream command): the page buffer is used as a ring, one writer (the capture loop, under
 * tc_mutex) and one reader (/proc/tscap_live, never takes tc_mutex). r_used/r_wofs/r_rofs are only changed under
 * r_lock; the data copies happen outside it (writer only touches free space, reader only filled space).
 * live_mutex keeps buf_free() from freeing pages under a reader that is still draining leftover data.
 */
static DEFINE_SPINLOCK(r_lock);
static DEFINE_MUTEX(live_mutex);
static DECLARE_WAIT_QUEUE_HEAD(r_wq);
static size_t r_used, r_wofs, r_rofs, r_hiwat;
static u64 r_in, r_out, r_drop;
static unsigned r_dropev;
static int streaming, stop_req;
static atomic_t live_open = ATOMIC_INIT(0);
/* each stream gets a generation; a live reader attaches to the first one it sees and gets EOF when a newer one
 * starts, so two streams never splice into one reader. live_cur (under r_lock) is the open reader, if any. */
struct live_ctx { unsigned long deadline; unsigned gen; };
static unsigned r_gen;
static struct live_ctx *live_cur;

/* a capture would discard (or splice into) data an attached reader of an older stream hasn't drained yet */
static int live_busy(void)
{
	int b;
	spin_lock(&r_lock); b = live_cur && live_cur->gen && r_used; spin_unlock(&r_lock);
	return b;
}

/* forget any live-stream data (a live reader then sees nothing to drain) */
static void ring_reset(void)
{
	mutex_lock(&live_mutex);
	spin_lock(&r_lock); r_used = r_wofs = r_rofs = r_hiwat = 0; spin_unlock(&r_lock);
	mutex_unlock(&live_mutex);
}

static void buf_free(void)
{
	unsigned i;
	if (!pg) return;
	mutex_lock(&live_mutex);
	for (i = 0; i < npg; i++) __free_page(pg[i]);
	vfree(pg); pg = NULL; npg = 0; cap = 0; tslen = 0;
	spin_lock(&r_lock); r_used = r_wofs = r_rofs = 0; spin_unlock(&r_lock);
	mutex_unlock(&live_mutex);
}

/*
 * Stream-mode sink. Recpump output is whole 188-byte packets from the start, so ph = bytes-in mod 188 tracks
 * packet alignment. If the ring is full, drop the rest of the chunk, then resume at a packet boundary once a
 * quarter of the ring is free again (so the reader always sees whole packets; CC counters show the gap).
 */
static void buf_write(size_t pos, const void *src, size_t n);
static unsigned ph;
static int dropping;
static void ring_put(const u8 *src, size_t n)
{
	while (n) {
		size_t room, k, t, first;
		spin_lock(&r_lock); room = cap - r_used; spin_unlock(&r_lock);
		if (dropping) {
			size_t s = (188 - ph) % 188;
			if (room < cap / 4) s = n;
			if (s > n) s = n;
			r_drop += s; ph = (ph + s) % 188; src += s; n -= s;
			if (n && ph == 0) dropping = 0;
			continue;
		}
		k = min(n, room);
		if (k < n) {		/* ring full: keep whole packets only */
			t = (ph + k) % 188;
			k = t <= k ? k - t : 0;
			dropping = 1; r_dropev++;
		}
		if (!k) continue;
		first = min(k, cap - r_wofs);
		buf_write(r_wofs, src, first);
		if (k > first) buf_write(0, src + first, k - first);
		spin_lock(&r_lock);
		r_used += k; r_wofs += k; if (r_wofs >= cap) r_wofs -= cap;
		if (r_used > r_hiwat) r_hiwat = r_used;
		spin_unlock(&r_lock);
		r_in += k; ph = (ph + k) % 188; src += k; n -= k;
	}
}

static void buf_write(size_t pos, const void *src, size_t n)
{
	while (n) {
		size_t off = pos & (PAGE_SIZE - 1), k = min(n, (size_t)PAGE_SIZE - off);
		void *d = kmap_atomic(pg[pos >> PAGE_SHIFT]);
		memcpy((u8 *)d + off, src, k);
		kunmap_atomic(d);
		src = (const u8 *)src + k; pos += k; n -= k;
	}
}

/* append up to n bytes; returns bytes stored */
static size_t buf_put(const void *src, size_t n)
{
	if (n > cap - tslen) n = cap - tslen;
	buf_write(tslen, src, n);
	tslen += n;
	return n;
}

static void buf_get(size_t pos, void *dst, size_t n)
{
	while (n) {
		size_t off = pos & (PAGE_SIZE - 1), k = min(n, (size_t)PAGE_SIZE - off);
		void *s = kmap_atomic(pg[pos >> PAGE_SHIFT]);
		memcpy(dst, (u8 *)s + off, k);
		kunmap_atomic(s);
		dst = (u8 *)dst + k; pos += k; n -= k;
	}
}

static void rp(const char *fmt, ...)
{
	va_list a;
	if (reslen >= 16384 - 1) return;
	va_start(a, fmt);
	reslen += vscnprintf(res + reslen, 16384 - reslen, fmt, a);
	va_end(a);
}

static void hexdump(const u8 *p, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) rp("%02x%s", p[i], (i % 32 == 31) ? "\n" : " ");
	if (n % 32) rp("\n");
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

/* configure private band; saves original into save[] */
static int pb_setup(unsigned pb, unsigned ib, int allpass, u8 *save)
{
	static u8 s[256];
	int rc;
	if (pb < 4 || pb > 23) { rp("refusing parser band %u (0..3 are tivoapp's)\n", pb); return -1; }
	pb_get(pb, save);
	if (!pb_is_default(save)) { rp("pb%u not at defaults, refusing:\n", pb); hexdump(save, PB_SZ); return -1; }
	memcpy(s, save, 256);
	*(u32 *)(s + 0) = 0;		/* eInputBand */
	*(u32 *)(s + 4) = ib;
	s[32] = allpass ? 1 : 0;
	rc = FN(f_ret_p1, PB_SET)(pb, s);
	rp("pb%u SetSettings(ib=%u allPass=%d) rc=%d\n", pb, ib, allpass, rc);
	return rc;
}

static void pb_restore(unsigned pb, u8 *save)
{
	int rc = FN(f_ret_p1, PB_SET)(pb, save);
	rp("pb%u restored rc=%d\n", pb, rc);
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

static void do_pat(unsigned ib, unsigned pb)
{
	static u8 save[256], pcs[256], ms[256], mss[256];
	void *pc = NULL, *m = NULL;
	unsigned long end;
	int rc, got = 0;
	if (pb_setup(pb, ib, 0, save)) return;
	memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
	pc = FN(f_pcopen, PC_OPEN)(pb, 0, pcs);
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
			hexdump(buf, n > 256 ? 256 : n);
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
	pb_restore(pb, save);
}

static void ts_stats(void)
{
	static u32 cnt[8192];
	size_t i, bad = 0, pk = 0;
	int j, shown = 0;
	memset(cnt, 0, sizeof(cnt));
	for (i = 0; i + 188 <= tslen; i += 188) {
		u8 h[3];
		buf_get(i, h, 3);
		if (h[0] != 0x47) { bad++; continue; }
		pk++; cnt[((h[1] & 0x1f) << 8) | h[2]]++;
	}
	rp("captured %zu bytes: %zu packets with sync, %zu without\nPIDs (count):", tslen, pk, bad);
	for (j = 0; j < 8192 && shown < 64; j++) if (cnt[j]) { rp(" 0x%x:%u", j, cnt[j]); shown++; }
	rp("\n");
}

static void do_ts(unsigned ib, size_t want, unsigned pb)
{
	static u8 save[256], pcs[256], ros[256], ads[256];
	void *pc = NULL, *r = NULL;
	unsigned apidx = 0;
	unsigned long end, t0;
	int rc, started = 0;
	if (buf_alloc()) { rp("buffer alloc failed\n"); return; }
	if (want > cap) want = cap;
	tslen = 0; ring_reset();
	if (pb_setup(pb, ib, 1, save)) return;
	rc = FN(f_ret_p1, PB_APIDX)(pb, &apidx);
	rp("GetAllPassPidChannelIndex rc=%d idx=%u\n", rc, apidx);
	if (rc) goto out;
	memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
	*(s32 *)(pcs + 4) = apidx;
	pc = FN(f_pcopen, PC_OPEN)(pb, 0x1fff, pcs);
	rp("PidChannel_Open(pb%u, 0x1fff, idx %u) = %p\n", pb, apidx, pc);
	if (!pc) goto out;
	memset(ros, 0, sizeof(ros)); FN(f_v_ptr, RP_DEFOPEN)(ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, ros);
	rp("Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	memset(ads, 0, sizeof(ads)); FN(f_v_ptr, RP_DEFADD)(ads);
	rc = FN(f_rpadd, RP_ADD)(r, pc, ads);
	rp("Recpump_AddPidChannel rc=%d\n", rc);
	if (rc) goto close_r;
	rc = FN(f_h, RP_START)(r);
	rp("Recpump_Start rc=%d\n", rc);
	if (rc) goto rem_r;
	started = 1;
	/* 10 s + 1 s per 3 MB wanted, <= 90 s (a full 38.8 Mbit/s carrier fills ~4.85 MB/s) */
	t0 = jiffies;
	end = jiffies + msecs_to_jiffies(min_t(unsigned long, 90000, 10000 + want / 3000));
	while (tslen < want && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 64 && tslen < want; k++) {	/* drain until empty, then sleep 2-3 ms */
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			buf_put(buf, min(sz, want - tslen));
			FN(f_readc, RP_READC)(r, sz);	/* consume all, even if we kept less */
		}
		usleep_range(2000, 3000);
	}
	rp("ts: %zu of %zu bytes in %u ms\n", tslen, want, jiffies_to_msecs(jiffies - t0));
	if (started) FN(f_v_ptr, RP_STOP)(r);
rem_r:
	FN(f_v_ptr, RP_REMALL)(r);
close_r:
	FN(f_v_ptr, RP_CLOSE)(r);
out:
	if (pc) FN(f_v_ptr, PC_CLOSE)(pc);
	pb_restore(pb, save);
	if (tslen) ts_stats(); else rp("no data captured\n");
}

/* collect every section on <pid> for <secs> into the page buffer (sections are 4-byte padded, as GetBuffer returns them) */
static void do_sect(unsigned ib, unsigned pid, unsigned secs, unsigned pb)
{
	static u8 save[256], pcs[256], ms[256], mss[256];
	void *pc = NULL, *m = NULL;
	unsigned long end;
	int rc, nsec = 0;
	if (secs > 120) secs = 120;
	if (buf_alloc()) { rp("buffer alloc failed\n"); return; }
	tslen = 0; ring_reset();
	if (pb_setup(pb, ib, 0, save)) return;
	memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
	pc = FN(f_pcopen, PC_OPEN)(pb, pid, pcs);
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
	while (time_before(jiffies, end) && tslen + 0x10000 < cap) {
		const void *buf = NULL; size_t sz = 0;
		rc = FN(f_getbuf, MS_GETBUF)(m, &buf, &sz);
		if (rc) { rp("GetBuffer rc=%d\n", rc); break; }
		if (sz && buf) {
			buf_put(buf, sz); nsec++;
			FN(f_readc, MS_READC)(m, sz);
			continue;
		}
		msleep(20);
	}
	rp("collected %zu bytes in %d reads over <=%u s\n", tslen, nsec, secs);
	FN(f_v_ptr, MS_STOP)(m);
close_m:
	FN(f_v_ptr, MS_CLOSE)(m);
out:
	if (pc) FN(f_v_ptr, PC_CLOSE)(pc);
	pb_restore(pb, save);
}

/* PID-filtered recpump capture: up to 8 explicit PIDs (no allPass) for <= secs, into the page buffer */
#define MAXPIDS 8
static void do_tsp(unsigned ib, unsigned secs, const unsigned *pids, int npid, unsigned pb)
{
	static u8 save[256], pcs[256], ros[256], ads[256];
	void *pc[MAXPIDS] = { NULL }, *r = NULL;
	unsigned long end;
	int rc, i, started = 0, added = 0;
	if (secs > 120) secs = 120;
	if (buf_alloc()) { rp("buffer alloc failed\n"); return; }
	tslen = 0; ring_reset();
	if (pb_setup(pb, ib, 0, save)) return;
	for (i = 0; i < npid; i++) {
		memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
		pc[i] = FN(f_pcopen, PC_OPEN)(pb, pids[i], pcs);
		rp("PidChannel_Open(pb%u, 0x%x) = %p\n", pb, pids[i], pc[i]);
		if (!pc[i]) goto out;
	}
	memset(ros, 0, sizeof(ros)); FN(f_v_ptr, RP_DEFOPEN)(ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, ros);
	rp("Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	for (i = 0; i < npid; i++) {
		memset(ads, 0, sizeof(ads)); FN(f_v_ptr, RP_DEFADD)(ads);
		rc = FN(f_rpadd, RP_ADD)(r, pc[i], ads);
		if (rc) { rp("Recpump_AddPidChannel(0x%x) rc=%d\n", pids[i], rc); goto rem_r; }
		added++;
	}
	rc = FN(f_h, RP_START)(r);
	rp("Recpump_Start rc=%d (%d pids)\n", rc, added);
	if (rc) goto rem_r;
	started = 1;
	end = jiffies + msecs_to_jiffies(secs * 1000);
	while (tslen < cap && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 64 && tslen < cap; k++) {
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			buf_put(buf, sz);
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
	pb_restore(pb, save);
	if (tslen) ts_stats(); else rp("no data captured\n");
}

/*
 * Live stream: all-pass (npid == 0) or up to 8 PIDs, for <= secs, through the page buffer used as a ring that
 * /proc/tscap_live drains concurrently. Ends at the time limit, on "stop", when the live reader closes, or on a
 * signal to the writing process. If the reader falls behind by a whole buffer, data is dropped (counted).
 */
static void do_stream(unsigned ib, unsigned secs, const unsigned *pids, int npid, unsigned pb)
{
	static u8 save[256], pcs[256], ros[256], ads[256];
	void *pc[MAXPIDS] = { NULL }, *r = NULL;
	unsigned long end, t0;
	unsigned apidx = 0, ms = 0;
	int rc, i, started = 0, added = 0, nch = npid ? npid : 1, noreader = 0;
	if (secs > 86400) secs = 86400;
	if (buf_alloc() || !cap) { rp("buffer alloc failed\n"); return; }
	ring_reset();
	tslen = 0; r_in = r_out = r_drop = 0; r_dropev = 0; ph = 0; dropping = 0; stop_req = 0;
	if (pb_setup(pb, ib, !npid, save)) return;
	if (!npid) {
		rc = FN(f_ret_p1, PB_APIDX)(pb, &apidx);
		rp("GetAllPassPidChannelIndex rc=%d idx=%u\n", rc, apidx);
		if (rc) goto out;
		memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
		*(s32 *)(pcs + 4) = apidx;
		pc[0] = FN(f_pcopen, PC_OPEN)(pb, 0x1fff, pcs);
		rp("PidChannel_Open(pb%u, 0x1fff, idx %u) = %p\n", pb, apidx, pc[0]);
		if (!pc[0]) goto out;
	} else for (i = 0; i < npid; i++) {
		memset(pcs, 0, sizeof(pcs)); FN(f_v_ptr, PC_DEF)(pcs);
		pc[i] = FN(f_pcopen, PC_OPEN)(pb, pids[i], pcs);
		rp("PidChannel_Open(pb%u, 0x%x) = %p\n", pb, pids[i], pc[i]);
		if (!pc[i]) goto out;
	}
	memset(ros, 0, sizeof(ros)); FN(f_v_ptr, RP_DEFOPEN)(ros);
	r = FN(f_rpopen, RP_OPEN)(ANY_ID, ros);
	rp("Recpump_Open(ANY) = %p\n", r);
	if (!r) goto out;
	for (i = 0; i < nch; i++) {
		memset(ads, 0, sizeof(ads)); FN(f_v_ptr, RP_DEFADD)(ads);
		rc = FN(f_rpadd, RP_ADD)(r, pc[i], ads);
		if (rc) { rp("Recpump_AddPidChannel #%d rc=%d\n", i, rc); goto rem_r; }
		added++;
	}
	rc = FN(f_h, RP_START)(r);
	rp("Recpump_Start rc=%d (%s, %d channel(s))\n", rc, npid ? "pids" : "all-pass", added);
	if (rc) goto rem_r;
	started = 1;
	spin_lock(&r_lock); r_gen++; streaming = 1; spin_unlock(&r_lock);
	wake_up_interruptible(&r_wq);
	t0 = jiffies;
	end = jiffies + msecs_to_jiffies(secs * 1000);
	while (time_before(jiffies, end) && !stop_req && !signal_pending(current)) {
		int k;
		u64 before = r_in;
		if (!atomic_read(&live_open) && time_after(jiffies, t0 + msecs_to_jiffies(10000))) { noreader = 1; break; }
		for (k = 0; k < 64; k++) {
			const void *buf = NULL; size_t sz = 0;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			ring_put(buf, sz);
			FN(f_readc, RP_READC)(r, sz);
		}
		if (r_in != before) wake_up_interruptible(&r_wq);
		usleep_range(2000, 3000);
	}
	ms = jiffies_to_msecs(jiffies - t0);
	FN(f_v_ptr, RP_STOP)(r);
rem_r:
	FN(f_v_ptr, RP_REMALL)(r);
	FN(f_v_ptr, RP_CLOSE)(r);
out:
	for (i = 0; i < nch; i++) if (pc[i]) FN(f_v_ptr, PC_CLOSE)(pc[i]);
	pb_restore(pb, save);
	spin_lock(&r_lock); streaming = 0; spin_unlock(&r_lock);
	wake_up_interruptible(&r_wq);
	if (started)
		rp("stream: %u ms, %llu bytes buffered (%llu KB/s), %llu dropped in %u overrun(s), ring high-water %zu of %zu KB, ended by %s\n",
		   ms, r_in, ms ? div_u64(r_in, ms) : 0, r_drop, r_dropev, r_hiwat >> 10, cap >> 10,
		   stop_req ? "stop/reader close" : noreader ? "no reader for 10 s" :
		   signal_pending(current) ? "signal" : "time limit");
}

static ssize_t tc_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char buf[96], cmd[16];
	unsigned a = 0, b = 0, c = 0;
	int n;
	if (len >= sizeof(buf)) return -EINVAL;
	if (copy_from_user(buf, ubuf, len)) return -EFAULT;
	buf[len] = 0;
	n = sscanf(buf, "%15s %u %u %u", cmd, &a, &b, &c);
	if (n < 1) return -EINVAL;
	if (!strcmp(cmd, "stop")) { stop_req = 1; return len; }	/* no tc_mutex: the stream holds it */
	if ((!strcmp(cmd, "pbget") && (n < 2 || a > 23)) ||
	    ((!strcmp(cmd, "pat") || !strcmp(cmd, "ts") || !strcmp(cmd, "sect") || !strcmp(cmd, "tsp") ||
	      !strcmp(cmd, "stream")) && (n < 2 || a > 12)) ||
	    (!strcmp(cmd, "sect") && n >= 3 && b > 0x1fff)) {
		mutex_lock(&tc_mutex); reslen = 0;
		rp("rejected: pb must be 0..23, ib 0..12, pid 0..0x1fff\n");
		mutex_unlock(&tc_mutex);
		return -EINVAL;
	}
	mutex_lock(&tc_mutex);
	reslen = 0; res[0] = 0;
	if ((!strcmp(cmd, "ts") || !strcmp(cmd, "tsp") || !strcmp(cmd, "sect") || !strcmp(cmd, "stream") ||
	     !strcmp(cmd, "free")) && live_busy()) {
		rp("busy: a /proc/tscap_live reader is still draining the previous stream\n");
		mutex_unlock(&tc_mutex);
		return -EBUSY;
	}
	if (!strcmp(cmd, "ibstat")) do_ibstat();
	else if (!strcmp(cmd, "free")) { buf_free(); rp("buffer freed (bufmb=%u)\n", bufmb); }
	else if (!strcmp(cmd, "pbget") && n >= 2) { static u8 s[256]; pb_get(a, s); rp("pb%u settings:\n", a); hexdump(s, PB_SZ); }
	else if (!strcmp(cmd, "pat") && n >= 2) do_pat(a, n >= 3 ? b : 15);
	else if (!strcmp(cmd, "ts") && n >= 3) do_ts(a, b, n >= 4 ? c : 15);
	else if (!strcmp(cmd, "sect") && n >= 4) { unsigned d = 15; sscanf(buf, "%*s %*u %*u %*u %u", &d); do_sect(a, b, c, d); }
	else if (!strcmp(cmd, "tsp") && n >= 4) {
		unsigned p[MAXPIDS]; int np = 0, off = 0; char *s = buf;
		sscanf(s, "%*s %*u %*u%n", &off); s += off;
		while (np < MAXPIDS && sscanf(s, " %i%n", &p[np], &off) == 1) { s += off; if (p[np] > 0x1fff) { np = -1; break; } np++; }
		if (np > 0) do_tsp(a, b, p, np, 15); else rp("tsp: need 1..8 pids, each <= 0x1fff\n");
	}
	else if (!strcmp(cmd, "stream") && n >= 3) {
		unsigned p[MAXPIDS]; int np = 0, off = 0; char *s = buf;
		sscanf(s, "%*s %*u %*u%n", &off); s += off;
		while (np < MAXPIDS && sscanf(s, " %i%n", &p[np], &off) == 1) { s += off; if (p[np] > 0x1fff) { np = -1; break; } np++; }
		if (np >= 0) do_stream(a, b, p, np, 15); else rp("stream: pids must be <= 0x1fff\n");
	}
	else rp("usage: ibstat | pbget <pb> | pat <ib> [pb] | ts <ib> <bytes> [pb] | free | sect <ib> <pid> <secs> [pb] | tsp <ib> <secs> <pid>... | stream <ib> <secs> [pid...] | stop\n");
	mutex_unlock(&tc_mutex);
	return len;
}

static int tc_show(struct seq_file *m, void *v) { seq_write(m, res, reslen); return 0; }
static int tc_open(struct inode *i, struct file *f) { return single_open_size(f, tc_show, NULL, 20000); }
static const struct file_operations tc_fops = {
	.owner = THIS_MODULE, .open = tc_open, .read = seq_read, .llseek = seq_lseek,
	.release = single_release, .write = tc_write,
};

static ssize_t ts_read(struct file *f, char __user *ubuf, size_t len, loff_t *ppos)
{
	ssize_t n;
	mutex_lock(&tc_mutex);
	if (*ppos >= tslen) { mutex_unlock(&tc_mutex); return 0; }
	n = min_t(size_t, len, tslen - *ppos);
	n = min_t(size_t, n, PAGE_SIZE - (*ppos & (PAGE_SIZE - 1)));	/* one page per read() chunk */
	{
		struct page *p = pg[*ppos >> PAGE_SHIFT];
		void *s = kmap(p);
		if (copy_to_user(ubuf, (u8 *)s + (*ppos & (PAGE_SIZE - 1)), n)) n = -EFAULT; else *ppos += n;
		kunmap(p);
	}
	mutex_unlock(&tc_mutex);
	return n;
}
static const struct file_operations ts_fops = { .owner = THIS_MODULE, .read = ts_read, .llseek = default_llseek };

/* /proc/tscap_live: one reader at a time; blocks for data while a stream runs, EOF once it ended and is drained.
 * Opened before the stream starts, it waits up to 10 s for one. Closing it stops the stream. */
static int live_open_f(struct inode *i, struct file *f)
{
	struct live_ctx *c;
	if (atomic_xchg(&live_open, 1)) return -EBUSY;
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c) { atomic_set(&live_open, 0); return -ENOMEM; }
	c->deadline = jiffies + msecs_to_jiffies(10000);		/* wait this long for a stream to start */
	f->private_data = c;
	spin_lock(&r_lock); live_cur = c; spin_unlock(&r_lock);
	return nonseekable_open(i, f);
}

static int live_release(struct inode *i, struct file *f)
{
	struct live_ctx *c = f->private_data;
	spin_lock(&r_lock);
	if (streaming && c->gen == r_gen) stop_req = 1;	/* only stop the stream this reader belongs to */
	live_cur = NULL;
	spin_unlock(&r_lock);
	kfree(c);
	atomic_set(&live_open, 0);
	return 0;
}

static ssize_t live_read(struct file *f, char __user *ubuf, size_t len, loff_t *ppos)
{
	struct live_ctx *c = f->private_data;
	ssize_t done = 0;
	for (;;) {
		size_t used; int s; unsigned g;
		spin_lock(&r_lock);
		used = r_used; s = streaming; g = r_gen;
		if (s && !c->gen) c->gen = g;			/* attach to the first stream seen */
		spin_unlock(&r_lock);
		if (c->gen && g != c->gen) return 0;		/* a newer stream started: EOF, never splice */
		if (used) break;
		if (!s && (c->gen || time_after(jiffies, c->deadline))) return 0;
		if (wait_event_interruptible_timeout(r_wq, r_used || streaming != s, msecs_to_jiffies(100)) < 0) return -ERESTARTSYS;
	}
	mutex_lock(&live_mutex);
	while ((size_t)done < len && pg) {
		size_t used, rofs, n;
		struct page *p; void *v;
		spin_lock(&r_lock); used = r_used; rofs = r_rofs; spin_unlock(&r_lock);
		if (!used) break;
		n = min3(len - (size_t)done, used, (size_t)(PAGE_SIZE - (rofs & (PAGE_SIZE - 1))));
		p = pg[rofs >> PAGE_SHIFT];
		v = kmap(p);
		n -= copy_to_user(ubuf + done, (u8 *)v + (rofs & (PAGE_SIZE - 1)), n);
		kunmap(p);
		if (!n) { if (!done) done = -EFAULT; break; }
		spin_lock(&r_lock);
		r_used -= n; r_rofs += n; if (r_rofs >= cap) r_rofs -= cap;
		spin_unlock(&r_lock);
		r_out += n; done += n;
	}
	mutex_unlock(&live_mutex);
	return done;
}
static const struct file_operations live_fops = {
	.owner = THIS_MODULE, .open = live_open_f, .read = live_read, .release = live_release, .llseek = no_llseek,
};

static int __init tc_init(void)
{
	int i;
	if (nfa != NF) { pr_err("tscap: need %d addresses in fa=, got %d (use tscap.sh)\n", NF, nfa); return -EINVAL; }
	for (i = 0; i < NF; i++) if (!fa[i] || fa[i] < MODULES_VADDR) { pr_err("tscap: fa[%d] bad\n", i); return -EINVAL; }
	res = kzalloc(16384, GFP_KERNEL);
	if (!res) return -ENOMEM;
	proc_create("tscap", 0600, NULL, &tc_fops);
	proc_create("tscap_ts", 0400, NULL, &ts_fops);
	proc_create("tscap_live", 0400, NULL, &live_fops);
	pr_info("tscap: ready\n");
	return 0;
}
static void __exit tc_exit(void)
{
	remove_proc_entry("tscap_live", NULL);
	remove_proc_entry("tscap_ts", NULL);
	remove_proc_entry("tscap", NULL);
	buf_free(); kfree(res);
}
module_init(tc_init);
module_exit(tc_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt TS capture via Nexus (bcmdriver) thunks");
