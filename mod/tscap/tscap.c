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

enum F { IB_STAT, PB_GET, PB_SET, PC_DEF, PC_OPEN, PC_CLOSE, PB_APIDX,
	 MS_DEF, MS_OPEN, MS_DEFSTART, MS_START, MS_GETBUF, MS_READC, MS_STOP, MS_CLOSE,
	 RP_DEFOPEN, RP_OPEN, RP_DEFADD, RP_ADD, RP_START, RP_GETBUF, RP_READC, RP_STOP, RP_REMALL, RP_CLOSE, NF };
static unsigned long fa[NF];
static int nfa;
module_param_array(fa, ulong, &nfa, 0444);

#define ANY_ID 0xfefefefe
#define PB_SZ 80
#define MAXTS (16 << 20)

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
static u8 *tsbuf; static size_t tslen;	/* raw capture */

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
		if (tsbuf[i] != 0x47) { bad++; continue; }
		pk++; cnt[((tsbuf[i + 1] & 0x1f) << 8) | tsbuf[i + 2]]++;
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
	unsigned long end;
	int rc, started = 0;
	if (want > MAXTS) want = MAXTS;
	if (!tsbuf) tsbuf = vmalloc(MAXTS);
	if (!tsbuf) { rp("vmalloc failed\n"); return; }
	tslen = 0;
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
	end = jiffies + msecs_to_jiffies(10000);
	while (tslen < want && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 2 && tslen < want; k++) {
			const void *buf = NULL; size_t sz = 0, n;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			n = min(sz, want - tslen);
			memcpy(tsbuf + tslen, buf, n);
			tslen += n;
			FN(f_readc, RP_READC)(r, sz);	/* consume all, even if we kept less */
		}
		msleep(20);
	}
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

/* collect every section on <pid> for <secs> into tsbuf (sections are 4-byte padded, as GetBuffer returns them) */
static void do_sect(unsigned ib, unsigned pid, unsigned secs, unsigned pb)
{
	static u8 save[256], pcs[256], ms[256], mss[256];
	void *pc = NULL, *m = NULL;
	unsigned long end;
	int rc, nsec = 0;
	if (secs > 120) secs = 120;
	if (!tsbuf) tsbuf = vmalloc(MAXTS);
	if (!tsbuf) { rp("vmalloc failed\n"); return; }
	tslen = 0;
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
	while (time_before(jiffies, end) && tslen < MAXTS - 0x10000) {
		const void *buf = NULL; size_t sz = 0;
		rc = FN(f_getbuf, MS_GETBUF)(m, &buf, &sz);
		if (rc) { rp("GetBuffer rc=%d\n", rc); break; }
		if (sz && buf) {
			memcpy(tsbuf + tslen, buf, sz); tslen += sz; nsec++;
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

/* PID-filtered recpump capture: up to 8 explicit PIDs (no allPass) for <= secs, into tsbuf (MAXTS) */
#define MAXPIDS 8
static void do_tsp(unsigned ib, unsigned secs, const unsigned *pids, int npid, unsigned pb)
{
	static u8 save[256], pcs[256], ros[256], ads[256];
	void *pc[MAXPIDS] = { NULL }, *r = NULL;
	unsigned long end;
	int rc, i, started = 0, added = 0;
	if (secs > 120) secs = 120;
	if (!tsbuf) tsbuf = vmalloc(MAXTS);
	if (!tsbuf) { rp("vmalloc failed\n"); return; }
	tslen = 0;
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
	while (tslen < MAXTS && time_before(jiffies, end)) {
		int k;
		for (k = 0; k < 2 && tslen < MAXTS; k++) {
			const void *buf = NULL; size_t sz = 0, n;
			rc = FN(f_getbuf, RP_GETBUF)(r, &buf, &sz);
			if (rc || !sz || !buf) break;
			n = min(sz, (size_t)MAXTS - tslen);
			memcpy(tsbuf + tslen, buf, n);
			tslen += n;
			FN(f_readc, RP_READC)(r, sz);
		}
		msleep(20);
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
	if ((!strcmp(cmd, "pbget") && (n < 2 || a > 23)) ||
	    ((!strcmp(cmd, "pat") || !strcmp(cmd, "ts") || !strcmp(cmd, "sect") || !strcmp(cmd, "tsp")) && (n < 2 || a > 12)) ||
	    (!strcmp(cmd, "sect") && n >= 3 && b > 0x1fff)) {
		mutex_lock(&tc_mutex); reslen = 0;
		rp("rejected: pb must be 0..23, ib 0..12, pid 0..0x1fff\n");
		mutex_unlock(&tc_mutex);
		return -EINVAL;
	}
	mutex_lock(&tc_mutex);
	reslen = 0; res[0] = 0;
	if (!strcmp(cmd, "ibstat")) do_ibstat();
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
	else rp("usage: ibstat | pbget <pb> | pat <ib> [pb] | ts <ib> <bytes> [pb] | sect <ib> <pid> <secs> [pb] | tsp <ib> <secs> <pid>...\n");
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
	if (copy_to_user(ubuf, tsbuf + *ppos, n)) n = -EFAULT; else *ppos += n;
	mutex_unlock(&tc_mutex);
	return n;
}
static const struct file_operations ts_fops = { .owner = THIS_MODULE, .read = ts_read, .llseek = default_llseek };

static int __init tc_init(void)
{
	int i;
	if (nfa != NF) { pr_err("tscap: need %d addresses in fa=, got %d (use tscap.sh)\n", NF, nfa); return -EINVAL; }
	for (i = 0; i < NF; i++) if (!fa[i] || fa[i] < MODULES_VADDR) { pr_err("tscap: fa[%d] bad\n", i); return -EINVAL; }
	res = kzalloc(16384, GFP_KERNEL);
	if (!res) return -ENOMEM;
	proc_create("tscap", 0600, NULL, &tc_fops);
	proc_create("tscap_ts", 0400, NULL, &ts_fops);
	pr_info("tscap: ready\n");
	return 0;
}
static void __exit tc_exit(void)
{
	remove_proc_entry("tscap_ts", NULL);
	remove_proc_entry("tscap", NULL);
	vfree(tsbuf); kfree(res);
}
module_init(tc_init);
module_exit(tc_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt TS capture via Nexus (bcmdriver) thunks");
