/*
 * qamtune: tune a Bolt MxL603/MN88436 frontend to QAM (J.83 Annex B) through TiVo's own Nexus driver
 * (bcmdriver.ko, unified16.2) and read back its QAM status. No link-time dependency on bcmdriver:
 * the Nexus export thunks are found by address (their kallsyms names are obfuscated __SYMnnnnnn),
 * passed in as module params by qamtune.sh. The thunks take the Nexus module lock themselves.
 *
 * Layouts (from bcmdriver.ko disassembly, 2026-12-21; see tivo-image bolt/qam-tune.md):
 *   NEXUS_FrontendQamSettings (124 B): +0 mode (2=64QAM, 4=256QAM), +4 annex (1=B, required),
 *     +8 frequency (Hz), +16 symbolRate, +40 bandwidth (Hz, default 6000000)
 *   NEXUS_FrontendQamStatus (248 B): +0..123 settings copy, +124 receiverLock (u8),
 *     +152 snrEstimate (1/100 dB), +156/+160 error counters
 *   NEXUS_Frontend object: +108 device handle, +248 tuneQam slot (== MxL603 tuneQam if ours)
 *   MxL603 device: +8 tuner id (u8), +15 demod id (u8)
 *   NEXUS_PlatformConfiguration: 700 B
 *
 * /proc/qamtune:  cat -> frontend list + last result
 *   echo "tune <i> <freq_hz> [256|64]"  > /proc/qamtune
 *   echo "status <i>"                    > /proc/qamtune
 *   echo "untune <i>"                    > /proc/qamtune
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>

static unsigned long a_getcfg, a_defqam, a_tuneqam, a_qamstatus, a_untune, a_mxltune;
module_param(a_getcfg, ulong, 0444);	/* NEXUS_Platform_GetConfiguration thunk */
module_param(a_defqam, ulong, 0444);	/* NEXUS_Frontend_GetDefaultQamSettings thunk */
module_param(a_tuneqam, ulong, 0444);	/* NEXUS_Frontend_TuneQam thunk */
module_param(a_qamstatus, ulong, 0444);	/* NEXUS_Frontend_GetQamStatus thunk */
module_param(a_untune, ulong, 0444);	/* NEXUS_Frontend_Untune thunk */
module_param(a_mxltune, ulong, 0444);	/* MxL603 frontend tuneQam impl (identifies our frontends) */

#define CFG_SZ 700
#define QSET_SZ 124
#define QSTAT_SZ 248
#define MAXFE 8

typedef void (*getcfg_t)(void *cfg);
typedef void (*defqam_t)(void *s);
typedef int (*tuneqam_t)(void *fe, const void *s);
typedef int (*qamstatus_t)(void *fe, void *st);
typedef void (*untune_t)(void *fe);

static struct { void *fe; int cfgoff; u8 tuner, demod; } fes[MAXFE];
static int nfe;
static DEFINE_MUTEX(qt_mutex);
static char result[1024];

static int rd32(unsigned long a, u32 *v) { return probe_kernel_read(v, (void *)a, 4); }
static int rd8(unsigned long a, u8 *v) { return probe_kernel_read(v, (void *)a, 1); }

static void find_frontends(void)
{
	u32 *cfg = kzalloc(1024, GFP_KERNEL);
	int i;
	if (!cfg) return;
	((getcfg_t)a_getcfg)(cfg);
	nfe = 0;
	for (i = 0; i < CFG_SZ / 4 && nfe < MAXFE; i++) {
		u32 p = cfg[i], slot, dev;
		int j, dup = 0;
		if (p < PAGE_OFFSET || (p & 3)) continue;
		if (rd32(p + 248, &slot) || slot != a_mxltune) continue;
		for (j = 0; j < nfe; j++) if (fes[j].fe == (void *)p) dup = 1;
		if (dup) continue;
		fes[nfe].fe = (void *)p; fes[nfe].cfgoff = i * 4;
		fes[nfe].tuner = fes[nfe].demod = 0xff;
		if (!rd32(p + 108, &dev) && dev >= PAGE_OFFSET) {
			rd8(dev + 8, &fes[nfe].tuner);
			rd8(dev + 15, &fes[nfe].demod);
		}
		nfe++;
	}
	kfree(cfg);
}

static int do_status(int i)
{
	u8 *st = kzalloc(QSTAT_SZ, GFP_KERNEL);
	int rc, n;
	u32 *w;
	if (!st) return -ENOMEM;
	rc = ((qamstatus_t)a_qamstatus)(fes[i].fe, st);
	w = (u32 *)st;
	n = scnprintf(result, sizeof(result),
		"status fe%d rc=%d lock=%u freq=%u mode=%u snr=%d.%02d dB err156=%u err160=%u\nraw124..247:",
		i, rc, st[124], w[2], w[0], (int)w[152 / 4] / 100, (int)(abs((int)w[152 / 4]) % 100), w[156 / 4], w[160 / 4]);
	for (rc = 124; rc < QSTAT_SZ && n < sizeof(result) - 4; rc += 4)
		n += scnprintf(result + n, sizeof(result) - n, " %08x", w[rc / 4]);
	scnprintf(result + n, sizeof(result) - n, "\n");
	kfree(st);
	return 0;
}

static ssize_t qt_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char buf[96], cmd[16];
	unsigned idx = 0, freq = 0, q = 256;
	int n, rc = -EINVAL;
	if (len >= sizeof(buf)) return -EINVAL;
	if (copy_from_user(buf, ubuf, len)) return -EFAULT;
	buf[len] = 0;
	n = sscanf(buf, "%15s %u %u %u", cmd, &idx, &freq, &q);
	mutex_lock(&qt_mutex);
	find_frontends();	/* handles may change if tivoapp re-inits Nexus frontends */
	mutex_unlock(&qt_mutex);
	if (n < 2 || idx >= nfe) { scnprintf(result, sizeof(result), "bad command / index\n"); return -EINVAL; }
	mutex_lock(&qt_mutex);
	if (!strcmp(cmd, "tune") && n >= 3 && freq >= 40000000 && freq <= 1010000000) {
		u32 *s = kzalloc(256, GFP_KERNEL);
		if (s) {
			((defqam_t)a_defqam)(s);
			s[0] = (q == 64) ? 2 : 4;
			s[1] = 1;			/* Annex B */
			s[2] = freq;
			s[4] = (q == 64) ? 5056941 : 5360537;
			rc = ((tuneqam_t)a_tuneqam)(fes[idx].fe, s);
			scnprintf(result, sizeof(result), "tune fe%u %u Hz QAM%u rc=%d\n", idx, freq, q == 64 ? 64 : 256, rc);
			kfree(s);
		}
	} else if (!strcmp(cmd, "status")) {
		rc = do_status(idx);
	} else if (!strcmp(cmd, "untune")) {
		((untune_t)a_untune)(fes[idx].fe);
		scnprintf(result, sizeof(result), "untune fe%u\n", idx); rc = 0;
	} else {
		scnprintf(result, sizeof(result), "bad command\n");
	}
	mutex_unlock(&qt_mutex);
	return rc == -EINVAL ? -EINVAL : len;
}

static int qt_show(struct seq_file *m, void *v)
{
	int i;
	mutex_lock(&qt_mutex);
	for (i = 0; i < nfe; i++)
		seq_printf(m, "fe%d %p cfg+%d tuner=%u demod=%u\n", i, fes[i].fe, fes[i].cfgoff, fes[i].tuner, fes[i].demod);
	seq_puts(m, result);
	mutex_unlock(&qt_mutex);
	return 0;
}
static int qt_open(struct inode *i, struct file *f) { return single_open(f, qt_show, NULL); }
static const struct file_operations qt_fops = {
	.owner = THIS_MODULE, .open = qt_open, .read = seq_read, .llseek = seq_lseek,
	.release = single_release, .write = qt_write,
};

static int __init qt_init(void)
{
	if (!a_getcfg || !a_defqam || !a_tuneqam || !a_qamstatus || !a_untune || !a_mxltune) {
		pr_err("qamtune: all a_* addresses are required (use qamtune.sh)\n");
		return -EINVAL;
	}
	find_frontends();
	pr_info("qamtune: %d MxL603 frontend(s) found\n", nfe);
	proc_create("qamtune", 0600, NULL, &qt_fops);
	return 0;
}
static void __exit qt_exit(void) { remove_proc_entry("qamtune", NULL); }
module_init(qt_init);
module_exit(qt_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt QAM tune via Nexus (bcmdriver) thunks");
