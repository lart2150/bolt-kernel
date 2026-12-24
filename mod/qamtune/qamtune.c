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
 *   echo "oob <freq_hz> [symrate] [inv]" > /proc/qamtune   tune the MxL241 OOB demod (frontend 0); symrate
 *                                                        772000 / 1024000 (default, SCTE 55-1) / 1544000
 *   echo "oobstatus"                     > /proc/qamtune
 *   echo "oobuntune force"               > /proc/qamtune   AVOID: TiVo's MxL241 Untune clears chip enable reg 0x01
 *                                                        and nothing re-sets it -> frozen status until reboot
 *   echo "oobreg <reg>"                  > /proc/qamtune   read an MxL241 register (NEXUS_Frontend_ReadRegister)
 *   echo "oobwreg <reg> <val>"           > /proc/qamtune   write one (allowlist 0x01/0x13/0x14/0x0d/0x10/0x64/0x65/0x80f2)
 *   echo "oobpower"                      > /proc/qamtune   RF input power at the current OOB tune: write 0x14=1 (latch),
 *                                                        raw = (0x19&7)<<8 | 0x18&0xff, dBm = raw/8 - 120 (MxLWare RF_RX_PWR)
 *
 * OOB layouts (bcmdriver.ko, 2026-12-21): NEXUS_FrontendOutOfBandSettings 52 B: +0 mode (default 3, ignored by the
 *   MxL241 driver), +4 frequency (Hz), +8 spectrum (0 eAuto = DEFAULT and the MxL241 ASSERTS on it -> forced oops ->
 *   panic; 1 non-inverted, 2 inverted), +12 symbolRate (only 772000/1024000/1544000 accepted, default 0 -> error 2).
 *   NEXUS_FrontendOutOfBandStatus: +0..51 settings copy, +77 lock (u8), +80 demod value. Frontend slots: +240
 *   tuneOutOfBand, +244 getOutOfBandStatus; the MxL241 tune impl is identified by its +240 slot.
 *
 * 8-VSB (ATSC 1.0) on the MxL603/MN88436 (bcmdriver.ko, 2026-12-22): NEXUS_Frontend_GetDefaultVsbSettings
 *   (__SYM051136, impl 0x4dddc: memset 64, +8 = 44000000, +29/+30 = 1), NEXUS_Frontend_TuneVsb (__SYM052092 ->
 *   impl 0x4de0c -> fe+264 = MxL603 tuneVsb __SYM004672), NEXUS_Frontend_GetVsbStatus (__SYM060817 -> impl 0x4ded0,
 *   memset 140 -> fe+268 = __SYM004688). tuneVsb reads only settings +4 (frequency Hz): MxL603 mode 1, 6 MHz
 *   ChanTune, MN88436 system 6 (ATSC). Status: +64 lock (u8), +96 value (SNR?), +120/124/128 counters.
 *   NULL settings only return an error code; the only assert is the device-magic check (ours are MxL603).
 *   echo "vsb <i> <freq_hz>"            > /proc/qamtune
 *   echo "vsbstatus <i>"                 > /proc/qamtune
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
static unsigned long a_defoob, a_tuneoob, a_oobstatus, a_mxl241tune;	/* optional: OOB support */
module_param(a_defoob, ulong, 0444);	/* NEXUS_Frontend_GetDefaultOutOfBandSettings thunk */
module_param(a_tuneoob, ulong, 0444);	/* NEXUS_Frontend_TuneOutOfBand thunk */
module_param(a_oobstatus, ulong, 0444);	/* NEXUS_Frontend_GetOutOfBandStatus thunk */
module_param(a_mxl241tune, ulong, 0444);	/* MxL241 tuneOutOfBand impl (identifies the OOB frontend) */
static unsigned long a_rdreg, a_wrreg;	/* optional: NEXUS_Frontend_ReadRegister / WriteRegister thunks */
module_param(a_rdreg, ulong, 0444);
module_param(a_wrreg, ulong, 0444);
static unsigned long a_defvsb, a_tunevsb, a_vsbstatus;	/* optional: 8-VSB on the MxL603 frontends */
module_param(a_defvsb, ulong, 0444);	/* NEXUS_Frontend_GetDefaultVsbSettings thunk */
module_param(a_tunevsb, ulong, 0444);	/* NEXUS_Frontend_TuneVsb thunk */
module_param(a_vsbstatus, ulong, 0444);	/* NEXUS_Frontend_GetVsbStatus thunk */
#define VSTAT_SZ 140

#define CFG_SZ 700
#define QSET_SZ 124
#define QSTAT_SZ 248
#define MAXFE 8

typedef void (*getcfg_t)(void *cfg);
typedef void (*defqam_t)(void *s);
typedef int (*tuneqam_t)(void *fe, const void *s);
typedef int (*qamstatus_t)(void *fe, void *st);
typedef void (*untune_t)(void *fe);
typedef void (*defoob_t)(void *s);
typedef int (*tuneoob_t)(void *fe, const void *s);
typedef int (*oobstatus_t)(void *fe, void *st);
typedef int (*rdreg_t)(void *fe, unsigned reg, u32 *val);
typedef int (*wrreg_t)(void *fe, unsigned reg, u32 val);

static struct { void *fe; int cfgoff; u8 tuner, demod; } fes[MAXFE];
static int nfe;
static void *oobfe;	/* MxL241 OOB frontend, or NULL */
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
	oobfe = NULL;
	if (a_mxl241tune)
		for (i = 0; i < CFG_SZ / 4; i++) {
			u32 p = cfg[i], slot;
			if (p < PAGE_OFFSET || (p & 3)) continue;
			if (!rd32(p + 240, &slot) && slot == a_mxl241tune) { oobfe = (void *)p; break; }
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

static int do_oobstatus(void)
{
	u8 *st = kzalloc(512, GFP_KERNEL);
	u32 *w;
	int rc, n, i;
	if (!st) return -ENOMEM;
	rc = ((oobstatus_t)a_oobstatus)(oobfe, st);
	w = (u32 *)st;
	n = scnprintf(result, sizeof(result), "oobstatus rc=%d lock=%u freq=%u symrate=%u val80=%u\nraw52..127:",
		rc, st[77], w[1], w[3], w[20]);
	for (i = 52; i < 128 && n < sizeof(result) - 10; i += 4)
		n += scnprintf(result + n, sizeof(result) - n, " %08x", w[i / 4]);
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
	if (n < 1) return -EINVAL;	/* empty write: cmd is unset, never dispatch on a stale stack value */
	mutex_lock(&qt_mutex);
	find_frontends();	/* handles may change if tivoapp re-inits Nexus frontends */
	mutex_unlock(&qt_mutex);
	if (!strncmp(cmd, "oob", 3)) {
		int rc = -EINVAL;
		unsigned f = 0, sr = 1024000;
		mutex_lock(&qt_mutex);
		if (!a_defoob || !a_tuneoob || !a_oobstatus || !a_mxl241tune || !oobfe) {
			scnprintf(result, sizeof(result), "oob: not available (load with OOB addresses; frontend %s)\n", oobfe ? "found" : "not found");
		} else if (!strcmp(cmd, "oob") && sscanf(buf, "%*s %u %u", &f, &sr) >= 1 && f >= 5000000 && f <= 1002000000 &&
			   (sr == 772000 || sr == 1024000 || sr == 1544000)) {
			u32 *os = kzalloc(256, GFP_KERNEL);
			if (os) {
				((defoob_t)a_defoob)(os);
				os[1] = f;		/* +4 frequency Hz */
				os[2] = strstr(buf, " inv") ? 2 : 1;	/* +8 spectrum: 1 non-inverted, 2 inverted. NEVER 0
								 * (eAuto): the MxL241 driver asserts on it and BKNI_Fail
								 * oopses -> kernel panic (eBay Bolt, 2026-12-21 14:49) */
				os[3] = sr;		/* +12 symbolRate */
				rc = ((tuneoob_t)a_tuneoob)(oobfe, os);
				scnprintf(result, sizeof(result), "oob tune %u Hz %u sym/s spectrum=%s rc=%d\n", f, sr,
					  os[2] == 2 ? "inverted" : "non-inverted", rc);
				kfree(os);
			}
		} else if (!strcmp(cmd, "oobreg") && a_rdreg) {
			unsigned r = 0; u32 v = 0;
			if (sscanf(buf, "%*s %i", &r) == 1 && r <= 0xffff) {
				rc = ((rdreg_t)a_rdreg)(oobfe, r, &v);
				scnprintf(result, sizeof(result), "oobreg 0x%04x = 0x%04x rc=%d\n", r, v, rc);
			}
		} else if (!strcmp(cmd, "oobwreg") && a_wrreg) {
			unsigned r = 0, v = 0;
			/* allowlist: 0x01 (TOP master enable, as Open does) and 0x14 (power-read latch), 0/1 only;
			 * output-mode experiments: 0x0D (MPEG-out mode, OOB tune leaves 0xC0), 0x64/0x65 (Broadcom pad cfg,
			 * open writes C4/07), 8-bit; 0x80F2 (TS out polarity/format, reset 0x8000), 16-bit.
			 * 0x10 (tuner bandwidth/app code: 0x49 6 MHz, 0x6F 8 MHz, 0x95 OOB) + 0x13 (start-tune) for the
			 * above-132-MHz experiment: OOB code 0x95 cuts RF at freq code 0x2100 (132.000 MHz).
			 * "force" (3rd arg) = any MxL241 reg 0x00-0xFF / 0x8000-0x80FF: I2C only, cannot oops.
			 * All restored by a reboot; 0x0D b1 is also cleared by every OOB tune; 0x10/0x13 by every OOB tune. */
			char fw[8] = "";
			int force = sscanf(buf, "%*s %i %i %7s", &r, &v, fw) == 3 && !strcmp(fw, "force") &&
				    v <= 0xffff && (r <= 0xff || (r >= 0x8000 && r <= 0x80ff));
			int ok = force || (sscanf(buf, "%*s %i %i", &r, &v) == 2 &&
				 (((r == 0x01 || r == 0x14 || r == 0x13) && v <= 1) ||
				  ((r == 0x0d || r == 0x64 || r == 0x65 || r == 0x10) && v <= 0xff) ||
				  (r == 0x80f2 && v <= 0xffff)));
			if (ok) {
				rc = ((wrreg_t)a_wrreg)(oobfe, r, v);
				scnprintf(result, sizeof(result), "oobwreg 0x%04x <- 0x%04x rc=%d\n", r, v, rc);
			}
		} else if (!strcmp(cmd, "oobpower") && a_rdreg && a_wrreg) {
			u32 r18 = 0, r19 = 0, en = 0; int raw, mdbm;
			((rdreg_t)a_rdreg)(oobfe, 0x01, &en);
			rc = ((wrreg_t)a_wrreg)(oobfe, 0x14, 1);
			if (!rc) rc = ((rdreg_t)a_rdreg)(oobfe, 0x18, &r18);
			if (!rc) rc = ((rdreg_t)a_rdreg)(oobfe, 0x19, &r19);
			raw = ((r19 & 7) << 8) | (r18 & 0xff);
			mdbm = raw * 125 - 120000;
			scnprintf(result, sizeof(result), "oobpower rc=%d raw=%d power=%d.%03d dBm en01=%u\n", rc, raw,
				  mdbm / 1000, (int)abs(mdbm % 1000), en);
		} else if (!strcmp(cmd, "oobstatus")) {
			rc = do_oobstatus();
		} else if (!strcmp(cmd, "oobuntune") && strstr(buf, " force")) {	/* freezes OOB status until reboot */
			((untune_t)a_untune)(oobfe);
			scnprintf(result, sizeof(result), "oob untuned\n"); rc = 0;
		} else {
			scnprintf(result, sizeof(result), "oob: usage oob <5e6..1002e6 Hz> [772000|1024000|1544000] [inv] | oobstatus | oobpower | oobreg <r> | oobwreg <0x01|0x13|0x14 0/1, 0x0d|0x10|0x64|0x65 8b, 0x80f2 16b> | oobuntune force (freezes OOB until reboot)\n");
		}
		mutex_unlock(&qt_mutex);
		return rc == -EINVAL ? -EINVAL : len;
	}
	mutex_lock(&qt_mutex);
	if (n < 2 || idx >= nfe) {	/* under the lock: another writer may be rebuilding the list */
		scnprintf(result, sizeof(result), "bad command / index\n");
		mutex_unlock(&qt_mutex);
		return -EINVAL;
	}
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
	} else if (!strcmp(cmd, "vsb") || !strcmp(cmd, "vsbstatus")) {
		if (!a_defvsb || !a_tunevsb || !a_vsbstatus) {
			scnprintf(result, sizeof(result), "vsb: not available (load with VSB addresses)\n");
		} else if (!strcmp(cmd, "vsb") && n >= 3 && freq >= 40000000 && freq <= 1010000000) {
			u32 *s = kzalloc(256, GFP_KERNEL);
			if (s) {
				((defqam_t)a_defvsb)(s);	/* same (void *) signature */
				s[1] = freq;			/* +4 frequency Hz: the only field tuneVsb reads */
				rc = ((tuneqam_t)a_tunevsb)(fes[idx].fe, s);
				scnprintf(result, sizeof(result), "vsb fe%u %u Hz rc=%d\n", idx, freq, rc);
				kfree(s);
			}
		} else if (!strcmp(cmd, "vsbstatus")) {
			u8 *st = kzalloc(256, GFP_KERNEL);
			if (st) {
				u32 *w = (u32 *)st;
				int k, m;
				rc = ((qamstatus_t)a_vsbstatus)(fes[idx].fe, st);
				m = scnprintf(result, sizeof(result), "vsbstatus fe%u rc=%d lock=%u freq=%u v96=%d v100=%u v104=%u c120=%u c124=%u c128=%u\nraw64..139:",
					idx, rc, st[64], w[1], (int)w[96 / 4], w[100 / 4], w[104 / 4], w[120 / 4], w[124 / 4], w[128 / 4]);
				for (k = 64; k < VSTAT_SZ && m < sizeof(result) - 10; k += 4)
					m += scnprintf(result + m, sizeof(result) - m, " %08x", w[k / 4]);
				scnprintf(result + m, sizeof(result) - m, "\n");
				kfree(st);
			}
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
	seq_printf(m, "oob frontend %p\n", oobfe);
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
