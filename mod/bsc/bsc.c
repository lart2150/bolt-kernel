/*
 * bsc: read-only I2C access to the BCM7439B0 BSC (I2C master) controllers on the TiVo Bolt.
 * Register layout = upstream i2c-brcmstb. Bases = BSCA 0xf040a300 + Magnum's per-channel coreOffset table
 * in bcmdriver.ko (.rodata 0x3dccc: 0, 0xcf80, 0xd000, 0x100, 0x200), see tivo-image bolt/gpio-map.md.
 *
 *   echo "scan b" > /proc/bsc; cat /proc/bsc     # i2cdetect-style 1-byte read probe, 0x08-0x77
 *   echo "read e! 18 00 4" > /proc/bsc           # write reg byte, repeated start, read n (<=32)
 *   echo "rd b 50 16" > /proc/bsc                # plain read n bytes (no register write)
 *   buses: a=BSCA b=BSCB(AON) c=BSCC(AON) d=BSCD: configured or unused, idle.
 *          e=BSCE = Nexus I2C channel 4 (tuner: MN88436/MxL603), polled ~80/s by Nexus: refused unless "e!".
 *
 * Only reads go to devices; the only "write" phase is the 1-byte register pointer of "read".
 * Each op: wait until the controller is idle, save chip_address/cnt/ctl/ctlhi, run with
 * interrupts disabled in ctl (no IRQ to Nexus), restore. ~97.5 kHz (DIV_CLK + SCL_SEL 1).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/sched.h>

#define CHIP_ADDR	0x00
#define DATA_IN(i)	(0x04 + 4 * (i))
#define CNT		0x24
#define CTL		0x28
#define IIC_EN		0x2c
#define DATA_OUT(i)	(0x30 + 4 * (i))
#define CTLHI		0x50
#define SCL_PARAM	0x54

#define EN_ENABLE	0x01
#define EN_INTRP	0x02
#define EN_NOACK	0x04
#define DTF_WR		0
#define DTF_RD		1
#define DTF_WR_RD	3
#define CTL_SPEED	(0x80 | 0x10)	/* DIV_CLK | SCL_SEL=1: ~97.5 kHz */

static const struct { char id; unsigned long phys; const char *what; } buses[] = {
	{ 'a', 0xf040a300, "BSCA" },
	{ 'b', 0xf0417280, "BSCB (AON)" },
	{ 'c', 0xf0417300, "BSCC (AON)" },
	{ 'd', 0xf040a400, "BSCD" },
	{ 'e', 0xf040a500, "BSCE tuner (Nexus ch 4)" },
};
#define GUARDED 4	/* index that needs "x!" */
static void __iomem *base[ARRAY_SIZE(buses)];
static DEFINE_MUTEX(bsc_mutex);
static char *result;		/* text of the last op, shown by cat */
#define RESULT_SZ 4096

static inline u32 rd(int b, unsigned o) { return __raw_readl(base[b] + o); }
static inline void wr(int b, unsigned o, u32 v) { __raw_writel(v, base[b] + o); (void)__raw_readl(base[b] + o); }

/* returns 0 ok, -ENXIO no ack, -ETIMEDOUT, -EBUSY */
static int xfer(int b, u8 addr, const u8 *w, int wlen, u8 *r, int rlen)
{
	u32 s_ca, s_cnt, s_ctl, s_hi, en;
	int i, t, ret = 0, dtf;

	for (t = 0; rd(b, IIC_EN) & EN_ENABLE; t++) {	/* someone else mid-transfer */
		if (t > 2000) return -EBUSY;
		udelay(5);
	}
	/* save only now: the other user's transfer may have rewritten these while we waited */
	s_ca = rd(b, CHIP_ADDR); s_cnt = rd(b, CNT); s_ctl = rd(b, CTL); s_hi = rd(b, CTLHI);
	wr(b, IIC_EN, 0);
	wr(b, CTLHI, 0x40);				/* 32-bit data registers */
	wr(b, CHIP_ADDR, (addr << 1) | (wlen ? 0 : 1));
	for (i = 0; i < 8; i++) {
		u32 v = 0; int k;
		for (k = 0; k < 4; k++)
			if (4 * i + k < wlen) v |= (u32)w[4 * i + k] << (8 * k);
		if (4 * i < wlen) wr(b, DATA_IN(i), v);
	}
	if (wlen && rlen) { dtf = DTF_WR_RD; wr(b, CNT, wlen | (rlen << 6)); }
	else if (wlen)    { dtf = DTF_WR;    wr(b, CNT, wlen); }
	else              { dtf = DTF_RD;    wr(b, CNT, rlen); }
	wr(b, CTL, CTL_SPEED | dtf);			/* INT_EN off */
	wr(b, IIC_EN, EN_ENABLE);
	for (t = 0; !((en = rd(b, IIC_EN)) & EN_INTRP); t++) {
		if (t > 20000) { ret = -ETIMEDOUT; goto out; }	/* ~20 ms */
		udelay(1);
	}
	if (en & EN_NOACK) { ret = -ENXIO; goto out; }
	for (i = 0; i < rlen; i++)
		r[i] = rd(b, DATA_OUT(i / 4)) >> (8 * (i & 3));
out:
	wr(b, IIC_EN, 0);
	wr(b, CTL, s_ctl); wr(b, CTLHI, s_hi); wr(b, CNT, s_cnt); wr(b, CHIP_ADDR, s_ca);
	return ret;
}

static int bus_index(char c, int force)
{
	int i;
	for (i = 0; i < ARRAY_SIZE(buses); i++)
		if (buses[i].id == c)
			return (i == GUARDED && !force) ? -EPERM : i;
	return -EINVAL;
}

static ssize_t bsc_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char cmd[64], op[8], bus[4];
	unsigned int a = 0, reg = 0, n = 1;
	int b, p = 0, i, ret, force;
	u8 buf[32];
	size_t l = min(len, sizeof(cmd) - 1);

	if (copy_from_user(cmd, ubuf, l)) return -EFAULT;
	cmd[l] = 0;
	if (sscanf(cmd, "%7s %3s", op, bus) != 2) return -EINVAL;
	force = bus[1] == '!';
	b = bus_index(bus[0], force);
	if (b < 0) return b;

	mutex_lock(&bsc_mutex);
	if (!strcmp(op, "scan")) {
		p += scnprintf(result + p, RESULT_SZ - p, "%s @%08lx scan (1-byte read probe)\n     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f\n",
			       buses[b].what, buses[b].phys);
		for (a = 0; a < 0x80; a++) {
			if (!(a & 15)) p += scnprintf(result + p, RESULT_SZ - p, "%02x:", a);
			if (a < 0x08 || a > 0x77) {
				p += scnprintf(result + p, RESULT_SZ - p, "   ");
			} else {
				cond_resched();		/* on a hung bus every address busy-waits its full ~20 ms */
				ret = xfer(b, a, NULL, 0, buf, 1);
				if (!ret) p += scnprintf(result + p, RESULT_SZ - p, " %02x", a);
				else p += scnprintf(result + p, RESULT_SZ - p, ret == -ENXIO ? " --" : ret == -ETIMEDOUT ? " TT" : " BB");
			}
			if ((a & 15) == 15) p += scnprintf(result + p, RESULT_SZ - p, "\n");
		}
	} else if (!strcmp(op, "read") && sscanf(cmd, "%*s %*s %x %x %u", &a, &reg, &n) >= 2) {
		u8 r = reg;
		n = clamp(n, 1u, 32u);
		ret = xfer(b, a & 0x7f, &r, 1, buf, n);
		p += scnprintf(result + p, RESULT_SZ - p, "%s addr %02x reg %02x n %u: ", buses[b].what, a, reg, n);
		if (ret) p += scnprintf(result + p, RESULT_SZ - p, "error %d\n", ret);
		else { for (i = 0; i < n; i++) p += scnprintf(result + p, RESULT_SZ - p, "%02x ", buf[i]); p += scnprintf(result + p, RESULT_SZ - p, "\n"); }
	} else if (!strcmp(op, "rd") && sscanf(cmd, "%*s %*s %x %u", &a, &n) >= 1) {
		n = clamp(n, 1u, 32u);
		ret = xfer(b, a & 0x7f, NULL, 0, buf, n);
		p += scnprintf(result + p, RESULT_SZ - p, "%s addr %02x rd n %u: ", buses[b].what, a, n);
		if (ret) p += scnprintf(result + p, RESULT_SZ - p, "error %d\n", ret);
		else { for (i = 0; i < n; i++) p += scnprintf(result + p, RESULT_SZ - p, "%02x ", buf[i]); p += scnprintf(result + p, RESULT_SZ - p, "\n"); }
	} else {
		mutex_unlock(&bsc_mutex);
		return -EINVAL;
	}
	mutex_unlock(&bsc_mutex);
	return len;
}

static int bsc_show(struct seq_file *m, void *v)
{
	int b;
	mutex_lock(&bsc_mutex);
	seq_puts(m, result);
	for (b = 0; b < ARRAY_SIZE(buses); b++)
		seq_printf(m, "[%c] %-24s ca=%08x cnt=%08x ctl=%08x en=%08x ctlhi=%08x\n", buses[b].id, buses[b].what,
			   rd(b, CHIP_ADDR), rd(b, CNT), rd(b, CTL), rd(b, IIC_EN), rd(b, CTLHI));
	mutex_unlock(&bsc_mutex);
	return 0;
}
static int bsc_open(struct inode *i, struct file *f) { return single_open(f, bsc_show, NULL); }
static const struct file_operations bsc_fops = {
	.owner = THIS_MODULE, .open = bsc_open, .read = seq_read, .write = bsc_write,
	.llseek = seq_lseek, .release = single_release,
};

static int __init bsc_init(void)
{
	int b;
	result = kzalloc(RESULT_SZ, GFP_KERNEL);
	if (!result) return -ENOMEM;
	for (b = 0; b < ARRAY_SIZE(buses); b++) {
		base[b] = ioremap(buses[b].phys, 0x58);
		if (!base[b]) goto fail;
	}
	proc_create("bsc", 0600, NULL, &bsc_fops);
	return 0;
fail:
	while (b--) iounmap(base[b]);
	kfree(result);
	return -ENOMEM;
}
static void __exit bsc_exit(void)
{
	int b;
	remove_proc_entry("bsc", NULL);
	for (b = 0; b < ARRAY_SIZE(buses); b++) iounmap(base[b]);
	kfree(result);
}
module_init(bsc_init);
module_exit(bsc_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt read-only BSC (I2C) scanner");
