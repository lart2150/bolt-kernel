/*
 * gpiowatch: log every change of the BCM7439B0 (TiVo Bolt) GPIO banks' DATA / IODIR registers (read-only).
 * A 10 ms timer samples GIO banks 0xf040a600-a69f and AON 0xf0417400-743f; every
 * changed bit is logged as "t=<ms> <bank>.<bit> (TiVo pin N) DATA|DIR old->new" into a ring
 * shown by `cat /proc/gpiowatch` (pins in ignore= are only counted), with per-pin change counts (pins muxed to LED/IR functions
 * toggle on their own and show high counts). `echo clear > /proc/gpiowatch` resets.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

struct bank { const char *name; unsigned long phys; int tivo_base; void __iomem *p; u32 data, dir; unsigned cnt[32]; };
/* Bolt (BCM7439B0): Magnum bank order from bcmdriver.ko's table (index 0..4 = a600 a620 a680 a640 a660),
 * all inside DT gpio@f040a600 (0xa0) / gpio@f0417400 (0x40). "TiVo pin" = 32 * table index + bit. */
static struct bank banks[] = {
	{ "gio0", 0xf040a600, 0 },   { "gio1", 0xf040a620, 32 },  { "gio2", 0xf040a680, 64 },
	{ "gio3", 0xf040a640, 96 },  { "gio4", 0xf040a660, 128 },
	{ "aon0", 0xf0417400, 160 }, { "aon1", 0xf0417420, 192 },
};
#define NB ARRAY_SIZE(banks)
#define RING 512
static struct { unsigned long t; u8 b, bit, kind, nv; } ring[RING];
static unsigned rhead, rcount;
static DEFINE_SPINLOCK(lock);
static struct timer_list tmr;
static unsigned long t0;
static int period_ms = 10;
module_param(period_ms, int, 0444);
static int ignore[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };	/* TiVo pin numbers: counted, not logged */
static int nignore = 0;
module_param_array(ignore, int, &nignore, 0444);

static int ignored(int pin)
{
	int i;
	for (i = 0; i < nignore; i++)
		if (ignore[i] == pin) return 1;
	return 0;
}

static void sample(unsigned long unused)
{
	int b, i;
	unsigned long flags;
	spin_lock_irqsave(&lock, flags);
	for (b = 0; b < NB; b++) {
		u32 d = __raw_readl(banks[b].p + 4), r = __raw_readl(banks[b].p + 8);
		u32 cd = d ^ banks[b].data, cr = r ^ banks[b].dir;
		for (i = 0; i < 32; i++) {
			int k;
			for (k = 0; k < 2; k++) {
				u32 c = k ? cr : cd;
				if (!(c & (1u << i))) continue;
				if (!k) banks[b].cnt[i]++;
				if (ignored(banks[b].tivo_base + i)) continue;
				ring[rhead].t = jiffies - t0; ring[rhead].b = b; ring[rhead].bit = i;
				ring[rhead].kind = k; ring[rhead].nv = ((k ? r : d) >> i) & 1;
				rhead = (rhead + 1) % RING; if (rcount < RING) rcount++;
			}
		}
		banks[b].data = d; banks[b].dir = r;
	}
	spin_unlock_irqrestore(&lock, flags);
	mod_timer(&tmr, jiffies + max_t(unsigned long, 1, msecs_to_jiffies(period_ms)));
}

static int show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned i, start;
	int b, k;
	spin_lock_irqsave(&lock, flags);
	seq_printf(m, "now t=%u ms, %u events (ring %d)\n", jiffies_to_msecs(jiffies - t0), rcount, RING);
	for (b = 0; b < NB; b++)
		seq_printf(m, "%-7s DATA=%08x IODIR=%08x (1=in)\n", banks[b].name, banks[b].data, banks[b].dir);
	start = (rhead + RING - rcount) % RING;
	for (i = 0; i < rcount; i++) {
		unsigned j = (start + i) % RING;
		seq_printf(m, "t=%8u %s.%-2u (pin %3d) %s -> %u\n", jiffies_to_msecs(ring[j].t),
			   banks[ring[j].b].name, ring[j].bit, banks[ring[j].b].tivo_base + ring[j].bit,
			   ring[j].kind ? "DIR " : "DATA", ring[j].nv);
	}
	seq_puts(m, "toggle counts (DATA):\n");
	for (b = 0; b < NB; b++)
		for (k = 0; k < 32; k++)
			if (banks[b].cnt[k])
				seq_printf(m, "  %s.%u (pin %d): %u\n", banks[b].name, k, banks[b].tivo_base + k, banks[b].cnt[k]);
	spin_unlock_irqrestore(&lock, flags);
	return 0;
}
static ssize_t wr(struct file *f, const char __user *u, size_t n, loff_t *p)
{
	unsigned long flags; int b;
	spin_lock_irqsave(&lock, flags);
	rcount = 0; for (b = 0; b < NB; b++) memset(banks[b].cnt, 0, sizeof(banks[b].cnt));
	spin_unlock_irqrestore(&lock, flags);
	return n;
}
static int op(struct inode *i, struct file *f) { return single_open(f, show, NULL); }
static const struct file_operations fops = { .owner = THIS_MODULE, .open = op, .read = seq_read, .write = wr, .llseek = seq_lseek, .release = single_release };

static int __init gw_init(void)
{
	int b;
	for (b = 0; b < NB; b++) {
		banks[b].p = ioremap(banks[b].phys, 0x20);
		if (!banks[b].p) { while (b--) iounmap(banks[b].p); return -ENOMEM; }
		banks[b].data = __raw_readl(banks[b].p + 4); banks[b].dir = __raw_readl(banks[b].p + 8);
	}
	t0 = jiffies;
	setup_timer(&tmr, sample, 0);
	mod_timer(&tmr, jiffies + 1);
	proc_create("gpiowatch", 0644, NULL, &fops);
	return 0;
}
static void __exit gw_exit(void)
{
	int b;
	remove_proc_entry("gpiowatch", NULL);
	del_timer_sync(&tmr);
	for (b = 0; b < NB; b++) iounmap(banks[b].p);
}
module_init(gw_init);
module_exit(gw_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt GPIO change logger");
