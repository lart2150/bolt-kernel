/*
 * ledprobe: find the Bolt's red (recording) and transfer LEDs. Pulses ONE aon0 GPIO output bit
 * (0xf0417400 bank, DATA +4, IODIR +8): `pulses` x (on `on_ms`, off `off_ms`), then restores it to 0.
 * Allowlist = bits 9, 15, 16 (aon0 outputs that read 0 at rest, 2026-12-20). Refuses unless the bit is
 * an output and currently 0. Read-modify-write of that bit only, IRQs off.
 * Params: bit=<9|15|16> pulses=3 (1-100) on_ms=2000 off_ms=1000 (1-10000)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/spinlock.h>

#define AON0_PHYS	0xf0417400
#define DATA		0x04
#define IODIR		0x08

static int bit = -1;
module_param(bit, int, 0444);
static int pulses = 3;
module_param(pulses, int, 0444);
static int on_ms = 2000;
module_param(on_ms, int, 0444);
static int off_ms = 1000;
module_param(off_ms, int, 0444);

static void __iomem *p;
static DEFINE_SPINLOCK(lock);

static void set_bit_to(u32 m, int v)
{
	unsigned long flags;
	u32 d;
	spin_lock_irqsave(&lock, flags);
	d = __raw_readl(p + DATA);
	__raw_writel(v ? (d | m) : (d & ~m), p + DATA);
	(void)__raw_readl(p + DATA);
	spin_unlock_irqrestore(&lock, flags);
}

static int __init ledprobe_init(void)
{
	u32 m, dir, d;
	int i;

	if (bit != 9 && bit != 15 && bit != 16) {
		printk(KERN_ERR "ledprobe: bit=%d not in allowlist {9,15,16}\n", bit);
		return -EINVAL;
	}
	if (pulses < 1 || pulses > 100 || on_ms < 1 || on_ms > 10000 || off_ms < 1 || off_ms > 10000) {	/* msleep(-1) is 49 days */
		printk(KERN_ERR "ledprobe: pulses must be 1-100, on_ms and off_ms 1-10000\n");
		return -EINVAL;
	}
	m = 1u << bit;
	p = ioremap(AON0_PHYS, 0x20);
	if (!p) return -ENOMEM;
	dir = __raw_readl(p + IODIR);
	d = __raw_readl(p + DATA);
	if ((dir & m) || (d & m)) {
		printk(KERN_ERR "ledprobe: bit %d IODIR=%08x DATA=%08x: not an output at 0, refusing\n", bit, dir, d);
		iounmap(p);
		return -EINVAL;
	}
	printk(KERN_INFO "ledprobe: aon0 bit %d, %d x (%d on / %d off) ms\n", bit, pulses, on_ms, off_ms);
	for (i = 0; i < pulses; i++) {
		set_bit_to(m, 1);
		msleep(on_ms);
		set_bit_to(m, 0);
		msleep(off_ms);
	}
	printk(KERN_INFO "ledprobe: done, aon0 DATA=%08x\n", __raw_readl(p + DATA));
	iounmap(p);
	return 0;
}
static void __exit ledprobe_exit(void) { }
module_init(ledprobe_init);
module_exit(ledprobe_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Pulse one allowlisted aon0 GPIO output to find the Bolt's red/transfer LEDs");
