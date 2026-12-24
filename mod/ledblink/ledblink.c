/*
 * ledblink: blink the TiVo Bolt's front LEDs by writing the AON GPIO bank 0 DATA register directly.
 * Mapped 2026-12-20 with gpiowatch (tivo-image bolt/gpio-map.md): green "awake" LED = aon0 bit 11,
 * yellow activity LED = aon0 bit 13, both active-high outputs. Bank: 0xf0417400 (DT gpio@f0417400),
 * DATA +0x04, IODIR +0x08 (1 = input).
 *
 * On load: `count` cycles of `ms` each, alternating green on/yellow off, then green off/yellow on;
 * then both bits are restored to their state before the test. Only bits 11 and 13 are ever changed
 * (read-modify-write with IRQs off). Refuses to run unless both are configured as outputs.
 * Params: count=10 (1-100) ms=500 (1-5000) mode=0 (0 alternate, 1 green only, 2 yellow only)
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
#define GREEN		(1u << 11)
#define YELLOW		(1u << 13)
#define MASK		(GREEN | YELLOW)

static int count = 10;
module_param(count, int, 0444);
static int ms = 500;
module_param(ms, int, 0444);
static int mode;
module_param(mode, int, 0444);

static void __iomem *p;
static DEFINE_SPINLOCK(lock);

static void set_leds(u32 val)	/* val: only MASK bits are used */
{
	unsigned long flags;
	u32 d;
	spin_lock_irqsave(&lock, flags);
	d = __raw_readl(p + DATA);
	__raw_writel((d & ~MASK) | (val & MASK), p + DATA);
	(void)__raw_readl(p + DATA);
	spin_unlock_irqrestore(&lock, flags);
}

static int __init ledblink_init(void)
{
	u32 dir, orig, a, b;
	int i;

	if (count < 1 || count > 100 || ms < 1 || ms > 5000) {	/* insmod blocks for 2 * count * ms, and msleep(-1) is 49 days */
		printk(KERN_ERR "ledblink: count must be 1-100 and ms 1-5000\n");
		return -EINVAL;
	}
	p = ioremap(AON0_PHYS, 0x20);
	if (!p) return -ENOMEM;
	dir = __raw_readl(p + IODIR);
	orig = __raw_readl(p + DATA);
	if (dir & MASK) {
		printk(KERN_ERR "ledblink: IODIR=%08x: LED bits not outputs, refusing\n", dir);
		iounmap(p);
		return -EINVAL;
	}
	switch (mode) {
	case 1:  a = GREEN;  b = 0;      break;
	case 2:  a = YELLOW; b = 0;      break;
	default: a = GREEN;  b = YELLOW; break;
	}
	printk(KERN_INFO "ledblink: aon0 DATA=%08x IODIR=%08x, %d cycles of %d ms, mode %d\n", orig, dir, count, ms, mode);
	for (i = 0; i < count; i++) {
		set_leds(a);
		msleep(ms);
		set_leds(b);
		msleep(ms);
	}
	set_leds(orig);
	printk(KERN_INFO "ledblink: done, aon0 DATA=%08x (LED bits restored to %08x)\n", __raw_readl(p + DATA), orig & MASK);
	iounmap(p);
	return 0;
}
static void __exit ledblink_exit(void) { }
module_init(ledblink_init);
module_exit(ledblink_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Blink the TiVo Bolt front LEDs (aon0 bits 11/13)");
