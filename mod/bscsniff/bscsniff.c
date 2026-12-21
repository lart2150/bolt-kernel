/*
 * bscsniff: passive logger for one BSC (I2C master) channel driven by Nexus. A kthread polls the
 * controller's registers every ~10-20 us for `secs` seconds (read-only; these registers have no
 * read side effects) and records every transfer:
 *   start  (IIC_EN.ENABLE 0->1): CHIP_ADDR, CNT, CTL, DATA_IN0..7  (address, lengths, type, bytes out)
 *   finish (IIC_EN.INTRP  0->1): IIC_EN (NOACK bit), DATA_OUT0..7   (bytes in)
 * Default base = BSCE 0xf040a500 = tuner bus (Nexus I2C channel 4). Starts on load; `cat /proc/bscsniff`
 * gives raw 72-byte records (decode on the PC). Params: base=0xf040a500 secs=20 busy=0.
 * busy=1: poll without sleeping (catches every ~55 us transfer), thread pinned to CPU 1, cond_resched()
 * every 256 polls, secs capped at 10.
 * Transfers shorter than the poll interval can be missed; a ~1-byte transfer at ~100 kHz takes ~200 us.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/proc_fs.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/cpumask.h>

static ulong base = 0xf040a500;
module_param(base, ulong, 0444);
static int secs = 20;
module_param(secs, int, 0444);
static int busy;
module_param(busy, int, 0444);

#define CHIP_ADDR 0x00
#define DATA_IN(i) (0x04 + 4 * (i))
#define CNT 0x24
#define CTL 0x28
#define IIC_EN 0x2c
#define DATA_OUT(i) (0x30 + 4 * (i))
#define EN_ENABLE 0x01
#define EN_INTRP 0x02

struct rec {			/* 72 bytes */
	s64 ns;
	u32 kind;		/* 1 = start, 2 = finish */
	u32 ca, cnt, ctl, en;
	u32 d[8];		/* start: DATA_IN0..7; finish: DATA_OUT0..7 */
	u32 pad[3];
};
#define NREC 32768
static struct rec *ring;
static unsigned nrec, polls, nstart, nfin;
static void __iomem *p;
static struct task_struct *th;
static volatile int done;

static inline u32 rd(unsigned o) { return __raw_readl(p + o); }

static void add(u32 kind, u32 en)
{
	struct rec *r;
	int i;
	if (nrec >= NREC) return;
	r = &ring[nrec++];
	r->ns = ktime_to_ns(ktime_get());
	r->kind = kind; r->en = en;
	r->ca = rd(CHIP_ADDR); r->cnt = rd(CNT); r->ctl = rd(CTL);
	for (i = 0; i < 8; i++) r->d[i] = rd(kind == 1 ? DATA_IN(i) : DATA_OUT(i));
}

static int sniff_thread(void *unused)
{
	s64 end = ktime_to_ns(ktime_get()) + (s64)secs * NSEC_PER_SEC;	/* not jiffies: device HZ != our CONFIG_HZ */
	u32 prev = rd(IIC_EN), en;
	while (!kthread_should_stop() && ktime_to_ns(ktime_get()) < end) {
		en = rd(IIC_EN);
		polls++;
		if ((en & EN_ENABLE) && !(prev & EN_ENABLE)) { add(1, en); nstart++; }
		if ((en & EN_INTRP) && !(prev & EN_INTRP)) { add(2, en); nfin++; }
		prev = en;
		if (!busy)
			usleep_range(10, 20);
		else if (!(polls & 255))
			cond_resched();
	}
	done = 1;
	printk(KERN_INFO "bscsniff: %08lx done (%s), %u records (%u starts, %u finishes), %u polls in %d s = %u/s\n",
	       base, busy ? "busy" : "sleep", nrec, nstart, nfin, polls, secs, polls / secs);
	while (!kthread_should_stop()) msleep(100);
	return 0;
}

static ssize_t d_read(struct file *f, char __user *u, size_t n, loff_t *pos)
{
	if (!done) return -EBUSY;
	return simple_read_from_buffer(u, n, pos, ring, nrec * sizeof(struct rec));
}
static const struct file_operations fops = { .owner = THIS_MODULE, .read = d_read };

static int __init bscsniff_init(void)
{
	if (secs < 1 || secs > 120 || (busy && secs > 10)) return -EINVAL;
	ring = vzalloc(sizeof(struct rec) * NREC);
	if (!ring) return -ENOMEM;
	p = ioremap(base, 0x58);
	if (!p) { vfree(ring); return -ENOMEM; }
	proc_create("bscsniff", 0400, NULL, &fops);
	th = kthread_create(sniff_thread, NULL, "bscsniff");
	if (!IS_ERR(th)) {
		if (busy && num_online_cpus() > 1)
			kthread_bind(th, 1);
		wake_up_process(th);
	}
	if (IS_ERR(th)) { remove_proc_entry("bscsniff", NULL); iounmap(p); vfree(ring); return PTR_ERR(th); }
	printk(KERN_INFO "bscsniff: watching %08lx for %d s (%s)\n", base, secs, busy ? "busy, cpu1" : "sleep");
	return 0;
}
static void __exit bscsniff_exit(void)
{
	kthread_stop(th);
	remove_proc_entry("bscsniff", NULL);
	iounmap(p);
	vfree(ring);
}
module_init(bscsniff_init);
module_exit(bscsniff_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Passive BSC (I2C) transfer logger for Nexus-owned channels (Bolt tuner bus)");
