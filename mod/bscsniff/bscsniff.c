/*
 * bscsniff: passive logger for one BSC (I2C master) channel driven by Nexus. A kthread polls the
 * controller's registers every ~10-20 us for `secs` seconds (read-only; these registers have no
 * read side effects) and records every transfer:
 *   start  (IIC_EN.ENABLE 0->1): CHIP_ADDR, CNT, CTL, DATA_IN0..7  (address, lengths, type, bytes out)
 *   finish (IIC_EN.INTRP  0->1): IIC_EN (NOACK bit), DATA_OUT0..7   (bytes in), DATA_IN0..2 (bytes out again, so a
 *                                finish whose start was missed is still a whole transfer)
 *   late finish (ENABLE 1->0, INTRP never seen): the same, after Nexus's ISR has cleared the flags. The data registers
 *                                still hold this transfer until the next one, but the NOACK bit is gone.
 * Default base = BSCE 0xf040a500 = tuner bus (Nexus I2C channel 4). Starts on load; `cat /proc/bscsniff`
 * gives raw 72-byte records (decode on the PC). Params: base=0xf040a500 secs=20 busy=0.
 * busy=1: poll without sleeping, thread pinned to CPU 1, cond_resched() every 256 polls, secs capped at 10. When other work
 * wants CPU 1 it is off for a whole time slice (10 ms, up to ~70 transfers): 22-28% missed during channel changes on the VOX.
 * A transfer takes ~60-90 us and the next can start under 30 us later. A poller held up for longer than that misses the
 * pause, or a whole transfer. "gaps" in the closing kernel message counts the polls that came over 20 us after the one
 * before: with 0, nothing was missed. Sleep mode always has some. mod/i2clog hooks the driver instead: no such limit.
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
	u32 kind;		/* START, FINISH or LATE, plus HAS_IN and STALE */
	u32 ca, cnt, ctl, en;
	u32 d[8];		/* start: DATA_IN0..7; finish: DATA_OUT0..7 */
	u32 in[3];		/* finish: DATA_IN0..2 */
};
#define START	1
#define FINISH	2
#define LATE	3
#define HAS_IN	0x100		/* in[] is filled (captures from before it existed have zeros there) */
#define STALE	0x200		/* copied so late that the registers may already be the next transfer's */
#define GAP_NS	20000
#define NREC 32768
static struct rec *ring;
static unsigned nrec, polls, nstart, nfin, nlate, gaps, full;
static void __iomem *p;
static struct task_struct *th;
static volatile int done;

static inline u32 rd(unsigned o) { return __raw_readl(p + o); }

static void add(u32 kind, u32 en, s64 polled)
{
	struct rec *r;
	int i;
	if (nrec >= NREC) { full++; return; }
	r = &ring[nrec++];
	r->ns = ktime_to_ns(ktime_get());
	r->kind = kind; r->en = en;
	r->ca = rd(CHIP_ADDR); r->cnt = rd(CNT); r->ctl = rd(CTL);
	for (i = 0; i < 8; i++) r->d[i] = rd(kind == START ? DATA_IN(i) : DATA_OUT(i));
	if (kind != START) {
		for (i = 0; i < 3; i++) r->in[i] = rd(DATA_IN(i));
		r->kind |= HAS_IN;
	}
	if (kind == LATE && rd(IIC_EN) & EN_ENABLE) r->kind |= STALE;	/* the next one has begun */
	if (ktime_to_ns(ktime_get()) - polled > GAP_NS) r->kind |= STALE;
}

static int sniff_thread(void *unused)
{
	s64 now = ktime_to_ns(ktime_get()), last = now, end = now + (s64)secs * NSEC_PER_SEC;
	u32 prev = rd(IIC_EN), en;
	int open = 0;		/* start seen, finish not yet */
	while (!kthread_should_stop() && (now = ktime_to_ns(ktime_get())) < end) {
		if (now - last > GAP_NS) gaps++;
		last = now;
		en = rd(IIC_EN);
		polls++;
		/* the done flag gone with ENABLE still set = we missed the pause, this is the next one */
		if ((en & EN_ENABLE) && (!(prev & EN_ENABLE) || (prev & ~en & EN_INTRP))) { add(START, en, now); nstart++; open = 1; }
		if ((en & EN_INTRP) && !(prev & EN_INTRP)) { add(FINISH, en, now); nfin++; open = 0; }
		else if (open && !(en & EN_ENABLE)) { add(LATE, en, now); nlate++; open = 0; }
		prev = en;
		if (!busy)
			usleep_range(10, 20);
		else if (!(polls & 255))
			cond_resched();
	}
	done = 1;
	printk(KERN_INFO "bscsniff: %08lx done (%s), %u records (%u starts, %u finishes, %u late), %u gaps, %u lost (buffer full), %u polls in %d s = %u/s\n",
	       base, busy ? "busy" : "sleep", nrec, nstart, nfin, nlate, gaps, full, polls, secs, polls / secs);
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
