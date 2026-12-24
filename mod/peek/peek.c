/*
 * peek: read-only register / kernel-memory inspector for the TiVo Bolt (BCM7439B0).
 *
 *   echo "f040a300 16" > /proc/peek; cat /proc/peek    # 0x16 words of phys regs (0xf0000000-0xf1ffffff)
 *   echo "sym sys_ptrace 2" > /proc/peek               # words at a kallsyms symbol (kernel memory); the Bolt's
 *                                                      # kallsyms has text symbols only
 *
 * A word that can't be read shows as --------: an unimplemented register, or unmapped memory. Every cat reads again.
 * Beware read side effects on some registers (RX FIFOs, clear-on-read status).
 *
 * Unimplemented registers: the bus answers with an error, which reaches the CPU twice, as an interrupt and as an imprecise
 * abort. The kernel's abort handler (brcmstb_bus_error_handler) only accepts the abort if the bus arbiter still holds the
 * record of the error, but the interrupt's handler gets there first and clears it. So: "Unhandled fault", oops, and TiVo's
 * kernel panics on an oops. While we read, we put our own handler in the kernel's fault table (fsr_info). It takes the
 * aborts of our reads and passes any other on. Each word is read alone, with interrupts off and barriers around it, so an
 * abort in that window is ours. fsr_info is static: locate() gets its address from do_DataAbort's code, and checks it.
 *
 * Not covered: a read that the bus never answers. That still hangs the CPU.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/kallsyms.h>
#include <linux/ctype.h>
#include <linux/delay.h>
#include <linux/workqueue.h>
#include <linux/sched.h>
#include <linux/irqflags.h>
#include <asm/ptrace.h>
#include <asm/barrier.h>

#define REG_LO 0xf0000000UL
#define REG_HI 0xf2000000UL
#define MAXW   1024

static DEFINE_MUTEX(peek_mutex);
static unsigned long req_addr = 0xf040a600;	/* GIO bank 0 (DT gpio@f040a600) */
static unsigned int req_count = 0x18;
static int req_is_sym;
static char req_sym[KSYM_NAME_LEN];

/* ---- reads that survive a bus error ---- */

typedef int (*fault_fn)(unsigned long addr, unsigned int fsr, struct pt_regs *regs);
struct fsr_info { fault_fn fn; int sig, code; const char *name; };	/* arch/arm/mm/fault.c */
#define F_SYNC	8		/* external abort on non-linefetch: at the instruction itself */
#define F_ASYNC	22		/* imprecise external abort: some time later */
#define FSR_ASYNC (1 << 10)

static struct fsr_info *fsr_info;
static fault_fn orig_sync, orig_async;

/* the bus arbiter's record of the last error */
#define ARB_BASE	0xf0400000	/* DT gisb-arb@f0400000 */
#define ARB_ERR_CLR	0x7e4
#define ARB_ERR_ADDR	0x7ec
#define ARB_ERR_STATUS	0x7f4
#define ERR_VALID	(1 << 0)
#define ERR_TIMEOUT	(1 << 12)
static void __iomem *arb;

static struct { int cpu; unsigned hits; unsigned long pc; } guard = { .cpu = -1 };	/* the read in progress */

static int on_abort(unsigned long addr, unsigned int fsr, struct pt_regs *regs)
{
	int async = !!(fsr & FSR_ASYNC);
	if (ACCESS_ONCE(guard.cpu) != smp_processor_id() || (!async && regs->ARM_pc != guard.pc))
		return (async ? orig_async : orig_sync)(addr, fsr, regs);
	guard.hits++;
	if (!async) regs->ARM_pc += 4;		/* step over our load. An imprecise abort returns to where it interrupted us */
	return 0;
}

static int fault_name_is(int nr, const char *want)
{
	char name[40];
	const char *p;
	if (probe_kernel_read(&p, &fsr_info[nr].name, sizeof(p)) || probe_kernel_read(name, p, sizeof(name))) return 0;
	name[sizeof(name) - 1] = 0;
	return !strcmp(name, want);
}

/* find fsr_info: do_DataAbort loads its address with movw/movt ip, then the handler with ldr r5, [ip, lr, lsl #4] */
static int locate(void)
{
	const u32 *op = (const u32 *)kallsyms_lookup_name("do_DataAbort");
	unsigned long bad = kallsyms_lookup_name("do_bad"), bus = kallsyms_lookup_name("brcmstb_bus_error_handler");
	u32 a;

	if (!op || !bad || !bus || (op[3] & 0xfff0f000) != 0xe300c000 || (op[5] & 0xfff0f000) != 0xe340c000 || op[8] != 0xe79c520e)
		goto unknown;
	a = (op[3] & 0xfff) | (op[3] >> 4 & 0xf000) | (op[5] & 0xfff) << 16 | (op[5] >> 4 & 0xf000) << 16;
	fsr_info = (struct fsr_info *)a;
	if (probe_kernel_read(&orig_sync, &fsr_info[F_SYNC].fn, 4) || probe_kernel_read(&orig_async, &fsr_info[F_ASYNC].fn, 4) ||
	    (unsigned long)orig_sync != bad || (unsigned long)orig_async != bus ||
	    !fault_name_is(F_SYNC, "external abort on non-linefetch") || !fault_name_is(F_ASYNC, "imprecise external abort"))
		goto unknown;
	return 0;
unknown:
	pr_err("peek: the kernel's fault table isn't where or what we expect\n");
	return -EINVAL;
}

static inline u32 cpsr(void) { u32 v; asm volatile("mrs %0, cpsr" : "=r" (v) : : "memory"); return v; }

enum { OK, ABORT, TIMEOUT, MASKED };
static int read_word(void __iomem *p, u32 phys, u32 *val)
{
	unsigned long flags;
	u32 v, t, st, was;
	int ret = OK;

	local_irq_save(flags);
	/* Interrupt entry masks imprecise aborts, and a task switch doesn't restore that bit, so it can be set or clear here. While
	 * it is set, the abort of our read would wait and hit someone else. local_irq_restore() doesn't touch it: we put it back */
	was = cpsr() & PSR_A_BIT;
	asm volatile("cpsie a" : : : "memory");
	if (cpsr() & PSR_A_BIT) { local_irq_restore(flags); return MASKED; }	/* not ours to change */
	dsb(); isb();				/* anything still on its way is not ours */
	guard.hits = 0;
	ACCESS_ONCE(guard.cpu) = smp_processor_id();
	asm volatile("	adr	%1, 1f\n"
		     "	str	%1, [%3]\n"
		     "	dsb\n"
		     "1:	ldr	%0, [%2]\n"
		     "	dsb\n"			/* the load is done, so its abort has been raised */
		     "	isb\n"
		     : "=&r" (v), "=&r" (t) : "r" (p), "r" (&guard.pc) : "memory");
	udelay(2);
	ACCESS_ONCE(guard.cpu) = -1;
	if (guard.hits) {
		ret = ABORT;
		/* clear the record, as the kernel does, or the pending interrupt logs a line for every word */
		st = __raw_readl(arb + ARB_ERR_STATUS);
		if ((st & ERR_VALID) && __raw_readl(arb + ARB_ERR_ADDR) == phys) {
			if (st & ERR_TIMEOUT) ret = TIMEOUT;
			__raw_writel(1, arb + ARB_ERR_CLR);
			dsb();
		}
	}
	if (was) asm volatile("cpsid a" : : : "memory");
	local_irq_restore(flags);
	*val = v;
	return ret;
}

struct job { u32 phys; unsigned n, aborts, timeouts; void __iomem *p; u32 *w; u8 *bad; };
#define MAX_TIMEOUTS 8		/* in a row: the block has no clock, don't wait for all of it */

/* on CPU 0, which gets the bus error interrupt: with interrupts off, its handler can't get in between */
static long read_block(void *arg)
{
	struct job *j = arg;
	unsigned i, row = 0;
	long rc = 0;

	fsr_info[F_SYNC].fn = on_abort; fsr_info[F_ASYNC].fn = on_abort;
	smp_wmb();
	for (i = 0; i < j->n && row < MAX_TIMEOUTS; i++) {
		j->bad[i] = read_word(j->p + 4 * i, j->phys + 4 * i, &j->w[i]);
		if (j->bad[i] == MASKED) { rc = -EPERM; break; }
		row = j->bad[i] == TIMEOUT ? row + 1 : 0;
		j->aborts += j->bad[i] == ABORT; j->timeouts += j->bad[i] == TIMEOUT;
		cond_resched();
	}
	fsr_info[F_SYNC].fn = orig_sync; fsr_info[F_ASYNC].fn = orig_async;
	j->n = i;
	return rc;
}

static void show_regs_at(struct seq_file *m, u32 phys, unsigned n)
{
	struct job j = { .phys = phys, .n = n };
	unsigned i;
	long rc = -ENOMEM;

	j.p = ioremap(phys, n * 4);
	j.w = kcalloc(n, 4, GFP_KERNEL);
	j.bad = kzalloc(n, GFP_KERNEL);
	if (j.p && j.w && j.bad) rc = work_on_cpu(0, read_block, &j);
	if (rc) seq_printf(m, "can't read %08x: error %ld\n", phys, rc);
	else {
		for (i = 0; i < j.n; i++) {
			if (!(i & 3)) seq_printf(m, "%08x:", phys + 4 * i);
			if (j.bad[i]) seq_puts(m, " --------");
			else seq_printf(m, " %08x", j.w[i]);
			if ((i & 3) == 3 || i == j.n - 1) seq_putc(m, '\n');
		}
		if (j.aborts || j.timeouts) seq_printf(m, "bus errors: %u not implemented, %u timed out\n", j.aborts, j.timeouts);
		if (j.n < n) seq_printf(m, "stopped after %u timeouts in a row: is the block's clock on?\n", MAX_TIMEOUTS);
	}
	kfree(j.bad); kfree(j.w);
	if (j.p) iounmap(j.p);
}

static int peek_show(struct seq_file *m, void *v)
{
	unsigned int i;
	u32 w;
	mutex_lock(&peek_mutex);
	if (req_is_sym) {
		unsigned long a = kallsyms_lookup_name(req_sym);
		if (!a) {
			seq_printf(m, "symbol %s not found\n", req_sym);
		} else {
			seq_printf(m, "%s = %08lx\n", req_sym, a);
			for (i = 0; i < req_count; i++) {
				if (!(i & 3)) seq_printf(m, "%08lx:", a + 4 * i);
				if (probe_kernel_read(&w, (void *)(a + 4 * i), 4)) seq_puts(m, " --------");
				else seq_printf(m, " %08x", w);
				if ((i & 3) == 3 || i == req_count - 1) seq_putc(m, '\n');
			}
		}
	} else {
		show_regs_at(m, req_addr, req_count);
	}
	mutex_unlock(&peek_mutex);
	return 0;
}

static ssize_t peek_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char buf[KSYM_NAME_LEN + 32], name[KSYM_NAME_LEN];
	unsigned long a; unsigned int c = 1;
	size_t n = min(len, sizeof(buf) - 1);

	if (copy_from_user(buf, ubuf, n))
		return -EFAULT;
	buf[n] = 0;
	mutex_lock(&peek_mutex);
	if (sscanf(buf, "sym %127s %x", name, &c) >= 1) {
		strlcpy(req_sym, name, sizeof(req_sym));
		req_is_sym = 1;
		req_count = clamp(c, 1u, 256u);
	} else if (sscanf(buf, "%lx %x", &a, &c) >= 1) {
		a &= ~3UL;
		if (a < REG_LO || a >= REG_HI) { mutex_unlock(&peek_mutex); return -EINVAL; }
		c = clamp(c, 1u, (unsigned int)MAXW);
		if (a + 4 * c > REG_HI) c = (REG_HI - a) / 4;
		req_addr = a; req_count = c; req_is_sym = 0;
	} else {
		mutex_unlock(&peek_mutex);
		return -EINVAL;
	}
	mutex_unlock(&peek_mutex);
	return len;
}

/* sized for MAXW words (46 bytes per 4 words): a too small seq buffer would re-run show and read the registers again */
static int peek_open(struct inode *i, struct file *f) { return single_open_size(f, peek_show, NULL, 16384); }
static const struct file_operations peek_fops = {
	.owner = THIS_MODULE, .open = peek_open, .read = seq_read, .write = peek_write,
	.llseek = seq_lseek, .release = single_release,
};

static int __init peek_init(void)
{
	int rc = locate();
	if (rc) return rc;
	arb = ioremap(ARB_BASE, 0x800);
	if (!arb) return -ENOMEM;
	if (!proc_create("peek", 0600, NULL, &peek_fops)) { iounmap(arb); return -ENOMEM; }
	return 0;
}
static void __exit peek_exit(void)
{
	remove_proc_entry("peek", NULL);
	synchronize_sched();		/* a CPU that took an abort of its own during a read may still be in on_abort() */
	iounmap(arb);
}
module_init(peek_init);
module_exit(peek_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt read-only register/kernel peek");
