/*
 * i2clog: log every I2C transfer Nexus makes on one channel (default 4, the tuner bus) by wrapping the driver's own
 * read and write functions. No polling, so nothing is missed, it runs as long as you like and costs next to nothing.
 * Nothing is injected or changed. Decode on the PC with tools/i2clog.py. mod/bscsniff watches the controller's
 * registers instead; tools/i2clog.py --vs compares the two.
 *
 *   echo on  > /proc/i2clog       hook (loading the module does nothing by itself), or hook again after a standby
 *   cat /proc/i2clog              raw 64-byte records (struct rec); blocks for more, EOF once off and drained
 *   cat /proc/i2clog_stat         state, then per function: calls, bytes, errors, longest call
 *   echo off > /proc/i2clog       unhook. Fails with EBUSY if a transfer is stuck in the driver: run it again
 *   echo clear > /proc/i2clog     drop the log and the counters
 *
 * How it works: every I2C handle Nexus opens (NEXUS_I2c_Open) has a table of function pointers to Magnum's BI2C code, and
 * all users of the handle go through it: the MxL603/MN88436 and MxL241 drivers, the ioctls, qamtune. We replace four entries.
 * The names and offsets are those of unified16.2 (Bolt 21.x). resolve() checks the instructions that use each offset, and
 * hook() that each pointer is the function we expect, before anything is written. Anything else = refuse.
 *
 * Not seen: transfers made behind the driver's back (mod/bsc), and what happens inside one call: the driver's retries, or
 * the split of a long one. Not logged: the WriteRead, 16/24-bit subaddress, no-ack, NVRAM and EDDC variants, which the tuner
 * drivers don't use. Handles opened after "on" aren't hooked; TiVo opens its channels once, at boot. Nexus also writes fresh
 * tables when it comes out of standby, which removes the hooks: i2clog_stat counts the handles that are hooked right now, and
 * another "on" hooks again.
 *
 * Unloading: a call returns through this module, so the module holds a reference on itself from "on" until every such call
 * is done, and rmmod fails until then.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/wait.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>
#include <linux/delay.h>
#include <linux/kallsyms.h>
#include <linux/math64.h>
#include <linux/err.h>

static int chan = 4;		/* NEXUS_I2C_CHANNEL_DSTRM_TUNER */
module_param(chan, int, 0444);

#define DATA 36
struct rec {			/* 64 bytes */
	s64 ns;			/* ktime when the driver was called; the bus lock is already held */
	u32 us;			/* duration */
	u32 rc;			/* Magnum error code: 0 ok, 0x110001 = no ACK */
	u32 sub;		/* register address (OP_WRITE, OP_READ) */
	u32 pid;		/* calling thread */
	u16 len;		/* bytes in the whole call, without the register address */
	u8 op;			/* OP_*, or OP_MORE = the next DATA bytes of the record before; | OP_LOST */
	u8 chip;		/* 7-bit address */
	u8 d[DATA];		/* zeros if a read failed */
};
#define OP_MORE		0
#define OP_WRITE	1
#define OP_WRITE_NA	2	/* "no address": just the data bytes */
#define OP_READ		3
#define OP_READ_NA	4
#define NOPS		5
#define OP_LOST		0x80	/* transfers were dropped just before this one */
#define MAXREC		16	/* longest call kept whole: 576 bytes. The rest of a longer one is cut */

#define NREC 32768
static struct rec *ring;
static unsigned head, count;	/* next write, records held */
static unsigned long dropped;
static int lost;
static struct { u32 n, err, max; u64 bytes; } stats[NOPS];
static DEFINE_SPINLOCK(lock);	/* all of the above; process context only */

static int hooked, pinned;
static struct module *owner;	/* bcmdriver; we hold a reference while pinned */
static atomic_t inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(idle_wq);
static DEFINE_MUTEX(ctl_mutex);

/* arguments are passed on as the full registers they came in */
typedef u32 (*reg_fn)(void *ctx, u32 chip, u32 sub, u8 *data, u32 len);
typedef u32 (*na_fn)(void *ctx, u32 chip, u8 *data, u32 len);

static u32 w_write(void *ctx, u32 chip, u32 sub, u8 *data, u32 len);
static u32 w_write_na(void *ctx, u32 chip, u8 *data, u32 len);
static u32 w_read(void *ctx, u32 chip, u32 sub, u8 *data, u32 len);
static u32 w_read_na(void *ctx, u32 chip, u8 *data, u32 len);

/* the entries we wrap: offset in the function table, BI2C function that must be there, our wrapper */
static struct hook { unsigned off; const char *sym, *name; void *fn; unsigned long orig; } hooks[NOPS] = {
	[OP_WRITE]    = {  4, "__SYM037618", "write",            w_write },
	[OP_WRITE_NA] = { 32, "__SYM037622", "write, no regaddr", w_write_na },
	[OP_READ]     = { 48, "__SYM037625", "read",             w_read },
	[OP_READ_NA]  = { 76, "__SYM037627", "read, no regaddr",  w_read_na },
};

/* ---- logging ---- */

static noinline void log_call(int op, u32 chip, u32 sub, const u8 *data, u32 len, s64 t0, u32 rc)
{
	int isread = op == OP_READ || op == OP_READ_NA;
	u32 us = (u32)div_u64(ktime_to_ns(ktime_get()) - t0, 1000);
	unsigned kept = data && !(isread && rc) ? min_t(u32, len, MAXREC * DATA) : 0;
	unsigned n = kept ? DIV_ROUND_UP(kept, DATA) : 1, i;

	spin_lock(&lock);
	stats[op].n++; stats[op].bytes += len; stats[op].err += !!rc;
	if (us > stats[op].max) stats[op].max = us;
	if (count + n > NREC) {
		dropped++; lost = 1;
		spin_unlock(&lock);
		return;
	}
	for (i = 0; i < n; i++) {
		struct rec *r = &ring[head];
		memset(r, 0, sizeof(*r));
		r->ns = t0; r->us = us; r->rc = rc; r->sub = sub; r->pid = current->pid;
		r->len = min_t(u32, len, 0xffff); r->chip = chip;
		r->op = i ? OP_MORE : op;
		if (!i && lost) { r->op |= OP_LOST; lost = 0; }
		if (kept) memcpy(r->d, data + i * DATA, min_t(unsigned, kept - i * DATA, DATA));
		head = (head + 1) % NREC; count++;
	}
	spin_unlock(&lock);
}

static s64 enter(void)
{
	atomic_inc(&inflight);		/* nothing sleeps between the hooked call and here: see unhook() */
	return ktime_to_ns(ktime_get());
}
static void leave(void) { if (atomic_dec_and_test(&inflight)) wake_up(&idle_wq); }

static u32 w_write(void *ctx, u32 chip, u32 sub, u8 *data, u32 len)
{
	s64 t = enter();
	u32 rc = ((reg_fn)hooks[OP_WRITE].orig)(ctx, chip, sub, data, len);
	log_call(OP_WRITE, chip, sub, data, len, t, rc);
	leave();
	return rc;
}
static u32 w_read(void *ctx, u32 chip, u32 sub, u8 *data, u32 len)
{
	s64 t = enter();
	u32 rc = ((reg_fn)hooks[OP_READ].orig)(ctx, chip, sub, data, len);
	log_call(OP_READ, chip, sub, data, len, t, rc);
	leave();
	return rc;
}
static u32 w_write_na(void *ctx, u32 chip, u8 *data, u32 len)
{
	s64 t = enter();
	u32 rc = ((na_fn)hooks[OP_WRITE_NA].orig)(ctx, chip, data, len);
	log_call(OP_WRITE_NA, chip, 0, data, len, t, rc);
	leave();
	return rc;
}
static u32 w_read_na(void *ctx, u32 chip, u8 *data, u32 len)
{
	s64 t = enter();
	u32 rc = ((na_fn)hooks[OP_READ_NA].orig)(ctx, chip, data, len);
	log_call(OP_READ_NA, chip, 0, data, len, t, rc);
	leave();
	return rc;
}

/* ---- finding the handles ---- */

/* struct NEXUS_I2c, one per open handle */
#define H_MAGIC		76	/* = address of its class descriptor */
#define H_NEXT		84
#define H_CHAN		88
#define H_CTX		92	/* Magnum channel: also the first word of the table, and the first argument of every call */
#define H_TABLE		212	/* the function table: [0] = ctx, then the pointers */
#define H_SIZE		356
#define MAXHANDLES	64

static void (*nx_lock)(void *module, const char *file, int line);
static void (*nx_unlock)(void *module, const char *file, int line);
static u32 *p_module;		/* -> the I2C module's NEXUS_ModuleHandle, whose lock guards the list of handles */
static u32 *p_list;		/* -> first handle */
static u32 handle_magic, module_magic;
static const char *nx_file;	/* the driver's own __FILE__: Nexus keeps the pointer in its table of slowest locks, so not ours */

static void *ptr(u32 a) { return (void *)(unsigned long)a; }
static u32 addr(const void *p) { return (u32)(unsigned long)p; }

/* the address loaded by the pair "movw rd, #lo; movt rd, #hi" at p, or 0 if that isn't what is there */
static u32 movw_movt(const u32 *p, unsigned rd)
{
	if ((p[0] & 0xfff0f000) != (0xe3000000 | rd << 12) || (p[1] & 0xfff0f000) != (0xe3400000 | rd << 12)) return 0;
	return (p[0] & 0xfff) | (p[0] >> 4 & 0xf000) | (p[1] & 0xfff) << 16 | (p[1] >> 4 & 0xf000) << 16;
}

static unsigned long sym(const char *name)
{
	unsigned long a = kallsyms_lookup_name(name);
	struct module *m;
	preempt_disable();
	m = a ? __module_text_address(a) : NULL;
	if (m && strcmp(m->name, "bcmdriver")) m = NULL;
	preempt_enable();
	if (!m) pr_err("i2clog: no %s in bcmdriver\n", name);
	return m ? a : 0;
}

/* look everything up, and check that this is the driver build we know: the list and the offsets come from NEXUS_I2c_Open */
static int resolve(void)
{
	static const struct { unsigned off; u32 insn; } known[] = {
		{ 0x03c, 0xe5980000 },	/* ldr r0, [r8]        the module handle */
		{ 0x070, 0xe584104c },	/* str r1, [r4, #76]   H_MAGIC */
		{ 0x0b4, 0x05847058 },	/* streq r7, [r4, #88] H_CHAN */
		{ 0x18c, 0xe28400d4 },	/* add r0, r4, #212    H_TABLE, target of the memcpy */
		{ 0x198, 0xe584305c },	/* str r3, [r4, #92]   H_CTX */
		{ 0x1b4, 0xe59a3004 },	/* ldr r3, [sl, #4]    the old first handle */
		{ 0x1c0, 0xe58a4004 },	/* str r4, [sl, #4]    is replaced by the new one */
		{ 0x1c4, 0xe5843054 },	/* str r3, [r4, #84]   H_NEXT */
	};
	const u32 *op = (const u32 *)sym("__SYM055794");	/* NEXUS_I2c_Open */
	const u32 *lk = (const u32 *)sym("__SYM058632");	/* NEXUS_Module_Lock */
	const u32 *ul = (const u32 *)sym("__SYM053816");	/* NEXUS_Module_Unlock */
	u32 mod, list;
	int i;

	if (!op || !lk || !ul) return -ENOENT;
	for (i = 1; i < NOPS; i++)
		if (!(hooks[i].orig = sym(hooks[i].sym))) return -ENOENT;
	for (i = 0; i < ARRAY_SIZE(known); i++)
		if (op[known[i].off / 4] != known[i].insn) {
			pr_err("i2clog: NEXUS_I2c_Open+%#x is %08x, expected %08x\n", known[i].off, op[known[i].off / 4], known[i].insn);
			return -EINVAL;
		}
	nx_file = ptr(movw_movt(op + 0x14 / 4, 5));
	mod = movw_movt(op + 0x34 / 4, 8);
	handle_magic = movw_movt(op + 0x64 / 4, 1);
	list = movw_movt(op + 0xe4 / 4, 10);
	/* both lock functions check the handle against the same constant (ldr r3, [pc, #...]), and panic if it is wrong */
	if (!nx_file || !mod || !handle_magic || !list || lk[0x24 / 4] != 0xe59f313c || ul[0x18 / 4] != 0xe59f3128 ||
	    lk[0x168 / 4] != ul[0x148 / 4]) {
		pr_err("i2clog: the driver's code isn't what we know\n");
		return -EINVAL;
	}
	module_magic = lk[0x168 / 4];
	p_module = ptr(mod); p_list = ptr(list + 4);
	nx_lock = (void *)lk; nx_unlock = (void *)ul;
	return 0;
}

/*
 * Go through the open handles, with the I2C module locked so that none is opened or closed meanwhile. HOOK: put our wrappers
 * in the handles of our channel, where they aren't already. RESTORE: put the driver's functions back wherever ours are.
 * COUNT: change nothing. Returns the number of handles that have (or had, for RESTORE) our wrappers, or -errno. The first
 * pass only checks: if anything in the list looks wrong, nothing is written.
 */
enum { COUNT, HOOK, RESTORE };
static int walk(int what)
{
	u32 mod, magic, a, *h;
	int n = 0, pass, seen, i, rc = 0;

	h = kmalloc(H_SIZE, GFP_KERNEL);
	if (!h) return -ENOMEM;
	rc = probe_kernel_read(&mod, p_module, 4);
	if (!rc && !mod && what != HOOK) { kfree(h); return 0; }	/* Nexus has shut I2C down: no handles left */
	if (rc || !mod || probe_kernel_read(&magic, ptr(mod), 4) || magic != module_magic) {
		pr_err("i2clog: Nexus's I2C module isn't up\n");
		kfree(h);
		return -ENODEV;
	}
	nx_lock(ptr(mod), nx_file, 1);
	for (pass = 0; pass < 2 && !rc; pass++) {
		if (probe_kernel_read(&a, p_list, 4)) rc = -EFAULT;
		for (seen = 0; a && !rc; a = h[H_NEXT / 4], seen++) {
			int ours = 0, theirs = 0;
			if (seen == MAXHANDLES || a & 3 || probe_kernel_read(h, ptr(a), H_SIZE) || h[H_MAGIC / 4] != handle_magic) {
				pr_err("i2clog: bad I2C handle %08x\n", a);
				rc = -EFAULT;
				break;
			}
			for (i = 1; i < NOPS; i++) {
				ours += h[(H_TABLE + hooks[i].off) / 4] == addr(hooks[i].fn);
				theirs += h[(H_TABLE + hooks[i].off) / 4] == addr((void *)hooks[i].orig);
			}
			if (what == HOOK) {
				if (h[H_CHAN / 4] != chan) continue;
				if (ours + theirs != NOPS - 1 || h[H_TABLE / 4] != h[H_CTX / 4]) {
					if (!pass) pr_warn("i2clog: handle %08x doesn't use the hardware functions: skipped\n", a);
					continue;
				}
			} else if (!ours) continue;
			if (!pass) continue;
			n++;
			if (what == COUNT) continue;
			for (i = 1; i < NOPS; i++) {
				u32 *slot = ptr(a + H_TABLE + hooks[i].off);
				if (what == HOOK) ACCESS_ONCE(*slot) = addr(hooks[i].fn);
				else if (*slot == addr(hooks[i].fn)) ACCESS_ONCE(*slot) = addr((void *)hooks[i].orig);
			}
		}
	}
	nx_unlock(ptr(mod), nx_file, 2);
	kfree(h);
	return rc ? rc : n;
}

static void unpin(void)
{
	pinned = 0;
	module_put(owner);
	module_put(THIS_MODULE);
}

/*
 * Once no table points to us any more, synchronize_sched() waits out every CPU that had already picked up one of our
 * wrappers: this kernel isn't preemptible and nothing sleeps between that and inflight++. The second one covers the few
 * instructions a call still runs here after inflight--.
 */
static int unhook(void)
{
	int n;
	if (hooked) {
		n = walk(RESTORE);
		if (n < 0) { pr_err("i2clog: couldn't restore the handles (%d), staying hooked\n", n); return n; }
		hooked = 0;
		pr_info("i2clog: restored %d handle(s)\n", n);
	}
	if (!pinned) return 0;
	synchronize_sched();
	if (!wait_event_timeout(idle_wq, !atomic_read(&inflight), msecs_to_jiffies(5000))) {
		pr_warn("i2clog: unhooked, but %d transfer(s) still running: try off again\n", atomic_read(&inflight));
		return -EBUSY;
	}
	synchronize_sched();
	unpin();
	pr_info("i2clog: unhooked, %lu transfer(s) dropped\n", dropped);
	return 0;
}

static int hook(void)
{
	int rc;
	if (hooked) {				/* again: a standby may have undone it */
		rc = walk(HOOK);
		if (rc >= 0) pr_info("i2clog: %d handle(s) of I2C channel %d hooked\n", rc, chan);
		return rc > 0 ? 0 : rc ? rc : -ENODEV;
	}
	if (pinned) return -EBUSY;		/* still unhooking */
	rc = resolve();
	if (rc) return rc;
	if (!try_module_get(THIS_MODULE)) return -ENODEV;	/* rmmod got here first */
	preempt_disable();
	owner = __module_text_address((unsigned long)nx_lock);
	if (owner && !try_module_get(owner)) owner = NULL;
	preempt_enable();
	if (!owner) { module_put(THIS_MODULE); return -ENODEV; }
	pinned = 1; hooked = 1;
	rc = walk(HOOK);
	if (rc > 0) {
		pr_info("i2clog: hooked %d handle(s) of I2C channel %d\n", rc, chan);
		return 0;
	}
	hooked = 0;				/* nothing was changed */
	if (!rc) pr_err("i2clog: no open handle on I2C channel %d\n", chan);
	unpin();
	return rc ? rc : -ENODEV;
}

/* ---- /proc ---- */

static ssize_t il_write(struct file *f, const char __user *u, size_t len, loff_t *pos)
{
	char buf[16];
	int rc;
	if (len >= sizeof(buf)) return -EINVAL;
	if (copy_from_user(buf, u, len)) return -EFAULT;
	buf[len] = 0;
	mutex_lock(&ctl_mutex);
	if (sysfs_streq(buf, "on")) rc = hook();
	else if (sysfs_streq(buf, "off")) rc = unhook();
	else if (sysfs_streq(buf, "clear")) {
		spin_lock(&lock);
		count = 0; dropped = 0; lost = 0; memset(stats, 0, sizeof(stats));
		spin_unlock(&lock);
		rc = 0;
	} else rc = -EINVAL;
	mutex_unlock(&ctl_mutex);
	return rc ? rc : len;
}

#define CHUNK 64
static ssize_t il_read(struct file *f, char __user *u, size_t len, loff_t *pos)
{
	size_t want = min(len / sizeof(struct rec), (size_t)CHUNK), n, i;
	struct rec *b;
	ssize_t rc;
	if (!want) return -EINVAL;
	b = kmalloc(want * sizeof(*b), GFP_KERNEL);
	if (!b) return -ENOMEM;
	for (;;) {
		int on = ACCESS_ONCE(pinned);	/* before looking: a last transfer may be logged until then */
		spin_lock(&lock);
		n = min(want, (size_t)count);
		for (i = 0; i < n; i++) b[i] = ring[(head + NREC - count + i) % NREC];
		count -= n;
		spin_unlock(&lock);
		if (n || !on) break;		/* data, or EOF once off and drained */
		if (msleep_interruptible(50)) { kfree(b); return -ERESTARTSYS; }
	}
	rc = n * sizeof(*b);
	if (n && copy_to_user(u, b, rc)) rc = -EFAULT;
	kfree(b);
	return rc;
}
static const struct file_operations il_fops = { .owner = THIS_MODULE, .read = il_read, .write = il_write, .llseek = no_llseek };

static int st_show(struct seq_file *m, void *v)
{
	int i, n;
	mutex_lock(&ctl_mutex);
	n = hooked ? walk(COUNT) : 0;	/* looked up now, not remembered: a standby removes the hooks */
	seq_printf(m, "hooked %d channel %d handles %d inflight %d queued %u dropped %lu\n",
		   hooked, chan, n, atomic_read(&inflight), count, dropped);
	if (hooked && n <= 0) seq_puts(m, "NOT LOGGING: no handle is hooked any more. \"on\" hooks again\n");
	mutex_unlock(&ctl_mutex);
	spin_lock(&lock);
	for (i = 1; i < NOPS; i++)
		seq_printf(m, "%-18s %u calls, %llu bytes, %u errors, max %u us\n",
			   hooks[i].name, stats[i].n, stats[i].bytes, stats[i].err, stats[i].max);
	spin_unlock(&lock);
	return 0;
}
static int st_open(struct inode *i, struct file *f) { return single_open(f, st_show, NULL); }
static const struct file_operations st_fops = {
	.owner = THIS_MODULE, .open = st_open, .read = seq_read, .llseek = seq_lseek, .release = single_release,
};

static int __init il_init(void)
{
	BUILD_BUG_ON(sizeof(struct rec) != 64);
	ring = vzalloc(sizeof(*ring) * NREC);
	if (!ring) return -ENOMEM;
	if (!proc_create("i2clog", 0600, NULL, &il_fops)) goto fail;
	if (!proc_create("i2clog_stat", 0400, NULL, &st_fops)) { remove_proc_entry("i2clog", NULL); goto fail; }
	return 0;
fail:
	vfree(ring);
	return -ENOMEM;
}
static void __exit il_exit(void)	/* only reachable while not pinned: nothing is hooked or in flight */
{
	remove_proc_entry("i2clog", NULL);
	remove_proc_entry("i2clog_stat", NULL);
	vfree(ring);
}
module_init(il_init);
module_exit(il_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Log the I2C transfers Nexus makes on one channel (Bolt tuner bus)");
