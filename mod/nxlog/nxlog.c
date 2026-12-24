/*
 * nxlog: log every Nexus call TiVo's programs make. Userspace reaches Nexus only through ioctls on /dev/nexus (libnexus.so
 * is a thin proxy, one ioctl number per API function), so this wraps the driver's unlocked_ioctl pointer (bcmdriver.ko,
 * __SYM001647). Nothing is injected or changed. Decode on the PC with tools/nxlog.py, which adds the function names.
 * Not seen: calls made inside the kernel, e.g. by qamtune and tscap.
 *
 *   echo on  > /proc/nxlog                hook (loading the module does nothing by itself)
 *   cat /proc/nxlog                       raw 128-byte records (struct rec); blocks for more, EOF once off and drained
 *   cat /proc/nxlog_stat                  calls in flight, then per ioctl number: count, total us, max us
 *   echo off > /proc/nxlog                unhook. Fails with EBUSY while a timed call is still running: run it again
 *   echo "mute <nr>.."   > /proc/nxlog    count these but keep them out of the log; "unmute <nr>.." undoes it, "unmute" for all
 *   echo "only <nr>.."   > /proc/nxlog    log just these: mutes everything else, whatever was muted before. "unmute" adds more
 *   echo "notime <nr>.." > /proc/nxlog    log these on entry only (calls that block); "time <nr>.." undoes it
 *   echo "words <n> <nr>.." > /proc/nxlog  these calls have an argument block of n words (0-8). Default 0 = record no arguments
 *   echo "deref <nr> <word>" > /proc/nxlog  also record the 48 bytes that argument word <word> (0-7) points to
 *   echo clear > /proc/nxlog              drop the log and the counters
 *
 * Argument block (user memory): word 0 = return value of functions that have one, then the arguments.
 * Unloading: a timed call returns through this module, so the module holds a reference on itself from "on" until every
 * such call is done, and rmmod fails until then. "notime" calls leave through a tail call and never come back here.
 * Secrets: the arguments of security, SAGE, key slot and HDCP calls are never recorded (is_secret()). The block sits on the
 * caller's stack, so reading past its end would log whatever the program keeps there, keys included: hence "words".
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
#include <linux/bitmap.h>
#include <linux/math64.h>
#include <linux/err.h>

static char *path = "/dev/nexus";
module_param(path, charp, 0444);
static char *handler = "__SYM001647";		/* bcmdriver's ioctl handler (unified16.2, Bolt 21.x) */
module_param(handler, charp, 0444);

struct rec {			/* 128 bytes */
	u64 ns;			/* ktime at entry */
	u32 tgid, pid, cmd;
	s32 ret;		/* what the ioctl itself returned (0 or -errno) */
	u32 us;			/* duration */
	u32 flags;
	char comm[16];		/* thread name */
	u32 a[8];		/* argument block at entry; a[0] after the call = return value, if any */
	u32 x[12];		/* "deref" data */
};
#define F_TIMED	1		/* ret, us and a[0] are from after the call */
#define F_ARGS	2
#define F_DEREF	4
#define F_LOST	8		/* records were dropped just before this one */

#define NREC 16384
static struct rec *ring;
static unsigned head, count;	/* next write, records held */
static unsigned long dropped;
static int lost;
static DEFINE_SPINLOCK(lock);	/* ring, counters, active[]; process context only */

/* ioctl numbers are 0x65MMNN (MM = 2 * module, NN = function): index = low 15 bits, last slot = anything else */
#define NIDX 32768
struct callstat { u32 n, max; u64 sum; };
static struct callstat *stats;
static DECLARE_BITMAP(muted, NIDX);
static DECLARE_BITMAP(newmute, NIDX);	/* being built by "only"; ctl_mutex */
static DECLARE_BITMAP(notime, NIDX);
static u8 nwords[NIDX];		/* size of the argument block, 0 = unknown: record nothing */
static u8 deref[NIDX];		/* argument word + 1, 0 = none */

#define NACT 64
static struct { u32 pid, cmd; s64 ns; } active[NACT];	/* timed calls in flight (the first 64), for nxlog_stat */

static struct file_operations *fops;
static struct module *owner;	/* bcmdriver; we hold a reference while pinned */
static long (*orig)(struct file *, unsigned int, unsigned long);
static int hooked, pinned;
static atomic_t inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(idle_wq);
static DEFINE_MUTEX(ctl_mutex);

static int idx(unsigned cmd) { return (cmd >> 16) == 0x65 && !(cmd & 0x8000) ? cmd & 0x7fff : NIDX - 1; }

static int is_secret(unsigned cmd)
{
	unsigned m = (cmd >> 8) & 0x7f, n = cmd & 0xff;
	return m == 0x20 || m == 0x22 ||		/* SAGE, security */
	       (m == 0x30 && n >= 0x1e && n <= 0x22) ||	/* key slots */
	       (m == 0x0c && n >= 0x29 && n <= 0x35);	/* HDCP */
}

/* never sleeps: a page that isn't present just means no data */
static int peek_user(void *dst, unsigned long src, size_t n)
{
	unsigned long left;
	if (!src || !access_ok(VERIFY_READ, src, n)) return 0;
	pagefault_disable();
	left = __copy_from_user_inatomic(dst, (void __user *)src, n);
	pagefault_enable();
	return !left;
}

static void begin(struct rec *r, unsigned cmd, unsigned long arg)
{
	int d = deref[idx(cmd)], n = nwords[idx(cmd)];
	memset(r, 0, sizeof(*r));
	r->ns = ktime_to_ns(ktime_get());
	r->tgid = current->tgid; r->pid = current->pid; r->cmd = cmd;
	memcpy(r->comm, current->comm, sizeof(r->comm));
	if (!n || is_secret(cmd)) return;
	if (peek_user(r->a, arg, n * 4)) r->flags |= F_ARGS;
	else memset(r->a, 0, sizeof(r->a));
	if (d && d <= n && (r->flags & F_ARGS)) {
		if (peek_user(r->x, r->a[d - 1], sizeof(r->x))) r->flags |= F_DEREF;
		else memset(r->x, 0, sizeof(r->x));
	}
}

static void put(struct rec *r)
{
	int i = idx(r->cmd);
	struct callstat *s = &stats[i];
	spin_lock(&lock);
	s->n++; s->sum += r->us; if (r->us > s->max) s->max = r->us;
	if (!test_bit(i, muted)) {
		if (count == NREC) {
			dropped++; lost = 1;
		} else {
			if (lost) { r->flags |= F_LOST; lost = 0; }
			ring[head] = *r; head = (head + 1) % NREC; count++;
		}
	}
	spin_unlock(&lock);
}

static noinline void log_entry(unsigned cmd, unsigned long arg)
{
	struct rec r;
	begin(&r, cmd, arg);
	put(&r);
}

static noinline long timed(struct file *f, unsigned cmd, unsigned long arg)
{
	struct rec r;
	long rc;
	int i;

	atomic_inc(&inflight);		/* nothing sleeps between the hooked call and here: see unhook() */
	begin(&r, cmd, arg);
	spin_lock(&lock);
	for (i = 0; i < NACT; i++) if (!active[i].pid) { active[i].pid = r.pid; active[i].cmd = cmd; active[i].ns = r.ns; break; }
	spin_unlock(&lock);

	rc = orig(f, cmd, arg);

	r.us = (u32)div_u64(ktime_to_ns(ktime_get()) - r.ns, 1000);
	r.ret = rc; r.flags |= F_TIMED;
	if ((r.flags & F_ARGS) && !peek_user(r.a, arg, 4)) r.a[0] = 0;
	if (i < NACT) { spin_lock(&lock); active[i].pid = 0; spin_unlock(&lock); }
	put(&r);
	if (atomic_dec_and_test(&inflight)) wake_up(&idle_wq);
	return rc;
}

static long nx_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	if (!test_bit(idx(cmd), notime))
		return timed(f, cmd, arg);
	log_entry(cmd, arg);
	return orig(f, cmd, arg);	/* must stay a tail call: this thread may block in there after we are unloaded */
}

/* find the driver's file_operations by opening the device, and check it is the one we know before touching it */
static int hook(void)
{
	unsigned long want = kallsyms_lookup_name(handler);
	struct file_operations *fo;
	struct file *f;
	int rc = 0;

	if (hooked) return 0;
	if (pinned) return -EBUSY;	/* still unhooking */
	if (!want) { pr_err("nxlog: no symbol %s\n", handler); return -ENOENT; }
	f = filp_open(path, O_RDWR, 0);
	if (IS_ERR(f)) { pr_err("nxlog: open %s: %ld\n", path, PTR_ERR(f)); return PTR_ERR(f); }
	fo = (struct file_operations *)f->f_op;
	if ((unsigned long)fo->unlocked_ioctl != want || !fo->owner || strcmp(fo->owner->name, "bcmdriver")) {
		pr_err("nxlog: %s has ioctl handler %p, expected %s %08lx: not hooking\n", path, fo->unlocked_ioctl, handler, want);
		rc = -EINVAL;
	} else if (!try_module_get(THIS_MODULE)) {	/* rmmod got here first: hooking now would leave a pointer to freed code */
		rc = -ENODEV;
	} else if (!try_module_get(fo->owner)) {
		module_put(THIS_MODULE);
		rc = -ENODEV;
	} else {
		pinned = 1; owner = fo->owner;
		fops = fo; orig = fo->unlocked_ioctl;
		smp_wmb();
		fo->unlocked_ioctl = nx_ioctl;
		hooked = 1;
		pr_info("nxlog: hooked %s (%pf)\n", path, orig);
	}
	filp_close(f, NULL);
	return rc;
}

/*
 * After the pointer is restored, synchronize_sched() waits out every CPU that had already picked up ours: this kernel isn't
 * preemptible and nothing sleeps between that and either inflight++ (timed) or the tail call (notime). The second one
 * covers the few instructions a timed call still runs here after inflight--.
 */
static int unhook(void)
{
	if (hooked) {
		if (fops->unlocked_ioctl != nx_ioctl) { pr_err("nxlog: someone else hooked the ioctl after us\n"); return -EBUSY; }
		fops->unlocked_ioctl = orig;
		hooked = 0;
	}
	if (!pinned) return 0;
	synchronize_sched();
	if (!wait_event_timeout(idle_wq, !atomic_read(&inflight), msecs_to_jiffies(5000))) {
		pr_warn("nxlog: unhooked, but %d call(s) still running (see nxlog_stat): try off again\n", atomic_read(&inflight));
		return -EBUSY;
	}
	synchronize_sched();
	pinned = 0;
	pr_info("nxlog: unhooked, %lu record(s) dropped\n", dropped);
	module_put(owner);
	module_put(THIS_MODULE);
	return 0;
}

static ssize_t nx_write(struct file *f, const char __user *u, size_t len, loff_t *pos)
{
	char *buf, cmd[8], *s;
	unsigned v, w;
	int off = 0, rc = 0, got = 0;
	if (len > 2000) return -EINVAL;
	buf = kmalloc(len + 1, GFP_KERNEL);
	if (!buf) return -ENOMEM;
	if (copy_from_user(buf, u, len)) { kfree(buf); return -EFAULT; }
	buf[len] = 0;
	if (sscanf(buf, "%7s%n", cmd, &off) != 1) { kfree(buf); return -EINVAL; }
	s = buf + off;
	mutex_lock(&ctl_mutex);
	if (!strcmp(cmd, "on")) rc = hook();
	else if (!strcmp(cmd, "off")) rc = unhook();
	else if (!strcmp(cmd, "unmute") && !*skip_spaces(s)) bitmap_zero(muted, NIDX);
	else if (!strcmp(cmd, "clear")) {
		spin_lock(&lock);
		count = 0; dropped = 0; lost = 0; memset(stats, 0, sizeof(*stats) * NIDX);
		spin_unlock(&lock);
	} else if (!strcmp(cmd, "deref")) {
		if (sscanf(s, " %i %i", &v, &w) != 2 || w > 7 || idx(v) == NIDX - 1) rc = -EINVAL;
		else if (is_secret(v)) rc = -EPERM;
		else deref[idx(v)] = w + 1;
	} else if (!strcmp(cmd, "words")) {
		if (sscanf(s, " %i%n", &w, &off) != 1 || w > 8) rc = -EINVAL;
		else for (s += off; sscanf(s, " %i%n", &v, &off) == 1; s += off, got++) {
			if (idx(v) == NIDX - 1) { rc = -EINVAL; break; }
			nwords[idx(v)] = w;
		}
		if (!got) rc = -EINVAL;
	} else if (!strcmp(cmd, "only")) {
		bitmap_fill(newmute, NIDX);
		for (; sscanf(s, " %i%n", &v, &off) == 1; s += off, got++) {
			if (idx(v) == NIDX - 1) break;
			clear_bit(idx(v), newmute);
		}
		if (!got || *skip_spaces(s)) rc = -EINVAL;	/* a bad number: keep the old filter */
		else {
			spin_lock(&lock);
			bitmap_copy(muted, newmute, NIDX);
			spin_unlock(&lock);
		}
	} else if (!strcmp(cmd, "mute") || !strcmp(cmd, "unmute") || !strcmp(cmd, "notime") || !strcmp(cmd, "time")) {
		while (sscanf(s, " %i%n", &v, &off) == 1) {
			if (idx(v) == NIDX - 1) { rc = -EINVAL; break; }
			if (*cmd == 'm') set_bit(idx(v), muted);
			else if (*cmd == 'u') clear_bit(idx(v), muted);
			else if (*cmd == 'n') set_bit(idx(v), notime);
			else clear_bit(idx(v), notime);
			s += off; got++;
		}
		if (!got) rc = -EINVAL;
	} else rc = -EINVAL;
	mutex_unlock(&ctl_mutex);
	kfree(buf);
	return rc ? rc : len;
}

#define CHUNK 32
static ssize_t nx_read(struct file *f, char __user *u, size_t len, loff_t *pos)
{
	size_t n = min(len / sizeof(struct rec), (size_t)CHUNK), i;
	struct rec *b;
	ssize_t rc;
	if (!n) return -EINVAL;
	b = kmalloc(n * sizeof(*b), GFP_KERNEL);
	if (!b) return -ENOMEM;
	for (;;) {
		spin_lock(&lock);
		if (n > count) n = count;
		for (i = 0; i < n; i++) b[i] = ring[(head + NREC - count + i) % NREC];
		count -= n;
		spin_unlock(&lock);
		if (n || !hooked) break;	/* data, or EOF once off and drained */
		if (msleep_interruptible(50)) { kfree(b); return -ERESTARTSYS; }
		n = min(len / sizeof(struct rec), (size_t)CHUNK);
	}
	rc = n * sizeof(*b);
	if (n && copy_to_user(u, b, rc)) rc = -EFAULT;
	kfree(b);
	return rc;
}
static const struct file_operations nx_fops = { .owner = THIS_MODULE, .read = nx_read, .write = nx_write, .llseek = no_llseek };

static int st_show(struct seq_file *m, void *v)
{
	s64 now = ktime_to_ns(ktime_get());
	int i;
	seq_printf(m, "hooked %d inflight %d queued %u dropped %lu%s\n", hooked, atomic_read(&inflight), count, dropped,
		   test_bit(NIDX - 1, muted) ? " filter: only" : "");	/* nothing but "only" mutes the last slot */
	for (i = 0; i < NACT; i++) {
		u32 pid, cmd; s64 ns;
		spin_lock(&lock); pid = active[i].pid; cmd = active[i].cmd; ns = active[i].ns; spin_unlock(&lock);
		if (pid) seq_printf(m, "active pid %u 0x%06x %llu ms\n", pid, cmd, div_u64(now - ns, 1000000));
	}
	for (i = 0; i < NIDX; i++) {
		struct callstat s;
		spin_lock(&lock); s = stats[i]; spin_unlock(&lock);
		if (s.n) seq_printf(m, "0x%06x %u %llu %u%s%s\n", i == NIDX - 1 ? 0 : 0x650000 | i, s.n, s.sum, s.max,
				    test_bit(i, muted) ? " muted" : "", test_bit(i, notime) ? " notime" : "");
	}
	return 0;
}
static int st_open(struct inode *i, struct file *f) { return single_open_size(f, st_show, NULL, 65536); }
static const struct file_operations st_fops = {
	.owner = THIS_MODULE, .open = st_open, .read = seq_read, .llseek = seq_lseek, .release = single_release,
};

static int __init nx_init(void)
{
	BUILD_BUG_ON(sizeof(struct rec) != 128);
	ring = vzalloc(sizeof(*ring) * NREC);
	stats = vzalloc(sizeof(*stats) * NIDX);
	if (!ring || !stats) goto nomem;
	if (!proc_create("nxlog", 0600, NULL, &nx_fops)) goto nomem;
	if (!proc_create("nxlog_stat", 0400, NULL, &st_fops)) { remove_proc_entry("nxlog", NULL); goto nomem; }
	return 0;
nomem:
	vfree(ring); vfree(stats);
	return -ENOMEM;
}
static void __exit nx_exit(void)	/* only reachable while not pinned: nothing is hooked or in flight */
{
	remove_proc_entry("nxlog", NULL);
	remove_proc_entry("nxlog_stat", NULL);
	vfree(ring); vfree(stats);
}
module_init(nx_init);
module_exit(nx_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Log the Nexus ioctls made by TiVo's programs (Bolt, /dev/nexus)");
