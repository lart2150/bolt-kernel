/*
 * ptrace_on: give the TiVo Bolt (3.14.28-1.16, ARMv7) a working ptrace(2).
 *
 * TiVo built sys_ptrace as "return -EPERM" (c002fbbc: mvn r0,#0; bx lr). The rest of the ptrace
 * machinery is there (arch_ptrace, ptrace_request, __ptrace_link/__ptrace_unlink, exit_ptrace,
 * ptrace_notify, syscall_trace_enter, signal side). ptrace_attach, ptrace_traceme,
 * ptrace_check_attach and the freeze helpers were dropped as unused, and __ptrace_may_access was
 * inlined into ptrace_may_access.
 *
 * This module carries the stock 3.14 sys_ptrace and those helpers (kernel/ptrace.c; this config
 * has no SECURITY/AUDIT/PROC_EVENTS) and calls the kernel's own functions via kallsyms. It points
 * the EABI sys_call_table[__NR_ptrace] (26) at its own sys_ptrace, and rmmod puts the stub back.
 *
 * tasklist_lock is data, and Bolt kallsyms has text symbols only, so it is decoded from
 * kill_pgrp's "movw/movt r4, tasklist_lock; mov r0,r4; bl _raw_read_lock" (0xc0616040 on this build).
 * Don't rmmod while something may be sleeping in an attach.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <linux/kallsyms.h>
#include <linux/err.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/wait.h>
#include <linux/uaccess.h>
#include <asm/unistd.h>

static rwlock_t *p_tasklist_lock;
static bool (*p_ptrace_may_access)(struct task_struct *, unsigned int);
static void (*p___ptrace_link)(struct task_struct *, struct task_struct *);
static bool (*p_task_set_jobctl_pending)(struct task_struct *, unsigned int);
static void (*p_signal_wake_up_state)(struct task_struct *, unsigned int);
static long (*p_arch_ptrace)(struct task_struct *, long, unsigned long, unsigned long);
static struct task_struct *(*p_find_task_by_vpid)(pid_t);
static int (*p_cap_ptrace_traceme)(struct task_struct *);
static unsigned long (*p_wait_task_inactive)(struct task_struct *, long);
static int (*p_wake_up_state)(struct task_struct *, unsigned int);
static unsigned long *p_sys_call_table;
static unsigned long orig_ptrace;

static int ptrace_trapping_sleep_fn(void *flags)
{
	schedule();
	return 0;
}

static bool ptrace_freeze_traced(struct task_struct *task)
{
	bool ret = false;

	if (task->jobctl & JOBCTL_LISTENING)
		return ret;
	spin_lock_irq(&task->sighand->siglock);
	if (task_is_traced(task) && !__fatal_signal_pending(task)) {
		task->state = __TASK_TRACED;
		ret = true;
	}
	spin_unlock_irq(&task->sighand->siglock);
	return ret;
}

static void ptrace_unfreeze_traced(struct task_struct *task)
{
	if (task->state != __TASK_TRACED)
		return;
	WARN_ON(!task->ptrace || task->parent != current);
	spin_lock_irq(&task->sighand->siglock);
	if (__fatal_signal_pending(task))
		p_wake_up_state(task, __TASK_TRACED);
	else
		task->state = TASK_TRACED;
	spin_unlock_irq(&task->sighand->siglock);
}

static int ptrace_check_attach(struct task_struct *child, bool ignore_state)
{
	int ret = -ESRCH;

	read_lock(p_tasklist_lock);
	if (child->ptrace && child->parent == current) {
		WARN_ON(child->state == __TASK_TRACED);
		if (ignore_state || ptrace_freeze_traced(child))
			ret = 0;
	}
	read_unlock(p_tasklist_lock);

	if (!ret && !ignore_state) {
		if (!p_wait_task_inactive(child, __TASK_TRACED)) {
			WARN_ON(child->state == __TASK_TRACED);
			ret = -ESRCH;
		}
	}
	return ret;
}

static int ptrace_attach(struct task_struct *task, long request, unsigned long addr, unsigned long flags)
{
	bool seize = (request == PTRACE_SEIZE);
	int retval;

	retval = -EIO;
	if (seize) {
		if (addr != 0)
			goto out;
		if (flags & ~(unsigned long)PTRACE_O_MASK)
			goto out;
		flags = PT_PTRACED | PT_SEIZED | (flags << PT_OPT_FLAG_SHIFT);
	} else {
		flags = PT_PTRACED;
	}

	retval = -EPERM;
	if (unlikely(task->flags & PF_KTHREAD))
		goto out;
	if (same_thread_group(task, current))
		goto out;

	retval = -ERESTARTNOINTR;
	if (mutex_lock_interruptible(&task->signal->cred_guard_mutex))
		goto out;

	/* ptrace_may_access = task_lock + __ptrace_may_access + task_unlock, returns !err */
	retval = p_ptrace_may_access(task, PTRACE_MODE_ATTACH) ? 0 : -EPERM;
	if (retval)
		goto unlock_creds;

	write_lock_irq(p_tasklist_lock);
	retval = -EPERM;
	if (unlikely(task->exit_state))
		goto unlock_tasklist;
	if (task->ptrace)
		goto unlock_tasklist;

	if (seize)
		flags |= PT_SEIZED;
	rcu_read_lock();
	if (ns_capable(__task_cred(task)->user_ns, CAP_SYS_PTRACE))
		flags |= PT_PTRACE_CAP;
	rcu_read_unlock();
	task->ptrace = flags;

	p___ptrace_link(task, current);

	if (!seize)
		send_sig_info(SIGSTOP, SEND_SIG_FORCED, task);

	spin_lock(&task->sighand->siglock);
	if (task_is_stopped(task) &&
	    p_task_set_jobctl_pending(task, JOBCTL_TRAP_STOP | JOBCTL_TRAPPING))
		p_signal_wake_up_state(task, __TASK_STOPPED);
	spin_unlock(&task->sighand->siglock);

	retval = 0;
unlock_tasklist:
	write_unlock_irq(p_tasklist_lock);
unlock_creds:
	mutex_unlock(&task->signal->cred_guard_mutex);
out:
	if (!retval)
		wait_on_bit(&task->jobctl, JOBCTL_TRAPPING_BIT,
			    ptrace_trapping_sleep_fn, TASK_UNINTERRUPTIBLE);
	return retval;
}

static int ptrace_traceme(void)
{
	int ret = -EPERM;

	write_lock_irq(p_tasklist_lock);
	if (!current->ptrace) {
		ret = p_cap_ptrace_traceme(current->parent);
		if (!ret && !(current->real_parent->flags & PF_EXITING)) {
			current->ptrace = PT_PTRACED;
			p___ptrace_link(current, current->real_parent);
		}
	}
	write_unlock_irq(p_tasklist_lock);
	return ret;
}

static asmlinkage long my_sys_ptrace(long request, long pid, unsigned long addr, unsigned long data)
{
	struct task_struct *child;
	long ret;

	if (request == PTRACE_TRACEME)
		return ptrace_traceme();	/* arch_ptrace_attach is a no-op on ARM */

	rcu_read_lock();
	child = p_find_task_by_vpid(pid);
	if (child)
		get_task_struct(child);
	rcu_read_unlock();
	if (!child)
		return -ESRCH;

	if (request == PTRACE_ATTACH || request == PTRACE_SEIZE) {
		ret = ptrace_attach(child, request, addr, data);
		goto out_put;
	}
	ret = ptrace_check_attach(child, request == PTRACE_KILL || request == PTRACE_INTERRUPT);
	if (ret < 0)
		goto out_put;
	ret = p_arch_ptrace(child, request, addr, data);
	if (ret || request != PTRACE_DETACH)
		ptrace_unfreeze_traced(child);
out_put:
	put_task_struct(child);
	return ret;
}

#define RESOLVE(var, name) do { \
	*(unsigned long *)&(var) = kallsyms_lookup_name(name); \
	if (!(var)) { printk(KERN_ERR "ptrace_on: no symbol %s\n", name); return -ENOENT; } \
} while (0)

/* ARM movw/movt imm16 */
static u32 imm16(u32 insn) { return ((insn >> 4) & 0xf000) | (insn & 0xfff); }
static unsigned long bl_target(unsigned long pc, u32 insn) { return pc + 8 + ((s32)(insn << 8) >> 6); }

static int find_tasklist_lock(void)
{
	u32 *kp = (u32 *)kallsyms_lookup_name("kill_pgrp");
	unsigned long rrl = kallsyms_lookup_name("_raw_read_lock");
	int i;

	if (!kp || !rrl) return -ENOENT;
	/* expect: push; movw r4,#lo; movt r4,#hi; ...; mov r0,r4; bl _raw_read_lock (within 8 insns) */
	if ((kp[1] & 0xfff0f000) != 0xe3004000 || (kp[2] & 0xfff0f000) != 0xe3404000)
		goto bad;
	for (i = 3; i < 8; i++)
		if ((kp[i] & 0xff000000) == 0xeb000000) {
			if (bl_target((unsigned long)&kp[i], kp[i]) != rrl || kp[i - 1] != 0xe1a00004)
				goto bad;
			p_tasklist_lock = (rwlock_t *)((imm16(kp[2]) << 16) | imm16(kp[1]));
			return 0;
		}
bad:
	printk(KERN_ERR "ptrace_on: kill_pgrp pattern not recognised (%08x %08x %08x)\n", kp[1], kp[2], kp[3]);
	return -EINVAL;
}

static int __init ptrace_on_init(void)
{
	unsigned long stub;
	int err;

	/* exit_ptrace on the device uses tracer->ptraced at 0x1f0 and ptrace_entry at 0x1f8 */
	BUILD_BUG_ON(offsetof(struct task_struct, ptraced) != 0x1f0);
	BUILD_BUG_ON(offsetof(struct task_struct, ptrace_entry) != 0x1f8);

	err = find_tasklist_lock();
	if (err) return err;
	RESOLVE(p_ptrace_may_access, "ptrace_may_access");
	RESOLVE(p___ptrace_link, "__ptrace_link");
	RESOLVE(p_task_set_jobctl_pending, "task_set_jobctl_pending");
	RESOLVE(p_signal_wake_up_state, "signal_wake_up_state");
	RESOLVE(p_arch_ptrace, "arch_ptrace");
	RESOLVE(p_find_task_by_vpid, "find_task_by_vpid");
	RESOLVE(p_cap_ptrace_traceme, "cap_ptrace_traceme");
	RESOLVE(p_wait_task_inactive, "wait_task_inactive");
	RESOLVE(p_wake_up_state, "wake_up_state");
	RESOLVE(p_sys_call_table, "sys_call_table");
	stub = kallsyms_lookup_name("sys_ptrace");

	orig_ptrace = p_sys_call_table[__NR_ptrace];
	if (!stub || orig_ptrace != stub) {
		printk(KERN_ERR "ptrace_on: sys_call_table[%d]=%08lx, expected sys_ptrace %08lx; not patching\n",
		       __NR_ptrace, orig_ptrace, stub);
		return -EINVAL;
	}
	p_sys_call_table[__NR_ptrace] = (unsigned long)my_sys_ptrace;
	smp_wmb();
	printk(KERN_INFO "ptrace_on: tasklist_lock %p; sys_call_table[%d] %08lx -> %p\n",
	       p_tasklist_lock, __NR_ptrace, orig_ptrace, my_sys_ptrace);
	return 0;
}

static void __exit ptrace_on_exit(void)
{
	p_sys_call_table[__NR_ptrace] = orig_ptrace;
	smp_wmb();
	synchronize_sched();
	printk(KERN_INFO "ptrace_on: restored sys_ptrace stub\n");
}
module_init(ptrace_on_init);
module_exit(ptrace_on_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("Restore ptrace(2) on the TiVo Bolt");
