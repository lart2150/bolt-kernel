#include <linux/module.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mm_types.h>
#include <linux/cred.h>
#include <linux/fs_struct.h>
#include <linux/fdtable.h>
#include <net/sock.h>
#define O(f) offsetof(struct task_struct, f)
const unsigned int ts_off[] = {
 sizeof(struct task_struct), O(mm), O(real_parent), O(group_leader), O(pids),       /* 0-4 */
 O(real_cred), O(cred), O(comm), O(sysvsem), O(fs),                                  /* 5-9 */
 O(files), O(signal), O(sighand), O(alloc_lock), O(pi_lock),                         /* 10-14 */
 O(journal_info), O(backing_dev_info), O(io_context), O(ptrace_message), O(robust_list), /* 15-19 */
 O(perf_event_ctxp), O(splice_pipe), O(task_frag), O(nr_dirtied), O(timer_slack_ns), /* 20-24 */
 O(default_timer_slack_ns), O(pi_waiters), O(plug), O(reclaim_state), O(ioac), O(last_siginfo), O(pi_blocked_on), O(bio_list), O(dirty_paused_when),   O(thread), O(sas_ss_sp), O(seccomp), O(pending),
};
const unsigned int sizes[] = {
 sizeof(struct task_struct), sizeof(struct vm_area_struct), sizeof(struct dentry), sizeof(struct inode), /* 0-3 */
 sizeof(struct file), sizeof(struct mm_struct), sizeof(struct cred), sizeof(struct signal_struct),       /* 4-7 */
 sizeof(struct sighand_struct), sizeof(struct fs_struct), sizeof(struct files_struct), sizeof(struct socket_alloc), /* 8-11 */
 sizeof(struct super_block), sizeof(struct address_space), sizeof(struct page), offsetof(struct file,f_flags), offsetof(struct file,f_mapping), offsetof(struct address_space,a_ops), offsetof(struct vm_area_struct,vm_ops), offsetof(struct vm_area_struct,vm_flags), offsetof(struct inode,i_mapping), offsetof(struct inode,i_sb),
};
EXPORT_SYMBOL(ts_off);
EXPORT_SYMBOL(sizes);
MODULE_LICENSE("GPL");
