/*
 * peek: read-only register / kernel-memory inspector for the TiVo Bolt (BCM7439B0).
 *
 *   echo "f040a300 16" > /proc/peek; cat /proc/peek    # 0x16 words of phys regs (0xf0000000-0xf1ffffff)
 *   echo "sym sys_ptrace 2" > /proc/peek               # words at a kallsyms symbol (kernel memory); the Bolt's
 *                                                      # kallsyms has text symbols only. Unmapped words show as --------
 *
 * Reads only. A register hole or a clock-gated core can hard-lock the box: one block per call.
 * Beware read side effects on some registers (RX FIFOs, clear-on-read status).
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

#define REG_LO 0xf0000000UL
#define REG_HI 0xf2000000UL
#define MAXW   1024

static DEFINE_MUTEX(peek_mutex);
static unsigned long req_addr = 0xf040a600;	/* GIO bank 0 (DT gpio@f040a600) */
static unsigned int req_count = 0x18;
static int req_is_sym;
static char req_sym[KSYM_NAME_LEN];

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
		void __iomem *p = ioremap(req_addr, req_count * 4);
		if (!p) {
			seq_printf(m, "ioremap %08lx failed\n", req_addr);
		} else {
			for (i = 0; i < req_count; i++) {
				if (!(i & 3)) seq_printf(m, "%08lx:", req_addr + 4 * i);
				seq_printf(m, " %08x", __raw_readl(p + 4 * i));
				if ((i & 3) == 3 || i == req_count - 1) seq_putc(m, '\n');
			}
			iounmap(p);
		}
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
	proc_create("peek", 0600, NULL, &peek_fops);
	return 0;
}
static void __exit peek_exit(void)
{
	remove_proc_entry("peek", NULL);
}
module_init(peek_init);
module_exit(peek_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("bolt-re");
MODULE_DESCRIPTION("TiVo Bolt read-only register/kernel peek");
