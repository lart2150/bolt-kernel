/*
 * uartsniff: passive byte logger for one 8250 UART (default ttyS1 = UARTB, the TiVo Mini's
 * serial-crypto "AVR" link (Bolt: same, ttyS1 @0xF040A940 irq 108), 9600 8N2, /dev/avr). Wraps that port's serial_in/serial_out
 * pointers: a read of UART_RX = byte from the device, a write of UART_TX = byte to it (both only
 * with LCR.DLAB clear, so divisor programming isn't logged). Nothing is injected or changed.
 *
 *   cat /proc/uartsniff > cap.bin   raw records (see d_open); decode with tools/uartb_decode.py
 *   echo clear > /proc/uartsniff
 * Param: line=1. rmmod restores the original pointers.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/serial_core.h>
#include <linux/serial_reg.h>
#include <linux/kallsyms.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/spinlock.h>
#include <linux/ktime.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/serial_8250.h>
extern struct uart_8250_port *serial8250_get_port(int line);	/* 8250/8250.h (private), exported GPL */

static int line = 1;
module_param(line, int, 0444);

#define RING (1 << 16)
struct ev { s64 ns; u8 dir, b; };	/* dir 0 = TX (host->dev), 1 = RX (dev->host) */
static struct ev *ring;
static unsigned head, count;
static unsigned long total_tx, total_rx;
static DEFINE_SPINLOCK(rlock);

static struct uart_port *port;
static unsigned int (*orig_in)(struct uart_port *, int);
static void (*orig_out)(struct uart_port *, int, int);
static int dlab;

static void rec(u8 dir, u8 b)
{
	unsigned long flags;
	spin_lock_irqsave(&rlock, flags);
	ring[head].ns = ktime_to_ns(ktime_get());
	ring[head].dir = dir; ring[head].b = b;
	head = (head + 1) & (RING - 1);
	if (count < RING) count++;
	if (dir) total_rx++; else total_tx++;
	spin_unlock_irqrestore(&rlock, flags);
}

static unsigned int sniff_in(struct uart_port *p, int off)
{
	unsigned int v = orig_in(p, off);
	if (off == UART_RX && !dlab)
		rec(1, v);
	return v;
}

static void sniff_out(struct uart_port *p, int off, int val)
{
	if (off == UART_LCR)
		dlab = !!(val & UART_LCR_DLAB);
	else if (off == UART_TX && !dlab)
		rec(0, val);
	orig_out(p, off, val);
}

struct snap { size_t len; struct ev *d; };

/* /proc/uartsniff: raw records, oldest first, 16 bytes each { s64 ns; u8 dir; u8 b; pad }.
 * Decode on the PC with tools/uartb_decode.py. (A seq_file text view was garbage on this kernel.) */
static int d_open(struct inode *i, struct file *f)
{
	struct snap *s = kzalloc(sizeof(*s), GFP_KERNEL);
	unsigned n, start, k;
	unsigned long flags;
	if (!s) return -ENOMEM;
	s->d = vzalloc(sizeof(struct ev) * RING);
	if (!s->d) { kfree(s); return -ENOMEM; }
	spin_lock_irqsave(&rlock, flags);
	n = count; start = (head + RING - count) & (RING - 1);
	for (k = 0; k < n; k++) s->d[k] = ring[(start + k) & (RING - 1)];
	spin_unlock_irqrestore(&rlock, flags);
	s->len = n * sizeof(struct ev);
	f->private_data = s;
	return 0;
}
static ssize_t d_read(struct file *f, char __user *u, size_t n, loff_t *pos)
{
	struct snap *s = f->private_data;
	return simple_read_from_buffer(u, n, pos, s->d, s->len);
}
static ssize_t wr(struct file *f, const char __user *u, size_t n, loff_t *p)
{
	unsigned long flags;
	spin_lock_irqsave(&rlock, flags);
	count = 0;
	spin_unlock_irqrestore(&rlock, flags);
	return n;
}
static int d_release(struct inode *i, struct file *f)
{
	struct snap *s = f->private_data;
	vfree(s->d); kfree(s);
	return 0;
}
static const struct file_operations fops = { .owner = THIS_MODULE, .open = d_open, .read = d_read, .write = wr, .release = d_release };

static int __init sniff_init(void)
{
	/* Bolt kallsyms has no data symbols (KALLSYMS_ALL off): use the exported port table getter. */
	unsigned long flags;

	if (line < 0 || line > 3) return -ENODEV;
	port = &serial8250_get_port(line)->port;
	if (!port || !port->serial_in || !port->serial_out) return -ENODEV;
	/* layout sanity: both pointers must be known 8250 accessors before we write anything */
	{
		static const char *ins[] = { "dw8250_serial_in", "dw8250_serial_in32", "mem32_serial_in", "mem_serial_in", "io_serial_in" };
		static const char *outs[] = { "dw8250_serial_out", "dw8250_serial_out32", "dw8250_serial_out_rb", "mem32_serial_out", "mem_serial_out", "io_serial_out" };
		int i, okin = 0, okout = 0;
		for (i = 0; i < ARRAY_SIZE(ins); i++)
			if ((unsigned long)port->serial_in == kallsyms_lookup_name(ins[i])) okin = 1;
		for (i = 0; i < ARRAY_SIZE(outs); i++)
			if ((unsigned long)port->serial_out == kallsyms_lookup_name(outs[i])) okout = 1;
		if (!okin || !okout) {
			printk(KERN_ERR "uartsniff: unexpected accessors in %p out %p mapbase %08llx: layout mismatch, not hooking\n",
			       port->serial_in, port->serial_out, (unsigned long long)port->mapbase);
			return -EINVAL;
		}
	}
	ring = vzalloc(sizeof(*ring) * RING);	/* zeroed: the records' padding goes to userspace too */
	if (!ring) return -ENOMEM;

	spin_lock_irqsave(&port->lock, flags);
	dlab = !!(port->serial_in(port, UART_LCR) & UART_LCR_DLAB);
	orig_in = port->serial_in; orig_out = port->serial_out;
	port->serial_in = sniff_in; port->serial_out = sniff_out;
	spin_unlock_irqrestore(&port->lock, flags);
	proc_create("uartsniff", 0600, NULL, &fops);	/* root only: this is the crypto MCU link */
	printk(KERN_INFO "uartsniff: hooked ttyS%d @%08llx irq %d (in %p out %p)\n", line,
	       (unsigned long long)port->mapbase, port->irq, orig_in, orig_out);
	return 0;
}

static void __exit sniff_exit(void)
{
	unsigned long flags;
	remove_proc_entry("uartsniff", NULL);
	spin_lock_irqsave(&port->lock, flags);
	port->serial_in = orig_in; port->serial_out = orig_out;
	spin_unlock_irqrestore(&port->lock, flags);
	synchronize_sched();
	vfree(ring);
	printk(KERN_INFO "uartsniff: unhooked ttyS%d (tx %lu rx %lu)\n", line, total_tx, total_rx);
}
module_init(sniff_init);
module_exit(sniff_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("mini-re");
MODULE_DESCRIPTION("Passive 8250 UART byte sniffer (TiVo Mini UARTB crypto link)");
