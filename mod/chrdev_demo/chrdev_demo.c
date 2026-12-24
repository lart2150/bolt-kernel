#include <linux/module.h>
#include <linux/fs.h>
#include <linux/init.h>

static int major;
static const struct file_operations fops = { .owner = THIS_MODULE };

static int __init d_init(void)
{
	major = register_chrdev(0, "bolt_demo", &fops);   /* -> __register_chrdev */
	printk(KERN_INFO "bolt_demo: register_chrdev = %d\n", major);
	return major < 0 ? major : 0;
}
static void __exit d_exit(void)
{
	if (major > 0)
		unregister_chrdev(major, "bolt_demo");        /* -> __unregister_chrdev */
}
module_init(d_init);
module_exit(d_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("build-env demo: symbols beyond the harvested 236");
