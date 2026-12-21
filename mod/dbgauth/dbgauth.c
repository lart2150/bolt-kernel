/*
 * dbgauth: read-only dump of ARM debug authentication state on the Bolt (BCM7439B0, Brahma-B15).
 * DBGAUTHSTATUS reflects the SoC's DBGEN/NIDEN/SPIDEN/SPNIDEN inputs, which Broadcom drives from
 * OTP debug/JTAG-disable fuses. Only MRC reads (cp15/cp14); nothing is written.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

static int __init dbgauth_init(void)
{
	u32 dfr0, didr, dscr, auth;
	asm volatile("mrc p15, 0, %0, c0, c1, 2" : "=r"(dfr0));
	asm volatile("mrc p14, 0, %0, c0, c0, 0" : "=r"(didr));
	asm volatile("mrc p14, 0, %0, c0, c1, 0" : "=r"(dscr));
	asm volatile("mrc p14, 0, %0, c7, c14, 6" : "=r"(auth));
	pr_info("dbgauth: ID_DFR0=%08x DBGDIDR=%08x DBGDSCRint=%08x DBGAUTHSTATUS=%08x\n", dfr0, didr, dscr, auth);
	pr_info("dbgauth: NS invasive(DBGEN)=%s/%s NS non-inv(NIDEN)=%s/%s S invasive(SPIDEN)=%s/%s S non-inv(SPNIDEN)=%s/%s  [impl/enabled]\n",
		(auth & 2) ? "y" : "n", (auth & 1) ? "ON" : "off",
		(auth & 8) ? "y" : "n", (auth & 4) ? "ON" : "off",
		(auth & 0x20) ? "y" : "n", (auth & 0x10) ? "ON" : "off",
		(auth & 0x80) ? "y" : "n", (auth & 0x40) ? "ON" : "off");
	return 0;
}
static void __exit dbgauth_exit(void) {}
module_init(dbgauth_init);
module_exit(dbgauth_exit);
MODULE_LICENSE("GPL");
