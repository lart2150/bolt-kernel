#include <linux/module.h>
#include <linux/input.h>
#include <linux/usb.h>
#include <linux/device.h>
#define I(f) offsetof(struct input_dev, f)
#define U(f) offsetof(struct urb, f)
const unsigned int io_off[] = {
 sizeof(struct input_dev), I(name), I(id), I(evbit), I(keybit), I(relbit), I(absbit), I(mscbit), I(ledbit),
 I(sndbit), I(ffbit), I(swbit), I(ff), I(event), I(flush), I(dev), I(absinfo),
 sizeof(struct urb), U(dev), U(pipe), U(status), U(transfer_flags), U(transfer_buffer), U(transfer_dma),
 U(transfer_buffer_length), U(actual_length), U(context), U(complete), U(interval), U(number_of_packets),
 sizeof(struct device), offsetof(struct device, p), offsetof(struct device, parent), offsetof(struct device, driver),
 sizeof(struct usb_device), offsetof(struct usb_device, descriptor), offsetof(struct usb_device, actconfig), offsetof(struct usb_device, dev),
 offsetof(struct usb_device, state), offsetof(struct usb_device, speed),
 sizeof(struct usb_interface), offsetof(struct usb_interface, cur_altsetting), offsetof(struct usb_interface, dev),
 offsetof(struct usb_interface, altsetting), offsetof(struct usb_interface, num_altsetting),
};
EXPORT_SYMBOL(io_off);
MODULE_LICENSE("GPL");
