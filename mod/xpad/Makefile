obj-m := xpad.o ff-memless.o joydev.o led_class.o
# device kernel has no NEW_LEDS at all, so led-core (normally built in) goes into the module too
led_class-y := led-core.o led-class.o
# Ring LED: the kernel config has NEW_LEDS off (device layout), so enable xpad LED support for this
# object only; led_class.ko provides led_classdev_register. struct usb_xpad/xpad_led are module-private.
CFLAGS_xpad.o := -DCONFIG_JOYSTICK_XPAD_LEDS=1
