#!/usr/bin/env python3
"""Plug in a keyboard and a mouse through uinput and hold them there.

A desktop has both. Without them Hyprland offers no keyboard or pointer, and
focus and modifiers behave unlike any real machine.
"""

import fcntl
import os
import struct
import time

SET_EVENT, SET_KEY, SET_RELATIVE, SETUP, CREATE = 0x40045564, 0x40045565, 0x40045566, 0x405C5503, 0x5501
KEY, RELATIVE = 1, 2


def device(name, keys, axes=()):
    fd = os.open("/dev/uinput", os.O_WRONLY)
    fcntl.ioctl(fd, SET_EVENT, KEY)
    for code in keys:
        fcntl.ioctl(fd, SET_KEY, code)
    if axes:
        fcntl.ioctl(fd, SET_EVENT, RELATIVE)
    for axis in axes:
        fcntl.ioctl(fd, SET_RELATIVE, axis)
    fcntl.ioctl(fd, SETUP, struct.pack("<HHHH80sI", 3, 1, len(name), 1, name.encode(), 0))
    fcntl.ioctl(fd, CREATE)
    return fd


def emit(fd, code, value, what=KEY):
    for kind, number, amount in ((what, code, value), (0, 0, 0)):
        os.write(fd, struct.pack("llHHi", 0, 0, kind, number, amount))


devices = [device("test keyboard", range(1, 248)), device("test mouse", (0x110, 0x111, 0x112), (0, 1, 8))]
# Lines written here are input on the desktop's own devices: "CODE VALUE" on
# the keyboard, "button CODE VALUE" and "move AXIS STEPS" on the mouse.
os.mkfifo("/tmp/keys")
os.chmod("/tmp/keys", 0o666)
while True:
    with open("/tmp/keys") as lines:
        for line in lines:
            *target, code, value = line.split()
            if target == ["move"]:
                emit(devices[1], int(code), int(value), RELATIVE)
            else:
                emit(devices[1 if target else 0], int(code), int(value))
            time.sleep(0.05)
