#!/bin/sh
# Inside the guest container, as root: start the seat for the vkms display, then
# Hyprland and the checks as an ordinary user. Usage: run.sh AGENT [CHECK...]
set -eu
AQ_DRM_DEVICES=
for card in /sys/class/drm/card?; do
    case "$(readlink -f "$card/device")" in *vkms*) AQ_DRM_DEVICES="/dev/dri/${card##*/}" ;; esac
done
: "${AQ_DRM_DEVICES:?no vkms card; run sudo modprobe vkms on the host}"
export AQ_DRM_DEVICES
python3 /scripts/hyprland/devices.py &
/usr/lib/systemd/systemd-udevd --daemon
sleep 1
# This /dev was filled when the container started, before those devices.
mkdir -p /dev/input
for node in /sys/class/input/event*; do
    name="/dev/input/${node##*/}"
    [ -e "$name" ] || mknod "$name" c $(tr : ' ' < "$node/dev")
done
udevadm trigger && udevadm settle
# Mesa opens the device itself, besides the descriptor it gets from the seat.
chmod 666 /dev/dri/*
seatd -g tester > /tmp/seatd.log 2>&1 &
sleep 1
mkdir -p /run/user/1000 /tmp/.X11-unix
chown tester /run/user/1000
chmod 700 /run/user/1000
chmod 1777 /tmp/.X11-unix
pacman -Q hyprland xorg-xwayland chromium
exec setpriv --reuid=tester --regid=tester --init-groups env HOME=/home/tester XDG_RUNTIME_DIR=/run/user/1000 \
    LIBGL_ALWAYS_SOFTWARE=1 LIBSEAT_BACKEND=seatd SEATD_VTBOUND=0 XDG_DATA_HOME=/tmp/data \
    dbus-run-session -- python3 /scripts/hyprland/guest.py "$@"
