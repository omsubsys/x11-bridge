#!/bin/sh
# Check the agent against a real Hyprland in a container. It needs an x86-64
# Linux host with the virtual display driver loaded: sudo modprobe -a vkms uinput
# The container is privileged, so that it can drive that display.
# Arguments select checks by name. XWAYLAND picks another xorg-xwayland package
# from the Arch archive, such as 24.1.15-1. WAYLAND_BRIDGE names another checkout,
# or commit on GitHub, of the agent that streams Wayland windows.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
docker build -f "$repo/scripts/Dockerfile.blood" -t x11-bridge-blood-test "$repo"
# The real agent for Wayland windows, installed beside this one as on a desktop.
wayland=${WAYLAND_BRIDGE:-https://github.com/omsubsys/wayland-bridge.git#1a18ac17f2b02d090a711267a70adba1eb07b2ae}
file=scripts/Dockerfile.blood
# A checkout's file is found from here, a repository's from its root.
if [ -d "$wayland" ]; then file="$wayland/$file"; fi
docker build -f "$file" -t x11-bridge-wayland-agent "$wayland"
docker build --build-arg "XWAYLAND=${XWAYLAND:-}" -t x11-bridge-hyprland-test "$repo/scripts/hyprland"
bin=$(mktemp -d)
chmod 755 "$bin"
id=$(docker create x11-bridge-blood-test)
wayland=$(docker create x11-bridge-wayland-agent)
trap 'docker rm "$id" "$wayland" >/dev/null; rm -rf "$bin"' EXIT
docker cp "$id:/usr/local/bin/x11-bridge-agent" "$bin/agent"
docker cp "$wayland:/usr/local/bin/wayland-bridge-agent" "$bin/wayland-bridge-agent"
docker run --rm --privileged --network none -v "$bin:/agent:ro" -v "$repo/scripts:/scripts:ro" \
    x11-bridge-hyprland-test sh /scripts/hyprland/run.sh /agent/agent "$@"
