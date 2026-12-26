#!/bin/sh
# Check the agent against a real Hyprland in a container. It needs an x86-64
# Linux host with the virtual display driver loaded: sudo modprobe -a vkms uinput
# The container is privileged, so that it can drive that display.
# Arguments select checks by name. XWAYLAND picks another xorg-xwayland package
# from the Arch archive, such as 24.1.15-1.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
docker build -f "$repo/scripts/Dockerfile.blood" -t x11-bridge-blood-test "$repo"
docker build --build-arg "XWAYLAND=${XWAYLAND:-}" -t x11-bridge-hyprland-test "$repo/scripts/hyprland"
bin=$(mktemp -d)
chmod 755 "$bin"
id=$(docker create x11-bridge-blood-test)
trap 'docker rm "$id" >/dev/null; rm -rf "$bin"' EXIT
docker cp "$id:/usr/local/bin/x11-bridge-agent" "$bin/agent"
docker run --rm --privileged --network none -v "$bin:/agent:ro" -v "$repo/scripts:/scripts:ro" \
    x11-bridge-hyprland-test sh /scripts/hyprland/run.sh /agent/agent "$@"
