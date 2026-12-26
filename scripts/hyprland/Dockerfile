# Arch Linux's Hyprland, the compositor Omarchy ships, with XWayland and real X11
# applications, rendering in software. The image and package snapshot are
# pinned; move both together. The archive is sometimes slow, so fetching is retried.
FROM archlinux:base-20261220.0.641360@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334
RUN echo 'Server = https://archive.archlinux.org/repos/2026/12/20/$repo/os/$arch' > /etc/pacman.d/mirrorlist \
    && for attempt in 1 2 3; do \
        pacman -Syu --noconfirm --needed --disable-download-timeout hyprland xorg-xwayland xterm gtk3 python-gobject python-cairo chromium foot mesa seatd python dbus \
            xorg-xprop xorg-xwininfo xdotool xclip xorg-xmodmap xorg-xinput xorg-xkbcomp xorg-setxkbmap ttf-dejavu \
            libxkbcommon wtype && break; \
        [ "$attempt" = 3 ] && exit 1; \
        sleep 30; \
    done \
    && useradd -m tester
# XWayland 26.1 stopped XTEST keys from setting modifiers. Set this to run the
# checks with a version from before that.
ARG XWAYLAND=
RUN if [ -n "$XWAYLAND" ]; then pacman -U --noconfirm --disable-download-timeout "https://archive.archlinux.org/packages/x/xorg-xwayland/xorg-xwayland-$XWAYLAND-x86_64.pkg.tar.zst"; fi
