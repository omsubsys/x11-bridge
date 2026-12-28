"""A GTK 3 window that records what reaches it. Usage: gtkapp.py LOG"""

import ctypes
import json
import sys

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk

log = open(sys.argv[1], "w", buffering=1)


def record(kind, **values):
    log.write(json.dumps({"kind": kind, **values}) + "\n")


def origin(widget):
    return widget.get_window().get_origin()[1:]


def within(widget, event):
    """The event's position in the window's own pixels."""
    x, y = origin(window)
    return {"x": int(event.x_root) - x, "y": int(event.y_root) - y}


GLib.set_prgname("gtktest")
Gdk.set_program_class("gtktest")
window = Gtk.Window(title="gtk-test")
window.set_default_size(500, 360)
fixed = Gtk.Fixed()
window.add(fixed)

entry = Gtk.Entry()
entry.set_size_request(240, 36)
fixed.put(entry, 10, 10)


def entry_changed(*_):
    bounds = entry.get_selection_bounds()
    text = entry.get_text()
    record("entry", text=text, selected=text[bounds[0] : bounds[1]] if bounds else "")


entry.connect("changed", entry_changed)
for name in ("button-press-event", "motion-notify-event", "button-release-event"):
    entry.connect(name, lambda _, e, kind=name: record("entrypointer", event=kind[0], state=int(e.state), **within(window, e)) or False)
entry.connect("notify::cursor-position", entry_changed)
entry.connect("notify::selection-bound", entry_changed)

area = Gtk.DrawingArea()
area.set_size_request(300, 150)
area.add_events(
    Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.BUTTON_RELEASE_MASK | Gdk.EventMask.BUTTON_MOTION_MASK
    | Gdk.EventMask.SCROLL_MASK
)


steps = [0]


def redraw(widget, *_):
    steps[0] += 1
    widget.queue_draw()
    return False


def draw(_, cairo):
    cairo.set_source_rgb(0x33 / 255, 0x66 / 255, 0x99 / 255)
    cairo.paint()
    # A corner that changes with every motion and wheel step, so those redraw.
    cairo.set_source_rgb(steps[0] % 2, 0, 0)
    cairo.rectangle(0, 0, 4, 4)
    cairo.fill()


area.connect("draw", draw)
area.connect("motion-notify-event", redraw)
area.connect("scroll-event", redraw)
area.connect("button-press-event", lambda w, e: record("press", button=e.button, state=int(e.state), **within(w, e)))
area.connect("button-release-event", lambda w, e: record("release", button=e.button, state=int(e.state), **within(w, e)))
area.connect("motion-notify-event", lambda w, e: record("motion", state=int(e.state), **within(w, e)))
area.connect("scroll-event", lambda w, e: record("scroll", direction=e.direction.value_nick, state=int(e.state), **within(w, e)))
fixed.put(area, 10, 100)

bar = Gtk.MenuBar()
top = Gtk.MenuItem.new_with_mnemonic("_Menu")
menu = Gtk.Menu()
items = []
for name in ("first", "second", "third"):
    item = Gtk.MenuItem(label=name)
    item.connect("activate", lambda _, chosen=name: record("menu", item=chosen))
    item.connect("select", lambda _, chosen=name: record("select", item=chosen))
    menu.append(item)
    items.append((name, item))
top.set_submenu(menu)
bar.append(top)
fixed.put(bar, 300, 10)


def centre(widget):
    """The middle of a widget, in the window's own pixels."""
    allocation = widget.get_allocation()
    x, y = origin(widget)
    base = origin(window)
    offset = (0, 0) if widget.get_has_window() else (allocation.x, allocation.y)
    return [x + offset[0] + allocation.width // 2 - base[0], y + offset[1] + allocation.height // 2 - base[1]]


def report(*_):
    record("layout", entry=centre(entry), menu=centre(top), area=centre(area))
    return True


def menu_shown(*_):
    def measured():
        record("items", **{n: centre(i) for n, i in items})
        rows = {n: (i.get_allocation().y, i.get_allocation().height) for n, i in items}
        _, natural = menu.get_preferred_size()
        screen = menu.get_screen()
        area = screen.get_display().get_monitor_at_window(menu.get_window()).get_workarea()
        settings = Gtk.Settings.get_default()
        record("menulayout", rows=rows, window=list(origin(menu)) + [menu.get_window().get_height()],
               natural=[natural.width, natural.height], bin=[list(origin(items[0][1])), items[0][1].get_window().get_height()],
               workarea=[area.x, area.y, area.width, area.height], scale=menu.get_scale_factor(),
               dpi=settings.props.gtk_xft_dpi, font=settings.props.gtk_font_name)

    GLib.timeout_add(200, measured)


menu.connect("map", menu_shown)

# Popups as Chromium makes them are beyond GTK, which puts its hints on every
# window, so these are made with Xlib, by this process.
x11 = ctypes.CDLL("libX11.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XDefaultRootWindow.restype = x11.XCreateSimpleWindow.restype = x11.XInternAtom.restype = ctypes.c_ulong
display = ctypes.c_void_p(x11.XOpenDisplay(None))
popups = []


def chromium_popup(kind):
    """An override-redirect window with a type and nothing that says whose it
    is, while the keyboard stays with the GTK window."""
    x, y = origin(window)
    root = ctypes.c_ulong(x11.XDefaultRootWindow(display))
    popup = ctypes.c_ulong(x11.XCreateSimpleWindow(
        display, root, x + 40, y + 60, 120, 80, 0, ctypes.c_ulong(0), ctypes.c_ulong(0xCCCCCC)))
    attributes = (ctypes.c_long * 15)()
    attributes[11] = 1  # override_redirect
    x11.XChangeWindowAttributes(display, popup, ctypes.c_ulong(1 << 9), attributes)
    atom = ctypes.c_ulong(x11.XInternAtom(display, f"_NET_WM_WINDOW_TYPE_{kind}".encode(), 0))
    x11.XChangeProperty(display, popup, ctypes.c_ulong(x11.XInternAtom(display, b"_NET_WM_WINDOW_TYPE", 0)),
                        ctypes.c_ulong(4), 32, 0, ctypes.byref(atom), 1)
    x11.XSelectInput(display, popup, ctypes.c_long(1 << 6))  # PointerMotionMask
    x11.XMapRaised(display, popup)
    x11.XSync(display, 0)
    popups.append(popup)


def popup_events():
    event = (ctypes.c_long * 24)()
    while x11.XPending(display):
        x11.XNextEvent(display, event)
        if ctypes.cast(event, ctypes.POINTER(ctypes.c_int))[0] == 6:  # MotionNotify
            record("popuphover")
    return True


GLib.timeout_add(20, popup_events)


def pressed(_, event):
    record("keypress", keyval=event.keyval, state=int(event.state), code=event.hardware_keycode)
    if event.keyval == Gdk.KEY_F7:
        chromium_popup("MENU")
    elif event.keyval == Gdk.KEY_F8:
        chromium_popup("TOOLTIP")
    elif event.keyval == Gdk.KEY_Escape:
        while popups:
            x11.XDestroyWindow(display, popups.pop())
        x11.XSync(display, 0)
    return False


window.connect("key-press-event", pressed)
window.connect("key-release-event", lambda _, e: record("keyrelease", keyval=e.keyval) or False)
window.connect("destroy", Gtk.main_quit)
window.show_all()
area.grab_focus()
entry.grab_focus()
GLib.timeout_add(300, report)
Gtk.main()
