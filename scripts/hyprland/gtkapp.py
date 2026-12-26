"""A GTK 3 window that records what reaches it. Usage: gtkapp.py LOG"""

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
    GLib.timeout_add(200, lambda: record("items", **{n: centre(i) for n, i in items}))


menu.connect("map", menu_shown)
window.connect("key-press-event", lambda _, e: record("keypress", keyval=e.keyval, state=int(e.state), code=e.hardware_keycode) or False)
window.connect("key-release-event", lambda _, e: record("keyrelease", keyval=e.keyval) or False)
window.connect("destroy", Gtk.main_quit)
window.show_all()
area.grab_focus()
entry.grab_focus()
GLib.timeout_add(300, report)
Gtk.main()
