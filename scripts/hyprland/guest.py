#!/usr/bin/env python3
"""Check the agent against a real Hyprland with real X11 applications.

Usage: guest.py AGENT [NAME-SUBSTRING...]

Every check launches its applications through the agent, as a consumer does,
drives them over the bridge protocol and judges by what the applications saw.
"""

import glob
import json
import os
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import traceback

AGENT = os.path.abspath(sys.argv[1])
ONLY = sys.argv[2:]
HERE = os.path.dirname(os.path.abspath(__file__))
RUNTIME = os.environ["XDG_RUNTIME_DIR"]
DATA = os.environ["XDG_DATA_HOME"]

HELLO, WINDOW, DESTROY, FRAME, INPUT, PAUSE, RESUME, RESIZE = 1, 2, 3, 4, 5, 6, 7, 9
CONTROL = 1 | 2 | 4 | 8
# The X11 agent also offers placement; a consumer that does not ask sees no Place.
PLACE, PLACE_MESSAGE = 16, 11
# And to say why a copy was not passed on.
NOTICE = 32
BLUE, BROWN = (0x33, 0x66, 0x99), (0x99, 0x66, 0x33)
SHIFT, CONTROL_L, RETURN = 0xFFE1, 0xFFE3, 0xFF0D
UP, ESCAPE, F7, F8 = 0xFF52, 0xFF1B, 0xFFC4, 0xFFC5

CHECKS, MATRIX = [], []


def check(function):
    CHECKS.append(function)
    return function


def everywhere(function):
    """Also run at every scale, on a second monitor and so on."""
    MATRIX.append(function)
    return check(function)


def until(predicate, what, timeout=8):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.05)


def output(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=10).stdout.strip()


def hyprctl(*args):
    return output("hyprctl", *args)


def dispatch(call):
    reply = hyprctl("dispatch", call)
    assert reply == "ok", f"{call}: {reply}"


def lua(code):
    reply = hyprctl("eval", code)
    assert reply == "ok", f"{code}: {reply}"


def clients():
    return json.loads(hyprctl("-j", "clients") or "[]")


def active():
    return json.loads(hyprctl("-j", "activewindow") or "{}").get("address")


def workspace():
    return json.loads(hyprctl("-j", "activeworkspace"))["id"]


def x_focus():
    """The X window with the keyboard, or nothing while a Wayland window has it."""
    return output("xdotool", "getwindowfocus")


def focus(client):
    dispatch(f"hl.dsp.focus({{window = 'address:{client['address']}'}})")
    until(lambda: active() == client["address"], "focus")
    # The X server hears of it a moment later.
    until(lambda: window_pid(int(x_focus() or 0)) == client["pid"] if client["xwayland"] else x_focus() in ("", "0", "1"),
          f"X focus to follow; it is {x_focus()!r}")


def window_action(action, client, extra=""):
    dispatch(f"hl.dsp.window.{action}({{window = 'address:{client['address']}'{extra}}})")


def steady(read, what, seconds=0.3):
    """The value once it has stopped changing."""
    last, since = None, time.monotonic()

    def settled():
        nonlocal last, since
        value = read()
        if value != last:
            last, since = value, time.monotonic()
        return (value,) if time.monotonic() - since >= seconds else None

    return until(settled, what)[0]


def geometry(xid):
    """X11 position and size of a window."""
    info = output("xwininfo", "-id", str(xid))
    found = [re.search(rf"{name}:\s+(-?\d+)", info) for name in
             ("Absolute upper-left X", "Absolute upper-left Y", "Width", "Height")]
    assert all(found), f"no window {xid}: {info}"
    return [int(m.group(1)) for m in found]


def window_pid(xid):
    found = re.search(r"= (\d+)", output("xprop", "-id", str(xid), "_NET_WM_PID")) if xid > 1 else None
    return int(found.group(1)) if found else None


def client_of(xid):
    """Hyprland's view of an X11 window, matched by process and title."""
    pid = window_pid(xid)
    found = [c for c in clients() if c["pid"] == pid and c["xwayland"]]
    assert len(found) == 1, f"Hyprland has {len(found)} windows for pid {pid}"
    return found[0]


def server_query(body):
    code = (
        "import ctypes as c; x=c.CDLL('libX11.so.6'); "
        "x.XOpenDisplay.restype=c.c_void_p; x.XDefaultRootWindow.restype=c.c_ulong; "
        "d=c.c_void_p(x.XOpenDisplay(None)); " + body
    )
    return output(sys.executable, "-I", "-c", code)


def keys_down():
    return server_query("k=(c.c_ubyte*32)(); x.XQueryKeymap(d,k); print([i for i in range(256) if k[i//8]>>(i%8)&1])")


def buttons_down():
    return server_query(
        "r=c.c_ulong(); w=c.c_ulong(); v=[c.c_int() for _ in range(4)]; m=c.c_uint(); "
        "x.XQueryPointer(d,c.c_ulong(x.XDefaultRootWindow(d)),c.byref(r),c.byref(w),"
        "*[c.byref(i) for i in v],c.byref(m)); print(m.value >> 8 & 31)")


# Applications.

TOOLS = "/tmp/tools"
ENTRIES = {
    "xterm-test.desktop": (
        "XtermTest", "xterm -class XtermTest -title xterm-test -geometry 40x12 -fa Monospace -fs 11"
        f" -bg rgb:33/66/99 -fg white -b 2 -bw 0 -e python3 {HERE}/term.py /tmp/term.log"),
    "xterm-mouse.desktop": (
        "XtermMouse", "xterm -class XtermMouse -title xterm-mouse -geometry 40x12 -fa Monospace -fs 11"
        f" -bg rgb:33/66/99 -fg white -b 2 -bw 0 -e python3 {HERE}/term.py /tmp/mouse.log mouse"),
    "gtktest.desktop": ("gtktest", f"/usr/bin/python3 {HERE}/gtkapp.py /tmp/gtk.log"),
    # Native Wayland terminals, as Omarchy's Herdr and Agent entries are.
    "native-one.desktop": ("org.omarchy.one", "xdg-terminal-exec org.omarchy.one"),
    "native-new.desktop": ("org.omarchy.new", "xdg-terminal-exec org.omarchy.new", "X-Omarchy-Dock-Click=new\n"),
    "native-pick.desktop": ("org.omarchy.agent", "omarchy-agent --pick", "X-Omarchy-Dock-Click=new\n"),
    # Chromium as a browser that is already running and draws on Wayland.
    "native-browser.desktop": ("chromium", f"{TOOLS}/brave %U"),
    # A web app as Omarchy installs one, which names no class.
    "native-webapp.desktop": (None, f"{TOOLS}/brave --app=http://localhost/opener.html"),
}
# Stand-ins for Omarchy's launchers, less uwsm-app and systemd, which this guest
# does not run. The terminal is real. Its program logs what reaches it in a file
# named after the terminal's process, and the first one open is blue, the next brown.
PROGRAMS = {
    "xdg-terminal-exec": (
        "colour=336699; [ -z \"$(ls /tmp/native.*.log 2>/dev/null)\" ] || colour=996633\n"
        "exec foot --app-id=\"$1\" -o colors-dark.background=$colour"
        f" sh -c 'exec python3 {HERE}/term.py /tmp/native.$PPID.log mouse'\n"),
    "brave": "exec chromium --ozone-platform=wayland --user-data-dir=/tmp/brave --no-first-run \"$@\"\n",
    "omarchy-agent": "exec xdg-terminal-exec org.omarchy.agent\n",
    "omarchy-default-agent": (
        "case \"$1\" in\n\"\") cat /tmp/default-agent 2>/dev/null; true ;;\n"
        "--help) echo 'Usage: omarchy-default-agent <claude|codex>'; exit 1 ;;\n"
        "*) echo \"$1\" > /tmp/default-agent; exec omarchy-agent ;;\nesac\n"),
}


def install_entries():
    os.makedirs(f"{DATA}/applications", exist_ok=True)
    for name, (wm_class, command, *more) in ENTRIES.items():
        with open(f"{DATA}/applications/{name}", "w") as entry:
            entry.write(f"[Desktop Entry]\nType=Application\nName={wm_class or name}\nExec={command}\n")
            if wm_class:
                entry.write(f"StartupWMClass={wm_class}\n")
            entry.writelines(more)
    os.makedirs(TOOLS, exist_ok=True)
    for name, body in PROGRAMS.items():
        with open(f"{TOOLS}/{name}", "w") as program:
            program.write("#!/bin/sh\n" + body)
        os.chmod(f"{TOOLS}/{name}", 0o755)
    os.environ["PATH"] = f"{TOOLS}:{os.environ['PATH']}"


class Stream:
    """A consumer of the selected-window transport."""

    def __init__(self, args, control=CONTROL, env=None, place=False, native=False):
        self.process = subprocess.Popen([AGENT, *args], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.kinds, self.titles, self.frame, self.generation, self.frames = [], [], None, None, 0
        self.said, self.native = [], native
        self.places = []
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        self.listener = threading.Thread(target=lambda: self.said.extend(self.process.stderr), daemon=True)
        self.listener.start()
        until(lambda: self.generation or self.process.poll() is not None, "the agent's hello")
        assert self.generation, self.error()
        offered = control if self.native else control | PLACE | NOTICE
        assert self.offered == offered, f"offered capabilities {self.offered}"
        self.send(HELLO, struct.pack("<I", control | (PLACE if place else 0)), window=0)
        until(lambda: self.frame or self.process.poll() is not None, "a first frame")
        assert self.frame, self.error()

    def _read(self):
        stream = self.process.stdout
        while len(header := stream.read(32)) == 32:
            _, _, kind, size, _, generation, _ = struct.unpack("<4sHHIIQQ", header)
            payload = stream.read(size)
            self.kinds.append(kind)
            if kind == HELLO:
                self.offered = struct.unpack("<I", payload)[0]
                self.generation = generation
            elif kind == PLACE_MESSAGE:
                # Kind, x, y, parent.
                self.places.append(struct.unpack("<BiiI", payload))
            elif kind == WINDOW:
                self.titles.append(payload[8:].decode())
            elif kind == FRAME:
                self.frame = (*struct.unpack_from("<II", payload), payload[8:])
                self.frames += 1

    def error(self):
        running = self.process.poll() is None
        if not running:
            self.listener.join(2)
        said = b"".join(self.said).decode(errors="replace").strip()
        return f"(agent still running) {said}" if running else f"agent exit {self.process.returncode}: {said}"

    def alive(self):
        time.sleep(0.2)  # time to fail in; surviving raises no event
        assert self.process.poll() is None, self.error()

    def pixel(self, x, y):
        width, _, rgba = self.frame
        return tuple(rgba[(y * width + x) * 4 :][:3])

    def send(self, kind, payload=b"", window=1):
        assert self.process.poll() is None, self.error()
        data = struct.pack("<4sHHIIQQ", b"SEAM", 1, kind, len(payload), 0, self.generation, window) + payload
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def motion(self, x, y, pause=0.05):
        self.send(INPUT, struct.pack("<BII", 0, x, y))
        time.sleep(pause)

    def button(self, button, pressed, pause=0.1):
        self.send(INPUT, struct.pack("<BBB", 1, button, pressed))
        time.sleep(pause)

    def click(self, x, y, button=1):
        self.motion(x, y)
        self.button(button, True)
        self.button(button, False)
        time.sleep(0.2)

    def drag(self, start, end, steps=6):
        self.motion(*start)
        self.button(1, True, 0.2)
        for n in range(1, steps + 1):
            self.motion(*(start[i] + (end[i] - start[i]) * n // steps for i in (0, 1)))
        time.sleep(0.1)
        self.button(1, False, 0.3)

    def key(self, keysym, pressed):
        self.send(INPUT, struct.pack("<BBI", 2, pressed, keysym))
        time.sleep(0.02)

    def tap(self, *keysyms):
        for keysym in keysyms:
            self.key(keysym, True)
        for keysym in reversed(keysyms):
            self.key(keysym, False)

    def type(self, text):
        unshifted = dict(zip('!@#$%^&*()_+{}|:"<>?~', "1234567890-=[]\\;',./`"))
        for letter in text:
            if letter == "\r":
                self.tap(RETURN)
            elif letter.isupper():
                self.tap(SHIFT, ord(letter.lower()))
            elif letter in unshifted:
                self.tap(SHIFT, ord(unshifted[letter]))
            else:
                self.tap(ord(letter))

    def eof(self):
        self.process.stdin.close()
        return self.process.wait(8)


class Desk:
    """The applications and agent processes of one check."""

    def __init__(self):
        self.processes, self.streams = [], []

    def open(self, entry, token=None):
        """`--desktop open`: returns the XID, and leaves the watcher running."""
        token = token or secrets.token_hex(16)
        watcher = subprocess.Popen([AGENT, "--desktop", "open", token, entry],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.processes.append(watcher)
        announced = []
        threading.Thread(target=lambda: announced.extend(int(line) for line in watcher.stdout), daemon=True).start()
        until(lambda: announced or watcher.poll() is not None, f"{entry} to open", 30)
        assert announced, f"open {entry} printed no window: {watcher.stderr.read()}"
        xid = announced[0]
        until(lambda: window_pid(xid) and any(c["pid"] == window_pid(xid) and c["mapped"] for c in clients()), "the window to be mapped")
        # The layout resizes it after mapping it.
        steady(lambda: geometry(xid), "the window to settle")
        if "xterm" in entry:
            log = "/tmp/mouse.log" if "mouse" in entry else "/tmp/term.log"
            until(lambda: os.path.exists(log) and os.path.getsize(log), "the terminal's program")
        return App(self, xid, token, entry, watcher, announced)

    def native(self, script="stty -echo; cat > /tmp/foot.log"):
        """A native Wayland window that has nothing to do with the bridge."""
        before = {c["address"] for c in clients()}
        ready = f"/tmp/foot.ready.{len(self.processes)}"
        process = subprocess.Popen(["foot", "sh", "-c", f"touch {ready}; {script}"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.processes.append(process)
        found = until(lambda: [c for c in clients() if c["address"] not in before and c["mapped"]], "foot")[0]
        until(lambda: os.path.exists(ready), "the program in foot")
        os.unlink(ready)
        steady(lambda: [c["size"] for c in clients()], "the layout to settle")
        return next(c for c in clients() if c["address"] == found["address"])

    def close(self):
        for stream in self.streams:
            # A virtual keyboard's keys outlive a killed client too, in every
            # keyboard's state. The end of its input has the agent release them.
            if stream.native and stream.process.poll() is None:
                try:
                    stream.eof()
                except subprocess.TimeoutExpired:
                    print("     a Wayland agent did not end with its input")
            if stream.process.poll() is None:
                stream.process.kill()
                stream.process.wait()
        for client in clients():
            try:
                os.kill(client["pid"], signal.SIGKILL)
            except ProcessLookupError:
                pass
        for process in self.processes:
            process.kill()
            process.wait()
        # By name, and the script by its file: check names given to this program
        # hold those words too.
        subprocess.run(["pkill", "-9", "-x", "chromium|xterm|foot"], capture_output=True)
        subprocess.run(["pkill", "-9", "-f", r"gtkapp\.py"], capture_output=True)
        until(lambda: not clients(), "windows to close")
        # An XTEST key or button outlives a killed client, and would spoil what follows.
        for code in json.loads(keys_down()):
            output("xdotool", "keyup", str(code))
        for button in range(1, 6):
            if int(buttons_down()) >> (button - 1) & 1:
                output("xdotool", "mouseup", str(button))
        for log in ("term", "mouse", "gtk", "foot", "cover"):
            if os.path.exists(f"/tmp/{log}.log"):
                os.unlink(f"/tmp/{log}.log")
        for left in [*glob.glob("/tmp/native.*.log"), "/tmp/default-agent"]:
            if os.path.exists(left):
                os.unlink(left)
        hyprctl("dispatch", "hl.dsp.focus({workspace = 1})")


class App:
    def __init__(self, desk, xid, token, entry, watcher, announced):
        self.desk, self.xid, self.token, self.entry, self.watcher = desk, xid, token, entry, watcher
        self.announced = announced

    @property
    def client(self):
        return client_of(self.xid)

    @property
    def size(self):
        return geometry(self.xid)[2:]

    def attach(self, xid=None, place=False):
        stream = Stream(["--desktop", "attach-app", self.token, str(xid or self.xid), self.entry], place=place)
        self.desk.streams.append(stream)
        return stream

    # The GTK window's records.
    def records(self, kind=None):
        try:
            lines = open("/tmp/gtk.log").read().split("\n")
        except FileNotFoundError:
            return []
        found = [json.loads(line) for line in lines if line.endswith("}")]
        return [r for r in found if kind in (None, r["kind"])]

    def layout(self):
        return until(lambda: self.records("layout"), "the GTK layout")[-1]

    def area(self, dx=0, dy=0):
        x, y = self.layout()["area"]
        return x + dx, y + dy

    # An xterm's records.
    def log(self):
        name = "mouse" if "mouse" in self.entry else "term"
        try:
            return open(f"/tmp/{name}.log", "rb").read()
        except FileNotFoundError:
            return b""

    def cell(self, column, row):
        """The middle of a character cell, in window pixels."""
        hints = output("xprop", "-id", str(self.xid), "WM_NORMAL_HINTS")
        found = re.search(r"resize increment: (\d+) by (\d+)", hints)
        assert found, hints
        width, height = map(int, found.groups())
        return 2 + column * width + width // 2, 2 + row * height + height // 2


def opted():
    """The environment of a consumer that takes Wayland windows."""
    return dict(os.environ, X11_BRIDGE_WAYLAND="1")


class Terminal:
    """A native terminal opened through the agent, and what reached it."""

    def __init__(self, desk, entry, action="open", *args):
        self.desk, self.entry, self.token, self.lines = desk, entry, secrets.token_hex(16), []
        self.watcher = subprocess.Popen([AGENT, "--desktop", action, self.token, entry, *args], env=opted(), text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        desk.processes.append(self.watcher)
        threading.Thread(target=lambda: self.lines.extend(line.rstrip("\n") for line in self.watcher.stdout),
                         daemon=True).start()
        shown = lambda: [line for line in self.lines if line.startswith("wl:")]
        until(lambda: shown() or self.watcher.poll() is not None, f"{entry} to open", 30)
        assert shown(), f"{action} {entry} printed {self.lines}: {self.watcher.stderr.read()}"
        self.name = shown()[0]
        self.pid = self.client["pid"]
        until(lambda: self.log(), "the terminal's program")
        steady(lambda: [(c["at"], c["size"]) for c in clients()], "the layout to settle")

    @property
    def client(self):
        """Found by the number the agent printed, in Hyprland's own list."""
        found = [c for c in clients() if f"wl:{int(c['address'], 16) & 0xFFFFFFFF}" == self.name]
        assert len(found) == 1, f"{len(found)} windows are {self.name}"
        return found[0]

    def attach(self):
        stream = Stream(["--desktop", "attach-app", self.token, self.name, self.entry], env=opted(), native=True)
        self.desk.streams.append(stream)
        return stream

    def log(self):
        try:
            return open(f"/tmp/native.{self.pid}.log", "rb").read()
        except FileNotFoundError:
            return b""

    def typed(self):
        return re.sub(rb"\x1b\[<[\d;]+[Mm]", b"", self.log().split(b"\n", 1)[1])

    def mouse(self):
        """The buttons reported, 0 for the left one and 64 for the wheel turned up."""
        return [int(b) for b in re.findall(rb"\x1b\[<(\d+);[\d;]+M", self.log())]


def near(record, point, slack=1):
    return abs(record["x"] - point[0]) <= slack and abs(record["y"] - point[1]) <= slack


def clicked(app, point, stream, button=1):
    """Click and require the GTK window to see it at that point."""
    before = len(app.records("press")), len(app.records("release"))
    stream.click(*point, button=button)
    try:
        until(lambda: len(app.records("release")) > before[1], "the click", 3)
    except AssertionError:
        raise AssertionError(f"no click arrived at {point}; {stream.error()}; records {app.records()[-4:]}")
    press = app.records("press")[before[0]]
    assert press["button"] == button and near(press, point), f"clicked {point}, the app saw {press}"
    assert near(app.records("release")[-1], point), (point, app.records("release")[-1])


# Checks.


@check
def lists_applications(desk):
    listed = output(AGENT, "--desktop", "list")
    ids = [line.split("\t")[0] for line in listed.splitlines()]
    missing = [name for name in [*ENTRIES, "chromium.desktop"] if name not in ids]
    assert not missing, f"missing {missing} from {ids}"


@check
def opens_and_attaches(desk):
    app = desk.open("gtktest.desktop")
    assert str(hex(app.xid)) in output("xprop", "-root", "_NET_CLIENT_LIST"), "not a managed client"
    stream = app.attach()
    until(lambda: stream.titles, "a title")
    assert stream.titles[-1] == "gtk-test", stream.titles


@everywhere
def frames_match_the_window(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    assert list(stream.frame[:2]) == app.size, (stream.frame[:2], app.size)
    point = app.area(100, 50)
    assert stream.pixel(*point) == BLUE, (point, stream.pixel(*point))


@check
def xterm_frames_match(desk):
    app = desk.open("xterm-test.desktop")
    stream = app.attach()
    width, height = app.size
    assert list(stream.frame[:2]) == [width, height], (stream.frame[:2], width, height)
    assert stream.pixel(width - 5, height - 5) == BLUE, stream.pixel(width - 5, height - 5)


@check
def types_into_xterm(desk):
    app = desk.open("xterm-test.desktop")
    stream = app.attach()
    focus(app.client)
    stream.type("hi There_1!\r")
    typed = lambda: app.log().split(b"\n", 1)[1]
    until(lambda: typed().endswith(b"\r"), "the line", 4)
    assert typed() == b"hi There_1!\r", typed()


@check
def types_into_gtk(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    stream.click(*app.layout()["entry"])
    stream.type("aB3 -_;:")
    steady(lambda: app.records("entry"), "the entry")
    entry = app.records("entry")
    assert entry and entry[-1]["text"] == "aB3 -_;:", (entry[-1:], app.records("keypress")[-3:])


@everywhere
def clicks_gtk_where_asked(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    for offset in ((0, 0), (-140, -60), (140, 60)):
        clicked(app, app.area(*offset), stream)
    clicked(app, app.area(30, 20), stream, button=3)


@everywhere
def clicks_xterm_where_asked(desk):
    app = desk.open("xterm-mouse.desktop")
    stream = app.attach()
    focus(app.client)
    for column, row in ((0, 0), (25, 7), (39, 11)):
        stream.click(*app.cell(column, row))
        want = f"\x1b[<0;{column + 1};{row + 1}M\x1b[<0;{column + 1};{row + 1}m".encode()
        try:
            until(lambda: app.log().endswith(want), "the report", 3)
        except AssertionError:
            raise AssertionError(f"wanted {want!r}, got {app.log()[-40:]!r}; {stream.error()}")


def send_to_devices(*lines):
    """Input on the desktop's own keyboard and mouse."""
    with open("/tmp/keys", "w") as devices:
        devices.write("".join(f"{line}\n" for line in lines))


def move_mouse(app, point):
    """Move the desktop's mouse to a point of the window, as a hand would."""
    origin = geometry(app.xid)[:2]
    target = [origin[n] + point[n] for n in (0, 1)]

    # Without acceleration a step is a pixel.
    lua('hl.config({input = {accel_profile = "flat", sensitivity = 0}})')
    deadline = time.monotonic() + 30
    while (at := [int(v) for v in hyprctl("cursorpos").split(",")]) != target:
        assert time.monotonic() < deadline, f"the pointer is at {at}, not {target}"
        steps = [f"move {n} {max(-24, min(24, target[n] - at[n]))}" for n in (0, 1) if at[n] != target[n]]
        send_to_devices(*steps)
        # Until they have been typed: the devices take one line at a time.
        time.sleep(0.05 * len(steps) + 0.05)


def mouse_drag(app, start, end):
    move_mouse(app, start)
    time.sleep(0.2)
    send_to_devices("button 272 1")
    try:
        time.sleep(0.2)
        move_mouse(app, ((start[0] + end[0]) // 2, start[1]))
        move_mouse(app, end)
        time.sleep(0.2)
    finally:
        send_to_devices("button 272 0")


def xtest_drag(app, start, end):
    origin = geometry(app.xid)[:2]
    at = lambda p: [str(origin[n] + p[n]) for n in (0, 1)]
    output("xdotool", "mousemove", *at(start), "sleep", "0.2", "mousedown", "1", "sleep", "0.2",
           "mousemove", *at(((start[0] + end[0]) // 2, start[1])), "sleep", "0.2", "mousemove", *at(end),
           "sleep", "0.2", "mouseup", "1")


def selection():
    return steady(lambda: output("xclip", "-o", "-selection", "primary"), "the selection", 0.5)


def clear_selection():
    subprocess.run("printf cleared | xclip -selection primary", shell=True, timeout=5,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def xterm_span(app):
    """The ends of a drag over the word BRAVO."""
    cell = app.cell(1, 0)[0] - app.cell(0, 0)[0]
    left, row = app.cell(6, 0)
    after, _ = app.cell(11, 0)
    return (left - cell // 2 + 1, row), (after - cell // 2 + 1, row)


def compare_drags(desk, entry, span, selected):
    """The same drag from the desktop's mouse, from XTEST and from the agent."""
    print("     " + output("pacman", "-Q", "xorg-xwayland"))
    found = {}
    for way, parked in (("the desktop's mouse", False), ("XTEST", False), ("the agent", False),
                        ("XTEST", True), ("the agent", True)):
        app = desk.open(entry)
        stream = app.attach()
        focus(app.client)
        start, end = span(app, stream)
        if parked:
            # Off the window, in the gap at the edge of the screen.
            lua('hl.config({input = {accel_profile = "flat", sensitivity = 0}})')
            send_to_devices(*["move 0 24", "move 1 24"] * 120)
            time.sleep(0.05 * 240 + 0.5)  # until all of it has been typed
            steady(lambda: hyprctl("cursorpos"), "the cursor to reach the corner")
            cursor = [int(v) for v in hyprctl("cursorpos").split(",")]
            x, y, width, height = geometry(app.xid)
            assert not (x <= cursor[0] < x + width and y <= cursor[1] < y + height), \
                f"the cursor at {cursor} is over the window at {geometry(app.xid)}"
        clear_selection()
        print(f"       desktop cursor at {hyprctl('cursorpos')}, window at {geometry(app.xid)}, drag {start} to {end}")
        with open("/tmp/xi2.log", "w") as events:
            watch = subprocess.Popen(["stdbuf", "-oL", "xinput", "test-xi2", "--root"], stdout=events)
        time.sleep(0.3)
        if way == "the agent":
            stream.drag(start, end)
        else:
            stream.eof()
            (xtest_drag if way == "XTEST" else mouse_drag)(app, start, end)
        found[way, parked] = selected(app)
        watch.kill()
        watch.wait()
        print("       server saw", pointer_events("/tmp/xi2.log"))
        print(f"     {way}{', cursor in the corner' if parked else ''}: selected {found[way, parked]!r}")
        if "gtk" in entry:
            print("       the entry saw", [(r["event"], r["x"], r["state"]) for r in app.records("entrypointer")][-8:])
        desk.close()
    return found


def pointer_events(path):
    """Button and motion events of an `xinput test-xi2` log: kind, device, position."""
    seen = []
    for event in open(path).read().split("EVENT type ")[1:]:
        kind = re.match(r"\d+ \((ButtonPress|ButtonRelease|Motion)\)", event)
        device = re.search(r"device: (\d+) \((\d+)\)", event)
        root = re.search(r"root: ([\d.]+)/([\d.]+)", event)
        if kind and device and root:
            seen.append(f"{kind[1].replace('Button', '')}:{device[2]}:{float(root[1]):.0f},{float(root[2]):.0f}")
    return " ".join(seen[-40:])


@check
def drag_selection_compared_in_xterm(desk):
    found = compare_drags(desk, "xterm-test.desktop", lambda app, stream: xterm_span(app), lambda app: selection())
    assert set(found.values()) == {"BRAVO"}, found


@check
def drag_selection_compared_in_gtk(desk):
    def span(app, stream):
        x, y = app.layout()["entry"]
        stream.click(x, y)
        stream.type("selectme")
        until(lambda: app.records("entry") and app.records("entry")[-1]["text"] == "selectme", "the text", 4)
        time.sleep(0.6)  # past the double-click time
        return (x - 110, y), (x + 100, y)

    def selected(app):
        steady(lambda: app.records("entry"), "the selection", 0.5)
        return app.records("entry")[-1]["selected"]

    found = compare_drags(desk, "gtktest.desktop", span, selected)
    assert set(found.values()) == {"selectme"}, found


@everywhere
def drags_select_in_xterm(desk):
    subprocess.run("printf cleared | xclip -selection primary", shell=True, timeout=5,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    app = desk.open("xterm-test.desktop")
    stream = app.attach()
    focus(app.client)
    stream.drag(*xterm_span(app))
    selected = steady(lambda: output("xclip", "-o", "-selection", "primary"), "the selection", 0.5)
    assert selected == "BRAVO", (selected, stream.error())


@check
def drags_select_in_gtk(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    x, y = app.layout()["entry"]
    stream.click(x, y)
    stream.type("selectme")
    until(lambda: app.records("entry") and app.records("entry")[-1]["text"] == "selectme", "the text", 4)
    # Both ends are inside the entry: a press outside it selects nothing.
    stream.drag((x - 110, y), (x + 100, y))
    steady(lambda: app.records("entry"), "the selection")
    entry = app.records("entry")[-1]
    assert entry["selected"] == "selectme", (entry, app.records("entrypointer")[-8:])
    before = len(app.records("motion"))
    releases_before = len(app.records("release"))
    stream.drag(app.area(-100, -40), app.area(80, 50))
    until(lambda: len(app.records("release")) > releases_before, "the drag to end", 3)
    moves = app.records("motion")[before:]
    assert len(moves) >= 3, f"only {len(moves)} motion events while dragging"
    assert near(app.records("press")[-1], app.area(-100, -40)) and near(app.records("release")[-1], app.area(80, 50))


@check
def menu_item_clicked_in_the_menu_window(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    stream.click(*app.layout()["menu"])
    items = until(lambda: app.records("items"), "the menu to open", 4)[-1]
    xid = until(lambda: app.announced[1:], "the menu window to be announced", 4)[0]
    menu = app.attach(xid)
    main_x, main_y = geometry(app.xid)[:2]
    menu_x, menu_y = geometry(xid)[:2]
    x, y = items["second"]
    menu.click(x + main_x - menu_x, y + main_y - menu_y)
    chosen = until(lambda: app.records("menu"), f"the item; {menu.error()}", 4)
    assert chosen[-1]["item"] == "second", chosen


@check
def menu_through_the_parent_window_known_behaviour(desk):
    """Press-drag-release through the parent window chooses nothing, in this
    agent and in the one before it. This records what happens."""
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    stream.motion(*app.layout()["menu"])
    stream.button(1, True)
    items = until(lambda: app.records("items"), "the menu to open", 4)[-1]
    for name in ("first", "second", "third"):
        stream.motion(*items[name], pause=0.2)
    stream.button(1, False, 0.4)
    stream.alive()
    time.sleep(0.3)  # nothing should be chosen, so there is nothing to wait for
    assert not app.records("menu"), f"chosen through the parent window after all: {app.records('menu')}"


def viewable(xid):
    return "IsViewable" in output("xwininfo", "-id", str(xid))


# An override-redirect window of an odd size, with no agent anywhere near it.
ODD = (
    "import ctypes as c, time; x=c.CDLL('libX11.so.6'); x.XOpenDisplay.restype=c.c_void_p; "
    "x.XDefaultRootWindow.restype=x.XCreateSimpleWindow.restype=c.c_ulong; d=c.c_void_p(x.XOpenDisplay(None)); "
    "w=c.c_ulong(x.XCreateSimpleWindow(d,c.c_ulong(x.XDefaultRootWindow(d)),101,81,115,81,0,c.c_ulong(0),c.c_ulong(0))); "
    "a=(c.c_long*15)(); a[11]=1; x.XChangeWindowAttributes(d,w,c.c_ulong(512),a); x.XMapRaised(d,w); "
    "x.XSync(d,0); print(w.value,flush=True); time.sleep(60)"
)


@everywhere
def odd_sized_popup_known_behaviour(desk):
    """What Hyprland makes of a popup's size and place. With XWayland unscaled
    at scale 2 it cuts them to even numbers, which leaves a GTK menu a pixel
    short, so that it shows scroll arrows over its items."""
    process = subprocess.Popen([sys.executable, "-I", "-c", ODD], stdout=subprocess.PIPE, text=True)
    desk.processes.append(process)
    xid = int(process.stdout.readline())
    time.sleep(1)  # the compositor answers after the window is mapped
    # Where Hyprland differs from what was asked: with XWayland unscaled.
    size = {(1.5, True): [116, 81], (2, True): [114, 80]}.get(tuple(LAYOUT), [115, 81])
    x, y, *got = geometry(xid)
    print(f"     asked for [101, 81, 115, 81], got {[x, y, *got]}")
    assert got == size, f"a popup of 115 by 81 became {got}, not {size}"
    assert y == (82 if tuple(LAYOUT) == (2, True) else 81), f"a popup asked for at y 81 is at {y}"
    # Across, a second monitor moves it.
    if len(json.loads(hyprctl("-j", "monitors"))) == 1:
        across = {(1.5, True): 100, (2, True): 102}.get(tuple(LAYOUT), 101)
        assert x == across, f"a popup asked for at x 101 is at {x}"


@everywhere
def gtk_menu_is_placed_and_takes_hover_and_keys(desk):
    other = desk.open("xterm-test.desktop")
    app = desk.open("gtktest.desktop")
    stream = app.attach(place=True)
    focus(app.client)
    assert [(p[0], p[3]) for p in stream.places[:1]] == [(0, 0)], stream.places

    def open_menu():
        before = len(app.records("items"))
        stream.click(*app.layout()["menu"])
        until(lambda: len(app.records("items")) > before, "the menu to open", 4)
        xid = until(lambda: app.announced[1:], "the menu window to be announced", 4)[0]
        until(lambda: viewable(xid), "the menu to be shown", 4)
        menu = app.attach(xid, place=True)
        offset = tuple(a - b for a, b in zip(geometry(xid)[:2], geometry(app.xid)[:2]))
        until(lambda: menu.places and menu.places[-1] == (1, *offset, app.xid),
              f"the menu placed at {offset} of {app.xid}, got {menu.places}", 4)
        return xid, menu

    def closed_and_typing_returns(xid, letter):
        until(lambda: not viewable(xid), "the menu to close", 4)
        before = len(app.records("keypress"))
        stream.tap(ord(letter))
        until(lambda: any(r["keyval"] == ord(letter) for r in app.records("keypress")[before:]),
              f"typing after the menu closed; X focus {x_focus()!r}", 4)

    def inside(menu, name):
        # Where the item is, by what Place says of the menu.
        _, x, y, _ = menu.places[-1]
        item = app.records("items")[-1][name]
        return item[0] - x, item[1] - y

    xid, menu = open_menu()
    # A hand moves in steps; GTK may ignore a single jump into a new menu.
    for name in ("first", "first"):
        menu.motion(*inside(menu, name), pause=0.2)
    picture = menu.frame[2]
    seen = []
    for name in ("second", "third"):
        menu.motion(*inside(menu, name), pause=0.2)
        selected = app.records("select")[-1:]
        seen.append((name, "aimed", app.records("items")[-1][name], "place", menu.places[-1][1:3],
                     "window", geometry(app.xid), "menu", geometry(xid), "X pointer",
                     output("xdotool", "getmouselocation").split()[:2], "cursor", hyprctl("cursorpos"),
                     "selected", selected and selected[0]["item"]))
    assert seen[-1][-1] == "third", f"hovering the third item: {seen}"
    until(lambda: menu.frame[2] != picture, "hovering to highlight an item", 4)
    menu.tap(UP)
    menu.tap(RETURN)
    chosen = until(lambda: app.records("menu"), f"Enter to choose; X focus {x_focus()!r}; {menu.error()}", 4)
    assert chosen[-1]["item"] == "second", chosen
    closed_and_typing_returns(xid, "k")

    xid, menu = open_menu()
    menu.tap(ESCAPE)
    closed_and_typing_returns(xid, "j")

    xid, menu = open_menu()
    focus(other.client)
    print(f"     the menu stays open as another application takes focus: {viewable(xid)}")
    before = len(app.records("menu")), len(app.records("keypress"))
    menu.type("zz\r")
    menu.alive()
    time.sleep(0.3)  # nothing should arrive, so there is nothing to wait for
    assert (len(app.records("menu")), len(app.records("keypress"))) == before, app.records()[-4:]
    typed = other.log().split(b"\n", 1)[1]
    assert b"z" not in typed, f"a menu's keys reached another application: {typed!r}"


@everywhere
def chromium_shaped_popup_takes_hover_and_keys(desk):
    other = desk.open("xterm-test.desktop")
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    # Hyprland lists a popup too, so the window is looked up before one opens.
    client = app.client
    focus(client)

    def popup(keysym):
        count = len(app.announced)
        stream.tap(keysym)
        xid = until(lambda: app.announced[count:], "the popup to be announced", 4)[0]
        for name in ("WM_TRANSIENT_FOR", "WM_CLASS", "WM_CLIENT_LEADER"):
            found = output("xprop", "-id", str(xid), name)
            assert "not found" in found, f"the popup is not Chromium-shaped: {found}"
        menu = app.attach(xid, place=True)
        offset = tuple(a - b for a, b in zip(geometry(xid)[:2], geometry(app.xid)[:2]))
        kind = 1 if keysym == F7 else 2
        until(lambda: menu.places and menu.places[-1] == (kind, *offset, app.xid),
              f"kind {kind} at {offset} of {app.xid}, got {menu.places}", 4)
        return xid, menu

    def keys():
        return [r["keyval"] for r in app.records("keypress")]

    xid, menu = popup(F7)
    before = len(app.records("popuphover"))
    for x in (30, 40, 60):
        menu.motion(x, 40)
    until(lambda: len(app.records("popuphover")) > before, f"hover in the popup; X focus {x_focus()!r}", 4)
    menu.tap(UP)
    until(lambda: UP in keys(), f"a key typed in the popup; X focus {x_focus()!r}; {menu.error()}", 4)

    focus(other.client)
    before = keys()
    menu.type("z")
    menu.alive()
    time.sleep(0.3)  # nothing should arrive, so there is nothing to wait for
    assert keys() == before and b"z" not in other.log().split(b"\n", 1)[1], (keys()[-3:], other.log())

    focus(client)
    # The popup closes on the press, ending its stream, which lets the key go.
    menu.key(ESCAPE, True)
    until(lambda: not viewable(xid), "the popup to close", 4)
    until(lambda: keys_down() == "[]", "the key to be released", 4)

    _, tooltip = popup(F8)
    before = keys()
    tooltip.type("z")
    tooltip.alive()
    time.sleep(0.3)
    assert keys() == before, f"a tooltip typed: {keys()[-3:]}"
    stream.tap(ESCAPE)


@check
def a_consumer_without_placement_sees_none(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    # Hyprland lists the menu too, so the window is looked up before it opens.
    client = app.client
    focus(client)
    stream.click(*app.layout()["menu"])
    xid = until(lambda: app.announced[1:], "the menu window to be announced", 4)[0]
    menu = app.attach(xid)
    window_action("float", client, ", action = 'set'")
    time.sleep(0.5)
    for consumer in (stream, menu):
        assert PLACE_MESSAGE not in consumer.kinds, consumer.kinds


def refuses_keys(desk, unrelated):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    other = unrelated(desk)
    focus(other)
    before = len(app.records("keypress"))
    stream.type("zzz")
    stream.alive()
    assert active() == other["address"], "typing moved the focus"
    # A key that must arrive; anything sent before it has arrived by then too.
    focus(app.client)
    stream.type("k")
    until(lambda: len(app.records("keypress")) > before, "a key once focused again", 4)
    keys = [r["keyval"] for r in app.records("keypress")[before:]]
    assert keys == [ord("k")], f"the unfocused window received keys: {keys}"
    for log, skip in (("/tmp/foot.log", 0), ("/tmp/term.log", 1)):
        if os.path.exists(log):
            typed = open(log, "rb").read().split(b"\n", skip)[-1]
            assert b"z" not in typed, f"keys went to the unrelated window ({log}): {typed!r}"


@check
def refuses_keys_while_a_wayland_window_has_focus(desk):
    refuses_keys(desk, lambda d: d.native())


@check
def refuses_keys_while_an_x11_window_has_focus(desk):
    refuses_keys(desk, lambda d: d.open("xterm-test.desktop").client)


@check
def typing_follows_a_switch_between_streamed_windows(desk):
    """A consumer switching windows with Alt+Tab only starts typing into another
    stream."""
    gtk = desk.open("gtktest.desktop")
    term = desk.open("xterm-test.desktop")
    first, second = gtk.attach(), term.attach()
    focus(gtk.client)
    first.click(*gtk.layout()["entry"])
    first.type("a")
    until(lambda: gtk.records("keypress"), "a key in the first window", 4)
    typed = lambda: term.log().split(b"\n", 1)[1]
    second.type("Hi there\r")
    until(lambda: typed().endswith(b"\r"), "the line in the other window", 4)
    assert typed() == b"Hi there\r", typed()
    assert active() == term.client["address"], "the typed window is not focused"
    before = len(gtk.records("keypress"))
    first.type("bc")
    until(lambda: len(gtk.records("keypress")) >= before + 2, "keys back in the first window", 4)
    keys = [r["keyval"] for r in gtk.records("keypress")[before:]]
    assert keys == [ord("b"), ord("c")], keys
    assert typed() == b"Hi there\r", typed()


def then_types(app, stream):
    before = len(app.records("keypress"))
    stream.tap(ord("q"))
    until(lambda: len(app.records("keypress")) > before, "a key after the click", 3)


@everywhere
def click_focuses_an_unfocused_window(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    other = desk.native()
    focus(other)
    clicked(app, app.area(60, 30), stream)
    assert active() == app.client["address"], "the clicked window is not focused"
    then_types(app, stream)


@everywhere
def click_raises_a_covered_window(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    window_action("float", app.client, ", action = 'set'")
    other = desk.native()
    window_action("float", other, ", action = 'set'")
    at, size = app.client["at"], app.client["size"]
    window_action("resize", other, f", x = {size[0]}, y = {size[1]}, relative = false")
    window_action("move", other, f", x = {at[0]}, y = {at[1]}, relative = false")
    focus(other)
    dispatch(f"hl.dsp.window.alter_zorder({{window = 'address:{other['address']}', mode = 'top'}})")
    time.sleep(0.4)
    clicked(app, app.area(-60, -30), stream)
    assert active() == app.client["address"], "the covered window was not focused"


@check
def a_window_on_a_hidden_workspace_known_behaviour(desk):
    """Hyprland leaves the X focus on a window it moves out of sight, so input
    still goes to the streamed window. The desktop does not switch to it, and
    nothing reaches the window that is shown there."""
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    window_action("move", app.client, ", workspace = 3, follow = false")
    shown = desk.native(f"python3 {HERE}/term.py /tmp/cover.log mouse")
    before = {kind: len(app.records(kind)) for kind in ("press", "keypress")}
    stream.click(*app.area(20, -40))
    stream.button(4, True)
    stream.button(4, False)
    stream.type("q")
    time.sleep(0.5)  # nothing should reach the shown window
    stream.alive()
    assert workspace() == 1 and active() == shown["address"], "the desktop switched"
    assert open("/tmp/cover.log", "rb").read().split(b"\n", 1)[1] == b"", "input reached the shown window"
    reached = {kind: len(app.records(kind)) - count for kind, count in before.items()}
    assert reached == {"press": 1, "keypress": 1}, f"reached the hidden window: {reached}"


def native_cover(desk):
    return desk.native(f"python3 {HERE}/term.py /tmp/cover.log mouse"), "/tmp/cover.log"


def x11_cover(desk):
    return desk.open("xterm-mouse.desktop").client, "/tmp/mouse.log"


def cover(client, app):
    """Float both windows and put `client` exactly over the application."""
    for window in (app.client, client):
        window_action("float", window, ", action = 'set'")
    steady(lambda: [(c["at"], c["size"]) for c in clients()], "the windows to float")
    at, size = app.client["at"], app.client["size"]
    window_action("resize", client, f", x = {size[0]}, y = {size[1]}, relative = false")
    window_action("move", client, f", x = {at[0]}, y = {at[1]}, relative = false")
    steady(lambda: [(c["at"], c["size"]) for c in clients()], "the windows to settle")
    over = next(c for c in clients() if c["address"] == client["address"])
    assert over["at"] == app.client["at"], (over["at"], app.client["at"])


def reports(log):
    """The mouse reports the covering terminal received."""
    return re.findall(rb"\x1b\[<(\d+);", open(log, "rb").read())


def covered_window_keeps_input_out(desk, make_cover, cover_has_focus):
    """Neither the wheel nor a click may reach the window on top."""
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    client, log = make_cover(desk)
    cover(client, app)
    focus(client if cover_has_focus else app.client)
    dispatch(f"hl.dsp.window.alter_zorder({{window = 'address:{client['address']}', mode = 'top'}})")
    point = app.area(15, 25)
    stream.motion(*point)
    for button in (4, 5):
        stream.button(button, True)
        stream.button(button, False)
    time.sleep(0.5)  # nothing should happen, so there is nothing to wait for
    stream.alive()
    assert not reports(log), f"the wheel reached the covering window: {reports(log)}"
    if cover_has_focus:
        assert active() == client["address"], "scrolling moved the focus"
    # The X server knows of a focused X11 window on top, so the wheel is
    # dropped. Otherwise it goes to the streamed window underneath.
    wheel = [event["direction"] for event in app.records("scroll")]
    expected = [] if make_cover is x11_cover and cover_has_focus else ["up", "down"]
    assert wheel == expected, f"wheel on the covered window: {wheel}, expected {expected}"
    before = len(app.records("release"))
    stream.click(*point)
    try:
        until(lambda: len(app.records("release")) > before, f"the click; {stream.error()}", 3)
    finally:
        assert not reports(log), f"the click reached the covering window: {reports(log)}"
    assert near(app.records("press")[-1], point), (point, app.records("press")[-1])


@everywhere
def covered_by_a_focused_wayland_window(desk):
    covered_window_keeps_input_out(desk, native_cover, True)


@everywhere
def covered_by_a_focused_x11_window(desk):
    covered_window_keeps_input_out(desk, x11_cover, True)


@check
def covered_by_an_unfocused_wayland_window(desk):
    covered_window_keeps_input_out(desk, native_cover, False)


@check
def covered_by_an_unfocused_x11_window(desk):
    covered_window_keeps_input_out(desk, x11_cover, False)


@check
def click_on_a_covered_xterm(desk):
    app = desk.open("xterm-mouse.desktop")
    stream = app.attach()
    other = desk.native()
    cover(other, app)
    focus(other)
    stream.click(*app.cell(10, 4))
    try:
        until(lambda: b"\x1b[<0;11;5M" in app.log(), "the report", 3)
    except AssertionError:
        raise AssertionError(f"{app.log()[-40:]!r}; {stream.error()}")


@check
def hover_does_not_take_focus(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    other = desk.native()
    focus(other)
    stream.motion(*app.area(10, 10))
    stream.motion(*app.area(-10, -10))
    stream.alive()
    assert active() == other["address"]


@everywhere
def scrolls_without_focusing(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    other = desk.native()
    focus(other)
    point = app.area(15, 25)
    stream.motion(*point)
    for button in (4, 5):
        stream.button(button, True)
        stream.button(button, False)
    try:
        until(lambda: len(app.records("scroll")) >= 2, "the wheel", 3)
    except AssertionError:
        pass  # reported below
    stream.alive()
    assert active() == other["address"], "scrolling moved the focus"
    scrolls = app.records("scroll")
    assert [s["direction"] for s in scrolls] == ["up", "down"], f"scrolls seen: {scrolls}"
    assert near(scrolls[-1], point), (point, scrolls[-1])


@everywhere
def resizes_to_an_exact_size(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    scale = max(m["scale"] for m in json.loads(hyprctl("-j", "monitors")))
    forced = "true" in hyprctl("getoption", "xwayland:force_zero_scaling")
    for size in ((612, 432), (611, 433), (500, 360)):
        # The compositor takes whole logical units, so with forced zero scaling
        # only multiples of the scale can be exact.
        slack = 1 if forced and any(v % scale for v in size) else 0
        fits = lambda got: all(abs(got[i] - size[i]) <= slack for i in (0, 1))
        stream.send(RESIZE, struct.pack("<II", *size))
        try:
            until(lambda: fits(stream.frame[:2]) and fits(app.size), "the new size", 5)
        except AssertionError:
            raise AssertionError(f"asked {size}, window is {app.size}, frame {stream.frame[:2]}; {stream.error()}")
        steady(lambda: app.size, "the size to stay")
        assert fits(app.size), (app.size, size)
    focus(app.client)
    clicked(app, app.area(0, 0), stream)


@check
def closing_the_window_ends_the_stream(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    window_action("close", app.client)
    assert stream.process.wait(8) == 0, stream.error()
    stream.thread.join(2)
    assert stream.kinds[-1] == DESTROY, stream.kinds[-4:]
    assert app.watcher.wait(12) == 0, app.watcher.stderr.read()


@check
def reopening_reuses_the_window(desk):
    app = desk.open("gtktest.desktop")
    app.attach().eof()
    again = desk.open("gtktest.desktop")
    assert again.xid == app.xid, (hex(again.xid), hex(app.xid))
    again.attach()
    assert len(clients()) == 1, "a second copy was started"


def releases(desk, end):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    stream.motion(*app.area(5, 5))
    stream.button(1, True)
    stream.key(SHIFT, True)
    until(lambda: app.records("press") and app.records("keypress"), "held input", 3)
    assert keys_down() != "[]" and buttons_down() != "0", (keys_down(), buttons_down())
    end(stream)
    stream.process.wait(8)
    until(lambda: app.records("release") and app.records("keyrelease"), "the application to see releases", 4)
    assert keys_down() == "[]" and buttons_down() == "0", (keys_down(), buttons_down())


@check
def releases_input_on_end_of_input(desk):
    releases(desk, lambda stream: stream.process.stdin.close())


@check
def releases_input_on_sigterm(desk):
    releases(desk, lambda stream: stream.process.send_signal(signal.SIGTERM))


def frozen(desk, server, end):
    """A stuck server with input queued must not keep the agent from ending."""
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    x, y = app.area()
    stream.motion(x, y)
    stream.key(SHIFT, True)
    stream.button(1, True)
    until(lambda: app.records("press") and app.records("keypress"), "held input", 3)
    pid = int(output("pgrep", "-x", server).split()[0])
    os.kill(pid, signal.SIGSTOP)
    try:
        # Under a pipe's size, so that writing does not block on a stuck agent.
        # In one write: the agent gives up after three seconds of silence.
        def message(payload):
            return struct.pack("<4sHHIIQQ", b"SEAM", 1, INPUT, len(payload), 0, stream.generation, 1) + payload

        queued = []
        for n in range(150):
            queued.append(message(struct.pack("<BII", 0, x + n % 7, y)))
            queued += [message(struct.pack("<BBB", 1, 1, pressed)) for pressed in (0, 1)]
            queued += [message(struct.pack("<BBI", 2, pressed, ord("a"))) for pressed in (1, 0)]
        stream.process.stdin.write(b"".join(queued))
        stream.process.stdin.flush()
        began = time.monotonic()
        end(stream)
        try:
            stream.process.wait(8)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"still running 8 seconds after being told to end, with {server} frozen")
        print(f"    ended in {time.monotonic() - began:.1f} s")
    finally:
        os.kill(pid, signal.SIGCONT)
    # A frozen X server drops what an agent that has left wrote to it, so held
    # input stays down, as when the agent is killed.
    if server == "Hyprland":
        until(lambda: keys_down() == "[]" and buttons_down() == "0", f"release; {keys_down()} {buttons_down()}", 5)
    else:
        time.sleep(0.5)
        assert keys_down() != "[]" and buttons_down() != "0", \
            f"held input was released after all: {keys_down()} {buttons_down()}"


def end_input(stream):
    stream.process.stdin.close()


def terminate(stream):
    stream.process.send_signal(signal.SIGTERM)


@check
def ends_on_end_of_input_with_hyprland_frozen(desk):
    frozen(desk, "Hyprland", end_input)


@check
def ends_on_sigterm_with_hyprland_frozen(desk):
    frozen(desk, "Hyprland", terminate)


@check
def ends_on_end_of_input_with_the_x_server_frozen(desk):
    frozen(desk, "Xwayland", end_input)


@check
def ends_on_sigterm_with_the_x_server_frozen(desk):
    frozen(desk, "Xwayland", terminate)


@check
def raw_window_stream_types(desk):
    app = desk.open("xterm-test.desktop")
    focus(app.client)
    stream = Stream(["--display", os.environ["DISPLAY"], "--window", str(app.xid), "--allow-input"])
    desk.streams.append(stream)
    stream.type("raw\r")
    until(lambda: app.log().endswith(b"raw\r"), "the line", 4)


@check
def chromium_opens_types_and_reopens(desk):
    app = desk.open("chromium.desktop")
    stream = app.attach()
    assert list(stream.frame[:2]) == app.size, (stream.frame[:2], app.size)
    focus(app.client)
    until(lambda: stream.titles and "New Tab" in stream.titles[-1], "the first page", 15)
    stream.click(app.size[0] // 2, app.size[1] // 2)
    stream.tap(CONTROL_L, ord("l"))
    stream.type("about:version\r")
    until(lambda: stream.titles and "About Version" in stream.titles[-1], f"the page; titles {stream.titles[-3:]}", 10)
    stream.eof()
    again = desk.open("chromium.desktop")
    assert again.xid == app.xid, (hex(again.xid), hex(app.xid))


# Modifiers. XWayland 26.1 leaves them to the compositor, so XTEST keys set none.

ALT, SUPER, ALT_GR, CAPS = 0xFFE9, 0xFFEB, 0xFE03, 0xFFE5
XKB = ("x.XkbGetState.argtypes=[c.c_void_p,c.c_uint,c.c_void_p]; "
       "x.XkbLockModifiers.argtypes=[c.c_void_p,c.c_uint,c.c_uint,c.c_uint]; x.XSync.argtypes=[c.c_void_p,c.c_int]; ")


def modifiers():
    """The modifiers in effect and those locked."""
    return tuple(map(int, server_query(XKB + "s=(c.c_ubyte*32)(); x.XkbGetState(d,0x100,s); print(s[6],s[9])").split()))


def physical(*events):
    """Type on the desktop's own keyboard: (evdev code, pressed) pairs."""
    with open("/tmp/keys", "w") as keys:
        keys.write("".join(f"{code} {value}\n" for code, value in events))
    time.sleep(0.05 * len(events) + 0.3)


def gtk(desk):
    app = desk.open("gtktest.desktop")
    stream = app.attach()
    focus(app.client)
    print("     " + output("pacman", "-Q", "xorg-xwayland"))
    stream.click(*app.layout()["entry"])
    return app, stream


def entry_text(app):
    records = app.records("entry")
    return records[-1]["text"] if records else ""


def settled(app, kind):
    steady(lambda: len(app.records(kind)), kind)
    return app.records(kind)


@check
def modifiers_type_capitals_and_symbols_in_gtk(desk):
    app, stream = gtk(desk)
    stream.type("hi There_1! AZ")
    got = steady(lambda: entry_text(app), "the text")
    assert got == "hi There_1! AZ", repr(got)
    assert modifiers() == (0, 0), modifiers()


@check
def modifiers_shortcuts_and_combinations_in_gtk(desk):
    app, stream = gtk(desk)
    for keys, letter, bits in (([CONTROL_L], "a", 4), ([ALT], "x", 8), ([SUPER], "s", 0x40),
                               ([ALT_GR], "e", 0x80), ([CONTROL_L, SHIFT], "t", 5), ([CONTROL_L, ALT, SHIFT], "u", 13)):
        before = len(app.records("keypress"))
        stream.tap(*keys, ord(letter))
        pressed = settled(app, "keypress")[before:]
        assert pressed and pressed[-1]["state"] & 0xFF == bits, (keys, letter, pressed)
        assert modifiers() == (0, 0), (keys, modifiers())


@check
def modifiers_held_across_several_keys_and_repeats(desk):
    app, stream = gtk(desk)
    stream.key(SHIFT, True)
    for letter in "abc":
        stream.tap(ord(letter))
    stream.key(SHIFT, False)
    stream.tap(ord("f"))
    # A consumer repeats a held key with more presses of it, as macOS does.
    before = server_query("s=(c.c_char*88)(); x.XGetKeyboardControl.argtypes=[c.c_void_p,c.c_void_p]; x.XGetKeyboardControl(d,s); print(bytes(s)[28:60].hex())")
    stream.key(SHIFT, True)
    for _ in range(30):
        stream.key(ord("e"), True)
        time.sleep(0.04)
    stream.key(ord("e"), False)
    stream.key(SHIFT, False)
    stream.tap(ord("g"))
    got = steady(lambda: entry_text(app), "the text", 0.5)
    print(f"     typed {got!r}")
    assert re.fullmatch("ABCf(E{10,})g", got), repr(got)
    after = server_query("s=(c.c_char*88)(); x.XGetKeyboardControl.argtypes=[c.c_void_p,c.c_void_p]; x.XGetKeyboardControl(d,s); print(bytes(s)[28:60].hex())")
    assert before == after, "key repeat was left changed"
    # And one the consumer does not repeat: nothing unshifted may appear.
    stream.key(SHIFT, True)
    stream.key(ord("h"), True)
    time.sleep(1.5)
    stream.key(ord("h"), False)
    stream.key(SHIFT, False)
    held = steady(lambda: entry_text(app), "the text", 0.5)[len(got):]
    print(f"     held 1.5 s without consumer repeats: {held!r}")
    assert re.fullmatch("H+", held), repr(held)


@check
def modifiers_alt_opens_a_menu(desk):
    app, stream = gtk(desk)
    stream.tap(ALT, ord("m"))
    until(lambda: app.records("items"), "Alt+m to open the menu", 4)


@check
def modifiers_with_click_drag_and_wheel(desk):
    app, stream = gtk(desk)
    for keysym, bit in ((SHIFT, 1), (CONTROL_L, 4)):
        counts = {kind: len(app.records(kind)) for kind in ("press", "motion", "release", "scroll")}
        stream.key(keysym, True)
        stream.drag(app.area(-60, -20), app.area(60, 20))
        for button in (4, 5):
            stream.button(button, True)
            stream.button(button, False)
        stream.key(keysym, False)
        for kind, count in counts.items():
            seen = settled(app, kind)[count:]
            # The hover before the press is sent with the key already held.
            assert seen and all(r["state"] & 5 == bit for r in seen), (kind, bit, seen)
        assert modifiers() == (0, 0), modifiers()
    stream.click(*app.area())
    assert settled(app, "press")[-1]["state"] & 5 == 0, app.records("press")[-1]


@check
def modifiers_in_xterm(desk):
    app = desk.open("xterm-test.desktop")
    stream = app.attach()
    focus(app.client)
    print("     " + output("pacman", "-Q", "xorg-xwayland"))
    typed = lambda: app.log().split(b"\n", 1)[1]
    stream.type("Hi!_")
    stream.tap(CONTROL_L, ord("c"))
    stream.tap(CONTROL_L, ord("d"))
    stream.type("Z")
    steady(typed, "the input")
    assert typed() == b"Hi!_\x03\x04Z", typed()


@check
def modifiers_in_chromium(desk):
    app = desk.open("chromium.desktop")
    stream = app.attach()
    focus(app.client)
    print("     " + output("pacman", "-Q", "xorg-xwayland"))
    until(lambda: stream.titles and "New Tab" in stream.titles[-1], "the first page", 20)
    title = lambda: stream.titles[-1]
    stream.click(app.size[0] // 2, app.size[1] // 2)
    stream.tap(CONTROL_L, ord("l"))
    # READY once the page has been painted: keys typed sooner can be lost.
    page = ("data:text/html,<title>WAIT</title><body style='height:100vh;margin:0'><input autofocus>"
            "<script>let i=document.querySelector('input'),say=(w,e)=>document.title=w+' '+i.value+' '+"
            "(e.shiftKey?'S':'-')+(e.ctrlKey?'C':'-')+(e.altKey?'A':'-');"
            "i.oninput=e=>document.title='TEXT '+i.value;onclick=e=>say('CLICK',e);"
            "onwheel=e=>{say('WHEEL',e);e.preventDefault()};"
            "addEventListener('wheel',e=>e.preventDefault(),{passive:false});"
            "requestAnimationFrame(e=>requestAnimationFrame(e=>setTimeout(e=>document.title='READY')))</script>")
    stream.type(page + "\r")

    def expect(want):
        try:
            until(lambda: title().startswith(want), want, 8)
        except AssertionError:
            raise AssertionError(f"wanted {want!r}, titles {stream.titles[-3:]}")

    expect("READY")
    stream.type("Ab_C!")
    expect("TEXT Ab_C!")
    x, y = app.size[0] // 2, app.size[1] // 2
    for keysym, flags in ((SHIFT, "S--"), (CONTROL_L, "-C-")):
        stream.key(keysym, True)
        stream.click(x, y)
        expect(f"CLICK Ab_C! {flags}")
        stream.button(4, True)
        stream.button(4, False)
        expect(f"WHEEL Ab_C! {flags}")
        stream.key(keysym, False)


@check
def a_popup_is_streamed_but_not_a_window_opened_at_the_desktop(desk):
    page = "/tmp/opener.html"
    with open(page, "w") as file:
        file.write("<title>OPENER</title><script>onkeydown=e=>{if(e.key=='p')"
                   "open('about:blank','x','width=400,height=300')"
                   ".document.title='POPUP'}</script>")
    # The browser is running before the consumer comes.
    desk.processes.append(subprocess.Popen([f"{TOOLS}/brave"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    theirs = until(lambda: clients(), "the person's browser window", 30)[0]["address"]
    token, lines = secrets.token_hex(16), []
    watcher = subprocess.Popen([AGENT, "--desktop", "open", token, "native-browser.desktop"],
                               env=dict(opted(), X11_BRIDGE_POPUPS="1"), text=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    desk.processes.append(watcher)
    threading.Thread(target=lambda: lines.extend(line.strip() for line in watcher.stdout), daemon=True).start()
    shown = lambda: [line for line in lines if line.startswith("wl:")]
    until(shown, "the consumer's window", 30)

    def attach(name):
        stream = Stream(["--desktop", "attach-app", token, name, "native-browser.desktop"], env=opted(), native=True)
        desk.streams.append(stream)
        return stream

    stream = attach(shown()[0])
    # The tab that named the window closes itself. Nor does a popup count until
    # nobody has used the desktop for 6 seconds, and a new window may stir it.
    time.sleep(6.5)
    middle = lambda: (stream.frame[0] // 2, stream.frame[1] // 2)
    stream.click(*middle())
    stream.tap(CONTROL_L, ord("l"))
    stream.type(f"file://{page}\r")
    until(lambda: "OPENER" in stream.titles[-1], "the page", 15)
    stream.click(*middle())
    stream.type("p")
    until(lambda: len(shown()) == 2, "the popup", 8)
    popup = attach(shown()[1])
    until(lambda: popup.titles and "POPUP" in popup.titles[-1], "the popup's title")
    # Ahead of it was the word that it is a popup, and of which window.
    assert f"popup {shown()[1]} {shown()[0]}" == lines[lines.index(shown()[1]) - 1], lines

    # Closing the consumer's window of a popup closes it; of any other, not.
    def close(name, launch=token):
        subprocess.run([AGENT, "--desktop", "close", launch, name], env=opted(), check=True, timeout=20)

    windows = len(clients())
    close(shown()[0])
    close(shown()[1], secrets.token_hex(16))
    time.sleep(0.5)
    assert len(clients()) == windows, clients()
    popup.process.stdin.close()
    popup.process.wait(5)
    close(shown()[1])
    until(lambda: len(clients()) == windows - 1, "the popup to close", 8)
    # The next one counts at once: what the popup's own stream sent as it ended
    # was the consumer's.
    stream.click(*middle())
    stream.type("p")
    until(lambda: len(shown()) == 3, "the next popup", 8)
    popup = attach(shown()[2])
    until(lambda: popup.titles and "POPUP" in popup.titles[-1], "the next popup's title")

    # A key at the desktop, here from another virtual keyboard, and then a
    # window opened there. The consumer pressed a key just before.
    focus(next(c for c in clients() if "OPENER" in c["title"]))
    stream.click(*middle())
    stream.type("x")
    time.sleep(0.3)
    subprocess.run(["wtype", "-k", "Shift_L"], check=True)
    before = {c["address"] for c in clients()}
    subprocess.Popen([f"{TOOLS}/brave", "--new-window"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    until(lambda: {c["address"] for c in clients()} - before, "the window opened at the desktop", 15)
    time.sleep(1.5)
    assert len(shown()) == 3, shown()
    assert f"wl:{int(theirs, 16) & 0xFFFFFFFF}" not in shown()


@check
def a_popup_of_a_web_app_is_streamed(desk):
    os.makedirs("/tmp/site", exist_ok=True)
    with open("/tmp/site/opener.html", "w") as file:
        file.write("<title>OPENER</title><script>onkeydown=e=>{if(e.key=='p')"
                   "open('about:blank','x','width=400,height=300')"
                   ".document.title='POPUP'}</script>")
    desk.processes.append(subprocess.Popen(["python3", "-m", "http.server", "-d", "/tmp/site", "80"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    desk.processes.append(subprocess.Popen([f"{TOOLS}/brave"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    until(lambda: clients(), "the person's browser window", 30)
    token, lines = secrets.token_hex(16), []
    watcher = subprocess.Popen([AGENT, "--desktop", "open", token, "native-webapp.desktop"], env=opted(), text=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    desk.processes.append(watcher)
    threading.Thread(target=lambda: lines.extend(line.strip() for line in watcher.stdout), daemon=True).start()
    shown = lambda: [line for line in lines if line.startswith("wl:")]
    try:
        until(shown, "the web app's window", 30)
        stream = Stream(["--desktop", "attach-app", token, shown()[0], "native-webapp.desktop"], env=opted(), native=True)
        desk.streams.append(stream)
        until(lambda: stream.titles and "OPENER" in stream.titles[-1], "the page", 15)
        time.sleep(6.5)  # as above
        stream.click(stream.frame[0] // 2, stream.frame[1] // 2)
        stream.type("p")
        until(lambda: len(clients()) == 3, "the popup to open", 8)
        until(lambda: len(shown()) == 2, "the popup to be streamed", 5)
    except AssertionError as error:
        raise AssertionError(f"{error}: {[(c['class'], c['title'], c['pid']) for c in clients()]}")


@check
def modifiers_leave_the_desktop_keyboard_alone(desk):
    app, stream = gtk(desk)
    # Caps Lock and Num Lock set at the desktop stay set.
    for code, bit in ((58, 2), (69, 0x10)):
        physical((code, 1), (code, 0))
        assert modifiers()[1] & bit, (code, modifiers())
        stream.tap(SHIFT, ord("g"))
        stream.tap(CONTROL_L, ord("j"))
        time.sleep(0.3)
        assert modifiers()[1] & bit, f"cleared a lock set at the desktop: {modifiers()}"
        physical((code, 1), (code, 0))
    # Shift held on the desktop's keyboard stays held through the agent's Control.
    physical((42, 1))
    before = len(app.records("keypress"))
    stream.tap(CONTROL_L, ord("k"))
    state = settled(app, "keypress")[-1]["state"]
    after = modifiers()
    physical((42, 0))
    assert state & 5 == 5 and after[0] & 1, (state, after)
    assert len(app.records("keypress")) > before
    assert modifiers() == (0, 0), modifiers()


@check
def modifiers_survive_compositor_updates(desk):
    """The compositor overwrites the modifiers whenever the desktop's own change."""
    app, stream = gtk(desk)
    stop = threading.Event()

    def tapping():
        while not stop.is_set():
            physical((54, 1), (54, 0))  # right Shift

    # Shift goes down while the desktop's keyboard is quiet, as it usually does.
    stream.key(SHIFT, True)
    time.sleep(0.3)
    thread = threading.Thread(target=tapping)
    thread.start()
    try:
        for _ in range(150):
            stream.tap(ord("a"))
        stream.key(SHIFT, False)
    finally:
        stop.set()
        thread.join()
    got = steady(lambda: entry_text(app), "the text", 0.5)
    print(f"     {got.count('A')} of 150 capital while the desktop keyboard was in use; {len(got)} arrived")
    assert got.count("A") >= 145, repr(got)


# The longest a frame may be kept waiting while input is queued: this, or half of
# the burst where a slow machine stretches it. An agent that handled a whole
# burst first kept one waiting for most of it.
FRAME_GAP = 0.4
PAINTER = """
import ctypes as c, sys, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = x.XCreateGC.restype = c.c_void_p
d = c.c_void_p(x.XOpenDisplay(None))
window = c.c_ulong(int(sys.argv[1]))
gc = c.c_void_p(x.XCreateGC(d, window, c.c_ulong(0), None))
for n in range(10**9):
    x.XSetForeground(d, gc, c.c_ulong(n * 4099 & 0xffffff))
    x.XFillRectangle(d, window, gc, 0, 0, 40, 40)
    x.XSync(d, 0)
    time.sleep(0.01)
"""


@check
def modifiers_burst_cost(desk):
    """A fast burst with a modifier held: how long until the application has all
    of it, and whether frames keep coming meanwhile."""
    app, stream = gtk(desk)
    stamps = []

    def watch(stop):
        seen = stream.frames
        while not stop.is_set():
            if stream.frames != seen:
                seen = stream.frames
                stamps.append(time.monotonic())
            time.sleep(0.002)

    def message(payload):
        return struct.pack("<4sHHIIQQ", b"SEAM", 1, INPUT, len(payload), 0, stream.generation, 1) + payload

    def key_event(keysym, pressed):
        return message(struct.pack("<BBI", 2, pressed, keysym))

    def button_event(number, pressed):
        return message(struct.pack("<BBB", 1, number, pressed))

    def motion_event(x, y):
        return message(struct.pack("<BII", 0, x, y))

    painter = subprocess.Popen([sys.executable, "-c", PAINTER, str(app.xid)])
    desk.processes.append(painter)
    x, y = app.area()
    slow = []
    bursts = {
        "typing": ("keyrelease", 1500, [key_event(ord("a"), p) for _ in range(1500) for p in (1, 0)]),
        "scrolling": ("scroll", 1500, [button_event(4 + n % 2, p) for n in range(1500) for p in (1, 0)]),
        "dragging": ("release", 1, [motion_event(x, y), button_event(1, 1)]
                     + [motion_event(x + n % 100, y + n % 30) for n in range(3000)] + [button_event(1, 0)]),
    }
    stream.motion(x, y)
    for held in (None, SHIFT):
        for name, (kind, expected, messages) in bursts.items():
            # Each round starts with something to redraw.
            stream.tap(ord("q"))
            if held:
                stream.key(held, True)
            count = len(app.records(kind))
            stamps.clear()
            stop = threading.Event()
            watcher = threading.Thread(target=watch, args=(stop,))
            watcher.start()
            began = time.monotonic()
            stream.process.stdin.write(b"".join(messages))
            stream.process.stdin.flush()
            try:
                until(lambda: len(app.records(kind)) - count >= expected, f"{name} to arrive", 60)
                took = time.monotonic() - began
            finally:
                stop.set()
                watcher.join()
            edges = [began, *[t for t in stamps if t <= began + took], began + took]
            gap = max(b - a for a, b in zip(edges, edges[1:]))
            print(f"     COST {name} {'with Shift' if held else 'no modifier'}: {len(messages)} events in "
                  f"{took * 1000:.0f} ms, {len(edges) - 2} frames, longest wait for a frame {gap * 1000:.0f} ms")
            if gap > max(FRAME_GAP, took / 2):
                slow.append((name, "with Shift" if held else "no modifier", round(gap * 1000)))
            if held:
                stream.key(held, False)
            stream.alive()
    assert not slow, f"frames stopped for over {FRAME_GAP} s and half the burst: {slow}"


@check
def modifiers_after_sigkill(desk):
    app, stream = gtk(desk)
    stream.eof()
    left, down, attempts = [], 0, 120
    for attempt in range(attempts):
        stream = app.attach()
        stream.key(SHIFT, True)
        packet = lambda pressed: struct.pack("<4sHHIIQQ", b"SEAM", 1, INPUT, 6, 0, stream.generation, 1) + \
            struct.pack("<BBI", 2, pressed, ord("a"))
        stream.process.stdin.write(b"".join(packet(p) for _ in range(40) for p in (1, 0)))
        stream.process.stdin.flush()
        time.sleep(attempt % 30 * 0.002)
        stream.process.kill()
        stream.process.wait(5)
        found = modifiers()
        # A held XTEST key outlives its client, and where XTEST keys set
        # modifiers so does their effect. Only a lock would be the agent's own.
        if found[1]:
            left.append((attempt, found))
        held = keys_down()
        if held != "[]":
            down += 1
            for code in json.loads(held):
                output("xdotool", "keyup", str(code))
        if found[1]:
            server_query(XKB + "x.XkbLockModifiers(d,0x100,255,0); x.XSync(d,0)")
    print(f"     {attempts} kills: a modifier left locked {len(left)} times {left[:5]}; a key left down {down} times")
    assert not left, left


# Native Wayland windows, streamed by the real wayland-bridge-agent.


def middle(stream):
    return stream.frame[0] // 2, stream.frame[1] // 2


def types_only_into(app, stream, other, text):
    """Click in the window, type, and require that all of it, and only there,
    arrives."""
    before, beside = app.typed(), other.log()
    clicks = len(app.mouse())
    stream.click(*middle(stream))
    until(lambda: active() == app.client["address"], f"the click to focus {app.name}; {stream.error()}")
    stream.type(text + "\r")
    want = before + text.encode() + b"\r"
    try:
        until(lambda: app.typed() == want, "the line", 5)
    except AssertionError:
        raise AssertionError(f"wanted {want!r}, got {app.typed()!r}; the focus is on {active()}, "
                             f"not {app.client['address']}; {stream.error()}")
    assert app.mouse()[clicks:] == [0], f"the click arrived as {app.mouse()[clicks:]}"
    assert other.log() == beside, f"the other window received {other.log()[len(beside):]!r}"


@check
def typing_follows_a_switch_with_native_windows(desk):
    """Both agents know the windows either of them streams, and no others."""
    first, second = Terminal(desk, "native-new.desktop"), Terminal(desk, "native-new.desktop")
    term = desk.open("xterm-test.desktop")
    one, two, x = first.attach(), second.attach(), term.attach()
    windows = {"first": (one, first.client, first.typed), "second": (two, second.client, second.typed),
               "xterm": (x, term.client, lambda: term.log().split(b"\n", 1)[1])}
    focus(first.client)
    # Every direction between a native and an X11 window.
    for n, name in enumerate(["xterm", "first", "second", "first", "xterm", "second"] * 2):
        stream, client, read = windows[name]
        before = {other: entry[2]() for other, entry in windows.items()}
        text = f"Switch{n}\r"
        stream.type(text)
        until(lambda: read() == before[name] + text.encode(), f"all of {text!r} in {name}; got {read()!r}; {stream.error()}", 4)
        assert active() == client["address"], f"{name} is not focused"
        assert all(entry[2]() == before[other] for other, entry in windows.items() if other != name), "keys in another window"

    # A window nobody streams keeps the focus it was given.
    for unrelated in (desk.native(), desk.open("gtktest.desktop").client):
        focus(unrelated)
        before = {other: entry[2]() for other, entry in windows.items()}
        for stream, _, _ in windows.values():
            stream.type("zzz")
            stream.alive()
            assert active() == unrelated["address"], "typing moved the focus"
        assert all(entry[2]() == before[other] for other, entry in windows.items()), "keys in an unfocused window"

    # A killed agent leaves no mark that counts.
    focus(second.client)
    two.process.kill()
    two.process.wait()
    before = first.typed()
    one.type("zzz")
    x.type("zzz")
    one.alive()
    assert active() == second.client["address"], "the focus was taken from a window nobody streams any more"
    assert first.typed() == before


@check
def two_native_terminals_each_get_their_own_input(desk):
    first, second = Terminal(desk, "native-new.desktop"), Terminal(desk, "native-new.desktop")
    assert first.lines == ["dock-new", first.name] and second.lines == ["dock-new", second.name], (first.lines, second.lines)
    assert first.name != second.name and first.pid != second.pid, (first.name, second.name)
    for app in (first, second):
        assert not app.client["xwayland"] and app.client["class"] == "org.omarchy.new", app.client
        assert f"X11_BRIDGE_LAUNCH_ID={app.token}".encode() in open(f"/proc/{app.pid}/environ", "rb").read().split(b"\0")
    one, two = first.attach(), second.attach()
    for app, stream, colour in ((first, one, BLUE), (second, two, BROWN)):
        width, height = stream.frame[:2]
        assert [width, height] == app.client["size"], (stream.frame[:2], app.client["size"])
        assert stream.pixel(width - 5, height - 5) == colour, (app.name, stream.pixel(width - 5, height - 5))

    types_only_into(first, one, second, "First_1")
    types_only_into(second, two, first, "Second_2")
    # Typing follows a switch to the other streamed window, without a click.
    before, beside = first.typed(), second.log()
    one.type("zzz\r")
    until(lambda: first.typed() == before + b"zzz\r", f"typing to follow the switch; got {first.typed()!r}; {one.error()}", 4)
    assert active() == first.client["address"] and second.log() == beside, second.log()
    types_only_into(first, one, second, "again")

    one.motion(*middle(one))
    beside = second.log()
    one.button(4, True)
    one.button(4, False)
    until(lambda: first.mouse()[-1:] == [64], f"the wheel; {one.error()}", 4)
    assert second.log() == beside, second.log()

    # Both sized, they overlap where the layout kept them apart.
    for app, stream, size in ((first, one, (640, 420)), (second, two, (700, 480))):
        stream.send(RESIZE, struct.pack("<II", *size))
        until(lambda: stream.frame[:2] == size and app.client["size"] == list(size), f"the size; {stream.error()}")
    types_only_into(first, one, second, "sized")
    types_only_into(second, two, first, "sized_2")

    window_action("close", second.client)
    assert two.process.wait(8) == 0, two.error()
    two.thread.join(2)
    assert two.kinds[-1] == DESTROY, two.kinds[-4:]
    assert second.watcher.wait(12) == 0, second.watcher.stderr.read()
    one.alive()
    assert first.watcher.poll() is None, "the first launch ended with the second"


@check
def a_native_window_is_refused_to_another_launch(desk):
    first, second = Terminal(desk, "native-new.desktop"), Terminal(desk, "native-new.desktop")
    refused = subprocess.run([AGENT, "--desktop", "attach-app", first.token, second.name, first.entry], env=opted(),
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    assert refused.returncode == 1 and "no longer belongs" in refused.stderr and not refused.stdout, refused


@check
def opening_a_running_native_application_shows_its_window(desk):
    first, other = Terminal(desk, "native-one.desktop"), Terminal(desk, "native-new.desktop")
    again = Terminal(desk, "native-one.desktop")
    assert again.lines == [first.name] and len(clients()) == 2, (again.lines, first.name, len(clients()))
    types_only_into(again, again.attach(), other, "Reused")


@check
def a_chosen_agent_opens_and_takes_input(desk):
    asked = subprocess.run([AGENT, "--desktop", "open", secrets.token_hex(16), "native-pick.desktop"], env=opted(),
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    assert asked.stdout == "dock-new\nchoose\nagent\tclaude\nagent\tcodex\n" and not clients(), asked
    other = Terminal(desk, "native-new.desktop")
    app = Terminal(desk, "native-pick.desktop", "open-agent", "codex")
    assert open("/tmp/default-agent").read() == "codex\n"
    types_only_into(app, app.attach(), other, "Chosen")
    # Now that there is a default, opening the entry asks nothing.
    assert Terminal(desk, "native-pick.desktop").lines[0] == "dock-new"


@check
def a_native_window_loses_no_key(desk):
    other, app = Terminal(desk, "native-new.desktop"), Terminal(desk, "native-new.desktop")
    stream = app.attach()
    for line in range(40):
        types_only_into(app, stream, other, f"Line_{line}")


@check
def a_native_stream_leaves_no_key_held(desk):
    """However the consumer ends it, the next stream's press of the same key
    arrives. Hyprland swallows one of a key it still counts as held."""
    other, app = Terminal(desk, "native-new.desktop"), Terminal(desk, "native-new.desktop")

    def holding():
        stream = app.attach()
        stream.click(*middle(stream))
        until(lambda: active() == app.client["address"], "the click to focus")
        before = app.typed()
        stream.key(RETURN, True)
        until(lambda: len(app.typed()) > len(before), f"the held key; {stream.error()}")
        return stream

    for ending in ("eof", "eof", "term", "hangup"):
        stream = holding()
        if ending == "eof":
            stream.eof()
        else:
            stream.process.send_signal(signal.SIGTERM if ending == "term" else signal.SIGHUP)
            stream.process.wait(8)
        steady(app.typed, f"the repeats to stop after {ending}")
        types_only_into(app, app.attach(), other, "after")

    # Nothing can release it for an agent that is killed. Not a check of ours,
    # but it explains what a check that kills one does to those after it.
    stream = holding()
    stream.process.kill()
    stream.process.wait()
    before = app.typed()
    time.sleep(2)
    print(f"     with its agent killed, a held key repeated {len(app.typed()) - len(before)} times in 2 s")
    # Its next press is swallowed, and the release after that ends it.
    stream = app.attach()
    stream.click(*middle(stream))
    stream.tap(RETURN)
    steady(app.typed, "the repeats to stop", 1)
    types_only_into(app, stream, other, "again")


# The compositor.

MODE = "1920x1080@60"
# The scale, and whether XWayland is left unscaled.
LAYOUT = [1, False]


def display(scale, forced):
    LAYOUT[:] = scale, forced
    lua(f"hl.monitor({{output = '', mode = '{MODE}', position = 'auto', scale = {scale}}})")
    lua(f"hl.config({{xwayland = {{force_zero_scaling = {'true' if forced else 'false'}}}}})")
    until(lambda: all(abs(m["scale"] - scale) < 0.01 for m in json.loads(hyprctl("-j", "monitors"))), f"scale {scale}")
    steady(lambda: output("xwininfo", "-root"), "Xwayland to take the new layout", 1)


def start_hyprland(config, name):
    path = f"/tmp/{name}"
    with open(path, "w") as file:
        file.write(config)
    shutil.rmtree(f"{RUNTIME}/hypr", ignore_errors=True)
    process = subprocess.Popen(["Hyprland", "-c", path], stdout=open(f"{path}.log", "w"), stderr=subprocess.STDOUT)
    try:
        until(lambda: os.path.isdir(f"{RUNTIME}/hypr") and os.listdir(f"{RUNTIME}/hypr"), "Hyprland", 20)
        os.environ["HYPRLAND_INSTANCE_SIGNATURE"] = os.listdir(f"{RUNTIME}/hypr")[0]
        until(lambda: hyprctl("-j", "monitors").startswith("["), "hyprctl", 20)
    except AssertionError:
        print(f"Hyprland did not start (status {process.poll()}):", open(f"{path}.log").read()[-4000:])
        print(output("sh", "-c", f"tail -60 {RUNTIME}/hypr/*/hyprland.log; cat /tmp/seatd.log"))
        raise
    until(lambda: any(re.fullmatch(r"wayland-\d+", f) for f in os.listdir(RUNTIME)), "the Wayland socket")
    until(lambda: any(re.fullmatch(r"X\d+", f) for f in os.listdir("/tmp/.X11-unix")), "XWayland's socket", 20)
    sockets = sorted(f for f in os.listdir(RUNTIME) if re.fullmatch(r"wayland-\d+", f))
    os.environ["WAYLAND_DISPLAY"] = sockets[-1]
    # Hyprland also makes `X0_`, so take only whole display numbers.
    numbers = [int(m.group(1)) for f in os.listdir("/tmp/.X11-unix") if (m := re.fullmatch(r"X(\d+)", f))]
    os.environ["DISPLAY"] = f":{max(numbers)}"
    return process


def probe_classic():
    """Does this Hyprland still take the classic configuration language?"""
    process = start_hyprland("monitor=,1280x720,0x0,1\nxwayland {\n    force_zero_scaling = true\n}\n", "classic.conf")
    errors = hyprctl("configerrors")
    print("information, not a check: classic configuration configerrors:", errors[:300] or "(none)")
    print("information, not a check: classic configuration hyprctl eval:", hyprctl("eval", "return 1")[:200])
    print("information, not a check: classic configuration force_zero_scaling:", hyprctl("getoption", "xwayland:force_zero_scaling")[:100])
    process.terminate()
    process.wait(10)


def run(name, function, results):
    if ONLY and not any(part in name for part in ONLY + ["first_key_of_the_session"]):
        return
    desk = Desk()
    try:
        function(desk)
        results.append((name, True))
        print("ok  ", name, flush=True)
    except Exception:
        results.append((name, False))
        print("FAIL", name)
        print("    " + traceback.format_exc().strip()[-1200:].replace("\n", "\n    "), flush=True)
    finally:
        desk.close()


def first_key_of_the_session(desk):
    """Xwayland 24.1 loses the first XTEST key it is ever sent. The agent spends
    one that types nothing, so the first key a consumer sends arrives. This has
    to run before anything else types."""
    app = desk.open("xterm-test.desktop")
    # The spare key goes out as the agent starts, here while a Wayland window
    # has the keyboard.
    desk.native()
    stream = app.attach()
    focus(app.client)
    stream.type("ab")
    typed = steady(lambda: app.log().split(b"\n", 1)[1], "the keys", 0.5)
    assert typed == b"ab", f"the session's first keys, a then b, arrived as {typed}"
    assert keys_down() == "[]", keys_down()


def main():
    install_entries()
    if not ONLY:
        try:
            probe_classic()
        except Exception:
            print("classic configuration: probe failed:", traceback.format_exc()[-600:])
        subprocess.run(["pkill", "-9", "-x", "Hyprland|Xwayland"])
        time.sleep(2)
    hyprland = start_hyprland(
        f"hl.monitor({{output = '', mode = '{MODE}', position = '0x0', scale = 1}})\n"
        "hl.config({misc = {disable_hyprland_logo = true}, animations = {enabled = false},\n"
        "    xwayland = {force_zero_scaling = false}, ecosystem = {no_update_news = true, no_donation_nag = true}})\n",
        "hyprland.lua")
    print(hyprctl("version").splitlines()[0])
    until(lambda: "0x" in output("xprop", "-root", "_NET_SUPPORTING_WM_CHECK"), "XWayland's window manager", 20)
    print("config errors:", hyprctl("configerrors") or "none")
    print("DISPLAY", os.environ["DISPLAY"], sorted(os.listdir("/tmp/.X11-unix")), output("xprop", "-root", "_NET_SUPPORTING_WM_CHECK"))
    results = []
    run("first_key_of_the_session_known_behaviour", first_key_of_the_session, results)
    for function in CHECKS:
        run(function.__name__, function, results)
    for scale, forced in ((1, True), (1.5, False), (1.5, True), (2, False), (2, True)):
        display(scale, forced)
        for function in MATRIX:
            run(f"{function.__name__} [scale {scale}{' forced' if forced else ''}]", function, results)
    for forced in (False, True):
        display(1, forced)
        hyprctl("output", "create", "headless", "HEADLESS-9")
        display(1.5, forced)
        monitors = json.loads(hyprctl("-j", "monitors"))
        print("monitors:", [(m["name"], m["x"], m["y"], m["width"], m["height"], m["scale"]) for m in monitors])
        lua("hl.workspace_rule({workspace = '1', monitor = 'HEADLESS-9', default = true})")
        dispatch("hl.dsp.workspace.move({workspace = 1, monitor = 'HEADLESS-9'})")
        dispatch("hl.dsp.focus({workspace = 1})")
        for function in MATRIX:
            run(f"{function.__name__} [second monitor, scale 1.5{' forced' if forced else ''}]", function, results)
        hyprctl("output", "remove", "HEADLESS-9")
        until(lambda: len(json.loads(hyprctl("-j", "monitors"))) == 1, "the monitor to go")
    failed = [name for name, passed in results if not passed]
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
    if failed:
        print("==== the end of Hyprland's log ====")
        print(output("sh", "-c", f"tail -n 150 {RUNTIME}/hypr/*/hyprland.log /tmp/hyprland.lua.log /tmp/seatd.log"))
    hyprland.terminate()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
