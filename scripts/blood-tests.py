"""Check the Blood agent on authenticated Xvfb."""
import json
import ctypes
import fcntl
import os
import re
import select
import shutil
import signal
import socket
import struct
import socket
import threading
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

BLOOD_AGENT = "/usr/local/bin/x11-bridge-agent"
DISPLAY = ":99"

# An override-redirect popup over the whole fixture, held until killed.
POPUP = """
import ctypes as c, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))
w = c.c_ulong(x.XCreateSimpleWindow(d, root, 0, 0, 500, 400, 0, c.c_ulong(0), c.c_ulong(0)))
# CWOverrideRedirect; override_redirect sits at this offset in XSetWindowAttributes.
attributes = (c.c_long * 15)()
attributes[11] = 1
x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
x.XMapRaised(d, w)
x.XSync(d, 0)
print("mapped", flush=True)
print(w.value, flush=True)
time.sleep(60)
"""

# Withdraw or map another client's window; no installed X tool can do both.
REMAP = """
import ctypes, sys
x11 = ctypes.CDLL("libX11.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
display = ctypes.c_void_p(x11.XOpenDisplay(None))
assert display.value, "cannot open display"
window = ctypes.c_ulong(int(sys.argv[2]))
if sys.argv[1] == "withdraw":
    x11.XWithdrawWindow(display, window, x11.XDefaultScreen(display))
else:
    x11.XMapWindow(display, window)
x11.XCloseDisplay(display)
"""


# One client with two top-level windows. The first nests two unnamed children,
# as a toolkit does when it focuses a child of its window.
FAMILY = """
import ctypes as c, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
def window(parent, left, top, width, height):
    w = c.c_ulong(x.XCreateSimpleWindow(d, parent, left, top, width, height, 0, c.c_ulong(0), c.c_ulong(0)))
    x.XMapWindow(d, w)
    return w
root = c.c_ulong(x.XDefaultRootWindow(d))
ids = []
for name, left in ((b"blood-family", 50), (b"blood-sibling", 400)):
    top = window(root, left, 50, 200, 150)
    x.XStoreName(d, top, name)
    x.XMoveWindow(d, top, left, 50)
    child = window(top, 10, 10, 80, 80)
    ids += [top, child, window(child, 0, 0, 20, 20)]
x.XSync(d, 0)
print(*[w.value for w in ids], flush=True)
time.sleep(120)
"""

# Windows nested in one another, deeper than the agent walks.
DEEP = """
import ctypes as c, sys, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
w = c.c_ulong(int(sys.argv[1]))
# The parent may redirect map requests, which override-redirect avoids.
attributes = (c.c_long * 15)()
attributes[11] = 1
for _ in range(70):
    w = c.c_ulong(x.XCreateSimpleWindow(d, w, 0, 0, 1, 1, 0, c.c_ulong(0), c.c_ulong(0)))
    x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
    x.XMapWindow(d, w)
x.XSync(d, 0)
print(w.value, flush=True)
time.sleep(60)
"""

# Keep destroying the focused child while the agent walks up from it.
CHURN = """
x.XCreateSimpleWindow.restype = c.c_ulong
for _ in range(300):
    w = c.c_ulong(x.XCreateSimpleWindow(d, c.c_ulong({parent}), 0, 0, 5, 5, 0, c.c_ulong(0), c.c_ulong(0)))
    x.XMapWindow(d, w)
    x.XSetInputFocus(d, w, 2, c.c_ulong(0))
    x.XSync(d, 0)
    time.sleep(0.003)
    x.XDestroyWindow(d, w)
    x.XSync(d, 0)
"""


def parse_packets(data):
    """Independent SEAM v1 decoder: check output independently of the agent."""
    packets = []
    at = 0
    while at < len(data):
        assert data[at:at + 4] == b"SEAM", "bad magic"
        version, kind = struct.unpack_from("<HH", data, at + 4)
        size, reserved = struct.unpack_from("<II", data, at + 8)
        generation, window = struct.unpack_from("<QQ", data, at + 16)
        assert version == 1 and reserved == 0, "unsupported header"
        payload = data[at + 32:at + 32 + size]
        assert len(payload) == size, "truncated payload"
        packets.append((kind, generation, window, payload))
        at += 32 + size
    return packets


def decode_catalogue(data):
    packets = parse_packets(data)
    assert packets, "empty catalogue"
    kind, generation, window, payload = packets[0]
    assert kind == 1 and window == 0 and len(payload) == 4, "bad handshake"
    assert struct.unpack("<I", payload)[0] == 0, "catalogue capabilities"
    assert generation != 0, "zero generation"
    windows = []
    for kind, gen, win, payload in packets[1:]:
        assert kind == 2 and gen == generation and win != 0, "bad catalogue entry"
        width, height = struct.unpack_from("<II", payload, 0)
        title = payload[8:].decode("utf-8")
        windows.append((win, width, height, title))
    return windows


def run_agent(agent, env, args, expect_success=True):
    result = subprocess.run(
        [agent, "--display", DISPLAY] + args,
        env=env, capture_output=True, timeout=30,
    )
    if expect_success:
        assert result.returncode == 0, (
            f"{agent} failed: {result.stderr.decode(errors='replace')}"
        )
    else:
        assert result.returncode != 0, f"{agent} unexpectedly succeeded"
    return result


def wait_for_windows(env, count, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = run_agent(BLOOD_AGENT, env, [])
            windows = decode_catalogue(result.stdout)
            if len(windows) >= count:
                return windows
        except (AssertionError, subprocess.TimeoutExpired):
            pass
        time.sleep(0.2)
    raise AssertionError("fixture windows did not appear")


def client_list(env):
    output = subprocess.check_output(
        ["xprop", "-root", "_NET_CLIENT_LIST"], env=env, text=True, timeout=5
    )
    return [int(xid, 16) for xid in re.findall(r"0x[0-9a-fA-F]+", output)]


def wait_for_clients(env, count, timeout=15):
    deadline = time.monotonic() + timeout
    while len(ids := client_list(env)) != count:
        assert time.monotonic() < deadline, f"expected {count} clients, got {ids}"
        time.sleep(0.1)
    return ids


def check_minimised_and_order(env, children, log):
    """Minimised windows are listed, in the window manager's order."""
    before = len(client_list(env))
    children.append(subprocess.Popen(
        ["xterm", "-iconic", "-title", "blood-minimised"],
        env=env, stdout=log, stderr=log,
    ))
    wait_for_clients(env, before + 1)

    # The window manager lists a remanaged window last. Remanaging the lowest
    # XID makes the list order differ from XID order.
    lowest = min(client_list(env))

    def remap(action):
        subprocess.run(
            [sys.executable, "-c", REMAP, action, str(lowest)],
            env=env, check=True, timeout=5,
        )

    remap("withdraw")
    wait_for_clients(env, before)
    remap("map")
    wait_for_clients(env, before + 1)

    ids = client_list(env)
    assert ids != sorted(ids), f"fixture does not distinguish order: {ids}"
    windows = decode_catalogue(run_agent(BLOOD_AGENT, env, []).stdout)
    assert [w[0] for w in windows] == ids, f"catalogue {windows} != {ids}"
    minimised = [w[0] for w in windows if w[3] == "blood-minimised"]
    assert len(minimised) == 1, windows
    info = subprocess.check_output(
        ["xwininfo", "-id", str(minimised[0])], env=env, text=True, timeout=5
    )
    assert "IsViewable" not in info, info
    print("catalogue matches _NET_CLIENT_LIST, including a minimised window")


def wait_for_title(env, title, timeout=30):
    """Wait for one fixture window and return its XID."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for xid, _, _, name in wait_for_windows(env, 1):
            if name == title:
                return xid
        time.sleep(0.1)
    raise AssertionError(f"window {title} did not appear")


HELLO, WINDOW, DESTROY, FRAME, INPUT, PAUSE, RESUME, RESIZE = 1, 2, 3, 4, 5, 6, 7, 9
ERROR = 8
CAP_NOTICE = 32
CLIPBOARD = 10
VIEW, CONTROL = 1, 1 | 2 | 4 | 8
# Offered with either; a consumer that does not ask is never sent a Place.
PLACE, PLACE_MESSAGE = 16, 11


def packet(kind, generation, window, payload=b""):
    return struct.pack("<4sHHIIQQ", b"SEAM", 1, kind, len(payload), 0, generation, window) + payload


class Stream:
    """A consumer driving the agent's selected-window transport."""

    def __init__(self, env, xid, allow_input=False, command=None, place=PLACE):
        self.process = subprocess.Popen(
            command or [BLOOD_AGENT, "--display", DISPLAY, "--window", str(xid)]
            + (["--allow-input"] if allow_input else []),
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.pending = b""
        kind, self.generation, window, payload = self.read()
        offered = struct.pack("<I", (CONTROL | CAP_NOTICE if allow_input else VIEW) | place)
        assert (kind, window, payload) == (HELLO, 0, offered), "bad stream handshake"

    def send(self, kind, window=1, payload=b"", generation=None):
        data = packet(kind, self.generation if generation is None else generation, window, payload)
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def fill(self, size, deadline):
        fd = self.process.stdout.fileno()
        while len(self.pending) < size:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                return False
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return False
            self.pending += chunk
        return True

    def read(self, timeout=10):
        deadline = time.monotonic() + timeout
        assert self.fill(32, deadline), "no packet from the agent"
        size = struct.unpack_from("<I", self.pending, 8)[0]
        assert self.fill(32 + size, deadline), "truncated packet from the agent"
        data, self.pending = self.pending[:32 + size], self.pending[32 + size:]
        return parse_packets(data)[0]

    def frame(self):
        """Read one Window and Frame pair."""
        kind, generation, window, payload = self.read()
        assert (kind, generation, window) == (WINDOW, self.generation, 1), f"expected Window, got {kind}"
        size = struct.unpack_from("<II", payload, 0)
        title = payload[8:].decode("utf-8")
        kind, generation, window, payload = self.read()
        assert (kind, generation, window) == (FRAME, self.generation, 1), f"expected Frame, got {kind}"
        assert struct.unpack_from("<II", payload, 0) == size, "frame size differs from window size"
        assert len(payload) == 8 + size[0] * size[1] * 4, "short frame"
        return title, size, payload[8:]

    def until(self, predicate, timeout=10):
        deadline = time.monotonic() + timeout
        while True:
            found = predicate(self.read(max(0.1, deadline - time.monotonic())))
            if found:
                return found

    def quiet(self, seconds=0.5):
        """Nothing is buffered and nothing arrives."""
        return not self.pending and not self.fill(1, time.monotonic() + seconds)

    def close(self):
        """Close the consumer side and return the exit status."""
        self.process.stdin.close()
        deadline = time.monotonic() + 10
        while self.fill(len(self.pending) + 1, deadline):
            self.pending = b""
        status = self.process.wait(timeout=10)
        self.process.stdout.close()
        self.process.stderr.close()
        return status


def solid(rgba, color):
    return rgba == bytes(color + (255,)) * (len(rgba) // 4)


def repaint(env, xid, pixel):
    """Recolour a window without any geometry, map or property change."""
    paint = (
        "import ctypes as c; x=c.CDLL('libX11.so.6'); "
        "x.XOpenDisplay.restype=c.c_void_p; d=c.c_void_p(x.XOpenDisplay(None)); "
        f"w=c.c_ulong({xid}); x.XSetWindowBackground(d,w,c.c_ulong({pixel})); "
        "x.XClearWindow(d,w); x.XCloseDisplay(d)"
    )
    subprocess.run([sys.executable, "-I", "-c", paint], env=env, check=True, timeout=5)


def check_streaming(env, spawn):
    """Stream a solid-colour window through its whole lifecycle."""
    for color, rgb in (("red", (255, 0, 0)), ("#102030", (16, 32, 48))):
        title = f"blood-stream-{rgb[0]}"
        child = spawn(["xlogo", "-title", title, "-bg", color, "-fg", color,
                       "-geometry", "120x90+10+10"])
        xid = wait_for_title(env, title)
        stream = Stream(env, xid)
        assert stream.quiet(), "frames sent before the consumer handshake"
        stream.send(HELLO, window=0, payload=struct.pack("<I", 1))
        got_title, size, rgba = stream.frame()
        assert got_title == title and size == (120, 90), (got_title, size)
        assert solid(rgba, rgb), f"wrong pixels for {color}: {rgba[:8]!r}"
        print(f"{color} frame matches")

        while not stream.quiet():
            stream.read()
        # xlogo draws in a child that covers the client window.
        tree = subprocess.check_output(
            ["xwininfo", "-children", "-id", str(xid)], env=env, text=True, timeout=5)
        canvas = int(re.search(r"child.*\n\s+(0x[0-9a-f]+)", tree).group(1), 16)
        for painted in ((0, 255, 0), rgb):
            repaint(env, canvas, int.from_bytes(bytes(painted), "big"))
            stream.until(lambda p: p[0] == FRAME and solid(p[3][8:], painted), timeout=5)
        print("damage alone sends a new frame")

        stream.send(PAUSE)
        time.sleep(0.2)
        while not stream.quiet(0.2):
            stream.read()
        subprocess.run(["xdotool", "search", "--name", title, "windowsize", "160", "100"],
                       env=env, check=True, timeout=5)
        assert stream.quiet(), "frames sent while paused"
        stream.send(RESUME)
        _, size, rgba = stream.frame()
        assert size == (160, 100) and solid(rgba, rgb), size
        print("pause, resume and resize work")

        subprocess.run(["xdotool", "search", "--name", title, "windowunmap"],
                       env=env, check=True, timeout=5)
        stream.until(lambda p: p[0] == PAUSE)
        subprocess.run(["xdotool", "search", "--name", title, "windowmap"],
                       env=env, check=True, timeout=5)
        stream.until(lambda p: p[0] == FRAME)
        print("unmap pauses and remap resumes")

        child.terminate()
        stream.until(lambda p: p[0] == DESTROY and p[2] == 1)
        assert stream.process.wait(timeout=10) == 0, "destroy must end cleanly"
        stream.close()
        print("destroy ends the subscription")


def check_damage(env, spawn):
    """The last change to a window reaches the consumer, whenever it happens,
    and reporting it costs no request while a frame is being written."""
    title = "blood-damage"
    child = spawn(["xlogo", "-title", title, "-bg", "black", "-fg", "black", "-geometry", "800x600+10+10"])
    xid = wait_for_title(env, title)
    tree = subprocess.check_output(["xwininfo", "-children", "-id", str(xid)], env=env, text=True, timeout=5)
    canvas = int(re.search(r"child.*\n\s+(0x[0-9a-f]+)", tree).group(1), 16)
    proxy = GrabCounter(env, 95)

    def paint(colour):
        repaint(env, canvas, int.from_bytes(bytes(colour), "big"))

    def shows(colour, size=(800, 600)):
        def wanted(packet):
            kind, _, _, payload = packet
            return (kind == FRAME and struct.unpack_from("<II", payload, 0) == size
                    and solid(payload[8:], colour))
        stream.until(wanted, timeout=5)

    def settle_down():
        while not stream.quiet():
            stream.read()

    def window(*command):
        subprocess.run(["xdotool", command[0], "--sync", str(xid), *command[1:]], env=env, check=True, timeout=5)

    try:
        stream = Stream(env, xid, command=[BLOOD_AGENT, "--display", proxy.display, "--window", str(xid)])
        stream.send(HELLO, 0, struct.pack("<I", VIEW))
        stream.frame()
        settle_down()

        proxy.after_image = lambda: paint((0, 255, 0))
        paint((255, 0, 0))
        shows((0, 255, 0))
        assert proxy.after_image is None, "nothing changed during a capture"
        settle_down()
        print("a change during a capture is not lost")

        # The frame is far larger than the pipe, so the agent is left in it.
        paint((255, 0, 0))
        assert stream.fill(32, time.monotonic() + 5), "no frame"
        time.sleep(0.2)
        asked = len(proxy.requests)
        for colour in ((0, 255, 0), (255, 255, 0), (0, 0, 255)):
            paint(colour)
        time.sleep(0.3)
        assert len(proxy.requests) == asked, f"{len(proxy.requests) - asked} requests during a frame"
        shows((0, 0, 255))
        settle_down()
        print("a change during a long write costs no request and is not lost")

        window("windowunmap")
        stream.until(lambda p: p[0] == PAUSE)
        window("windowmap")
        paint((255, 0, 0))
        shows((255, 0, 0))
        settle_down()
        paint((0, 255, 0))
        shows((0, 255, 0))
        window("windowsize", "700", "500")
        paint((0, 0, 255))
        shows((0, 0, 255), (700, 500))
        settle_down()
        paint((255, 0, 0))
        shows((255, 0, 0), (700, 500))
        print("changes right after hide, show and resize are not lost")
        assert stream.close() == 0
    finally:
        proxy.close()

    # A frame goes out in many writes; looking at the focus must not follow each.
    proxy = GrabCounter(env, 94)
    try:
        subprocess.run(["xdotool", "windowactivate", "--sync", str(xid), "windowfocus", "--sync", str(xid)],
                       env=env, check=True, timeout=5)
        stream = Stream(env, xid, allow_input=True, command=[
            BLOOD_AGENT, "--display", proxy.display, "--window", str(xid), "--allow-input"])
        stream.send(HELLO, 0, struct.pack("<I", CONTROL))
        stream.frame()
        stream.send(INPUT, payload=key(0xffe1, 1))
        settle(lambda: any(r[0] != 0 and len(r) == 36 and r[4] == 2 for r in proxy.requests), "no key")
        settle_down()
        asked = len(proxy.requests)
        paint((0, 255, 0))
        began = time.monotonic()
        assert stream.fill(32, began + 5), "no frame"
        fd, left = stream.process.stdout.fileno(), 700 * 500 * 4 - len(stream.pending)
        while left > 0:
            left -= len(os.read(fd, min(left, 65536)))
            time.sleep(0.001)
        looked = sum(r[0] == 43 for r in proxy.requests[asked:])
        allowed = (time.monotonic() - began) / 0.01 + 8
        assert looked <= allowed, f"looked at the focus {looked} times, {allowed:.0f} allowed"
        stream.process.kill()
        stream.process.wait(timeout=5)
        stream.process.stdin.close()
        stream.process.stdout.close()
        stream.process.stderr.close()
        # The next agent releases what this one held.
        other = Stream(env, xid, allow_input=True)
        assert other.close() == 0
        settle(lambda: keys_down(env) == "[]", "a key stayed down after the check")
    finally:
        proxy.close()
        child.terminate()
    print("the focus is not looked at between every write")


def check_held_focus(env, spawn):
    """While a key is held, nothing asks for the focus in the middle of a frame,
    and a focus loss still releases it during a write and during a capture."""
    title, other = "blood-held", "blood-held-other"
    child = spawn(["xlogo", "-title", title, "-geometry", "800x600+10+10"])
    xid = wait_for_title(env, title)
    bystander = spawn(["xlogo", "-title", other, "-geometry", "100x100+850+10"])
    elsewhere = wait_for_title(env, other)
    tree = subprocess.check_output(["xwininfo", "-children", "-id", str(xid)], env=env, text=True, timeout=5)
    canvas = int(re.search(r"child.*\n\s+(0x[0-9a-f]+)", tree).group(1), 16)
    proxy = GrabCounter(env, 93)

    def focus(window):
        subprocess.run(["xdotool", "windowfocus", "--sync", str(window)], env=env, check=True, timeout=5)

    try:
        focus(xid)
        stream = Stream(env, xid, allow_input=True, command=[
            BLOOD_AGENT, "--display", proxy.display, "--window", str(xid), "--allow-input"])
        stream.send(HELLO, 0, struct.pack("<I", CONTROL))
        stream.frame()

        def hold():
            focus(xid)
            stream.send(INPUT, payload=key(0xffe1, 1))
            settle(lambda: keys_down(env) != "[]", "the key was not pressed")
            while not stream.quiet():
                stream.read()

        def start_frame(colour):
            """Leave the agent in the writes of a frame, far larger than a pipe."""
            repaint(env, canvas, colour)
            assert stream.fill(32, time.monotonic() + 5), "no frame"

        def drain():
            while not stream.quiet():
                stream.read()

        hold()
        start_frame(0xff0000)
        asked, fd = len(proxy.requests), stream.process.stdout.fileno()
        # Read slowly, for about a third of the 1.9 MB frame.
        for _ in range(10):
            time.sleep(0.02)
            stream.pending += os.read(fd, 65536)
        looked = sum(r[0] == 43 for r in proxy.requests[asked:])
        # A scheduling hiccup may look like a stalled consumer once or twice.
        assert looked <= 2, f"looked at the focus {looked} times during a frame"
        focus(elsewhere)
        settle(lambda: keys_down(env) == "[]", "a key stayed down during a frame")
        drain()
        print("a held key costs no request during a frame, and focus loss still releases it")

        hold()
        held = []
        # The focus moves while the capture asks for the title; the key must be
        # up before the capture asks for the image.
        proxy.hooks[73] = lambda: held.append(keys_down(env))
        proxy.hooks[20] = lambda: focus(elsewhere)
        repaint(env, canvas, 0x00ff00)
        settle(lambda: held, "no capture")
        assert held == ["[]"], f"still held when the image was asked for: {held}"
        assert stream.close() == 0
        print("a focus loss releases held keys before a capture ends")
    finally:
        proxy.close()
        child.terminate()
        bystander.terminate()


def motion(x, y):
    return struct.pack("<BII", 0, x, y)


def button(number, pressed):
    return struct.pack("<BBB", 1, number, pressed)


def key(keysym, pressed):
    return struct.pack("<BBI", 2, pressed, keysym)


def server_query(env, body):
    """Run Xlib calls in a fresh client, independent of the agent."""
    code = (
        "import ctypes as c; x=c.CDLL('libX11.so.6'); "
        "x.XOpenDisplay.restype=c.c_void_p; x.XDefaultRootWindow.restype=c.c_ulong; "
        "d=c.c_void_p(x.XOpenDisplay(None)); " + body
    )
    return subprocess.check_output(
        [sys.executable, "-I", "-c", code], env=env, text=True, timeout=5).strip()


def key_down(env, keycode):
    return server_query(env, (
        "k=(c.c_ubyte*32)(); x.XQueryKeymap(d,k); "
        f"print(k[{keycode // 8}] >> {keycode % 8} & 1)")) == "1"


def button_down(env, number):
    return server_query(env, (
        "r=c.c_ulong(); w=c.c_ulong(); v=[c.c_int() for _ in range(4)]; m=c.c_uint(); "
        "x.XQueryPointer(d,c.c_ulong(x.XDefaultRootWindow(d)),c.byref(r),c.byref(w),"
        "*[c.byref(i) for i in v],c.byref(m)); "
        f"print(m.value >> {7 + number} & 1)")) == "1"


def xev_records(log, kind):
    """Fully written records only; xev may still be printing the newest one."""
    # The blank line comes before a record, so look for each kind's last line.
    last = "XFilterEvent returns:" if kind.startswith("Key") else "same_screen"
    return [r for r in re.split(r"(?<=\n)\n(?=\w+ event,)", log)
            if r.lstrip().startswith(kind + " event") and re.search(last + r".*\n", r)]


def settle(predicate, what):
    deadline = time.monotonic() + 10
    while not predicate():
        assert time.monotonic() < deadline, what
        time.sleep(0.05)


class Events:
    """One xev window and the events it reports."""

    def __init__(self, env, work, name, geometry):
        self.path = Path(work, f"{name}.log")
        with open(self.path, "wb") as output:
            self.process = subprocess.Popen(
                ["stdbuf", "-oL", "xev", "-name", name, "-geometry", geometry],
                env=env, stdout=output, stderr=subprocess.STDOUT,
            )
        self.xid = wait_for_title(env, name)

    def records(self, kind):
        return xev_records(self.path.read_text(errors="replace"), kind)

    def saw(self, kind, text):
        return any(text in r for r in self.records(kind))

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=5)


def reported(stream, what):
    """The agent said once, not once a press, that it ignored a held `what`."""
    os.set_blocking(stream.process.stderr.fileno(), False)
    log = stream.process.stderr.read() or b""
    assert log.count(f"ignored a press of a {what} that is already down".encode()) == 1, log


class GrabCounter:
    """An X display that passes everything to the real one, noting the server
    grabs and the writes that name the agent's records. With `xwayland`, it says
    it has the extension XWayland names itself with. `before_grab` runs while a
    grab is on its way to the server. The requests are kept in `requests`."""

    def __init__(self, env, number=98, xwayland=False, before_grab=None, hidden=None):
        self.xwayland = xwayland
        # An extension the server is to seem to lack.
        self.hidden = hidden
        # Run once, when the next image has been read but not yet delivered.
        self.after_image, self.image_asked = None, False
        self.before_grab = before_grab
        # By opcode, each run once before the next such request is passed on.
        self.hooks = {}
        self.grabs = self.writes = 0
        self.requests = []
        listed = subprocess.check_output(["xauth", "-f", env["XAUTHORITY"], "list"], text=True, timeout=5)
        subprocess.run(["xauth", "-f", env["XAUTHORITY"], "add", f":{number}", ".", listed.split()[2]],
                       check=True, timeout=5)
        self.display = f":{number}"
        self.path = Path(f"/tmp/.X11-unix/X{number}")
        self.path.unlink(missing_ok=True)
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.path))
        self.listener.listen()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        client, _ = self.listener.accept()
        server = socket.socket(socket.AF_UNIX)
        server.connect("/tmp/.X11-unix/X" + DISPLAY.lstrip(":").split(".")[0])

        def back():
            try:
                while data := server.recv(65536):
                    # Far longer than anything else the server sends.
                    if self.image_asked and len(data) > 4096:
                        self.image_asked, hook, self.after_image = False, self.after_image, None
                        hook()
                    client.sendall(data)
            except OSError:
                pass  # The agent has gone.

        threading.Thread(target=back, daemon=True).start()
        pending, setup = b"", True
        while data := client.recv(65536):
            self.writes += b"_X11_BRIDGE_" in data
            pending += data
            if setup and len(pending) >= 12:
                name, key_size = struct.unpack_from("<HH", pending, 6)
                size = 12 + (name + 3) // 4 * 4 + (key_size + 3) // 4 * 4
                pending, setup = pending[size:], False
            while not setup and len(pending) >= 4:
                size = struct.unpack_from("<H", pending, 2)[0] * 4
                if size == 0 or len(pending) < size:
                    break
                self.requests.append(pending[:size])
                if hook := self.hooks.pop(pending[0], None):
                    hook()
                if pending[0] == 73 and self.after_image:
                    self.image_asked = True
                if pending[0] == 36:
                    self.grabs += 1
                    if self.before_grab:
                        self.before_grab()
                pending = pending[size:]
            if self.hidden:
                data = data.replace(self.hidden, self.hidden[:-1] + b"?")
            if self.xwayland:
                # Ask about an extension the server does have, at the same length.
                data = data.replace(b"\x08\0\0\0XWAYLAND", b"\x06\0\0\0XFIXES\0\0")
            server.sendall(data)
        # The server learns that the agent has gone, killed or not.
        server.shutdown(socket.SHUT_RDWR)

    def close(self):
        self.listener.close()
        self.path.unlink(missing_ok=True)


def keymap(env):
    """The server's symbols, one list per keycode."""
    return json.loads(server_query(env, (
        "x.XGetKeyboardMapping.restype=c.POINTER(c.c_ulong); "
        "x.XGetKeyboardMapping.argtypes=[c.c_void_p,c.c_ubyte,c.c_int,c.c_void_p]; n=c.c_int(); "
        "m=x.XGetKeyboardMapping(d,8,248,c.byref(n)); "
        "print([[m[k*n.value+i] for i in range(n.value) if m[k*n.value+i]] for k in range(248)])")))


def check_unmapped_keys(env, work):
    """Characters the keymap lacks are typed, and the keymap is put back."""
    target = Events(env, work, "blood-unicode", "200x150+50+50")
    streams = []
    try:
        before = keymap(env)

        def connect():
            subprocess.run(["xdotool", "windowfocus", "--sync", str(target.xid)], env=env, check=True, timeout=5)
            stream = Stream(env, target.xid, allow_input=True)
            streams.append(stream)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            return stream

        def tap(stream, keysym):
            stream.send(INPUT, payload=key(keysym, 1))
            stream.send(INPUT, payload=key(keysym, 0))

        def arrived(text, times=1):
            data = " ".join(f"{b:02x}" for b in text.encode())
            want = f"XLookupString gives {len(text.encode())} bytes: ({data})"
            settle(lambda: sum(want in r for r in target.records("KeyPress")) >= times,
                   f"{text} did not arrive\n{target.path.read_text(errors='replace')[-2000:]}")

        stream = connect()
        # é, its code point form, the euro sign and a CJK character.
        for keysym, text, times in ((0xe9, "é", 1), (0x010000e9, "é", 2), (0x010020ac, "€", 1), (0x01004e2d, "中", 1)):
            tap(stream, keysym)
            arrived(text, times)
        assert keymap(env) != before and any("_MAPPED_" in r for r in records(env)), records(env)
        print("characters without a key arrive")

        for impossible in (0x1234567, 0xffc9, 0x0100d800):
            tap(stream, impossible)
        tap(stream, 0x61)
        arrived("a")
        os.set_blocking(stream.process.stderr.fileno(), False)
        log = stream.process.stderr.read() or b""
        assert log.count(b"ignored a press of a key that cannot be typed") == 1, log
        print("a key that cannot be typed is ignored")

        # A second agent does not rely on the first one's keycode.
        second = connect()
        tap(second, 0xe9)
        arrived("é", 3)
        assert stream.close() == 0
        tap(second, 0xe9)
        arrived("é", 4)
        assert second.close() == 0
        assert keymap(env) == before and records(env) == [], (records(env), keymap(env))
        print("each agent puts back what it mapped")

        stream = connect()
        stream.send(INPUT, payload=key(0xdf, 1))
        arrived("ß")
        stream.process.kill()
        stream.process.wait(timeout=5)
        stream.close()
        assert keymap(env) != before
        stream = connect()
        settle(lambda: keymap(env) == before and records(env) == [], "a killed agent's keycode stayed mapped")
        assert stream.close() == 0
        print("the next agent restores a killed agent's keycode")

        stream = connect()
        stream.send(INPUT, payload=key(0xffe1, 1))
        for keysym, text in ((0xfc, "Ü"), (0xff, "Ÿ"), (0x010003b1, "Α")):
            tap(stream, keysym)
            arrived(text)
        tap(stream, 0xdf)
        arrived("ß", 2)
        stream.send(INPUT, payload=key(0xffe1, 0))
        tap(stream, 0xfc)
        arrived("ü")
        tap(stream, 0xc9)
        arrived("É")
        print("Shift capitalises a mapped letter, and a capital needs none")

        def typed(stream, keysym, text):
            count = lambda: sum(f'"{text}"' in r for r in target.records("KeyPress"))
            had = count()
            tap(stream, keysym)
            settle(lambda: count() > had, f"{text} did not arrive again")

        def keycode_with(keysym):
            return next((n + 8 for n, symbols in enumerate(keymap(env)) if symbols[:1] == [keysym]), None)

        stream.send(INPUT, payload=key(0xe9, 1))
        arrived("é", 5)
        held = keycode_with(0xe9)
        for point in range(0x4e00, 0x4e28):
            tap(stream, 0x01000000 + point)
            arrived(chr(point))
        assert keycode_with(0xe9) == held and sum("_MAPPED_" in r for r in records(env)) == min(32, sum(not k for k in before)), records(env)
        stream.send(INPUT, payload=key(0xe9, 0))
        settle(lambda: any("(c3 a9)" in r and f"keycode {held} " in r for r in target.records("KeyRelease")),
               "the held key was not released")
        assert stream.close() == 0
        assert keymap(env) == before and records(env) == [], (records(env), keymap(env))
        print("more characters than spare keycodes arrive, and a held one keeps its own")

        def change(keycode, keysym):
            server_query(env, (
                f"s=(c.c_ulong*1)({keysym}); x.XChangeKeyboardMapping(d,{keycode},1,s,1); x.XSync(d,0)"))

        def xdotool(*args):
            subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

        spare = max(n + 8 for n, symbols in enumerate(before) if not symbols)
        stream = connect()
        xdotool("keydown", str(spare))
        typed(stream, 0xe9, "é")
        xdotool("keyup", str(spare))
        used = keycode_with(0xe9)
        assert used != spare, used
        print("a spare keycode that is down is passed over")

        change(used, 0)
        typed(stream, 0xe9, "é")
        assert keycode_with(0xe9) == used
        change(used, 0x71)
        assert stream.close() == 0
        assert 0x71 in keymap(env)[used - 8] and records(env) == [], records(env)
        change(used, 0)
        assert keymap(env) == before
        print("somebody else's remap is kept")
    finally:
        for stream in streams:
            if stream.process.poll() is None:
                stream.process.kill()
        target.stop()
    # The window manager is slow for a while after so many keymap changes.
    last = Events(env, work, "blood-caught-up", "200x150+50+50")
    settle(lambda: subprocess.run(["xdotool", "windowfocus", "--sync", str(last.xid)], env=env, timeout=5,
                                  stderr=subprocess.DEVNULL).returncode == 0, "the window manager did not catch up")
    last.stop()


# One process: two ordinary windows, and popups that belong to the first in
# various ways. It prints their ids.
POPUPS = """
import ctypes as c, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))
made = {}

def window(name, width, height, left, popup=False):
    w = c.c_ulong(x.XCreateSimpleWindow(d, root, left, 40, width, height, 0, c.c_ulong(0), c.c_ulong(0)))
    if popup:
        attributes = (c.c_long * 15)()
        attributes[11] = 1
        x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
    x.XStoreName(d, w, name.encode())
    made[name] = w

def belongs(name, to):
    x.XSetTransientForHint(d, made[name], made[to])

window("parent", 300, 200, 10)
window("sibling", 200, 200, 330)
window("menu", 100, 80, 20, True)
window("submenu", 100, 80, 130, True)
window("orphan", 100, 80, 240, True)
window("first", 100, 80, 350, True)
window("second", 100, 80, 460, True)
window("large", 900, 700, 50, True)
window("doomed", 100, 80, 570, True)
window("holder", 200, 100, 700)
for name, to in (("menu", "parent"), ("submenu", "menu"), ("first", "second"), ("second", "first"),
                 ("large", "parent"), ("doomed", "holder")):
    belongs(name, to)
for w in made.values():
    x.XMapRaised(d, w)
x.XSync(d, 0)
print(" ".join(f"{name}={w.value}" for name, w in made.items()), flush=True)
time.sleep(120)
"""


def check_popup_keys(env, work):
    """A popup's stream types only into what the popup belongs to."""
    app = subprocess.Popen([sys.executable, "-I", "-c", POPUPS], env=env, stdout=subprocess.PIPE, text=True)
    ids = {name: int(xid) for name, xid in (part.split("=") for part in app.stdout.readline().split())}
    stranger = Events(env, work, "blood-stranger", "150x100+850+10")
    proxies, streams = [], []

    def focus(xid):
        settle(lambda: subprocess.run(["xdotool", "windowfocus", "--sync", str(xid)], env=env, timeout=5,
                                      stderr=subprocess.DEVNULL).returncode == 0, "could not focus")

    def open_stream(name, proxy=None, place=PLACE):
        stream = Stream(env, ids[name], allow_input=True, place=place, command=[
            BLOOD_AGENT, "--display", proxy.display if proxy else DISPLAY,
            "--window", str(ids[name]), "--allow-input"])
        streams.append(stream)
        return stream

    def start(name, **options):
        stream = open_stream(name, **options)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        return stream

    def down():
        return keys_down(env) != "[]"

    def accepted(stream, why):
        stream.send(INPUT, payload=key(0x61, 1))
        settle(down, f"no key {why}")
        stream.send(INPUT, payload=key(0x61, 0))
        settle(lambda: not down(), "the key stayed down")

    def refused(stream, why):
        stream.send(INPUT, payload=key(0x61, 1))
        time.sleep(0.5)
        assert not down(), f"a key was typed {why}"
        assert stream.process.poll() is None, f"the stream ended {why}"
        stream.send(INPUT, payload=key(0x61, 0))

    def hold(stream):
        focus(ids["parent"])
        stream.send(INPUT, payload=key(0x61, 1))
        settle(down, "the key was not pressed")

    try:
        menu, submenu = start("menu"), start("submenu")
        focus(ids["parent"])
        accepted(menu, "with the focus on the menu's window")
        accepted(submenu, "through a submenu's chain")
        focus(ids["sibling"])
        refused(menu, "into another window of the same process")
        refused(submenu, "from a submenu into another window")
        focus(stranger.xid)
        refused(menu, "into another process")
        focus(ids["parent"])
        for name, why in (("orphan", "from a popup with no parent"), ("first", "through a cycle of hints")):
            refused(start(name), why)
        print("a popup types only into the window it belongs to")

        hold(menu)
        focus(ids["sibling"])
        settle(lambda: not down(), "focus loss did not release a popup's key")
        hold(menu)
        focus(stranger.xid)
        settle(lambda: not down(), "focus on another process did not release a popup's key")
        hold(submenu)
        subprocess.run(["xdotool", "windowunmap", "--sync", str(ids["submenu"])], env=env, check=True, timeout=5)
        settle(lambda: not down(), "unmapping did not release a popup's key")

        large = start("large")
        hold(large)
        while not large.quiet():
            large.read()
        repaint(env, ids["large"], 0xff0000)
        assert large.fill(32, time.monotonic() + 5), "no frame"
        fd, size = large.process.stdout.fileno(), 900 * 700 * 4
        probe = subprocess.Popen([sys.executable, "-I", "-c", (
            "import ctypes as c, time; x=c.CDLL('libX11.so.6'); x.XOpenDisplay.restype=c.c_void_p; "
            "d=c.c_void_p(x.XOpenDisplay(None)); k=(c.c_ubyte*32)(); print('ready', flush=True)\n"
            "while x.XQueryKeymap(d,k) and any(k): time.sleep(0.005)\n"
            "print('up', flush=True)")], env=env, stdout=subprocess.PIPE)

        def read_until_line():
            # Slowly enough to look, fast enough never to seem stalled, and
            # without a pause in which it would.
            deadline = time.monotonic() + 8
            while not select.select([probe.stdout], [], [], 0.02)[0]:
                assert time.monotonic() < deadline, "a popup's key stayed down during a frame"
                if select.select([fd], [], [], 0)[0]:
                    large.pending += os.read(fd, 32768)
            return os.read(probe.stdout.fileno(), 64)

        assert read_until_line().startswith(b"ready")
        moving = subprocess.Popen(["xdotool", "windowfocus", str(ids["sibling"])], env=env)
        assert read_until_line() == b"up\n"
        assert moving.wait(timeout=5) == 0
        probe.wait(timeout=5)
        # Well short of the end: what the pipe holds is not yet read either.
        assert len(large.pending) < size // 2, f"the key came up only after {len(large.pending)} of {size} bytes"
        print("what a popup holds is released on unmap and focus loss, also during a frame")

        # No XRes: the stream works, and takes no keys.
        proxies.append(GrabCounter(env, 92, hidden=b"X-Resource"))
        focus(ids["parent"])
        refused(start("menu", proxy=proxies[-1], place=0), "without XRes")
        print("a popup attaches without XRes")

        # The parent goes between the checks and the measuring.
        def destroy(name):
            server_query(env, f"x.XDestroyWindow(d,c.c_ulong({ids[name]})); x.XSync(d,0)")

        for name, gone in (("doomed", "holder"), ("orphan", "orphan")):
            proxies.append(GrabCounter(env, 91 if name == "doomed" else 90))
            proxy = proxies[-1]
            stream = open_stream(name, proxy=proxy)
            if gone == name:
                proxy.hooks[40] = lambda: destroy(gone)
                stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL | PLACE))
                stream.until(lambda p: p[0] == DESTROY)
                assert stream.process.wait(timeout=10) == 0, stream.process.stderr.read()
            else:
                proxy.hooks[40] = lambda: proxy.hooks.__setitem__(40, lambda: destroy(gone))
                stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL | PLACE))
                first = stream.read()
                assert first[0] == PLACE_MESSAGE and placement(first)[3] == 0, first[:3]
                stream.frame()
        print("a window or parent that goes while it is placed ends nothing wrongly")

        stream = open_stream("first")
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL | PLACE))
        first = stream.read()
        assert placement(first)[3] not in (ids["first"], ids["second"]), placement(first)
    finally:
        for stream in streams:
            if stream.process.poll() is None:
                stream.process.kill()
        for proxy in proxies:
            proxy.close()
        stranger.stop()
        app.kill()
        app.wait(timeout=5)


def check_release_paths(env, spawn, work):
    """Every way out releases what the transport holds."""
    def xdotool(*args):
        subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

    def connect(target):
        xdotool("windowactivate", "--sync", str(target.xid))
        xdotool("windowfocus", "--sync", str(target.xid))
        stream = Stream(env, target.xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        return stream

    def hold_key(stream, target, keysym, name):
        before = len(target.records("KeyPress"))
        stream.send(INPUT, payload=key(keysym, 1))

        def pressed():
            return [r for r in target.records("KeyPress")[before:] if name in r]

        settle(pressed, f"{name} was not pressed")
        code = int(pressed()[0].split("keycode ")[1].split()[0])
        assert key_down(env, code), f"{name} is not held"
        return code

    def resized(stream, width, height):
        """A resize round trip proves earlier packets were processed."""
        stream.send(RESIZE, payload=struct.pack("<II", width, height))
        stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (width, height))

    target = Events(env, work, "blood-release", "200x150+50+50")
    try:
        for name in ("SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT"):
            stream = connect(target)
            stream.send(INPUT, payload=motion(30, 40))
            stream.send(INPUT, payload=button(1, 1))
            code = hold_key(stream, target, 0xffe1, "Shift_L")
            settle(lambda: button_down(env, 1), "button is not held")
            stream.process.send_signal(getattr(signal, name))
            assert stream.process.wait(timeout=10) == 0, (name, stream.process.returncode)
            assert not key_down(env, code), f"{name} left the key down"
            assert not button_down(env, 1), f"{name} left the button down"
            stream.close()
        print("termination signals release held input")

        stream = connect(target)
        code = hold_key(stream, target, 0xffe1, "Shift_L")
        stream.process.stdout.close()
        stream.send(RESIZE, payload=struct.pack("<II", 210, 160))
        assert stream.process.wait(timeout=10) == 1, stream.process.returncode
        assert not key_down(env, code), "a vanished consumer left the key down"
        stream.process.stdin.close()
        stream.process.stderr.close()
        print("a vanished consumer releases held input")

        stream = connect(target)
        code = hold_key(stream, target, 0xffe1, "Shift_L")
        xdotool("windowunmap", "--sync", str(target.xid))
        settle(lambda: not key_down(env, code), "unmap left the key down")
        stream.close()
        xdotool("windowmap", "--sync", str(target.xid))

        xdotool("keydown", "Shift_L")
        try:
            stream = connect(target)
            # The press is ignored and reported, and the stream carries on.
            for _ in range(3):
                stream.send(INPUT, payload=key(0xffe1, 1))
                stream.send(INPUT, payload=key(0xffe1, 0))
            resized(stream, 218, 158)
            reported(stream, "key")
            assert key_down(env, code), "released a key held elsewhere"
            assert stream.close() == 0, "a key held elsewhere ended the stream"
        finally:
            xdotool("keyup", "Shift_L")
        stream = connect(target)
        stream.send(INPUT, payload=motion(30, 40))
        resized(stream, 224, 164)
        xdotool("mousedown", "3")
        try:
            for _ in range(3):
                stream.send(INPUT, payload=button(3, 1))
                stream.send(INPUT, payload=button(3, 0))
            resized(stream, 230, 170)
            reported(stream, "button")
            assert button_down(env, 3), "released a button held elsewhere"
            assert stream.close() == 0, "a button held elsewhere ended the stream"
        finally:
            xdotool("mouseup", "3")
        print("keys and buttons held elsewhere are left alone")

        stream = connect(target)
        stream.send(INPUT, payload=motion(30, 40))
        presses = len(target.records("ButtonPress"))
        stream.send(INPUT, payload=button(3, 1))
        settle(lambda: button_down(env, 3), "button is not held")
        # Otherwise xev can log this press late and upset the count below.
        settle(lambda: len(target.records("ButtonPress")) > presses, "press was not reported")
        menu = subprocess.Popen(
            [sys.executable, "-I", "-c", POPUP], env=env, stdout=subprocess.PIPE, text=True)
        assert menu.stdout.readline().strip() == "mapped"
        stream.send(INPUT, payload=button(3, 0))
        resized(stream, 230, 170)
        assert not button_down(env, 3), "the menu swallowed the release"
        menu.terminate()
        menu.wait(timeout=5)
        menu.stdout.close()
        stream.close()
        print("release goes through under a popup")

        xdotool("windowmove", "--sync", str(target.xid), "900", "100")
        stream = connect(target)
        presses = len(target.records("ButtonPress"))
        stream.send(INPUT, payload=motion(200, 40))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        resized(stream, 232, 172)
        assert len(target.records("ButtonPress")) == presses, "clicked at a clamped position"
        stream.send(INPUT, payload=motion(20, 40))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        settle(lambda: len(target.records("ButtonPress")) == presses + 1, "on-screen click lost")
        # A drag that ends off screen must still let the button go. Resizing lets
        # the window manager pull the window back, so park it off screen again.
        xdotool("windowmove", "--sync", str(target.xid), "900", "100")
        stream.send(INPUT, payload=motion(20, 40))
        stream.send(INPUT, payload=button(1, 1))
        settle(lambda: button_down(env, 1), "button is not held")
        info = subprocess.check_output(
            ["xwininfo", "-id", str(target.xid)], env=env, text=True, timeout=5)
        left = int(re.search(r"Absolute upper-left X:\s+(-?\d+)", info).group(1))
        assert left + 200 >= 1024, f"the drag target is on screen at {left}"
        stream.send(INPUT, payload=motion(200, 40))
        stream.send(INPUT, payload=button(1, 0))
        resized(stream, 234, 174)
        assert not button_down(env, 1), "a drag off screen left the button down"
        stream.close()
        print("off-screen motion is ignored")

        stream = connect(target)
        code = hold_key(stream, target, 0xffe1, "Shift_L")
        target.stop()
        assert stream.process.wait(timeout=10) == 0, stream.process.returncode
        assert not key_down(env, code), "destroy left the key down"
        stream.close()
        print("unmap and destroy release held input")
    finally:
        target.stop()


def set_focus(env, window):
    """Focus any window, or None (0) or PointerRoot (1)."""
    server_query(env, (
        f"x.XSetInputFocus(d,c.c_ulong({window}),2,c.c_ulong(0)); x.XSync(d,0)"))


def get_focus(env):
    return int(server_query(env, (
        "w=c.c_ulong(); r=c.c_int(); x.XGetInputFocus(d,c.byref(w),c.byref(r)); print(w.value)")))


def check_child_focus(env, work, wm):
    """A focused descendant counts as the streamed window; nothing else does."""
    family = subprocess.Popen(
        [sys.executable, "-I", "-c", FAMILY], env=env, stdout=subprocess.PIPE, text=True)
    watchers = []
    try:
        windows = list(map(int, family.stdout.readline().split()))
        top, child, inner, sibling, sibling_child, _ = windows
        wait_for_title(env, "blood-family")
        wait_for_title(env, "blood-sibling")
        # A key stops at the focus window, so each window needs its own observer.
        logs = [os.path.join(work, f"family-{window}.log") for window in windows]
        for window, path in zip(windows, logs):
            watchers.append(spawn_logged(env, ["stdbuf", "-oL", "xev", "-id", str(window)], path))
        time.sleep(0.5)

        def records(kind):
            return [record for path in logs
                    for record in xev_records(Path(path).read_text(errors="replace"), kind)]

        def saw(kind, text):
            return any(text in r for r in records(kind))

        subprocess.run(["xdotool", "windowactivate", "--sync", str(top)],
                       env=env, check=True, timeout=5)
        set_focus(env, inner)
        stream = Stream(env, top, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        barriers = iter(range(1000))

        def processed():
            """Clipboard text is handled in order and needs no window manager."""
            text = f"barrier {next(barriers)}"
            stream.send(CLIPBOARD, payload=text.encode())
            settle(lambda: subprocess.run(
                ["xclip", "-selection", "clipboard", "-target", "UTF8_STRING", "-out"],
                env=env, capture_output=True, timeout=5).stdout == text.encode(),
                "the agent stopped processing messages")

        stream.send(INPUT, payload=motion(60, 70))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        processed()
        settle(lambda: records("ButtonRelease"), "click did not arrive with a child focused")
        time.sleep(0.3)
        set_focus(env, inner)
        stream.send(INPUT, payload=key(0x61, 1))
        stream.send(INPUT, payload=key(0x61, 0))
        settle(lambda: saw("KeyRelease", "keysym 0x61, a"), "key did not reach the focused child")
        assert get_focus(env) == inner
        print("click and key reach a focused child window")

        stream.send(INPUT, payload=key(0xffe1, 1))
        stream.send(INPUT, payload=button(1, 1))
        processed()
        settle(lambda: saw("KeyPress", "Shift_L"), "shift did not reach the focused child")
        shift = int([r for r in records("KeyPress") if "Shift_L" in r][-1].split("keycode ")[1].split()[0])
        for window in (child, top, inner):
            set_focus(env, window)
            processed()
            assert key_down(env, shift) and button_down(env, 1), "moving focus within released input"
        # Waiting resizes are collapsed; the keys between them still arrive.
        burst = [(RESIZE, struct.pack("<II", 210, 160)), (RESIZE, struct.pack("<II", 220, 170)),
                 (INPUT, key(0x62, 1)), (INPUT, key(0x62, 0)), (RESIZE, struct.pack("<II", 230, 180))]
        stream.process.stdin.write(b"".join(
            packet(kind, stream.generation, 1, payload) for kind, payload in burst))
        stream.process.stdin.flush()
        stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (230, 180))
        settle(lambda: saw("KeyRelease", "keysym 0x42, B"), "a shifted key between resizes was lost")
        assert get_focus(env) == inner
        assert key_down(env, shift) and button_down(env, 1), "resizing released input"
        print("resizes leave held input alone")

        subprocess.run([sys.executable, "-I", "-c", (
            "import ctypes as c; x=c.CDLL('libX11.so.6'); x.XOpenDisplay.restype=c.c_void_p; "
            "d=c.c_void_p(x.XOpenDisplay(None)); "
            f"x.XDestroyWindow(d,c.c_ulong({inner})); x.XSync(d,0)")], env=env, check=True, timeout=5)
        processed()
        assert key_down(env, shift), "losing the focused child released input"
        stream.send(INPUT, payload=key(0xffe1, 0))
        stream.send(INPUT, payload=button(1, 0))
        processed()
        print("held input survives focus moving inside the window")

        # Another window of the same client, its child, None and PointerRoot.
        for elsewhere in (sibling_child, sibling, 0, 1):
            set_focus(env, child)
            stream.send(INPUT, payload=key(0xffe1, 1))
            stream.send(INPUT, payload=button(1, 1))
            processed()
            assert key_down(env, shift) and button_down(env, 1), "input is not held"
            if elsewhere in (0, 1):
                # Openbox would take the focus straight back.
                wm.send_signal(signal.SIGSTOP)
            set_focus(env, elsewhere)
            settle(lambda: not key_down(env, shift) and not button_down(env, 1),
                   f"focus on {elsewhere} did not release held input")
            presses = len(records("ButtonPress"))
            stream.send(INPUT, payload=key(0x63, 1))
            stream.send(INPUT, payload=button(1, 1))
            processed()
            assert get_focus(env) == elsewhere, "the fixture lost focus by itself"
            assert not button_down(env, 1), f"clicked with focus on {elsewhere}"
            stream.send(INPUT, payload=key(0x64, 1))
            processed()
            # With no focus window, only the server can show a key that got through.
            assert server_query(env, "k=(c.c_ubyte*32)(); x.XQueryKeymap(d,k); print(any(k))") == "False", \
                f"key pressed with focus on {elsewhere}"
            time.sleep(0.2)
            assert not any(re.search(r"keysym 0x6[34],", r) for r in records("KeyPress")), \
                f"key sent with focus on {elsewhere}"
            assert len(records("ButtonPress")) == presses
            wm.send_signal(signal.SIGCONT)
        print("focus on another window, None or PointerRoot is rejected")

        set_focus(env, child)
        stream.send(INPUT, payload=key(0xffe1, 1))
        processed()
        server_query(env, "import time\n" + CHURN.format(parent=child))
        set_focus(env, child)
        stream.send(INPUT, payload=key(0xffe1, 0))
        stream.send(INPUT, payload=key(0x65, 1))
        stream.send(INPUT, payload=key(0x65, 0))
        settle(lambda: saw("KeyRelease", "keysym 0x65, e"), "typing stopped after windows vanished")
        assert not key_down(env, shift)
        assert stream.close() == 0
        print("destroyed focus windows do not end the transport")
    finally:
        wm.send_signal(signal.SIGCONT)
        for process in (*watchers, family):
            process.terminate()
            process.wait(timeout=5)
        family.stdout.close()


# Another window takes a keyboard grab, as a menu does, until killed.
GRAB = """
import ctypes as c, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))
w = c.c_ulong(x.XCreateSimpleWindow(d, root, 0, 0, 1, 1, 0, c.c_ulong(0), c.c_ulong(0)))
attributes = (c.c_long * 15)()
attributes[11] = 1
x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
x.XMapRaised(d, w)
x.XSync(d, 0)
assert x.XGrabKeyboard(d, w, 0, 1, 1, c.c_ulong(0)) == 0
x.XSync(d, 0)
print("grabbed", flush=True)
time.sleep(60)
"""


def check_grabs(env, work):
    """A keyboard grab releases keys, not the button that may be dragging."""
    target = Events(env, work, "blood-grab", "200x150+50+50")
    other = Events(env, work, "blood-grab-other", "200x150+400+50")
    grab = None
    try:
        def xdotool(*args):
            subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

        xdotool("windowactivate", "--sync", str(target.xid))
        xdotool("windowfocus", "--sync", str(target.xid))
        stream = Stream(env, target.xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()

        tree = subprocess.check_output(
            ["xwininfo", "-children", "-id", str(target.xid)], env=env, text=True, timeout=5)
        entry = int(re.search(r"child.*\n\s+(0x[0-9a-f]+)", tree).group(1), 16)
        events = os.path.join(work, "grab-focus")
        watcher = spawn_logged(env, ["stdbuf", "-oL", "xev", "-id", str(target.xid), "-event", "focus"], events)
        time.sleep(0.5)
        code = int(server_query(env, (
            "x.XKeysymToKeycode.restype=c.c_ubyte; print(x.XKeysymToKeycode(d,c.c_ulong(0xffe1)))")))

        def hold():
            stream.send(INPUT, payload=motion(30, 40))
            stream.send(INPUT, payload=button(1, 1))
            stream.send(INPUT, payload=key(0xffe1, 1))
            settle(lambda: button_down(env, 1) and key_down(env, code), "input is not held")
            # The window manager focuses the top-level window on a click, so
            # move the focus to the child once that is done.
            time.sleep(0.3)
            set_focus(env, entry)
            process = subprocess.Popen(
                [sys.executable, "-I", "-c", GRAB], env=env, stdout=subprocess.PIPE, text=True)
            assert process.stdout.readline().strip() == "grabbed"
            settle(lambda: not key_down(env, code), "a keyboard grab left a key held")
            time.sleep(0.3)
            assert button_down(env, 1), "a keyboard grab released the button"
            return process

        def end(process):
            process.terminate()
            process.wait(timeout=5)
            process.stdout.close()

        grab = hold()
        settle(lambda: "NotifyGrab, detail NotifyNonlinearVirtual" in Path(events).read_text(),
               "the grab does not look like a context menu's")
        watcher.terminate()
        watcher.wait(timeout=5)
        releases = len(target.records("ButtonRelease"))
        stream.send(INPUT, payload=motion(90, 100))
        stream.send(INPUT, payload=button(1, 0))
        settle(lambda: not button_down(env, 1), "the drag did not end")
        settle(lambda: len(target.records("ButtonRelease")) > releases, "the release was not delivered")
        assert "(90,100)" in target.records("ButtonRelease")[-1]
        end(grab)
        print("a drag survives a keyboard grab")

        # A real focus change during a grab still releases everything.
        grab = hold()
        xdotool("windowfocus", "--sync", str(other.xid))
        settle(lambda: not button_down(env, 1), "focus loss during a grab left the button held")
        assert stream.close() == 0
        print("focus loss during a grab releases the button")
    finally:
        if grab and grab.poll() is None:
            grab.terminate()
        target.stop()
        other.stop()


def check_input(env, spawn, work):
    """Inject into one focused window and release held input on every exit."""
    events = os.path.join(work, "xev.log")
    with open(events, "wb") as output:
        children = subprocess.Popen(
            ["stdbuf", "-oL", "xev", "-name", "blood-input", "-geometry", "200x150+50+50"],
            env=env, stdout=output, stderr=subprocess.STDOUT,
        )
    try:
        xid = wait_for_title(env, "blood-input")

        def xdotool(*args):
            subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

        def log():
            return Path(events).read_text(errors="replace")

        def wait_log(predicate, what):
            deadline = time.monotonic() + 10
            while not predicate(log()):
                assert time.monotonic() < deadline, f"{what}\n{log()[-2000:]}"
                time.sleep(0.05)

        def records(kind):
            return xev_records(log(), kind)

        def saw(kind, text):
            return lambda _: any(text in r for r in records(kind))

        def key_down(keycode):
            # XQueryKeymap in a fresh client, independent of the agent.
            probe = (
                "import ctypes as c; x=c.CDLL('libX11.so.6'); "
                "x.XOpenDisplay.restype=c.c_void_p; d=c.c_void_p(x.XOpenDisplay(None)); "
                "k=(c.c_ubyte*32)(); x.XQueryKeymap(d,k); "
                f"print(k[{keycode // 8}] >> {keycode % 8} & 1)"
            )
            return subprocess.check_output(
                ["python3", "-I", "-c", probe], env=env, text=True, timeout=5).strip() == "1"

        def connect():
            xdotool("windowactivate", "--sync", str(xid))
            xdotool("windowfocus", "--sync", str(xid))
            stream = Stream(env, xid, allow_input=True)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            return stream

        stream = connect()
        stream.send(INPUT, payload=motion(30, 40))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        stream.send(INPUT, payload=key(0x61, 1))
        stream.send(INPUT, payload=key(0x61, 0))
        wait_log(saw("ButtonRelease", "(30,40)"), "click did not arrive at (30,40)")
        wait_log(saw("KeyRelease", "keysym 0x61, a"), "key did not arrive")
        print("click and key reach the focused window")

        stream.send(RESIZE, payload=struct.pack("<II", 220, 160))
        stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (220, 160))
        print("resize request applies")

        stream.send(INPUT, payload=key(0xffe1, 1))
        wait_log(saw("KeyPress", "Shift_L"), "shift was not pressed")
        assert not records("KeyRelease") or not any("Shift_L" in r for r in records("KeyRelease"))
        assert stream.close() == 0
        wait_log(saw("KeyRelease", "Shift_L"), "EOF did not release the held key")
        print("EOF releases held input")

        stream = connect()
        stream.send(INPUT, payload=key(0xffe3, 1))
        wait_log(saw("KeyPress", "Control_L"), "control was not pressed")
        stream.send(PAUSE)
        wait_log(saw("KeyRelease", "Control_L"), "pause did not release the held key")
        stream.send(RESUME)

        other = Events(env, work, "blood-other", "200x150+400+50")
        xdotool("windowactivate", "--sync", str(xid))
        xdotool("windowfocus", "--sync", str(xid))
        stream.send(INPUT, payload=key(0x62, 1))
        wait_log(saw("KeyPress", "keysym 0x62, b"), "b was not pressed")
        keycode = int(records("KeyPress")[-1].split("keycode ")[1].split()[0])
        assert key_down(keycode), "b is not held"
        # The release goes to the newly focused window, so read server state.
        xdotool("windowactivate", "--sync", str(other.xid))
        xdotool("windowfocus", "--sync", str(other.xid))
        deadline = time.monotonic() + 10
        while key_down(keycode):
            assert time.monotonic() < deadline, "focus loss did not release the held key"
            time.sleep(0.05)
        stream.send(INPUT, payload=key(0x63, 1))
        # A later resize proves the key was processed.
        stream.send(RESIZE, payload=struct.pack("<II", 240, 180))
        stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (240, 180))
        time.sleep(0.3)
        assert not other.saw("KeyPress", "keysym 0x63, c"), "key sent to the focused window"
        assert "keysym 0x63, c" not in log(), "key sent without focus"
        other.stop()
        assert stream.process.poll() is None, "lost focus must not end the transport"
        stream.close()
        print("pause and focus loss release held input")

        for bad in (motion(500, 500), button(6, 1)):
            stream = connect()
            stream.send(INPUT, payload=bad)
            assert stream.process.wait(timeout=10) != 0, f"accepted {bad!r}"
            stream.close()

        # A click under a menu is dropped, and the stream carries on.
        stream = connect()
        stream.send(INPUT, payload=motion(10, 10))
        stream.send(INPUT, payload=key(0xffe1, 1))
        wait_log(saw("KeyPress", "Shift_L"), "shift was not pressed")
        shift = int([r for r in records("KeyPress") if "Shift_L" in r][-1].split("keycode ")[1].split()[0])
        menu = subprocess.Popen(
            [sys.executable, "-I", "-c", POPUP], env=env, stdout=subprocess.PIPE, text=True)
        assert menu.stdout.readline().strip() == "mapped"
        presses = len(records("ButtonPress"))
        stream.send(INPUT, payload=button(1, 1))
        settle(lambda: not key_down(shift), "a dropped click left a key held")
        time.sleep(0.3)
        assert stream.process.poll() is None, "a click under a menu ended the stream"
        assert not button_down(env, 1) and len(records("ButtonPress")) == presses, "clicked through a menu"
        menu.terminate()
        menu.wait(timeout=5)
        menu.stdout.close()
        stream.send(INPUT, payload=button(1, 0))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        wait_log(lambda _: len(records("ButtonPress")) == presses + 1, "no click once the menu closed")
        assert stream.close() == 0
        print("invalid input is rejected and a covered click is dropped")
    finally:
        children.terminate()
        children.wait(timeout=5)


LOCK_WATCHER = """
import ctypes as c
x = c.CDLL('libX11.so.6')
x.XOpenDisplay.restype = c.c_void_p
d = c.c_void_p(x.XOpenDisplay(None))
class State(c.Structure):
    _fields_ = [('type', c.c_int), ('serial', c.c_ulong), ('send_event', c.c_int), ('display', c.c_void_p),
                ('time', c.c_ulong), ('xkb_type', c.c_int), ('device', c.c_int), ('changed', c.c_uint),
                ('groups', c.c_int * 4), ('mods', c.c_uint), ('base_mods', c.c_uint),
                ('latched_mods', c.c_uint), ('locked_mods', c.c_uint)]
x.XkbSelectEvents.argtypes = [c.c_void_p, c.c_uint, c.c_ulong, c.c_ulong]
x.XkbSelectEvents(d, 0x100, 1 << 2, 1 << 2)
x.XSync.argtypes = [c.c_void_p, c.c_int]
x.XSync(d, 0)
print('ready', flush=True)
event = (c.c_long * 24)()
while True:
    x.XNextEvent(d, c.byref(event))
    state = c.cast(event, c.POINTER(State)).contents
    if state.xkb_type == 2:
        print(state.locked_mods, flush=True)
"""


def modifiers(env):
    """The modifiers in effect and those locked."""
    return tuple(map(int, server_query(env, (
        "s=(c.c_ubyte*32)(); x.XkbGetState.argtypes=[c.c_void_p,c.c_uint,c.c_void_p]; "
        "x.XkbGetState(d,0x100,s); print(s[6], s[9])")).split()))


def records(env):
    """The agent's records on the root window."""
    return server_query(env, (
        "x.XListProperties.restype=c.POINTER(c.c_ulong); x.XGetAtomName.restype=c.c_char_p; "
        "x.XGetAtomName.argtypes=[c.c_void_p,c.c_ulong]; n=c.c_int(); "
        "a=x.XListProperties(d,c.c_ulong(x.XDefaultRootWindow(d)),c.byref(n)); "
        "s=[x.XGetAtomName(d,a[i]).decode() for i in range(n.value)]; "
        "print(*[i for i in s if i.startswith('_X11_BRIDGE_')])")).split()


# Another agent that is alive and has just made these records its own.
RECORD_OWNER = """
import ctypes as c, sys, time
x = c.CDLL('libX11.so.6')
x.XOpenDisplay.restype = c.c_void_p
x.XInternAtom.restype = x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
window = c.c_ulong(x.XCreateSimpleWindow(d, c.c_ulong(x.XDefaultRootWindow(d)), 0, 0, 1, 1, 0, 0, 0))
atom = lambda name: c.c_ulong(x.XInternAtom(d, name.encode(), 0))
for name in sys.argv[1:]:
    value = c.c_ulong(window.value)
    x.XChangeProperty(d, c.c_ulong(x.XDefaultRootWindow(d)), atom(name), c.c_ulong(6), 32, 0, c.byref(value), 1)
x.XSetSelectionOwner(d, atom(f'_X11_BRIDGE_AGENT_{window.value}'), window, c.c_ulong(0))
x.XSync(d, 0)
print('owned', flush=True)
time.sleep(60)
"""


# Reads what a client that connects later could learn about the agents before it:
# for every record name, whether its selection has ever changed hands (a claim
# dated the first millisecond is refused if so), whether anyone owns it, and the
# order in which the server created the names.
TRACES = """
import ctypes as c
x = c.CDLL('libX11.so.6')
x.XOpenDisplay.restype = c.c_void_p
x.XInternAtom.restype = x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
x.XGetSelectionOwner.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
window = c.c_ulong(x.XCreateSimpleWindow(d, c.c_ulong(x.XDefaultRootWindow(d)), 0, 0, 1, 1, 0, 0, 0))
low, high = c.c_int(), c.c_int()
x.XDisplayKeycodes(d, c.byref(low), c.byref(high))
codes = range(low.value, high.value + 1)
names = [f'_X11_BRIDGE_BUTTON_{n}' for n in range(1, 6)]
names += [f'_X11_BRIDGE_{kind}_{n}' for kind in ('KEY', 'HUSHED') for n in codes]
atoms = [x.XInternAtom(d, name.encode(), 1) for name in names]
assert all(atoms), 'a name was not created'
assert atoms == sorted(atoms), 'the order of the names tells something'
told = []
for name, atom in zip(names, atoms):
    if x.XGetSelectionOwner(d, c.c_ulong(atom)):
        told.append(name)
        continue
    x.XSetSelectionOwner(d, c.c_ulong(atom), window, c.c_ulong(1))
    if x.XGetSelectionOwner(d, c.c_ulong(atom)) != window.value:
        told.append(name)
print(*told)
"""


def repeating_keys(env):
    """Which keys the server repeats while they are held."""
    return server_query(env, (
        "s=(c.c_char*88)(); x.XGetKeyboardControl.argtypes=[c.c_void_p,c.c_void_p]; "
        "x.XGetKeyboardControl(d,s); print(bytes(s)[28:60].hex())"))


def lock_modifiers(env, affect, values):
    server_query(env, (
        "x.XkbLockModifiers.argtypes=[c.c_void_p,c.c_uint,c.c_uint,c.c_uint]; "
        "x.XSync.argtypes=[c.c_void_p,c.c_int]; "
        f"x.XkbLockModifiers(d,0x100,{affect},{values}); x.XSync(d,0)"))


def check_modifiers(env, work):
    """Held modifiers reach every event, on Xorg and on a server whose XTEST
    keys set no modifier state, as XWayland 26.1 behaves."""
    shift, control, alt, super_, alt_gr = 0xffe1, 0xffe3, 0xffe9, 0xffeb, 0xfe03
    target = Events(env, work, "blood-modifiers", "200x150+50+50")

    def xdotool(*args):
        subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

    def connect():
        xdotool("windowactivate", "--sync", str(target.xid))
        xdotool("windowfocus", "--sync", str(target.xid))
        stream = Stream(env, target.xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        return stream

    def state(record):
        return int(re.search(r"state 0x([0-9a-f]+)", record).group(1), 16)

    def last(kind):
        return state(target.records(kind)[-1])

    def send(stream, kind, *payloads):
        count = len(target.records(kind))
        for payload in payloads:
            stream.send(INPUT, payload=payload)
        settle(lambda: len(target.records(kind)) > count, f"no {kind}")
        return last(kind)

    def held(stream, keysyms, bits):
        """Every kind of event carries `bits` while `keysyms` are held."""
        for keysym in keysyms:
            send(stream, "KeyPress", key(keysym, 1))
        seen = {
            "key press": send(stream, "KeyPress", key(0x61, 1)),
            "key repeat": send(stream, "KeyPress", key(0x61, 1)),
            "key release": send(stream, "KeyRelease", key(0x61, 0)),
            "motion": send(stream, "MotionNotify", motion(60, 70)),
        }
        # Openbox takes clicks with Alt or Super for itself.
        if not bits & 0x48:
            seen["button press"] = send(stream, "ButtonPress", button(1, 1))
            # A drag: state is read on motion, with the button's own bit.
            seen["drag"] = send(stream, "MotionNotify", motion(90, 70)) & 0xff
            seen["button release"] = send(stream, "ButtonRelease", button(1, 0)) & 0xff
            seen["wheel"] = send(stream, "ButtonPress", button(4, 1))
            send(stream, "ButtonRelease", button(4, 0))
        assert seen == dict.fromkeys(seen, bits), f"held {keysyms}: {seen}"
        for keysym in reversed(keysyms):
            send(stream, "KeyRelease", key(keysym, 0))
        assert send(stream, "KeyPress", key(0x62, 1)) == 0, "a modifier outlived its key"
        send(stream, "KeyRelease", key(0x62, 0))
        send(stream, "MotionNotify", motion(30, 40))

    watcher = subprocess.Popen([sys.executable, "-I", "-c", LOCK_WATCHER], env=env,
                               stdout=subprocess.PIPE, text=True)
    assert watcher.stdout.readline().strip() == "ready"
    stream = connect()
    send(stream, "MotionNotify", motion(30, 40))
    held(stream, [shift], 1)
    held(stream, [control, shift], 5)
    stream.close()
    watcher.terminate()
    locks = set(watcher.stdout.read().split())
    watcher.wait(timeout=5)
    assert locks <= {"0"}, f"the agent locked modifiers on Xorg: {locks}"
    print("modifiers on Xorg come from the XTEST keys alone")

    original, emulated = Path(work, "original.xkb"), Path(work, "no-actions.xkb")
    subprocess.run(["xkbcomp", "-xkb", env["DISPLAY"], str(original)], env=env, check=True, timeout=10,
                   stderr=subprocess.DEVNULL)
    emulated.write_text(re.sub(r"SetMods\([^)]*\)", "NoAction()", original.read_text()))

    def load(path):
        subprocess.run(["xkbcomp", str(path), env["DISPLAY"]], env=env, check=True, timeout=10,
                       stderr=subprocess.DEVNULL)

    try:
        # Under a group toggle, Shift with Alt held sets no modifier on Xorg.
        subprocess.run(["setxkbmap", "-layout", "us,ru", "-option", "grp:alt_shift_toggle"],
                       env=env, check=True, timeout=10)
        watcher = subprocess.Popen([sys.executable, "-I", "-c", LOCK_WATCHER], env=env,
                                   stdout=subprocess.PIPE, text=True)
        assert watcher.stdout.readline().strip() == "ready"
        stream = connect()
        send(stream, "KeyPress", key(alt, 1))
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        assert stream.close() == 0
        time.sleep(0.2)
        watcher.terminate()
        locks = set(watcher.stdout.read().split())
        watcher.wait(timeout=5)
        assert locks <= {"0"}, f"the agent locked modifiers under a group toggle: {locks}"
        print("a layout toggle gets no added modifier")

        # XWayland's compositor overwrites the modifiers under a held Shift.
        # Another client letting go of the key does the same to the state.
        load(original)
        counter = GrabCounter(env, 97, xwayland=True)
        try:
            stream = Stream(env, target.xid, command=[
                BLOOD_AGENT, "--display", counter.display, "--window", str(target.xid), "--allow-input"],
                allow_input=True)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            xdotool("windowfocus", "--sync", str(target.xid))
            send(stream, "KeyPress", key(shift, 1))
            assert send(stream, "KeyPress", key(0x61, 1)) == 1
            send(stream, "KeyRelease", key(0x61, 0))
            xdotool("keyup", "Shift_L")
            assert send(stream, "KeyPress", key(0x61, 1)) == 1, "an overwritten Shift was not restored"
            send(stream, "KeyRelease", key(0x61, 0))
            stream.send(INPUT, payload=key(shift, 0))
            assert stream.close() == 0
        finally:
            counter.close()
        print("under XWayland a held modifier is checked at every event")

        # What one modifier press showed is checked again by the next.
        load(original)
        stream = connect()
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyRelease", key(shift, 0))
        load(emulated)
        xdotool("windowfocus", "--sync", str(target.xid))
        send(stream, "KeyPress", key(shift, 1))
        assert send(stream, "KeyPress", key(0x61, 1)) == 1, "one reading disabled capitals for good"
        assert stream.close() == 0
        print("a wrong reading of XTEST is corrected")
        xdotool("windowfocus", "--sync", str(target.xid))
        count = len(target.records("KeyPress"))
        xdotool("key", "shift+a")
        settle(lambda: len(target.records("KeyPress")) >= count + 2, "no keys from xdotool")
        assert last("KeyPress") == 0, "the emulation does not hold: XTEST still sets modifiers"

        stream = connect()
        send(stream, "MotionNotify", motion(30, 40))
        for keysyms, bits in (([shift], 1), ([control], 4), ([alt], 8), ([super_], 0x40),
                              ([alt_gr], 0x80), ([control, shift], 5), ([control, alt, shift], 13)):
            held(stream, keysyms, bits)
            assert modifiers(env) == (0, 0), f"left in effect after {keysyms}: {modifiers(env)}"
        print("held modifiers are added to each event and do not linger")

        # A held key does not repeat on its own without its modifiers, the
        # consumer's repeats carry them, and the key repeats again afterwards.
        before = repeating_keys(env)
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        repeated = lambda: sum("keysym 0x41, A" in r for r in target.records("KeyPress"))
        count = repeated()
        time.sleep(1.2)
        assert repeated() == count, "the server repeated a shifted key"
        assert repeating_keys(env) != before
        for _ in range(3):
            count = repeated()
            stream.send(INPUT, payload=key(0x61, 1))
            settle(lambda: repeated() > count, "the consumer's repeat did not type a capital")
        send(stream, "KeyRelease", key(0x61, 0))
        send(stream, "KeyRelease", key(shift, 0))
        assert repeating_keys(env) == before, "repeat was not restored"
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        stream.send(PAUSE)
        settle(lambda: repeating_keys(env) == before, "Pause did not restore repeat")
        stream.send(RESUME)
        stream.frame()
        print("a shifted key repeats only as the consumer repeats it")

        # The repeats go on after Shift is let go.
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        stream.send(INPUT, payload=key(shift, 0))
        plain = lambda: sum("keysym 0x61, a" in r for r in target.records("KeyPress"))
        for _ in range(3):
            count = plain()
            stream.send(INPUT, payload=key(0x61, 1))
            settle(lambda: plain() > count, "a repeat was lost after Shift was released")
        send(stream, "KeyRelease", key(0x61, 0))
        assert repeating_keys(env) == before, "repeat was not restored"
        print("a key held past Shift still repeats")

        # A key the user stopped from repeating stays that way.
        def set_repeats(keycode, on):
            server_query(env, (
                f"v=(c.c_int*8)(0,0,0,0,0,0,{keycode},{int(on)}); "
                "x.XChangeKeyboardControl.argtypes=[c.c_void_p,c.c_ulong,c.c_void_p]; "
                "x.XSync.argtypes=[c.c_void_p,c.c_int]; "
                "x.XChangeKeyboardControl(d,0xc0,v); x.XSync(d,0)"))

        letter = int(server_query(env, "x.XKeysymToKeycode.restype=c.c_ubyte; "
                                       "print(x.XKeysymToKeycode(d,c.c_ulong(0x61)))"))
        set_repeats(letter, False)
        off = repeating_keys(env)
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        send(stream, "KeyRelease", key(0x61, 0))
        send(stream, "KeyRelease", key(shift, 0))
        assert repeating_keys(env) == off, "the user's repeat setting was changed"
        set_repeats(letter, True)
        print("a key that does not repeat is left that way")

        # A killed agent's key repeats again once another agent starts, but
        # not while the agent that turned it off is alive.
        send(stream, "KeyPress", key(shift, 1))
        send(stream, "KeyPress", key(0x61, 1))
        held_off = repeating_keys(env)
        assert held_off != before
        other = connect()
        assert repeating_keys(env) == held_off, "another agent's key was restored"
        assert other.close() == 0
        stream.process.kill()
        stream.process.wait(timeout=5)
        stream.close()
        code = int(target.records("KeyPress")[-1].split("keycode ")[1].split()[0])
        xdotool("keyup", str(code), "keyup", "Shift_L")
        assert repeating_keys(env) == held_off
        stream = connect()
        send(stream, "MotionNotify", motion(30, 40))
        assert repeating_keys(env) == before, "a killed agent's key still does not repeat"
        print("the next agent restores the repeat a killed agent turned off")
        assert stream.close() == 0

        def keycode_of(keysym):
            return int(server_query(env, "x.XKeysymToKeycode.restype=c.c_ubyte; "
                                         f"print(x.XKeysymToKeycode(d,c.c_ulong({keysym})))"))

        def killed_holding():
            """An agent killed while it holds 'a', Shift and button 3."""
            stream = connect()
            send(stream, "MotionNotify", motion(30, 40))
            # 'a' goes first: pressed under Shift it would be kept from repeating.
            send(stream, "KeyPress", key(0x61, 1))
            send(stream, "KeyPress", key(shift, 1))
            codes = [keycode_of(0x61), keycode_of(shift)]
            send(stream, "ButtonPress", button(3, 1))
            held = lambda: [key_down(env, code) for code in codes] + [button_down(env, 3)]
            # A live agent's input is left alone.
            other = connect()
            assert other.close() == 0
            assert all(held()), "a live agent's input was released"
            stream.process.kill()
            stream.process.wait(timeout=5)
            stream.close()
            assert all(held()), "nothing was left held"
            return held

        def agent_of(record):
            return server_query(env, (
                "x.XInternAtom.restype=x.XDefaultRootWindow.restype=c.c_ulong; t=c.c_ulong(); f=c.c_int(); "
                "n=c.c_ulong(); a=c.c_ulong(); p=c.POINTER(c.c_ulong)(); "
                "x.XGetWindowProperty(d,c.c_ulong(x.XDefaultRootWindow(d)),"
                f"c.c_ulong(x.XInternAtom(d,b'{record}',1)),c.c_long(0),c.c_long(1),0,c.c_ulong(0),"
                "c.byref(t),c.byref(f),c.byref(n),c.byref(a),c.byref(p)); print(p[0])"))

        held = killed_holding()
        dead = agent_of(records(env)[0])
        presses = lambda: len(target.records("KeyPress"))
        count = presses()
        settle(lambda: presses() > count + 5, "the server did not repeat the key left down")
        stream = connect()
        settle(lambda: not any(held()), "a killed agent's key or button stayed down")
        time.sleep(0.3)
        count = presses()
        time.sleep(1.2)
        assert presses() == count, "the repeat went on"
        assert records(env) == [], records(env)
        # The case that matters: the new agent has the dead one's window id.
        assert server_query(env, (
            "x.XInternAtom.restype=x.XGetSelectionOwner.restype=c.c_ulong; "
            f"print(x.XGetSelectionOwner(d,c.c_ulong(x.XInternAtom(d,b'_X11_BRIDGE_AGENT_{dead}',1))))")) == dead
        assert stream.close() == 0
        print("the next agent releases what a killed agent held")

        # A record taken over before the grab arrives is left alone.
        held = killed_holding()
        left = records(env)
        assert len(left) == 3, left
        owners = []

        def take_over():
            owners.append(subprocess.Popen([sys.executable, "-I", "-c", RECORD_OWNER, *left], env=env,
                                           stdout=subprocess.PIPE, text=True))
            assert owners[-1].stdout.readline().strip() == "owned"

        counter = GrabCounter(env, before_grab=take_over)
        try:
            stream = Stream(env, target.xid, command=[
                BLOOD_AGENT, "--display", counter.display, "--window", str(target.xid), "--allow-input"],
                allow_input=True)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            assert stream.close() == 0
            assert owners, "recovery did not grab"
            assert all(held()) and records(env) == left, "input another agent had taken over was released"
        finally:
            counter.close()
            for owner in owners:
                owner.kill()
                owner.wait(timeout=5)
        stream = connect()
        settle(lambda: not any(held()), "input stayed down")
        assert stream.close() == 0
        print("what is owned again by the time of the grab is left alone")

        # A record that outlived its key would lift that key for whoever holds
        # it next.
        stream = connect()
        send(stream, "MotionNotify", motion(30, 40))
        names = [f"_X11_BRIDGE_KEY_{keycode_of(0x61)}", f"_X11_BRIDGE_KEY_{keycode_of(shift)}",
                 "_X11_BRIDGE_BUTTON_3"]

        def hold():
            send(stream, "KeyPress", key(0x61, 1))
            send(stream, "KeyPress", key(shift, 1))
            send(stream, "ButtonPress", button(3, 1))
            assert sorted(records(env)) == sorted(names), records(env)

        hold()
        for kind, payload, gone in (("KeyRelease", key(0x61, 0), names[0]),
                                    ("ButtonRelease", button(3, 0), names[2]),
                                    ("KeyRelease", key(shift, 0), names[1])):
            send(stream, kind, payload)
            settle(lambda: gone not in records(env), f"{gone} outlived the release")
        hold()
        stream.send(PAUSE)
        settle(lambda: records(env) == [], "a record outlived the release of all input")
        stream.send(RESUME)
        stream.frame()
        assert stream.close() == 0
        print("no record outlives what it stands for")

        # What is typed leaves nothing for a client that connects afterwards.
        # Under Shift on this keymap the letters are also hushed.
        repeats = repeating_keys(env)
        # As under XWayland, on a server that has not had its spare key yet.
        subprocess.run(["xprop", "-root", "-remove", "_SEAM_FIRST_KEY"], env=env, check=True, timeout=5)
        counter = GrabCounter(env, xwayland=True)
        try:
            stream = Stream(env, target.xid, command=[
                BLOOD_AGENT, "--display", counter.display, "--window", str(target.xid), "--allow-input"],
                allow_input=True)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            xdotool("windowfocus", "--sync", str(target.xid))
            send(stream, "MotionNotify", motion(30, 40))
            started = len(counter.requests)

            def tap(keysym):
                send(stream, "KeyPress", key(keysym, 1))
                send(stream, "KeyRelease", key(keysym, 0))

            for letter in b"qzjxvkwf":
                tap(letter)
            send(stream, "KeyPress", key(shift, 1))
            for letter in b"mpd":
                tap(letter)
            send(stream, "KeyPress", key(0x67, 1))
            hushed = f"_X11_BRIDGE_HUSHED_{keycode_of(0x67)}"
            assert hushed in records(env), records(env)
            send(stream, "KeyRelease", key(0x67, 0))
            settle(lambda: hushed not in records(env), "a hushed key's record outlived its release")
            send(stream, "KeyPress", key(0x67, 1))
            stream.send(PAUSE)
            settle(lambda: records(env) == [], "a record outlived the release of all input")
            os.set_blocking(stream.process.stderr.fileno(), False)
            assert not stream.process.stderr.read(), "the agent logged while typing"
            stream.send(RESUME)
            stream.frame()
            assert stream.close() == 0
        finally:
            counter.close()

        def event(request):
            """A key or button FakeInput, as its event code."""
            return request[4] if len(request) == 36 and request[1] == 2 and request[4] in (2, 3, 4, 5) else 0

        # A record is made before its press and dropped after its release, and
        # no key takes a selection.
        spare = [r for r in counter.requests[:started] if event(r) == 2]
        assert len(spare) == 1, f"{len(spare)} spare keys went out as input started"
        assert "_SEAM_FIRST_KEY" in subprocess.check_output(
            ["xprop", "-root", "_SEAM_FIRST_KEY"], env=env, text=True, timeout=5).split("(")[0]
        assert not any(event(r) == 2 and r[5] == spare[0][5] for r in counter.requests[started:])
        typed, unrecorded = counter.requests[started:], 0
        assert not any(r[0] == 22 for r in typed), "typing changed a selection's owner"
        for n, sent in enumerate(typed):
            if event(sent) in (2, 4):
                # Only a modifier lock and a read of the state come between.
                before = [r[0] for r in typed[max(0, n - 4):n]]
                unrecorded += 18 not in before
            elif event(sent) in (3, 5):
                assert 19 in [r[0] for r in typed[n + 1:n + 4]], "a release kept its record"
        assert unrecorded == 0, f"{unrecorded} presses went before their records"
        told = subprocess.check_output([sys.executable, "-I", "-c", TRACES], env=env, text=True, timeout=30).split()
        assert not told, f"a later client can tell these were used: {told}"
        assert records(env) == [] and modifiers(env) == (0, 0) and repeating_keys(env) == repeats
        print("typing leaves no trace for a later client")

        def started_through(counter):
            try:
                stream = Stream(env, target.xid, command=[
                    BLOOD_AGENT, "--display", counter.display, "--window", str(target.xid), "--allow-input"],
                    allow_input=True)
                stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
                stream.frame()
                assert stream.close() == 0
            finally:
                counter.close()
            return counter.grabs, counter.writes

        grabs, writes = started_through(GrabCounter(env))
        assert grabs == 0, f"startup grabbed the server with nothing to undo ({grabs})"
        assert 0 < writes <= 8, f"records were asked for in {writes} writes"
        # Every name exists from the start, so none shows what was typed.
        assert server_query(env, "x.XInternAtom.restype=c.c_ulong; "
                                 "print(x.XInternAtom(d,b'_X11_BRIDGE_KEY_200',1) != 0)") == "True"
        killed_holding()
        grabs, _ = started_through(GrabCounter(env))
        assert grabs == 1, f"recovery took {grabs} grabs"
        print("startup grabs the server only to undo something, and asks in one write")
        xdotool("windowfocus", "--sync", str(target.xid))
        stream = connect()
        send(stream, "MotionNotify", motion(30, 40))

        # Num Lock and Scroll Lock keys are never turned into locked modifiers.
        inert = re.sub(r"LockMods\([^)]*\)", "NoAction()", emulated.read_text())
        mapped = inert.replace("modifier_map Shift {", "modifier_map Mod3 { <SCLK> };\n    modifier_map Shift {", 1)
        assert mapped != inert, "this keymap lists modifiers differently"
        locking = Path(work, "lock-keys.xkb")
        locking.write_text(mapped)
        load(locking)
        xdotool("windowfocus", "--sync", str(target.xid))
        send(stream, "KeyPress", key(0xff7f, 1))
        send(stream, "KeyPress", key(0xff14, 1))
        assert send(stream, "KeyPress", key(0x62, 1)) == 0, "a lock key became a modifier"
        assert len(records(env)) == 3, f"a held lock key went unrecorded: {records(env)}"
        for keysym in (0x62, 0xff14, 0xff7f):
            send(stream, "KeyRelease", key(keysym, 0))
        load(emulated)
        xdotool("windowfocus", "--sync", str(target.xid))
        print("Num Lock and Scroll Lock keys add no modifier")

        # A Shift already in effect when ours goes down says nothing about XTEST.
        assert stream.close() == 0
        stream = connect()
        lock_modifiers(env, 1, 1)
        send(stream, "KeyPress", key(shift, 1))
        lock_modifiers(env, 1, 0)
        assert send(stream, "KeyPress", key(0x61, 1)) == 1, "a Shift in effect was taken for XTEST's"
        send(stream, "KeyRelease", key(0x61, 0))
        send(stream, "KeyRelease", key(shift, 0))
        print("a modifier already in effect is not judged")

        # Locks that are not ours stay: Caps Lock, Num Lock and Shift.
        for bit in (2, 0x10, 1):
            lock_modifiers(env, bit, bit)
            send(stream, "KeyPress", key(shift, 1))
            assert send(stream, "KeyPress", key(0x61, 1)) == bit | 1
            send(stream, "KeyRelease", key(0x61, 0))
            send(stream, "KeyRelease", key(shift, 0))
            assert modifiers(env) == (bit, bit), (bit, modifiers(env))
            lock_modifiers(env, bit, 0)
        print("locks set by others are left alone")

        # A Caps Lock option can list the left Shift under Lock.
        listed = re.sub(r"modifier_map Shift \{ <LFSH> \};", "modifier_map Lock { <LFSH> };", emulated.read_text())
        assert listed != emulated.read_text(), "this keymap lists modifiers differently"
        moved = Path(work, "shift-as-lock.xkb")
        moved.write_text(listed)
        load(moved)
        xdotool("windowfocus", "--sync", str(target.xid))
        send(stream, "KeyPress", key(shift, 1))
        assert send(stream, "KeyPress", key(0x61, 1)) & 1, "no Shift from a key listed under Lock"
        send(stream, "KeyRelease", key(0x61, 0))
        send(stream, "KeyRelease", key(shift, 0))
        load(emulated)
        xdotool("windowfocus", "--sync", str(target.xid))
        print("the left Shift is Shift however the keymap lists it")
        assert stream.close() == 0

        # Killed at any moment, no lock stays behind.
        keycode = {}
        for attempt in range(60):
            stream = connect()
            send(stream, "KeyPress", key(shift, 1))
            keycode[shift] = int(target.records("KeyPress")[-1].split("keycode ")[1].split()[0])
            burst = b"".join(packet(INPUT, stream.generation, 1, key(0x61, down))
                             for _ in range(40) for down in (1, 0))
            stream.process.stdin.write(burst)
            stream.process.stdin.flush()
            time.sleep(attempt % 20 * 0.002)
            stream.process.kill()
            stream.process.wait(timeout=5)
            stream.process.stdin.close()
            stream.process.stdout.close()
            stream.process.stderr.close()
            found = modifiers(env)
            assert found == (0, 0), f"attempt {attempt}: SIGKILL left {found}"
            code = keycode_of(0x61)
            if key_down(env, code):
                assert f"_X11_BRIDGE_KEY_{code}" in records(env), f"attempt {attempt}: down and unrecorded"
            xdotool("keyup", str(keycode[shift]), "keyup", "a")
        print("SIGKILL leaves no modifier locked")
    finally:
        load(original)
        target.stop()


def check_input_burst(env, spawn, work):
    """A long run of queued input holds nothing else back, and all of it lands."""
    target = Events(env, work, "blood-burst", "300x200+50+50")
    subprocess.run(["xdotool", "windowfocus", "--sync", str(target.xid)], env=env, check=True, timeout=5)
    stream = Stream(env, target.xid, allow_input=True)
    stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
    stream.frame()
    def queued(kind, payload):
        return packet(kind, stream.generation, 1, payload)

    def resize(width, height):
        return queued(RESIZE, struct.pack("<II", width, height))

    # Small enough to be read at once: the first size must be seen before the
    # second is applied.
    moves = [queued(INPUT, motion(10 + n % 100, 20)) for n in range(1200)]
    stream.process.stdin.write(resize(320, 220) + b"".join(moves) + resize(340, 240))
    stream.process.stdin.flush()
    sizes = []
    while (340, 240) not in sizes:
        kind, _, _, payload = stream.read()
        if kind == FRAME:
            sizes.append(struct.unpack_from("<II", payload))
    assert (320, 220) in sizes, f"no frame until all of the input was handled: {sizes}"

    taps = 3000
    burst = []
    for n in range(taps):
        burst.append(queued(INPUT, motion(10 + n % 100, 20)))
        burst.append(queued(INPUT, key(0x61, 1)))
        burst.append(queued(INPUT, key(0x61, 0)))
    burst.append(queued(INPUT, key(0x7a, 1)))
    burst.append(queued(INPUT, key(0x7a, 0)))

    def write():
        stream.process.stdin.write(b"".join(burst))
        stream.process.stdin.flush()

    writer = threading.Thread(target=write)
    writer.start()
    writer.join()
    # Closing right behind the input loses none of it.
    stream.process.stdin.close()
    deadline = time.monotonic() + 60
    while stream.fill(len(stream.pending) + 1, deadline):
        stream.pending = b""
    assert stream.process.wait(timeout=30) == 0
    settle(lambda: target.saw("KeyRelease", "keysym 0x7a, z"), "the last key was lost")
    assert len(target.records("KeyPress")) == taps + 1, len(target.records("KeyPress"))
    presses = [r for r in target.records("KeyPress") if "keysym 0x7a, z" in r]
    assert target.records("KeyPress")[-1] == presses[0], "input arrived out of order"

    # Nor does a consumer that stops reading too. The resize makes the agent
    # write a frame, and so find out, with nearly all of the input still queued.
    stream = Stream(env, target.xid, allow_input=True)
    stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
    stream.frame()
    burst = [resize(320, 220)]
    for n in range(taps):
        burst.append(queued(INPUT, motion(10 + n % 100, 20)))
        burst.append(queued(INPUT, key(0x61, 1)))
        burst.append(queued(INPUT, key(0x61, 0)))
    stream.process.stdin.write(b"".join(burst))
    stream.process.stdin.close()
    stream.process.stdout.close()
    assert stream.process.wait(timeout=60) == 0, stream.process.stderr.read()
    stream.process.stderr.close()
    wanted = 2 * taps + 1
    settle(lambda: len(target.records("KeyPress")) >= wanted, "queued input was lost")
    assert len(target.records("KeyPress")) == wanted
    target.stop()
    print("a burst of input leaves frames flowing and arrives whole and in order")


SERVER_GRAB = '''
import ctypes as c, sys
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
d = c.c_void_p(x.XOpenDisplay(None))
x.XGrabServer(d)
x.XSync(d, 0)
print("grabbed", flush=True)
sys.stdin.readline()
x.XUngrabServer(d)
x.XSync(d, 0)
'''


class Grab:
    """Another client holding the whole server, as a screenshot tool may."""

    def __init__(self, env):
        self.process = subprocess.Popen([sys.executable, "-I", "-c", SERVER_GRAB], env=env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.process.stdout.readline() == "grabbed\n"

    def release(self):
        self.process.communicate("\n", timeout=10)


def keys_down(env):
    return server_query(env, "k=(c.c_ubyte*32)(); x.XQueryKeymap(d,k); "
                             "print([i for i in range(256) if k[i//8]>>(i%8)&1])")


def check_waiting(env, work, xserver):
    """No wait for the server has a limit until the agent is told to stop."""
    target = Events(env, work, "blood-waiting", "200x150+50+50")

    def holding():
        subprocess.run(["xdotool", "windowfocus", "--sync", str(target.xid)], env=env, check=True, timeout=5)
        stream = Stream(env, target.xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        stream.send(INPUT, payload=motion(30, 40))
        stream.send(INPUT, payload=key(0xffe1, 1))
        stream.send(INPUT, payload=button(1, 1))
        settle(lambda: button_down(env, 1), "the button was not pressed")
        return stream

    def queue(stream):
        for _ in range(200):
            stream.send(INPUT, payload=motion(31, 41))
            stream.send(INPUT, payload=key(0x61, 1))
            stream.send(INPUT, payload=key(0x61, 0))

    def stop(stream, ending):
        if ending == "SIGTERM":
            stream.process.terminate()
        else:
            stream.process.stdin.close()
            if ending == "closed pipes":
                stream.process.stdout.close()

    def nothing_held(why):
        settle(lambda: not button_down(env, 1) and keys_down(env) == "[]", f"{why}: input stayed down")

    def dispose(stream):
        if not stream.process.stdin.closed:
            stream.process.stdin.close()
        stream.process.stdout.close()
        stream.process.stderr.close()

    # A long grab is no fault: the stream goes on, with everything still held.
    stream = holding()
    grab = Grab(env)
    queue(stream)
    time.sleep(5)
    assert stream.process.poll() is None, "a server grab ended the stream"
    grab.release()
    stream.send(INPUT, payload=key(0x7a, 1))
    stream.send(INPUT, payload=key(0x7a, 0))
    # Shift is still held, so the z arrives as a capital.
    settle(lambda: target.saw("KeyRelease", "keysym 0x5a, Z"), "no input after the grab")
    assert button_down(env, 1) and keys_down(env) != "[]", "held input was released by a grab"
    stop(stream, "end of input")
    assert stream.process.wait(timeout=10) == 0
    nothing_held("closing after a grab")
    dispose(stream)

    # A grab that ends while the agent is stopping still gets the releases.
    for ending in ("end of input", "SIGTERM", "closed pipes"):
        stream = holding()
        grab = Grab(env)
        stream.send(INPUT, payload=motion(31, 41))
        time.sleep(0.2)
        stop(stream, ending)
        time.sleep(1)
        assert stream.process.poll() is None, f"{ending}: gave up on a grab at once"
        grab.release()
        stream.process.wait(timeout=8)
        nothing_held(f"{ending} during a grab")
        dispose(stream)

    # A server that never answers cannot keep the agent from ending. One silence
    # is enough, so this takes little more than the limit of 3 seconds.
    for ending in ("end of input", "SIGTERM", "closed pipes"):
        for queued in (False, True):
            stream = holding()
            xserver.send_signal(signal.SIGSTOP)
            try:
                if queued:
                    queue(stream)
                began = time.monotonic()
                stop(stream, ending)
                stream.process.wait(timeout=5)
                assert queued or time.monotonic() - began < 5
            finally:
                xserver.send_signal(signal.SIGCONT)
            # The server drops what an agent that has left wrote to it, so the
            # releases are lost, as when the agent is killed.
            time.sleep(0.5)
            assert button_down(env, 1) and keys_down(env) != "[]", "the releases arrived after all"
            subprocess.run(["xdotool", "mouseup", "1", "keyup", "Shift_L", "keyup", "a"],
                           env=env, check=True, timeout=5)
            nothing_held("cleaning up")
            dispose(stream)
    # A server frozen before a stream or a watch starts must not keep it once its
    # input ends.
    for args in (["--display", DISPLAY, "--window", str(target.xid)],
                 ["--desktop", "attach", "ab" * 16, str(target.xid)]):
        xserver.send_signal(signal.SIGSTOP)
        try:
            agent = subprocess.Popen([BLOOD_AGENT, *args], env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(0.5)
            assert agent.poll() is None, (args, agent.stderr.read())
            agent.stdin.close()
            assert agent.wait(timeout=5) != 0, args
            agent.stdout.close()
            agent.stderr.close()
        finally:
            xserver.send_signal(signal.SIGCONT)
    # A one-shot command may be run with its input closed, as over SSH. That is no
    # hang-up: it sits out a grab, gives up on a silent server after 15 seconds,
    # and still ends at once on a signal.
    def catalogue():
        return subprocess.Popen([BLOOD_AGENT, "--display", DISPLAY], env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    grab = Grab(env)
    command = catalogue()
    time.sleep(5)
    assert command.poll() is None, ("a one-shot command gave up on a grab", command.stderr.read())
    grab.release()
    answer, _ = command.communicate(timeout=10)
    assert command.returncode == 0 and answer, command.returncode
    xserver.send_signal(signal.SIGSTOP)
    try:
        command = catalogue()
        time.sleep(0.5)
        command.terminate()
        command.communicate(timeout=2)
        began = time.monotonic()
        command = catalogue()
        command.communicate(timeout=20)
        assert command.returncode == 1 and 14 < time.monotonic() - began, command.returncode
    finally:
        xserver.send_signal(signal.SIGCONT)
    target.stop()
    print("waits for the server have no limit until the agent is stopping, and then end")
    print("a one-shot command waits longer, with or without its input")


def check_clipboard(env, spawn):
    """Copy text in both directions, larger than one X request."""
    spawn(["xlogo", "-title", "blood-clip", "-geometry", "100x80+10+10"])
    xid = wait_for_title(env, "blood-clip")

    def copy(text):
        # xclip stays alive to serve the selection it owns.
        owner = spawn(["xclip", "-quiet", "-selection", "clipboard", "-target", "UTF8_STRING", "-in"],
                      stdin=subprocess.PIPE)
        owner.stdin.write(text.encode())
        owner.stdin.close()

    def paste(expected):
        deadline = time.monotonic() + 10
        while True:
            result = subprocess.run(
                ["xclip", "-selection", "clipboard", "-target", "UTF8_STRING", "-out"],
                env=env, capture_output=True, timeout=5)
            if result.stdout == expected.encode():
                return
            assert time.monotonic() < deadline, f"paste returned {len(result.stdout)} bytes"
            time.sleep(0.1)

    def received(stream, text):
        stream.until(lambda p: p[0] == CLIPBOARD and p[2] == 1 and p[3] == text.encode())

    copy("copied before connect")
    time.sleep(0.5)
    stream = Stream(env, xid, allow_input=True)
    stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
    received(stream, "copied before connect")
    for text in ("from consumer \u2713", "large " * 100_000):
        stream.send(CLIPBOARD, payload=text.encode())
        paste(text)
    for text in ("from x11 \u2713", "wide " * 60_000):
        copy(text)
        received(stream, text)
    assert stream.close() == 0
    print("clipboard text flows both ways")


def check_clipboard_order(env, spawn):
    """Newer text always wins, with each race forced rather than timed."""
    spawn(["xlogo", "-title", "blood-race", "-geometry", "600x400+10+10"])
    xid = wait_for_title(env, "blood-race")

    def owner():
        return server_query(env, (
            "x.XInternAtom.restype=x.XGetSelectionOwner.restype=c.c_ulong; "
            "print(x.XGetSelectionOwner(d,c.c_ulong(x.XInternAtom(d,b'CLIPBOARD',0))))"))

    def copy(text, *options):
        """Return once the new xclip owns the selection."""
        before = owner()
        child = spawn(["xclip", "-quiet", *options, "-selection", "clipboard",
                       "-target", "UTF8_STRING", "-in"], stdin=subprocess.PIPE)
        child.stdin.write(text.encode())
        child.stdin.close()
        # A one-shot xclip can serve its only request and exit before this looks.
        settle(lambda: owner() not in ("0", before) or child.poll() == 0,
               "xclip did not take the selection")
        return child

    def paste(expected):
        deadline = time.monotonic() + 10
        while True:
            result = subprocess.run(
                ["xclip", "-selection", "clipboard", "-target", "UTF8_STRING", "-out"],
                env=env, capture_output=True, timeout=5)
            if result.stdout == expected.encode():
                return
            assert time.monotonic() < deadline, f"paste returned {result.stdout[:40]!r}"
            time.sleep(0.1)

    def window_size(window):
        info = subprocess.check_output(["xwininfo", "-id", str(window)], env=env, text=True, timeout=5)
        fields = dict(line.strip().split(": ", 1) for line in info.splitlines() if ": " in line)
        return int(fields["Width"]), int(fields["Height"])

    def sync(stream, window=None):
        """Two resizes: the agent has then handled every event queued before."""
        for size in ((602, 402), (600, 400)):
            stream.send(RESIZE, payload=struct.pack("<II", *size))
            settle(lambda: window_size(window or xid) == size, "resize was not applied")

    def drain(stream):
        """Every clipboard packet the agent still has for the consumer."""
        received = []
        while not stream.quiet(1.0):
            kind, _, _, payload = stream.read()
            if kind == CLIPBOARD:
                received.append(payload.decode())
        return received

    def connect(capabilities=CONTROL):
        stream = Stream(env, xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", capabilities))
        stream.frame()
        return stream

    # A forged SelectionNotify must not send text nobody negotiated.
    stream = connect(7)
    tree = subprocess.check_output(
        ["xwininfo", "-root", "-children"], env=env, text=True, timeout=5)
    hidden = [line.split()[0] for line in tree.splitlines() if "1x1+-1+-1" in line]
    assert hidden, tree
    for window in hidden:
        forge = (
            "class E(c.Structure): _fields_=[('type',c.c_int),('serial',c.c_ulong),"
            "('send_event',c.c_int),('display',c.c_void_p),('requestor',c.c_ulong),"
            "('selection',c.c_ulong),('target',c.c_ulong),('property',c.c_ulong),"
            "('time',c.c_ulong),('pad',c.c_long*15)]\n"
            "x.XInternAtom.restype=c.c_ulong\n"
            "a=lambda n: c.c_ulong(x.XInternAtom(d,n,0))\n"
            f"w=c.c_ulong({int(window, 16)}); p=a(b'X11_BRIDGE_CLIPBOARD'); u=a(b'UTF8_STRING')\n"
            "x.XChangeProperty(d,w,p,u,8,0,b'forged',6)\n"
            "e=E(type=31,requestor=w.value,selection=a(b'CLIPBOARD').value,target=u.value,property=p.value)\n"
            "x.XSendEvent(d,w,0,0,c.byref(e)); x.XSync(d,0)\n"
        )
        server_query(env, "\n" + forge)
    sync(stream)
    assert drain(stream) == [], "forged text reached the consumer"
    assert stream.close() == 0
    print("a forged selection reply is ignored")

    # A consumer without the capability is never sent guest text.
    stream = connect(7)
    copy("not for this consumer", "-loops", "1")
    sync(stream)
    assert drain(stream) == []
    assert stream.close() == 0
    print("clipboard stays off without the capability")

    # The agent is stopped while the guest copies, so consumer text is read
    # before the ownership events. First with XFIXES alone, then with
    # SelectionClear too because the agent already owns the selection.
    stream = connect()
    drain(stream)
    for guest, consumer in (("guest one", "consumer one"), ("guest two", "consumer two")):
        stream.process.send_signal(signal.SIGSTOP)
        copy(guest)
        stream.send(CLIPBOARD, payload=consumer.encode())
        stream.process.send_signal(signal.SIGCONT)
        sync(stream)
        paste(consumer)
        drain(stream)
    assert stream.close() == 0
    print("stale ownership events keep the newer consumer text")

    # A guest copy is waiting behind a frame the consumer has not read.
    stream = connect()
    drain(stream)
    stream.send(PAUSE)
    stream.send(RESUME)
    assert select.select([stream.process.stdout], [], [], 10)[0], "no frame pending"
    served = copy("older guest text", "-loops", "1")
    served.wait(timeout=10)
    sync(stream)
    stream.send(CLIPBOARD, payload=b"newer consumer text")
    sync(stream)
    assert drain(stream) == [], "older guest text followed newer consumer text"
    paste("newer consumer text")
    assert stream.close() == 0
    print("queued guest text is dropped by newer consumer text")

    # The window goes away while a copy still waits behind a frame.
    doomed = spawn(["xlogo", "-title", "blood-doomed", "-geometry", "600x400+10+10"])
    doomed_id = wait_for_title(env, "blood-doomed")
    stream = Stream(env, doomed_id, allow_input=True)
    stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
    stream.frame()
    drain(stream)
    stream.send(PAUSE)
    stream.send(RESUME)
    assert select.select([stream.process.stdout], [], [], 10)[0], "no frame pending"
    served = copy("copied before close", "-loops", "1")
    served.wait(timeout=10)
    sync(stream, doomed_id)
    doomed.terminate()
    doomed.wait(timeout=5)
    received = []
    while not received or received[-1][0] != DESTROY:
        kind, _, _, payload = stream.read()
        received.append((kind, payload))
    assert (CLIPBOARD, b"copied before close") in received, "the copy was lost on close"
    assert stream.process.wait(timeout=10) == 0
    stream.close()
    print("a waiting copy is sent before Destroy")

    # The guest already holds text and the consumer connects with its own.
    served = copy("already in the guest")
    stream = Stream(env, xid, allow_input=True)
    stream.process.stdin.write(
        packet(HELLO, stream.generation, 0, struct.pack("<I", CONTROL))
        + packet(CLIPBOARD, stream.generation, 1, b"sent with hello"))
    stream.process.stdin.flush()
    served.wait(timeout=10)
    sync(stream)
    assert drain(stream) == [], "old guest text replaced the consumer's"
    paste("sent with hello")
    assert stream.close() == 0
    print("consumer text sent with Hello wins")


# Own CLIPBOARD and hand it over in parts (INCR): SIZE bytes, PART at a time,
# stopping after STOP parts unless that is 0. Prints when the transfer ends.
INCR_OWNER = """
import ctypes as c, sys
size, part, stop = map(int, sys.argv[1:4])
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = x.XInternAtom.restype = c.c_ulong
L = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
w = L(x.XCreateSimpleWindow(d, L(x.XDefaultRootWindow(d)), 0, 0, 9, 9, 0, L(0), L(0)))
atom = lambda name: x.XInternAtom(d, name, 0)
clip, utf8, incr = atom(b"CLIPBOARD"), atom(b"UTF8_STRING"), atom(b"INCR")
class Event(c.Union):
    _fields_ = [("type", c.c_int), ("longs", c.c_long * 24)]
text = bytes(97 + n % 26 for n in range(size))
x.XSetSelectionOwner(d, L(clip), w, L(0))
x.XSync(d, 0)
print("owned", flush=True)
e = Event()
sending = {}
while True:
    x.XNextEvent(d, c.byref(e))
    v = e.longs
    if e.type == 30:
        # requestor, selection, target, property, time
        who, selection, target, prop, when = v[5], v[6], v[7], v[8], v[9]
        if target == utf8:
            x.XSelectInput(d, L(who), c.c_long(1 << 22))
            x.XChangeProperty(d, L(who), L(prop), L(incr), 32, 0, c.byref(c.c_long(size)), 1)
            sending[who, prop] = [0, 0]
        else:
            prop = 0
        n = Event()
        n.type = 31
        n.longs[4], n.longs[5], n.longs[6], n.longs[7], n.longs[8] = who, selection, target, prop, when
        x.XSendEvent(d, L(who), 0, c.c_long(0), c.byref(n))
    elif e.type == 28 and (v[4], v[5]) in sending and v[7] & 0xffffffff == 1:
        state = sending[v[4], v[5]]
        if stop and state[1] == stop:
            continue
        chunk = text[state[0]:state[0] + part]
        x.XChangeProperty(d, L(v[4]), L(v[5]), L(utf8), 8, 0, chunk, len(chunk))
        state[0] += len(chunk)
        state[1] += 1
        if not chunk:
            del sending[v[4], v[5]]
            print("sent", flush=True)
    x.XFlush(d)
"""

GTK_OWNER = """
import sys, gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk
board = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
board.set_text(("gtk \u2713 " * 200000).encode()[:int(sys.argv[1])].decode(errors="ignore"), -1)
Gtk.main()
"""
LIMIT = 1048576


def check_large_copies(env, spawn):
    """Copies that arrive in parts, whole, abandoned and over the limit."""
    spawn(["xlogo", "-title", "blood-large", "-geometry", "100x80+10+10"])
    xid = wait_for_title(env, "blood-large")

    def own(size, part, stop=0):
        owner = subprocess.Popen([sys.executable, "-c", INCR_OWNER, str(size), str(part), str(stop)],
                                 env=env, stdout=subprocess.PIPE, text=True)
        assert owner.stdout.readline() == "owned\n"
        return owner

    def connect(capabilities):
        stream = Stream(env, xid, allow_input=True)
        stream.send(HELLO, window=0, payload=struct.pack("<I", capabilities))
        stream.frame()
        return stream

    def said(stream, timeout=10):
        return stream.until(lambda p: p if p[0] in (CLIPBOARD, ERROR) else None, timeout)

    def silent(stream, seconds):
        """Nothing about a copy arrives, whatever else does."""
        deadline = time.monotonic() + seconds
        while not stream.quiet(max(0.01, deadline - time.monotonic())):
            kind, _, _, payload = stream.read()
            assert kind not in (CLIPBOARD, ERROR), (kind, payload[:60])
        return True

    def expected(size):
        return bytes(97 + n % 26 for n in range(size))

    stream = connect(CONTROL | CAP_NOTICE)
    for size, part in ((5_000, 1_000), (300_000, 65_536), (LIMIT, 200_000)):
        owner = own(size, part)
        got = said(stream)
        assert got[0] == CLIPBOARD and got[3] == expected(size), (size, got[0], len(got[3]))
        owner.kill()
    print("copies in parts arrive whole, up to the limit")

    gtk = spawn([sys.executable, "-c", GTK_OWNER, str(LIMIT)])
    text = ("gtk \u2713 " * 200_000).encode()[:LIMIT].decode(errors="ignore").encode()
    got = said(stream, 20)
    assert got[0] == CLIPBOARD and got[3] == text, (got[0], len(got[3]), len(text))
    gtk.terminate()
    print("a large copy arrives from GTK")

    # Over the limit: said so, and the owner is still let finish.
    owner = own(LIMIT + 1, 200_000)
    got = said(stream)
    assert got[0] == ERROR and b"1 MiB" in got[3], got[:3]
    assert select.select([owner.stdout], [], [], 10)[0] and owner.stdout.readline() == "sent\n"
    owner.kill()
    print("a copy over the limit is reported")

    # A halted owner holds nothing up: frames, a newer copy and consumer text.
    halted = own(50_000, 1_000, stop=3)
    time.sleep(0.5)
    repaint(env, xid, 0x336699)
    stream.frame()
    newer = own(7_000, 1_000)
    got = said(stream)
    assert got[0] == CLIPBOARD and got[3] == expected(7_000), got[:3]
    halted.kill()
    newer.kill()
    slow = own(50_000, 1_000, stop=3)
    time.sleep(0.5)
    stream.send(CLIPBOARD, payload=b"from the consumer")
    assert silent(stream, 1), "an abandoned copy reached the consumer"
    slow.kill()
    halted = own(50_000, 1_000, stop=3)
    began = time.monotonic()
    got = said(stream, 20)
    assert got[0] == ERROR and b"partway" in got[3] and time.monotonic() - began > 8, got[:3]
    halted.kill()
    assert stream.close() == 0
    print("a copy that stops halfway is given up and reported")

    # An older consumer would end the stream at an Error, so it gets none.
    stream = connect(CONTROL)
    owner = own(LIMIT + 1, 200_000)
    assert silent(stream, 2), "an unnegotiated notice was sent"
    owner.kill()
    owner = own(5_000, 1_000)
    assert said(stream)[3] == expected(5_000)
    owner.kill()
    assert stream.close() == 0
    print("notices need the capability")


# Resize, hide and show a window faster than frames can be captured.
RESIZES = """
import ctypes as c, random, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))
w = c.c_ulong(x.XCreateSimpleWindow(d, root, 0, 0, 300, 200, 0, c.c_ulong(0), c.c_ulong(0)))
x.XMapWindow(d, w)
x.XSync(d, 0)
print(w.value, flush=True)
input()
pick = random.Random(2)
end = time.monotonic() + 6
while time.monotonic() < end:
    x.XResizeWindow(d, w, pick.randrange(1, 1000), pick.randrange(1, 700))
    if pick.random() < 0.1:
        x.XUnmapWindow(d, w)
        x.XSync(d, 0)
        x.XMapWindow(d, w)
    x.XSync(d, 0)
    time.sleep(pick.random() * 0.01)
x.XDestroyWindow(d, w)
x.XSync(d, 0)
"""


# Resize without a pause. Override-redirect keeps the window manager from
# slowing the resizes down.
BURST = """
import ctypes as c, random, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))
w = c.c_ulong(x.XCreateSimpleWindow(d, root, 0, 0, 800, 600, 0, c.c_ulong(0), c.c_ulong(0)))
attributes = (c.c_long * 15)()
attributes[11] = 1
x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
x.XMapWindow(d, w)
x.XSync(d, 0)
print(w.value, flush=True)
input()
pick = random.Random(3)
end = time.monotonic() + 4
while time.monotonic() < end:
    x.XResizeWindow(d, w, 800 + pick.randrange(-40, 41), 600 + pick.randrange(-30, 31))
    x.XSync(d, 0)
x.XResizeWindow(d, w, 321, 123)
x.XSync(d, 0)
input()
"""


def check_resize_burst(env):
    """The stream survives a window that resizes faster than it can be read."""
    client = subprocess.Popen([sys.executable, "-I", "-c", BURST], env=env, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        stream = Stream(env, int(client.stdout.readline()))
        stream.send(HELLO, 0, struct.pack("<I", VIEW))
        client.stdin.write("\n")
        client.stdin.flush()
        while stream.frame()[1] != (321, 123):
            pass
        assert stream.close() == 0
    finally:
        client.kill()
        client.wait()
    print("the stream survives a burst of resizes")


class SpoilingServer:
    """A display that forwards to the real one. While `spoil` is set, images
    are requested too wide, so that the server refuses them as after a resize."""

    def __init__(self, env):
        self.spoil, self.spoiled = False, 0
        self.delay = 0
        self.display = ":96"
        cookie = subprocess.check_output(["xauth", "list", DISPLAY], env=env, text=True).split()[-1]
        subprocess.run(["xauth", "add", self.display, ".", cookie], env=env, check=True)
        self.path = f"/tmp/.X11-unix/X{self.display[1:]}"
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(self.path)
        self.listener.listen()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        client, _ = self.listener.accept()
        server = socket.socket(socket.AF_UNIX)
        server.connect(f"/tmp/.X11-unix/X{DISPLAY[1:]}")
        threading.Thread(target=self.requests, args=(client, server), daemon=True).start()
        try:
            while data := server.recv(1 << 20):
                client.sendall(data)
        except OSError:
            pass  # The agent has gone.
        client.close()

    def requests(self, client, server):
        source = client.makefile("rb")
        try:
            setup = source.read(12)
            name, data = struct.unpack_from("<HH", setup, 6)
            server.sendall(setup + source.read((name + 3 & ~3) + (data + 3 & ~3)))
            while head := source.read(4):
                body = bytearray(source.read(struct.unpack_from("<H", head, 2)[0] * 4 - 4))
                if head[0] == 73:  # GetImage
                    time.sleep(self.delay)
                    if self.spoil:
                        struct.pack_into("<H", body, 8, 0xffff)
                        self.spoiled += 1
                server.sendall(head + body)
        except OSError:
            pass  # The agent has gone.
        server.close()

    def close(self):
        self.listener.close()
        os.unlink(self.path)


def check_race_limit(env, spawn):
    """Spoiled captures end the stream only after about 5 seconds in a row."""
    spawn(["xlogo", "-title", "blood-spoiled", "-geometry", "100x80+10+10"])
    xid = wait_for_title(env, "blood-spoiled")
    server = SpoilingServer(env)
    try:
        stream = Stream(env, xid, command=[BLOOD_AGENT, "--display", server.display, "--window", str(xid)])
        stream.send(HELLO, 0, struct.pack("<I", VIEW))
        while not stream.quiet():
            stream.frame()
        server.spoil = True
        stream.send(RESUME)  # Asks for a new frame.
        assert stream.quiet(3), "a spoiled capture was sent"
        assert 30 < server.spoiled < 120, f"{server.spoiled} captures in 3 seconds"
        # A good frame starts the count again.
        server.spoil = False
        stream.frame()
        server.spoil = True
        stream.send(RESUME)
        start = time.monotonic()
        assert stream.process.wait(timeout=20) == 1
        lasted = time.monotonic() - start
        assert lasted > 4, f"the stream ended after {lasted:.1f} seconds"
        assert b"X11 request failed" in stream.process.stderr.read()
        stream.close()
    finally:
        server.close()
    print("captures that keep failing end the stream after a while")


def check_slow_refusals(env, spawn):
    """A slow server that keeps refusing images holds nothing else back, and a
    window that is hidden meanwhile starts the count of refusals again."""
    spawn(["xlogo", "-title", "blood-slow", "-geometry", "100x80+10+10"])
    xid = wait_for_title(env, "blood-slow")

    def connect(server):
        stream = Stream(env, xid, command=[BLOOD_AGENT, "--display", server.display, "--window", str(xid)])
        stream.send(HELLO, 0, struct.pack("<I", VIEW))
        while not stream.quiet():
            stream.frame()
        server.spoil = True
        stream.send(RESUME)  # Asks for a new frame.
        return stream

    def mapped(how):
        subprocess.run(["xdotool", how, "--sync", str(xid)], env=env, check=True, timeout=5)

    server = SpoilingServer(env)
    try:
        server.delay = 0.1
        stream = connect(server)
        time.sleep(0.5)
        began = time.monotonic()
        stream.process.stdin.close()
        assert stream.process.wait(timeout=20) == 0, stream.process.stderr.read()
        took = time.monotonic() - began
        assert took < 2, f"input closed, the agent ran on for {took:.1f} s"
        stream.close()
    finally:
        server.close()

    server = SpoilingServer(env)
    try:
        stream = connect(server)
        # About 100 refusals on each side of hiding, and 150 end the stream.
        for _ in range(2):
            began = server.spoiled
            settle(lambda: server.spoiled - began >= 100 or stream.process.poll() is not None, "no refusals")
            assert stream.process.poll() is None, "the count ran on while the window was hidden"
            mapped("windowunmap")
            time.sleep(0.5)
            mapped("windowmap")
        assert stream.process.poll() is None, stream.process.stderr.read()
        stream.close()
    finally:
        server.close()
    print("slow refusals hold nothing back, and hiding the window starts the count again")


def check_interrupted_captures(env):
    """A capture that a resize or unmap spoils leaves nothing in the stream."""
    client = subprocess.Popen([sys.executable, "-I", "-c", RESIZES], env=env, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        stream = Stream(env, int(client.stdout.readline()))
        stream.send(HELLO, 0, struct.pack("<I", VIEW))
        client.stdin.write("\n")
        client.stdin.flush()
        frames, kind = 0, None
        while kind != DESTROY:
            previous, (kind, _, _, payload) = kind, stream.read()
            assert (previous == WINDOW) == (kind == FRAME), f"packet {kind} follows {previous}"
            if kind == FRAME:
                assert payload[:8] == size, "frame size differs from window size"
                frames += 1
            size = payload[:8]
        assert frames > 20, f"only {frames} frames"
        assert stream.close() == 0
        assert client.wait(timeout=5) == 0
    finally:
        client.kill()
        client.wait()
    print("captures interrupted by resizes leave the stream intact")


def check_stream_errors(env, spawn):
    spawn(["xlogo", "-title", "blood-errors", "-geometry", "100x80+10+10"])
    xid = wait_for_title(env, "blood-errors")
    hello = struct.pack("<I", 1)

    stream = Stream(env, xid)
    assert stream.close() == 0, "EOF must end cleanly"

    bad = (
        lambda s: s.send(HELLO, window=0, payload=hello, generation=s.generation ^ 1),
        lambda s: s.send(HELLO, window=0, payload=struct.pack("<I", 3)),
        lambda s: s.send(PAUSE),
        lambda s: (s.send(HELLO, window=0, payload=hello), s.send(PAUSE, window=2)),
        lambda s: (s.process.stdin.write(b"x" * 32), s.process.stdin.flush()),
    )
    for send in bad:
        stream = Stream(env, xid)
        send(stream)
        assert stream.process.wait(timeout=10) != 0, "invalid input must end the transport"
        stream.close()

    # A consumer that stops reading: the next frame must fail, not kill the agent.
    stream = Stream(env, xid)
    stream.process.stdout.close()
    stream.send(HELLO, window=0, payload=hello)
    assert stream.process.wait(timeout=10) == 1, stream.process.returncode
    assert b"output transport closed" in stream.process.stderr.read()
    stream.process.stdin.close()
    stream.process.stderr.close()
    print("a vanished consumer is reported")

    spawn(["xlogo", "-title", "blood-huge", "-geometry", "4000x3000+0+0"])
    stream = Stream(env, wait_for_title(env, "blood-huge"))
    stream.send(HELLO, window=0, payload=hello)
    assert stream.process.wait(timeout=10) == 1, stream.process.returncode
    assert b"window exceeds frame limit" in stream.process.stderr.read()
    stream.close()
    print("an oversized window is reported")

    info = subprocess.check_output(["xwininfo", "-root"], env=env, text=True, timeout=5)
    root = next(word for word in info.split() if word.startswith("0x"))
    for missing in ("0x7fffffff", root):
        run_agent(BLOOD_AGENT, env, ["--window", missing], expect_success=False)
    print("protocol violations and bad windows are rejected")


class Watch:
    """A desktop operation that prints one window identity per line."""

    def __init__(self, env, *args, blocked=(), preexec=None, command=BLOOD_AGENT, **options):
        self.process = subprocess.Popen(
            [command, "--desktop", *args], env=env,
            preexec_fn=lambda: (signal.pthread_sigmask(signal.SIG_BLOCK, blocked), preexec and preexec()),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
        self.pending = b""

    def window(self, timeout=15):
        line = self.line(timeout)
        return None if line is None else int(line)

    def line(self, timeout=15):
        deadline = time.monotonic() + timeout
        fd = self.process.stdout.fileno()
        while b"\n" not in self.pending:
            left = deadline - time.monotonic()
            ready = left > 0 and select.select([fd], [], [], left)[0]
            chunk = os.read(fd, 4096) if ready else b""
            if not chunk:
                return None
            self.pending += chunk
        line, self.pending = self.pending.split(b"\n", 1)
        return line.decode()

    def finish(self, timeout=15):
        """Hang up and return the exit status and diagnostics."""
        self.process.stdin.close()
        status = self.process.wait(timeout=timeout)
        error = self.process.stderr.read().decode()
        self.process.stdout.close()
        self.process.stderr.close()
        return status, error


# A window with a menu and a submenu, a dialog of it, and an unrelated second
# window. It writes down what it is given.
MENUS = """
import sys, gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
log = open(sys.argv[1], "a", buffering=1)

def window(title, width):
    w = Gtk.Window(title=title)
    w.set_default_size(width, 200)
    # False leaves the key to GTK.
    w.connect("key-press-event", lambda _, e: log.write(f"key {title} {e.keyval}\\n") and False)
    return w

def item(label, submenu=None):
    found = Gtk.MenuItem.new_with_mnemonic(label)
    if submenu:
        found.set_submenu(submenu)
    else:
        found.connect("activate", lambda _: log.write(f"chose {label}\\n"))
    return found

def menu(*items):
    found = Gtk.Menu()
    for entry in items:
        found.append(entry)
    # show_all on a window does not reach its submenus.
    found.show_all()
    return found

first, other = window("blood-menus", 300), window("blood-other-document", 250)
bar = Gtk.MenuBar()
bar.append(item("_File", menu(item("One"), item("More", menu(item("Deep"), item("Deeper"))))))
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
box.pack_start(bar, False, False, 0)
first.add(box)
dialog = window("blood-dialog", 120)
dialog.set_transient_for(first)
for w in (other, first, dialog):
    w.show_all()
Gtk.main()
"""


def placement(packet):
    popup, x, y, parent = struct.unpack("<BiiI", packet[3])
    return popup, x, y, parent


def origin(env, xid):
    found = subprocess.check_output(["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5)
    return tuple(int(re.search(rf"Absolute upper-left {axis}:\s+(-?\d+)", found).group(1)) for axis in "XY")


def offset(env, xid, parent):
    return tuple(a - b for a, b in zip(origin(env, xid), origin(env, parent)))


# Popups as Chromium makes them: override-redirect, with no hint of whose they
# are. It maps one for each "NAME TYPE" line added to the file it is given.
HINTLESS = """
import ctypes as c, sys, time
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = x.XInternAtom.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
root = c.c_ulong(x.XDefaultRootWindow(d))

def window(width, height, left, top):
    return c.c_ulong(x.XCreateSimpleWindow(d, root, left, top, width, height, 0, c.c_ulong(0), c.c_ulong(0)))

def show(w):
    x.XMapRaised(d, w)
    x.XSync(d, 0)

ordinary = []
for name, left in (("blood-hintless", 10), ("blood-hintless-second", 330)):
    w = window(300, 200, left, 40)
    ordinary.append(w)
    x.XStoreName(d, w, name.encode())
    show(w)
done, left, made = 0, 20, []
while True:
    lines = open(sys.argv[1]).read().splitlines()
    for line in lines[done:]:
        verb, what = line.split()
        if verb == "unfocus":
            x.XSetInputFocus(d, c.c_ulong(int(what)), 0, c.c_ulong(0))
        elif verb == "hide":
            x.XUnmapWindow(d, made[int(what)])
        elif verb == "show":
            x.XMapRaised(d, made[int(what)])
        else:
            w = window(80, 60, left, 60)
            made.append(w)
            left += 90
            attributes = (c.c_long * 15)()
            attributes[11] = 1
            x.XChangeWindowAttributes(d, w, c.c_ulong(1 << 9), attributes)
            atom = c.c_ulong(x.XInternAtom(d, f"_NET_WM_WINDOW_TYPE_{what}".encode(), 0))
            x.XChangeProperty(d, w, c.c_ulong(x.XInternAtom(d, b"_NET_WM_WINDOW_TYPE", 0)), c.c_ulong(4), 32, 0,
                              c.byref(atom), 1)
            # The focus moves in the same write as the map, before or after it.
            if verb == "focused-popup":
                x.XSetInputFocus(d, ordinary[1], 2, c.c_ulong(0))
            x.XMapRaised(d, w)
            if verb == "popup-focusing":
                x.XSetInputFocus(d, ordinary[1], 2, c.c_ulong(0))
        x.XSync(d, 0)
    done = len(lines)
    time.sleep(0.05)
"""


def check_hintless_popups(env, work, home, entry, app):
    """A popup without WM_TRANSIENT_FOR types only into the window that had the
    focus when it appeared."""
    token = "5e" * 16
    script, commands = Path(work, "hintless.py"), Path(work, "hintless.commands")
    script.write_text(HINTLESS)
    commands.write_text("")
    entry(home, "hintless.desktop", app + f"Name=Hintless\nExec={sys.executable} {script} {commands}\n")
    watch = Watch(env, "launch", token, "hintless.desktop")
    ids = {wait_for_title(env, name): name for name in ("blood-hintless", "blood-hintless-second")}
    assert {watch.window() for _ in ids} == set(ids)
    main, second = (next(w for w, n in ids.items() if n == name)
                    for name in ("blood-hintless", "blood-hintless-second"))
    stranger = Events(env, work, "blood-hintless-stranger", "150x100+850+10")
    streams = []

    def focus(xid):
        settle(lambda: subprocess.run(["xdotool", "windowfocus", "--sync", str(xid)], env=env, timeout=5,
                                      stderr=subprocess.DEVNULL).returncode == 0, "could not focus")

    def command(line):
        commands.write_text(commands.read_text() + line + "\n")

    def popup(kind, verb="popup"):
        command(f"{verb} {kind}")
        xid = watch.window()
        assert xid, f"the {kind} popup was not announced"
        return xid

    def attach(xid):
        stream = Stream(env, xid, allow_input=True,
                        command=[BLOOD_AGENT, "--desktop", "attach-app", token, str(xid), "hintless.desktop"])
        streams.append(stream)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL | PLACE))
        where = stream.read()
        assert where[0] == PLACE_MESSAGE, where[0]
        stream.frame()
        return stream, placement(where)

    def down():
        return keys_down(env) != "[]"

    def accepted(stream, why):
        stream.send(INPUT, payload=key(0x61, 1))
        settle(down, f"no key {why}")
        stream.send(INPUT, payload=key(0x61, 0))
        settle(lambda: not down(), "the key stayed down")

    def refused(stream, why):
        stream.send(INPUT, payload=key(0x61, 1))
        time.sleep(0.5)
        assert not down(), f"a key was typed {why}"
        assert stream.process.poll() is None, f"the stream ended {why}"
        stream.send(INPUT, payload=key(0x61, 0))

    def pointer():
        found = subprocess.check_output(["xdotool", "getmouselocation"], env=env, text=True, timeout=5)
        return tuple(int(part.split(":")[1]) for part in found.split()[:2])

    try:
        focus(main)
        xid = popup("MENU")
        menu, where = attach(xid)
        assert where == (1, *offset(env, xid, main), main), (where, offset(env, xid, main))
        accepted(menu, "with the focus where the popup appeared")
        menu.send(INPUT, payload=motion(30, 20))
        left, top = origin(env, xid)
        settle(lambda: pointer() == (left + 30, top + 20), "the pointer did not hover")
        focus(second)
        refused(menu, "into a second window of the same process")
        focus(stranger.xid)
        refused(menu, "into another process")
        focus(main)
        accepted(menu, "with the focus back")
        menu.send(INPUT, payload=key(0x61, 1))
        settle(down, "the key was not pressed")
        focus(second)
        settle(lambda: not down(), "focus moving did not release the key")

        focus(main)
        tooltip, where = attach(popup("TOOLTIP"))
        assert where[0] == 2 and where[3] == main, where
        refused(tooltip, "from a tooltip")

        focus(stranger.xid)
        orphan, _ = attach(popup("MENU"))
        refused(orphan, "from a popup that appeared under another process's focus")
        focus(main)
        refused(orphan, "from a popup that appeared under another process's focus, with it gone")

        # One window, shown over one document and then over the other.
        command("hide 0")
        settle(lambda: "IsViewable" not in subprocess.check_output(
            ["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5), "the popup stayed")
        time.sleep(0.5)  # a watcher that only looks now and then has to see it gone
        focus(second)
        command("show 0")
        settle(lambda: "IsViewable" in subprocess.check_output(
            ["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5), "the popup did not come back")
        time.sleep(0.5)
        accepted(menu, "where the popup appeared again")
        focus(main)
        refused(menu, "where the popup appeared the time before")

        # The focus moves just after the popup appears, and just before it.
        focus(main)
        moved, _ = attach(popup("MENU", "popup-focusing"))
        refused(moved, "into what took the focus after the popup appeared")
        focus(main)
        accepted(moved, "where the popup appeared, however soon the focus left")
        focus(main)
        early, _ = attach(popup("MENU", "focused-popup"))
        accepted(early, "where the focus went just before the popup appeared")
        focus(main)
        refused(early, "where the focus was before it moved")

        # A click on an unfocused window focuses it and opens its menu at once,
        # from no focus at all or from the root.
        top = int(server_query(env, "print(x.XDefaultRootWindow(d))"))
        # Openbox would give the focus back before the click could.
        subprocess.run(["pkill", "-STOP", "-x", "openbox"], check=True, timeout=5)
        try:
            for nowhere in (0, top):
                command(f"unfocus {nowhere}")
                time.sleep(0.5)
                assert int(server_query(env, "w=c.c_ulong(); r=c.c_int(); "
                    "x.XGetInputFocus(d,c.byref(w),c.byref(r)); print(w.value)")) == nowhere
                clicked, _ = attach(popup("MENU", "focused-popup"))
                accepted(clicked, f"just after the focus came from {nowhere:#x}")
        finally:
            subprocess.run(["pkill", "-CONT", "-x", "openbox"], check=True, timeout=5)

        # Another application's watcher leaves this one's records alone, both
        # when it starts and when it is slow to see a popup go and come back.
        elsewhere = Watch(env, "watch", "6b" * 16)
        time.sleep(1)
        accepted(clicked, "once another application's watcher had started")
        elsewhere.process.send_signal(signal.SIGSTOP)
        focus(second)
        command("hide 6")
        time.sleep(0.5)
        command("show 6")
        time.sleep(0.5)
        elsewhere.process.send_signal(signal.SIGCONT)
        time.sleep(0.5)
        accepted(clicked, "once a slower watcher of another application had caught up")
        assert elsewhere.finish()[0] == 0

        # A watcher that finds the popup open cannot know where the focus was,
        # whatever an earlier one recorded.
        focus(second)
        later = Watch(env, "watch", token)
        seen = set()
        while xid not in seen:
            found = later.window()
            assert found, f"the open popup was not announced, only {seen}"
            seen.add(found)
        reopened, _ = attach(xid)
        refused(reopened, "from a popup already open when it was found")
        assert later.finish()[0] == 0
        print("a popup without WM_TRANSIENT_FOR types only where the focus was when it appeared")
        for stream in streams:
            assert stream.close() == 0
    finally:
        for stream in streams:
            if stream.process.poll() is None:
                stream.process.kill()
        subprocess.run(["pkill", "-f", str(script)], check=False)
        watch.process.kill()
        stranger.stop()
        Path(home, "applications", "hintless.desktop").unlink()


def check_menu_keys(env, work, home, entry, app, token):
    """A GTK menu and submenu take keys on their own streams and are placed."""
    script, log = Path(work, "menus.py"), Path(work, "menus.log")
    script.write_text(MENUS)
    log.write_text("")
    entry(home, "menus.desktop", app + f"Name=Menus\nExec={sys.executable} {script} {log}\n")
    watch = Watch(env, "launch", token, "menus.desktop")
    ids = {wait_for_title(env, name): name for name in ("blood-menus", "blood-other-document", "blood-dialog")}
    assert {watch.window() for _ in ids} == set(ids)
    main, other, dialog = (next(w for w, n in ids.items() if n == name)
                           for name in ("blood-menus", "blood-other-document", "blood-dialog"))
    streams = []

    def attach(xid):
        stream = Stream(env, xid, allow_input=True,
                        command=[BLOOD_AGENT, "--desktop", "attach-app", token, str(xid), "menus.desktop"])
        streams.append(stream)
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL | PLACE))
        first = stream.read()
        assert first[0] == PLACE_MESSAGE, f"no Place before the first frame: {first[0]}"
        _, size, _ = stream.frame()
        return stream, placement(first), size

    def placed(stream):
        return stream.until(lambda p: p[0] == PLACE_MESSAGE and placement(p))

    def tap(stream, keysym):
        stream.send(INPUT, payload=key(keysym, 1))
        stream.send(INPUT, payload=key(keysym, 0))

    def logged(line):
        settle(lambda: line in log.read_text().splitlines(), f"not logged: {line}\n{log.read_text()}")

    def focus(xid):
        subprocess.run(["xdotool", "windowactivate", "--sync", str(xid)], env=env, check=True, timeout=5)
        subprocess.run(["xdotool", "windowfocus", "--sync", str(xid)], env=env, check=True, timeout=5)

    try:
        focus(main)
        document, where, _ = attach(main)
        assert where == (0, *origin(env, main), 0), (where, origin(env, main))
        subprocess.run(["xdotool", "windowmove", "--sync", str(main), "300", "250"], env=env, check=True, timeout=5)
        settle(lambda: placed(document) == (0, *origin(env, main), 0), "a moved window was not placed again")
        box, where, _ = attach(dialog)
        assert where == (0, *offset(env, dialog, main), main), where
        subprocess.run(["xdotool", "windowmove", "--sync", str(main), "260", "220"], env=env, check=True, timeout=5)
        settle(lambda: placed(box) == (0, *offset(env, dialog, main), main), "a parent's move went unnoticed")
        print("windows are placed, and again when they or their parent move")

        # The same process's other document has the focus: nothing crosses over.
        # Typing moves the focus to the stream's own document, which alone hears it.
        focus(main)
        stray, _, _ = attach(other)
        tap(stray, 0x71)
        logged("key blood-other-document 113")
        stray.send(PAUSE)
        time.sleep(0.5)
        keys = [line for line in log.read_text().splitlines() if line.startswith("key ")]
        assert keys == ["key blood-other-document 113"], log.read_text()
        print("keys for one document do not reach another")

        focus(main)
        # F10 opens the menu bar's first menu.
        tap(document, 0xffc7)
        menu = watch.window()
        assert menu, "the menu was not announced"
        popup, where, size = attach(menu)
        assert where == (1, *offset(env, menu, main), main), (where, offset(env, menu, main))
        popup.send(RESIZE, payload=struct.pack("<II", size[0] + 40, size[1] + 40))
        tap(popup, 0xff54)
        tap(popup, 0xff54)
        tap(popup, 0xff53)
        submenu = watch.window()
        assert submenu, "the submenu was not announced"
        deeper, where, _ = attach(submenu)
        assert where[0] == 1 and where[3] in (menu, main), where
        assert where[1:3] == offset(env, submenu, where[3]), where
        now = subprocess.check_output(["xwininfo", "-id", str(menu)], env=env, text=True, timeout=5)
        assert f"Width: {size[0]}\n" in now, f"a client resized a menu\n{now}"
        print("the submenu's parent is", "the menu" if where[3] == menu else "the window")
        tap(deeper, 0xff54)
        tap(deeper, 0xff0d)
        logged("chose Deeper")

        def viewable(xid):
            found = subprocess.check_output(["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5)
            return "IsViewable" in found

        def shown(open_menu, open_submenu):
            settle(lambda: (viewable(menu), viewable(submenu)) == (open_menu, open_submenu),
                   f"expected the menus to be {open_menu}, {open_submenu}")

        def pixels(stream):
            return stream.until(lambda p: p[0] == FRAME and p[3][8:])

        def hover(stream, part):
            # A hand moves in steps; GTK may ignore a single jump.
            for x in (size[0] // 4, size[0] // 3, size[0] // 2):
                stream.send(INPUT, payload=motion(x, size[1] * part // 4))
                time.sleep(0.1)

        shown(False, False)
        focus(main)
        tap(document, 0xffc7)
        shown(True, False)
        before = pixels(popup)
        # The second of two items has the submenu.
        hover(popup, 3)
        shown(True, True)
        settle(lambda: pixels(popup) != before, "hovering highlighted nothing")
        print("hovering highlights a menu item and opens a submenu")

        # One Escape is one key press to the guest; GTK closes the whole chain.
        tap(popup, 0xff53)
        counter = GrabCounter(env, 89)
        try:
            escape = Stream(env, submenu, allow_input=True, command=[
                BLOOD_AGENT, "--display", counter.display, "--window", str(submenu), "--allow-input"])
            streams.append(escape)
            escape.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            escape.frame()
            tap(escape, 0xff1b)
            shown(False, False)
            assert escape.close() == 0
        finally:
            counter.close()
        typed = [r[4] for r in counter.requests if len(r) == 36 and r[1] == 2 and r[4] in (2, 3)]
        assert typed == [2, 3], f"one Escape went out as {typed}"
        for name in ("F10", "Down", "Down", "Right"):
            subprocess.run(["xdotool", "key", name], env=env, check=True, timeout=5)
        shown(True, True)
        subprocess.run(["xdotool", "key", "Escape"], env=env, check=True, timeout=5)
        shown(False, False)
        print("one Escape reaches the guest once, and GTK closes a submenu with its menu")
        print("a GTK menu and submenu are placed, keep their size and take keys")
        for stream in streams:
            if stream.process.poll() is None:
                stream.close()
    finally:
        for stream in streams:
            if stream.process.poll() is None:
                stream.process.kill()
        watch.process.kill()
        for xid in ids:
            subprocess.run(["xkill", "-id", str(xid)], env=env, timeout=5, capture_output=True)
        Path(home, "applications", "menus.desktop").unlink()


def check_desktop(env, spawn, work):
    """List, launch, attach to and reconnect with desktop entries."""
    home, system = os.path.join(work, "data"), os.path.join(work, "system")
    env = dict(env, XDG_DATA_HOME=home, XDG_DATA_DIRS=system, LANG="de_AT.UTF-8",
               XDG_CURRENT_DESKTOP="Fixture:Other")
    env.pop("LANGUAGES", None)
    report = os.path.join(work, "child-status")
    # Records what the launched process inherited, then becomes the fixture.
    script = os.path.join(work, "launched")
    Path(script).write_text(
        "#!/bin/sh\nls -l /proc/$$/fd > " + report + ".fd\n"
        "readlink /proc/$$/fd/0 > " + report + ".stdin\n"
        "cut -d' ' -f6 /proc/$$/stat > " + report + ".session\n"
        "echo \"$GDK_BACKEND\" > " + report + ".env\n"
        "exec xev -name ${1:-blood-launched} -geometry 200x150+300+200\n")
    os.chmod(script, 0o755)

    def entry(base, name, body, header="[Desktop Entry]\n"):
        path = Path(base, "applications", name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((header + body).encode() if isinstance(body, str) else body)

    app = "Type=Application\n"
    entry(home, "launched.desktop", app + f"Name=zebra\nName[de]=Launched\nExec={script}\n")
    entry(home, "bus.desktop", app + "Name=Bus\nDBusActivatable=true\n"
          f"Exec={script} blood-bus\n")
    entry(home, "term.desktop", app + "Name=äpfel\nStartupWMClass=xterm\n"
          'Exec=xterm -title "blood reuse" %U\n')
    entry(home, "kde/nested.desktop", app + "Name=Nested\nExec=true\n")
    entry(home, "masked.desktop", app + "Name=Masked\nHidden=true\nExec=true\n")
    entry(system, "masked.desktop", app + "Name=Must stay hidden\nExec=true\n")
    entry(system, "system.desktop", app + "Name=System\nOnlyShowIn=fixture;\nExec=true\n")
    entry(system, "elsewhere.desktop", app + "Name=E\nOnlyShowIn=KDE;\nExec=true\n")
    entry(system, "terminal.desktop", app + "Name=T\nTerminal=true\nExec=true\n")
    entry(system, "broken.desktop", app + "Name=B\nnot a key\n")
    entry(system, "tab.desktop", app + "Name=a\\tb\nExec=true\n")
    entry(system, "latin.desktop", b"[Desktop Entry]\nType=Application\nName=\xe4\n")

    def desktop(*args, **options):
        return subprocess.run([BLOOD_AGENT, "--desktop", *args], env=options.get("env", env),
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=40)

    listed = desktop("list")
    assert listed.returncode == 0, listed.stderr
    assert listed.stdout.decode() == (
        "bus.desktop\tBus\nlaunched.desktop\tLaunched\nkde-nested.desktop\tNested\n"
        "system.desktop\tSystem\nterm.desktop\täpfel\n"), listed.stdout.decode()
    print("desktop entries are listed")

    token, other = "0123456789abcdef" * 2, "f" * 32
    # Not a script: some shells reset their signals when they start.
    status = os.path.join(work, "signals")
    for activation in ("false", "true"):
        entry(home, "signals.desktop", app + f"Name=S\nDBusActivatable={activation}\n"
              f"Exec=/bin/cp /proc/self/status {status}\n")
        probe = Watch(env, "launch", token, "signals.desktop",
                      blocked={signal.SIGHUP, signal.SIGINT, signal.SIGUSR1, signal.SIGTERM})
        settle(lambda: Path(status).exists() and "SigIgn" in Path(status).read_text(), "probe did not run")
        inherited = Path(status).read_text()
        ignored, held = (int(re.search(rf"{name}:\s+(\w+)", inherited).group(1), 16)
                         for name in ("SigIgn", "SigBlk"))
        assert not ignored & 1 << 12, "launched process ignores SIGPIPE"
        assert held == 0, f"launched process has blocked signals: {held:x}, D-Bus {activation}"
        assert probe.finish()[0] == 0
        os.unlink(status)
    os.unlink(Path(home, "applications", "signals.desktop"))

    launched = Watch(env, "open", token, "launched.desktop")
    xid = launched.window()
    assert xid and xid == wait_for_title(env, "blood-launched"), "launched window not reported"
    # The agent's X connection holds input state; an application must not get it.
    assert "socket:" not in Path(report + ".fd").read_text(), Path(report + ".fd").read_text()
    assert Path(report + ".env").read_text().strip() == "x11"
    print("open launches an application and reports its window")

    for args in (["attach", other, str(xid)], ["attach-app", other, str(xid), "term.desktop"],
                 ["attach", token, "1"], ["attach", token, "junk"], ["attach", "short", str(xid)],
                 ["attach-app", token, str(xid), "missing.desktop"], ["open", token, "missing.desktop"],
                 ["open", token], ["unknown", token], []):
        assert desktop(*args).returncode != 0, f"accepted {args}"
    print("foreign windows and invalid operations are rejected")

    # A click on the unfocused window is delivered; a key is not.
    focus = Events(env, work, "blood-focused", "200x150+20+20")
    subprocess.run(["xdotool", "windowfocus", "--sync", str(focus.xid)], env=env, check=True, timeout=5)
    subprocess.run(["xdotool", "mousemove", "5", "5"], env=env, check=True, timeout=5)
    before = subprocess.check_output(["xdotool", "getmouselocation"], env=env, timeout=5)
    stream = Stream(env, xid, allow_input=True,
                    command=[BLOOD_AGENT, "--desktop", "attach-app", token, str(xid), "launched.desktop"])
    stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
    stream.frame()
    log = os.path.join(work, "clicks")
    watcher = spawn_logged(env, ["stdbuf", "-oL", "xev", "-id", str(xid)], log)
    settle(lambda: Path(log).exists(), "xev did not attach")
    time.sleep(0.5)
    stream.send(INPUT, payload=motion(60, 70))
    stream.send(INPUT, payload=key(0x71, 1))
    stream.send(INPUT, payload=key(0x71, 0))
    # A resize proves the earlier messages were processed.
    stream.send(RESIZE, payload=struct.pack("<II", 210, 160))
    stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (210, 160))
    after = subprocess.check_output(["xdotool", "getmouselocation"], env=env, timeout=5)
    assert before == after, "hovering over an unfocused window moved the real pointer"
    time.sleep(0.3)
    assert "keysym 0x71" not in Path(log).read_text(errors="replace"), "key sent without focus"
    assert not focus.saw("KeyPress", "keysym 0x71"), "key sent to the focused window"
    location = subprocess.check_output(["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5)
    left, top = (int(re.search(rf"Absolute upper-left {axis}:\s+(-?\d+)", location).group(1)) for axis in "XY")
    stream.send(INPUT, payload=motion(60, 70))
    stream.send(INPUT, payload=button(1, 1))
    settle(lambda: button_down(env, 1), "click on an unfocused window was not pressed")
    pointer = subprocess.check_output(["xdotool", "getmouselocation"], env=env, text=True, timeout=5)
    assert f"x:{left + 60} y:{top + 70} " in pointer, (pointer, left, top)
    stream.send(INPUT, payload=button(1, 0))
    settle(lambda: not button_down(env, 1), "click was not released")
    print("clicks reach an unfocused desktop window, keys and hovering do not")

    # Toolkits focus a child of their window; xev has one to stand in.
    tree = subprocess.check_output(
        ["xwininfo", "-children", "-id", str(xid)], env=env, text=True, timeout=5)
    canvas = re.search(r"child.*\n\s+(0x[0-9a-f]+)", tree).group(1)
    keys = os.path.join(work, "canvas-keys")
    canvas_watcher = spawn_logged(env, ["stdbuf", "-oL", "xev", "-id", canvas], keys)
    time.sleep(0.5)
    set_focus(env, int(canvas, 16))
    stream.send(INPUT, payload=key(0x72, 1))
    stream.send(INPUT, payload=key(0x72, 0))
    settle(lambda: "keysym 0x72, r" in Path(keys).read_text(errors="replace"),
           "key did not reach a desktop window's focused child")
    canvas_watcher.terminate()
    canvas_watcher.wait(timeout=5)
    print("keys reach a desktop window through its focused child")

    # Nothing is pressed through a window that covers the target.
    cover = Events(env, work, "blood-over", "700x600+0+0")
    subprocess.run(["xdotool", "windowraise", str(cover.xid)], env=env, check=True, timeout=5)
    time.sleep(0.3)
    stream.send(INPUT, payload=motion(20, 20))
    stream.send(INPUT, payload=button(1, 1))
    stream.send(RESIZE, payload=struct.pack("<II", 220, 170))
    stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (220, 170))
    assert not button_down(env, 1) and not cover.records("ButtonPress"), "clicked a covering window"
    cover.stop()
    focus.stop()
    assert stream.close() == 0
    watcher.terminate()
    watcher.wait(timeout=5)
    print("covered desktop windows are not clicked")

    # Closing the last window ends the operation by itself.
    subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5,
                   stdout=subprocess.DEVNULL)
    assert launched.process.wait(timeout=15) == 0
    launched.finish()
    print("the operation ends after the last window closes")

    bus = Watch(env, "launch", token, "bus.desktop")
    xid = bus.window()
    assert xid and xid == wait_for_title(env, "blood-bus"), "D-Bus application not reported"
    assert Path(report + ".stdin").read_text().strip() == "/dev/null", "application shares the agent's stdin"
    assert int(Path(report + ".session").read_text()) != os.getsid(bus.process.pid), \
        "application shares the agent's session"
    assert bus.finish()[0] == 0
    assert subprocess.run(["xwininfo", "-id", str(xid)], env=env, timeout=5,
                          capture_output=True).returncode == 0, "hanging up closed the application"
    again = Watch(env, "watch", token)
    assert again.window() == xid, "watch did not find the running launch"
    assert again.finish()[0] == 0
    subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5,
                   stdout=subprocess.DEVNULL)
    print("D-Bus applications launch and survive a hangup")

    # A running copy is reused by open, never by launch.
    child = spawn(["xterm", "-title", "blood reuse"])
    xid = wait_for_title(env, "blood reuse")
    reused = Watch(env, "open", other, "term.desktop")
    windows = {reused.window()}
    extra = reused.window(timeout=1)
    assert extra is None, f"announced an unrelated window {extra}"
    assert reused.finish()[0] == 0
    running = {w for w in client_list(env)
               if b"XTerm" in subprocess.check_output(["xprop", "-id", str(w), "WM_CLASS"], env=env)}
    assert windows <= running and xid in running, (windows, running)
    stream = Stream(env, xid, allow_input=True,
                    command=[BLOOD_AGENT, "--desktop", "attach-app", other, str(xid), "term.desktop"])
    assert stream.close() == 0
    child.terminate()
    print("open reuses a running application")

    check_menu_keys(env, work, home, entry, app, token)
    check_hintless_popups(env, work, home, entry, app)

    # xterm's Ctrl+click menu is override-redirect: no client list has it.
    first = Watch(env, "launch", token, "term.desktop")
    main = first.window()
    assert main, "xterm was not reported"
    second = Watch(env, "open", other, "term.desktop")
    assert second.window(), "the running xterm was not reused"

    def xdotool(*args):
        subprocess.run(["xdotool", *args], env=env, check=True, timeout=5)

    xdotool("windowactivate", "--sync", str(main))
    xdotool("mousemove", "--window", str(main), "40", "40", "keydown", "ctrl", "mousedown", "1")
    menu = first.window()
    assert menu and second.window() == menu, "the menu was not announced to both"

    def attached(owner, xid):
        stream = Stream(env, xid, allow_input=True,
                        command=[BLOOD_AGENT, "--desktop", "attach-app", owner, str(xid), "term.desktop"])
        assert stream.close() == 0

    attached(token, menu)
    print("a launched application's menu is streamed")
    attached(other, menu)
    print("a reused application's menu is streamed")
    xdotool("mouseup", "1", "keyup", "ctrl")
    stranger = subprocess.Popen(
        [sys.executable, "-I", "-c", POPUP], env=env, stdout=subprocess.PIPE, text=True)
    assert stranger.stdout.readline().strip() == "mapped"
    unrelated = stranger.stdout.readline().strip()
    for owner in (token, other):
        refused = desktop("attach-app", owner, unrelated, "term.desktop")
        assert refused.returncode != 0 and b"no longer belongs" in refused.stderr, refused
    stranger.kill()
    stranger.wait(timeout=5)
    print("another process's popup is refused")

    # A menu that is open as open starts is new the next time.
    xdotool("windowactivate", "--sync", str(main))
    xdotool("mousemove", "--window", str(main), "40", "40", "keydown", "ctrl", "mousedown", "1")
    settle(lambda: subprocess.run(["xwininfo", "-id", str(menu)], env=env, capture_output=True,
                                  text=True, timeout=5).stdout.count("IsViewable"), "the menu did not reopen")
    third = Watch(env, "open", "a" * 32, "term.desktop")
    assert third.window(), "the running xterm was not reused"
    assert third.window(timeout=1) is None, "an open menu was announced"
    xdotool("mouseup", "1", "keyup", "ctrl")
    time.sleep(0.5)
    xdotool("mousemove", "--window", str(main), "40", "40", "keydown", "ctrl", "mousedown", "1")
    assert third.window() == menu, "a reopened menu was not announced"
    xdotool("mouseup", "1", "keyup", "ctrl")
    assert third.finish()[0] == 0
    print("a menu open at the start is announced when it opens again")
    assert second.finish()[0] == 0 and first.finish()[0] == 0
    subprocess.run(["xkill", "-id", str(main)], env=env, check=True, timeout=5, stdout=subprocess.DEVNULL)

    # Without DISPLAY the session comes from systemd.
    tools = os.path.join(work, "tools")
    os.mkdir(tools)
    fake = Path(tools, "systemd-run")
    fake.write_text(f"#!/bin/sh\nprintf 'DISPLAY={DISPLAY}\\0XDG_DATA_DIRS={system}\\0PATH=/nowhere\\0'\n")
    fake.chmod(0o755)
    remote = dict(env, PATH=f"{tools}:{env['PATH']}", XDG_DATA_DIRS="/nowhere")
    del remote["DISPLAY"]
    assert desktop("list", env=remote).stdout == listed.stdout, "session environment not imported"
    fake.write_text("#!/bin/sh\nexit 1\n")
    failed = desktop("list", env=remote)
    assert failed.returncode == 1 and b"No authenticated desktop DISPLAY" in failed.stderr
    print("the graphical session environment is imported")


# A stand-in for hyprctl. It runs the agent's script against a `hl` table built
# from a state file and applies the result through X11. Like Hyprland, it takes
# logical units and reports a refused dispatch in its result.
HYPRCTL = r"""#!/usr/bin/lua5.4
local dir = os.getenv("HYPR_TEST_DIR")
-- Where the keyboard is: what the test wrote, else no answer.
if arg[1] == "-j" then
  local file = io.open(dir .. "/focus")
  if not file then os.exit(1) end
  print(file:read("a"))
  os.exit(0)
end
-- An agent looking up the window it streams is not a request to act on it, so it
-- is answered whatever the mode and logged apart.
local marking = arg[2]:find("streamed at", 1, true) ~= nil
local mode = marking and "ok" or io.open(dir .. "/mode"):read("a")
local log = io.open(dir .. (marking and "/marks" or "/log"), "a")
log:setvbuf("no")
log:write("call\n")
if mode == "fail" then os.exit(1) end
if mode == "hang" then os.execute("exec sleep 30") end
if mode == "slow" then os.execute("sleep 0.4") end
-- "ignore": answers ok, but the focus never arrives.
if mode == "ignore" then os.execute("sleep 0.1") end
assert(arg[1] == "eval" and #arg == 2)
local state = dofile(dir .. "/state.lua")
for _, window in ipairs(state.windows) do
  window.address = window.address or string.format("0x%x", window.xid)
end
local function run(...) assert(os.execute(string.format(...))) end
local function action(name, apply)
  return function(args)
    return function()
      if mode == "refuse" then return {ok = false, error = "Window is fullscreen"} end
      log:write(name, " ", args.window.xid, args.x and string.format(" %.2f %.2f", args.x, args.y) or "", "\n")
      if apply then apply(args.window.xid, args) end
      return {ok = true}
    end
  end
end
local function resize(xid, args)
  local scale = state.scale
  run("xdotool windowsize %d %d %d", xid, math.floor(args.x * scale + 0.5), math.floor(args.y * scale + 0.5))
end
hl = {
  get_config = function(key) assert(key == "xwayland.force_zero_scaling") return state.forced end,
  get_monitors = function() return state.monitors end,
  get_windows = function() return state.windows end,
  dispatch = function(call) return call() end,
  dsp = {
    focus = action("focus", function(xid)
      -- "late": the focus change lands after the reply.
      if mode == "ignore" then return
      elseif mode == "very late" then run("(sleep 0.4; xdotool windowfocus %d) >/dev/null 2>&1 &", xid)
      elseif mode == "late" then run("(sleep 0.1; xdotool windowfocus %d) >/dev/null 2>&1 &", xid)
      else run("xdotool windowfocus --sync %d", xid) end
    end),
    window = {
      float = action("float"),
      resize = action("resize", resize),
      move = action("move"),
      alter_zorder = action("raise", function(xid) run("xdotool windowraise %d", xid) end),
    },
  },
}
local ok, reason = pcall(assert(load(arg[2])))
log:close()
print(ok and "ok" or "error: " .. tostring(reason))
os.exit(ok and 0 or 7)
"""


def check_hyprland(env, work):
    state = Path(work, "hypr")
    state.mkdir()
    Path(state, "hyprctl").write_text(HYPRCTL)
    Path(state, "hyprctl").chmod(0o755)
    env = dict(env, PATH=f"{state}:{env['PATH']}", HYPR_TEST_DIR=str(state),
               HYPRLAND_INSTANCE_SIGNATURE="test")
    token = "ab" * 16
    log = Path(state, "log")

    def mode(name):
        Path(state, "mode").write_text(name)
        log.write_text("")

    def actions():
        return [line for line in log.read_text().splitlines() if line != "call"]

    def place(xid):
        text = subprocess.check_output(["xwininfo", "-id", str(xid)], env=env, text=True,
                                       errors="replace", timeout=5)
        return [int(re.search(rf"{name}:\s+(-?\d+)", text).group(1))
                for name in ("Absolute upper-left X", "Absolute upper-left Y", "Width", "Height")]

    # The windows are on the second of two monitors. In X11 it starts where the
    # first ends, at 100; its logical position is elsewhere.
    left, top = 700, 40

    def logical(rect, scale, forced):
        unit = scale if forced else 1
        x, y, width, height = rect
        return [int(left + (x - 100) / unit), int(top + y / unit), int(width / unit), int(height / unit)]

    def describe(windows, scale=1, forced=True, size=(4000, 4000), transform=0, floating="true"):
        monitors = ("{name = 'one', x = 0, y = 0, width = 100, height = 90, scale = 1, transform = 0}, "
                    f"{{name = 'two', x = {left}, y = {top}, width = {size[0]}, height = {size[1]},"
                    f" scale = {scale}, transform = {transform}}}")
        rows = []
        for xid, pid, title, rect in windows:
            x, y, width, height = logical(rect, scale, forced)
            title = "".join(f"\\{byte:03}" for byte in (title if isinstance(title, bytes) else title.encode()))
            rows.append(f"{{xid = {xid}, pid = {pid}, title = '{title}', xwayland = true, mapped = true,"
                        f" floating = {floating}, fullscreen = 0, at = {{x = {x}, y = {y}}},"
                        f" size = {{x = {width}, y = {height}}}, monitor = monitors[2]}}")
        Path(state, "state.lua").write_text(
            f"local monitors = {{{monitors}}}\nreturn {{monitors = monitors, forced = {str(forced).lower()},"
            f" scale = {scale if forced else 1}, windows = {{{', '.join(rows)}}}}}")

    def attach():
        stream = Stream(env, target.xid, allow_input=True,
                        command=[BLOOD_AGENT, "--desktop", "attach", token, str(target.xid)])
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        return stream

    def resize(stream, width, height):
        stream.send(RESIZE, payload=struct.pack("<II", width, height))
        stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (width, height))

    def logged(stream, text):
        os.set_blocking(stream.process.stderr.fileno(), False)
        data = b""

        def seen():
            nonlocal data
            data += stream.process.stderr.read() or b""
            return text in data
        settle(seen, f"{text} was not logged")
        return data

    name = "blood-hypr"
    target = Events(dict(env, X11_BRIDGE_LAUNCH_ID=token), work, name, "200x150+300+200")
    pid = target.process.pid
    here = place(target.xid)
    aside = [here[0] + 500, here[1], here[2], here[3]]

    # A window that hangs off a scaled, rotated monitor is moved back onto it.
    # The monitor is 150 by 120 units, the window 100 by 75.
    mode("ok")
    spot = logical(here, 2, True)
    describe([(1, pid, name, aside), (target.xid, pid, name, here), (2, pid + 1, name, here)],
             scale=2, size=(240, 300), transform=1)
    stream = attach()
    moved = [max(left, min(spot[0], left + 150 - spot[2])), max(top, min(spot[1], top + 120 - spot[3]))]
    assert moved != spot[:2]
    assert actions() == [f"move {target.xid} {moved[0]:.2f} {moved[1]:.2f}"], (actions(), moved)

    # Sizes arrive in X11 pixels at any scale. A tiled window is floated first.
    mode("ok")
    describe([(1, pid, name, aside), (target.xid, pid, name, here)], scale=1.5, floating="false")
    resize(stream, 241, 181)
    assert actions() == [f"float {target.xid}", f"resize {target.xid} {241 / 1.5:.2f} {181 / 1.5:.2f}"], actions()
    mode("ok")
    now = place(target.xid)
    describe([(1, pid, name, [now[0], now[1], now[2] + 9, now[3]]), (target.xid, pid, name, now)],
             scale=2, forced=False)
    resize(stream, 250, 190)
    assert actions() == [f"resize {target.xid} 250.00 190.00"], actions()

    # Windows in the same place are told apart by title.
    odd = "it's \"]] \\ é"
    subprocess.run(["xprop", "-id", str(target.xid), "-f", "_NET_WM_NAME", "8u", "-set", "_NET_WM_NAME", odd],
                   env=dict(env, LC_ALL="C.UTF-8"), check=True, timeout=5)
    mode("ok")
    now = place(target.xid)
    describe([(1, pid, name, now), (target.xid, pid, odd, now)])
    resize(stream, 240, 180)
    assert actions() == [f"resize {target.xid} 240.00 180.00"], actions()

    # Otherwise the window is asked directly, and the reason is logged.
    mode("ok")
    now = place(target.xid)
    describe([(1, pid, odd, now), (target.xid, pid, odd, now)])
    resize(stream, 230, 170)
    assert actions() == [], actions()
    logged(stream, b"2 matching Xwayland windows")
    mode("refuse")
    describe([(target.xid, pid, odd, now)])
    resize(stream, 220, 160)
    logged(stream, b"Window is fullscreen")
    mode("fail")
    resize(stream, 210, 150)
    resize(stream, 211, 150)
    assert logged(stream, b"hyprctl failed").count(b"hyprctl failed") == 1, "a repeated failure was logged again"

    # Hyprland cuts titles at 512 bytes and at a NUL, and keeps invalid bytes.
    # The other window has the title a careless comparison would look for.
    for width, raw, kept in ((221, ("a" + "é" * 300).encode(), ("a" + "é" * 255).encode()),
                             (222, b"caf\xe9", b"caf\xe9"), (223, b"front\0back", b"front")):
        subprocess.run([sys.executable, "-c",
            "import ctypes as c,sys; x=c.CDLL('libX11.so.6'); x.XOpenDisplay.restype=c.c_void_p; "
            "d=c.c_void_p(x.XOpenDisplay(None)); t=bytes.fromhex(sys.argv[2]); "
            "x.XChangeProperty(d,c.c_ulong(int(sys.argv[1])),c.c_ulong(x.XInternAtom(d,b'_NET_WM_NAME',0)),"
            "c.c_ulong(x.XInternAtom(d,b'UTF8_STRING',0)),8,0,t,len(t)); x.XSync(d,0)",
            str(target.xid), raw.hex()], env=env, check=True, timeout=5)
        mode("ok")
        now = place(target.xid)
        describe([(1, pid, raw.decode("utf-8", "replace"), now), (target.xid, pid, kept, now)])
        resize(stream, width, 150)
        assert actions() == [f"resize {target.xid} {width}.00 150.00"], (raw, actions())
    odd = kept

    # Hyprland ignores a title of another type and takes WM_NAME.
    server_query(env, (
        "x.XInternAtom.restype=c.c_ulong; a=lambda n: c.c_ulong(x.XInternAtom(d,n,0)); "
        f"w=c.c_ulong({target.xid}); "
        "x.XChangeProperty(d,w,a(b'_NET_WM_NAME'),a(b'CARDINAL'),8,0,b'junk',4); "
        "x.XChangeProperty(d,w,a(b'WM_NAME'),a(b'STRING'),8,0,b'plain',5); x.XSync(d,0)"))
    mode("ok")
    now = place(target.xid)
    describe([(1, pid, "junk", now), (target.xid, pid, "plain", now)])
    resize(stream, 224, 150)
    assert actions() == [f"resize {target.xid} 224.00 150.00"], actions()

    # Only the newest of several waiting resizes is carried out.
    mode("slow")
    for width in range(231, 240):
        stream.send(RESIZE, payload=struct.pack("<II", width, 170))
    stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (239, 170))
    assert log.read_text().count("call") <= 3, log.read_text()

    # A covered window is raised before a click, once.
    mode("ok")
    here = place(target.xid)
    cover = Events(env, work, "blood-hypr-cover", f"300x300+{here[0] - 40}+{here[1] - 40}")
    subprocess.run(["xdotool", "windowraise", str(cover.xid)], env=env, check=True, timeout=5)
    describe([(target.xid, pid, odd, here)])
    stream.send(INPUT, payload=motion(50, 60))
    stream.send(INPUT, payload=button(4, 1))
    stream.send(INPUT, payload=button(4, 0))
    stream.send(INPUT, payload=motion(50, 60))
    stream.send(INPUT, payload=button(1, 1))
    settle(lambda: target.records("ButtonPress"), "click did not reach the raised window")
    stream.send(INPUT, payload=button(1, 0))
    settle(lambda: target.records("ButtonRelease"), "click was not released")
    stream.send(INPUT, payload=button(1, 1))
    settle(lambda: len(target.records("ButtonPress")) == 2, "second click did not arrive")
    assert actions() == [f"focus {target.xid}", f"raise {target.xid}"], actions()
    assert not cover.records("ButtonPress"), "the covering window was clicked"

    # A stuck hyprctl delays a held button once, then is left alone.
    mode("hang")
    began = time.monotonic()
    for width in range(241, 246):
        stream.send(RESIZE, payload=struct.pack("<II", width, 170))
        stream.send(INPUT, payload=motion(50, 60))
    stream.send(INPUT, payload=button(1, 0))
    while button_down(env, 1):
        assert time.monotonic() - began < 2.5, "a stuck hyprctl held up input"
        time.sleep(0.05)
    assert time.monotonic() - began > 0.8, "hyprctl did not hang"
    stream.until(lambda p: p[0] == FRAME and struct.unpack_from("<II", p[3]) == (245, 170))
    assert log.read_text() == "call\n", "a stuck hyprctl was called again"
    logged(stream, b"did not answer")
    assert stream.close() == 0
    cover.stop()
    target.stop()
    print("Hyprland resizes, raises and fits windows, with a fallback")


# One application with a window for each title given. It says what each was typed.
TYPED_WINDOWS = """
import sys, gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gdk, Gtk

def pressed(window, event):
    print(window.get_title(), Gdk.keyval_name(event.keyval), flush=True)

for title in sys.argv[1:]:
    window = Gtk.Window(title=title)
    window.set_default_size(200, 150)
    window.connect('key-press-event', pressed)
    window.show_all()
Gtk.main()
"""


def check_keys_after_switch(env, work):
    """A consumer switching between streamed windows without a click, as with
    Alt+Tab, only starts sending keys to the other stream."""
    log = Path(work, "typed.log")
    log.write_bytes(b"")
    apps, streams, windows = [], {}, {}

    def launch(token, *titles):
        with open(log, "ab") as output:
            apps.append(subprocess.Popen(
                [sys.executable, "-u", "-c", TYPED_WINDOWS, *titles],
                env=dict(env, X11_BRIDGE_LAUNCH_ID=token), stdout=output, stderr=subprocess.DEVNULL))
        for title in titles:
            windows[title] = wait_for_title(env, title)
        settle(lambda: {windows[t] for t in titles} <= set(client_list(env)), "windows are not managed")
        for title in titles:
            stream = Stream(env, windows[title], allow_input=True,
                            command=[BLOOD_AGENT, "--desktop", "attach", token, str(windows[title])])
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            streams[title] = stream

    def typed():
        return [tuple(line.split()) for line in log.read_text().splitlines()]

    def focused():
        at = get_focus(env)
        for title, xid in windows.items():
            tree = subprocess.check_output(["xwininfo", "-children", "-id", str(xid)],
                                           env=env, text=True, timeout=5)
            if at == xid or f" 0x{at:x} " in tree:
                return title

    def send(title, *inputs):
        """In one write, so that nothing waits between them."""
        stream = streams[title]
        stream.process.stdin.write(b"".join(packet(INPUT, stream.generation, 1, i) for i in inputs))
        stream.process.stdin.flush()

    def tap(title, letter):
        send(title, key(ord(letter), 1), key(ord(letter), 0))

    barriers = iter(range(1000))

    def processed(title):
        text = f"switch barrier {next(barriers)}"
        streams[title].send(CLIPBOARD, payload=text.encode())
        settle(lambda: subprocess.run(
            ["xclip", "-selection", "clipboard", "-target", "UTF8_STRING", "-out"],
            env=env, capture_output=True, timeout=5).stdout == text.encode(),
            "the agent stopped processing messages")

    def click(title):
        send(title, motion(50, 60), button(1, 1), button(1, 0))
        settle(lambda: focused() == title, f"a click did not focus {title}")

    def arrives(title, *names):
        want = typed() + [(title, name) for name in names]
        def check():
            return len(typed()) >= len(want)
        settle(check, f"{title} was not typed {names}: {typed()}, focus on {focused()}")
        time.sleep(0.1)
        assert typed() == want, (typed(), want)

    other = None
    try:
        launch("1a" * 16, "one-first", "one-second")
        launch("2b" * 16, "two-only")
        click("one-first")
        tap("one-first", "a")
        arrives("one-first", "a")

        for title, how in (("one-second", "of one application"), ("two-only", "of another")):
            before = typed()
            # The first key, and what follows right behind it.
            send(title, *(key(ord(c), p) for c in "bcd" for p in (1, 0)))
            settle(lambda: len(typed()) >= len(before) + 3, f"keys for {title} were dropped: {typed()}")
            assert typed()[len(before):] == [(title, c) for c in "bcd"], typed()
            assert focused() == title
            print(f"typing follows a switch between windows {how}")

        # A modifier is often the first key, and must still be held for the next.
        before = typed()
        send("one-first", key(0xffe1, 1), key(ord("E"), 1), key(ord("E"), 0), key(0xffe1, 0))
        settle(lambda: len(typed()) >= len(before) + 2, f"a shortcut was lost: {typed()}")
        assert typed()[len(before):] == [("one-first", "Shift_L"), ("one-first", "E")], typed()

        # A key held since before the focus moved does not take it back.
        send("one-first", key(ord("x"), 1))
        arrives("one-first", "x")
        set_focus(env, windows["two-only"])
        processed("one-first")
        before = typed()
        send("one-first", key(ord("x"), 1), key(ord("x"), 1))
        processed("one-first")
        time.sleep(0.3)
        assert focused() == "two-only" and typed() == before, (focused(), typed()[len(before):])
        send("one-first", key(ord("x"), 0))
        tap("one-first", "f")
        arrives("one-first", "f")
        print("only a new press takes the keyboard")

        # A window nobody streams was focused on the guest itself.
        other = Events(env, work, "blood-switch-unstreamed", "200x150+600+400")
        settle(lambda: other.xid in client_list(env), "window is not managed")
        set_focus(env, other.xid)
        before = typed()
        tap("one-second", "g")
        processed("one-second")
        time.sleep(0.3)
        assert get_focus(env) == other.xid and typed() == before, (get_focus(env), typed()[len(before):])
        assert not other.records("KeyPress"), "another window was typed into"
        print("typing does not take the keyboard from a window that is not streamed")

        # One that is not shown stays as a click would leave it.
        click("one-first")
        subprocess.run(["xdotool", "windowminimize", "--sync", str(windows["two-only"])],
                       env=env, check=True, timeout=5)
        before = typed()
        tap("two-only", "h")
        processed("two-only")
        time.sleep(0.3)
        assert focused() == "one-first" and typed() == before, (focused(), typed()[len(before):])
        print("typing does not restore a minimised window")

        # A stream that is gone, however it went, no longer counts.
        streams["one-second"].process.kill()
        streams.pop("one-second").process.wait(timeout=5)
        set_focus(env, windows["one-second"])
        before = typed()
        tap("one-first", "i")
        processed("one-first")
        time.sleep(0.3)
        assert focused() == "one-second" and typed() == before, (focused(), typed()[len(before):])
        print("a window whose stream has ended keeps the keyboard")
    finally:
        for stream in streams.values():
            stream.process.kill()
            stream.process.wait(timeout=5)
        for app in apps:
            app.kill()
            app.wait(timeout=5)
        if other:
            other.stop()


# Openbox without mouse bindings. Like Hyprland, it then leaves the focus alone
# when a window is clicked through XTEST.
NO_CLICK_FOCUS = """<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc"><mouse></mouse></openbox_config>
"""


def file_lock(kind):
    """A struct flock over a whole file."""
    return struct.pack("hhqqi", kind, os.SEEK_SET, 0, 0, 0)


def mark_is_live(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        found = fcntl.fcntl(fd, fcntl.F_OFD_GETLK, file_lock(fcntl.F_WRLCK))
    finally:
        os.close(fd)
    return struct.unpack("hhqqi", found)[0] != fcntl.F_UNLCK


def check_marked_focus(env, state, wm, target, desktop, processed, unfocus, mode, tap, typed, calls, actions, raised):
    """Under Hyprland the compositor says where the keyboard is, and it moves for
    a new key press only from a window marked there as streamed."""
    wm.send_signal(signal.SIGCONT)
    set_focus(env, target.xid)
    stream = desktop()
    marks = Path(state, "omsubsys-streamed")
    own = marks / f"test_{target.xid:x}"
    processed(stream)
    assert mark_is_live(own), "the streamed window was not marked"
    assert marks.stat().st_mode & 0o777 == 0o700

    def press(letter, locked=False):
        Path(state, "focus").write_text(
            '{\n    "address": "0x999",\n    "xwayland": false\n}\n\n\n'
            f'{{\n    "locked": {str(locked).lower()}\n}}')
        unfocus()
        mode("ok")
        tap(stream, letter)
        processed(stream)

    def stayed(letter, why):
        time.sleep(0.2)
        processed(stream)
        assert calls() == 0 and get_focus(env) == 0 and not typed(letter), why

    press("f")
    stayed("f", "a window nobody streams lost the keyboard")
    held = os.open(marks / "test_999", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.fcntl(held, fcntl.F_OFD_SETLK, file_lock(fcntl.F_RDLCK))
    press("g", locked=True)
    stayed("g", "the focus moved under a session lock")
    press("h")
    settle(lambda: typed("h"), "a key did not follow a switch from a Wayland window")
    assert actions() == raised, actions()
    os.close(held)
    press("i")
    stayed("i", "a mark nobody holds still counted")
    assert stream.close() == 0
    assert not mark_is_live(own), "the mark outlived its agent"
    Path(state, "focus").unlink()
    print("typing follows a switch from a streamed Wayland window, and from no other")


def check_click_focus(env, work, wm):
    """Under Hyprland a click gives an unfocused desktop window the keyboard."""
    wm.terminate()
    wm.wait(timeout=5)
    state = Path(work, "click-focus")
    state.mkdir()
    Path(state, "hyprctl").write_text(HYPRCTL)
    Path(state, "hyprctl").chmod(0o755)
    Path(state, "rc.xml").write_text(NO_CLICK_FOCUS)
    env = dict(env, PATH=f"{state}:{env['PATH']}", HYPR_TEST_DIR=str(state))
    hyprland = dict(env, HYPRLAND_INSTANCE_SIGNATURE="test")
    log = Path(state, "log")
    token = "cd" * 16

    def mode(name):
        Path(state, "mode").write_text(name)
        log.write_text("")

    def calls():
        return log.read_text().splitlines().count("call")

    wm = spawn_logged(env, ["openbox", "--config-file", str(Path(state, "rc.xml"))],
                      os.path.join(work, "openbox-click.log"))
    target = other = None
    try:
        settle(lambda: b"window id #" in subprocess.run(
            ["xprop", "-root", "_NET_SUPPORTING_WM_CHECK"], env=env, capture_output=True,
            timeout=3).stdout, "Openbox did not restart")
        target = Events(dict(env, X11_BRIDGE_LAUNCH_ID=token), work, "blood-click", "200x150+300+200")
        other = Events(env, work, "blood-elsewhere", "200x150+700+50")
        settle(lambda: {target.xid, other.xid} <= set(client_list(env)), "windows are not managed")
        time.sleep(0.5)
        info = subprocess.check_output(["xwininfo", "-id", str(target.xid)], env=env, text=True, timeout=5)
        x, y, width, height = (int(re.search(rf"{name}:\s+(-?\d+)", info).group(1)) for name in
                               ("Absolute upper-left X", "Absolute upper-left Y", "Width", "Height"))
        Path(state, "state.lua").write_text(
            "local monitor = {name = 'one', x = 0, y = 0, width = 4000, height = 4000, scale = 1, transform = 0}\n"
            "return {monitors = {monitor}, forced = false, scale = 1, windows = {"
            f"{{xid = {target.xid}, pid = {target.process.pid}, title = 'blood-click', xwayland = true,"
            f" mapped = true, floating = true, fullscreen = 0, at = {{x = {x}, y = {y}}},"
            f" size = {{x = {width}, y = {height}}}, monitor = monitor}}}}}}")
        raised = [f"focus {target.xid}", f"raise {target.xid}"]

        def attach(command=None, session=hyprland):
            mode("ok")
            stream = Stream(session, target.xid, allow_input=True, command=command)
            stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
            stream.frame()
            return stream

        def desktop(session=hyprland):
            return attach([BLOOD_AGENT, "--desktop", "attach", token, str(target.xid)], session)

        barriers = iter(range(1000))

        def processed(stream):
            text = f"click barrier {next(barriers)}"
            stream.send(CLIPBOARD, payload=text.encode())
            settle(lambda: subprocess.run(
                ["xclip", "-selection", "clipboard", "-target", "UTF8_STRING", "-out"],
                env=env, capture_output=True, timeout=5).stdout == text.encode(),
                "the agent stopped processing messages")

        def unfocus():
            """No X11 focus, as when a Wayland window has the keyboard."""
            # Openbox would take the focus straight back.
            wm.send_signal(signal.SIGSTOP)
            set_focus(env, 0)

        def typed(letter):
            return sum(f"keysym 0x{ord(letter):x}, {letter}" in r for r in target.records("KeyRelease"))

        def tap(stream, letter):
            stream.send(INPUT, payload=key(ord(letter), 1))
            stream.send(INPUT, payload=key(ord(letter), 0))

        def actions():
            return [line for line in log.read_text().splitlines() if line != "call"]

        stream = desktop()
        unfocus()
        mode("ok")
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=button(1, 1))
        processed(stream)
        time.sleep(0.2)
        processed(stream)
        assert button_down(env, 1), "focusing lost the held button"
        stream.send(INPUT, payload=button(1, 0))
        tap(stream, "a")
        settle(lambda: typed("a"), "a key did not arrive after a click on an unfocused window")
        assert get_focus(env) == target.xid
        assert calls() == 1 and actions() == raised, log.read_text()
        print("a click focuses an unfocused window and typing follows")

        mode("ok")
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        processed(stream)
        assert calls() == 0, "hyprctl was called for a focused window"
        wm.send_signal(signal.SIGCONT)
        set_focus(env, other.xid)
        mode("ok")
        # No motion: the agent still knows where the pointer is.
        stream.send(INPUT, payload=button(3, 1))
        stream.send(INPUT, payload=button(3, 0))
        tap(stream, "b")
        settle(lambda: typed("b"), "a right click did not focus the window")
        assert calls() == 1, log.read_text()
        print("only an unfocused window is focused, once a press")

        unfocus()
        mode("ok")
        stream.send(INPUT, payload=motion(60, 70))
        for number in (4, 5):
            stream.send(INPUT, payload=button(number, 1))
            stream.send(INPUT, payload=button(number, 0))
        stream.send(INPUT, payload=button(1, 0))
        tap(stream, "c")
        processed(stream)
        assert calls() == 0 and get_focus(env) == 0 and not typed("c"), log.read_text()
        print("motion, scrolling, releases and keys do not focus")

        mode("late")
        data = b"".join(packet(INPUT, stream.generation, 1, payload) for payload in
                        (button(1, 1), button(1, 0), key(ord("d"), 1), key(ord("d"), 0)))
        stream.process.stdin.write(data)
        stream.process.stdin.flush()
        settle(lambda: typed("d"), "a key sent with the click was lost")
        print("a key right behind the click waits for the focus")

        for failure in ("fail", "refuse"):
            unfocus()
            mode(failure)
            presses = len(target.records("ButtonPress"))
            stream.send(INPUT, payload=button(1, 1))
            processed(stream)
            # A second button while one is held asks for nothing.
            stream.send(INPUT, payload=button(3, 1))
            processed(stream)
            assert button_down(env, 1) and button_down(env, 3), f"{failure}: the click was lost"
            stream.send(INPUT, payload=button(3, 0))
            stream.send(INPUT, payload=button(1, 0))
            tap(stream, "e")
            processed(stream)
            settle(lambda: len(target.records("ButtonPress")) == presses + 2, f"{failure}: no click")
            assert calls() == 1 and actions() == [], log.read_text()
            assert get_focus(env) == 0 and not typed("e")
        mode("hang")
        for _ in range(2):
            stream.send(INPUT, payload=button(1, 1))
            processed(stream)
            assert button_down(env, 1), "a stuck hyprctl lost the click"
            stream.send(INPUT, payload=button(1, 0))
        processed(stream)
        assert calls() == 1, "a stuck hyprctl was called again"
        assert stream.close() == 0
        print("a failed or paused hyprctl leaves the click as it was")

        wm.send_signal(signal.SIGCONT)
        set_focus(env, target.xid)
        stream = desktop()
        stream.send(INPUT, payload=motion(50, 60))
        processed(stream)
        # The focus loss and the press are both waiting when the agent wakes.
        stream.process.send_signal(signal.SIGSTOP)
        unfocus()
        mode("ok")
        stream.send(INPUT, payload=button(1, 1))
        stream.process.send_signal(signal.SIGCONT)
        processed(stream)
        time.sleep(0.2)
        processed(stream)
        assert button_down(env, 1), "an earlier focus loss released a new press"
        assert calls() == 1 and get_focus(env) == target.xid, log.read_text()
        stream.send(INPUT, payload=button(1, 0))
        assert stream.close() == 0
        print("a focus loss still queued does not release the next press")

        # One slow focus change does not end the waiting for later clicks.
        wm.send_signal(signal.SIGCONT)
        set_focus(env, target.xid)
        stream = desktop()
        unfocus()
        mode("very late")
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        settle(lambda: get_focus(env) == target.xid, "focus never arrived")
        time.sleep(0.3)
        processed(stream)
        unfocus()
        mode("late")
        stream.process.stdin.write(b"".join(
            packet(INPUT, stream.generation, 1, payload)
            for payload in (button(1, 1), button(1, 0), key(ord("s"), 1), key(ord("s"), 0))))
        stream.process.stdin.flush()
        settle(lambda: typed("s"), "a key after a click was lost once focus had been slow")
        assert stream.close() == 0
        print("focus that was once slow is waited for again")

        check_marked_focus(env=env, state=state, wm=wm, target=target, desktop=lambda: desktop(
            dict(hyprland, XDG_RUNTIME_DIR=str(state))), processed=processed, unfocus=unfocus, mode=mode,
            tap=tap, typed=typed, calls=calls, actions=actions, raised=raised)

        stream = desktop()
        unfocus()
        mode("ignore")
        stream.send(INPUT, payload=motion(50, 60))
        clicks = b"".join(packet(INPUT, stream.generation, 1, button(1, pressed))
                          for _ in range(10) for pressed in (1, 0))
        began = time.monotonic()
        stream.process.stdin.write(clicks)
        stream.process.stdin.flush()
        processed(stream)
        took = time.monotonic() - began
        # Ten calls of 0.1 s and one wait of 0.2 s, not ten waits.
        assert calls() == 10 and took < 2.4, f"{calls()} calls in {took:.1f} s"
        stream.process.stdin.write(clicks * 5)
        stream.process.stdin.flush()
        time.sleep(0.3)
        began = time.monotonic()
        stream.process.send_signal(signal.SIGTERM)
        assert stream.process.wait(timeout=30) == 0, stream.process.returncode
        assert time.monotonic() - began < 2, f"SIGTERM took {time.monotonic() - began:.1f} s"
        assert not button_down(env, 1), "a button stayed down"
        stream.close()
        print("focus that never comes is waited for once, and a signal ends the stream")

        # Focus too deep to count raises no usable event, so only the regular
        # check releases the key. The pointer position is kept there too.
        wm.send_signal(signal.SIGCONT)
        set_focus(env, target.xid)
        stream = desktop()
        deep = subprocess.Popen([sys.executable, "-I", "-c", DEEP, str(target.xid)], env=env,
                                stdout=subprocess.PIPE, text=True)
        deepest = int(deep.stdout.readline())
        shift = int(server_query(env, (
            "x.XKeysymToKeycode.restype=c.c_ubyte; print(x.XKeysymToKeycode(d,c.c_ulong(0xffe1)))")))
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=key(0xffe1, 1))
        processed(stream)
        assert key_down(env, shift), "shift is not held"
        set_focus(env, deepest)
        settle(lambda: not key_down(env, shift), "focus deeper than the walk kept the key down")
        set_focus(env, target.xid)
        mode("ok")
        stream.send(INPUT, payload=button(1, 1))
        processed(stream)
        assert button_down(env, 1) and calls() == 0, "the pointer position was forgotten"
        stream.send(INPUT, payload=button(1, 0))
        assert stream.close() == 0
        deep.terminate()
        deep.wait(timeout=5)
        deep.stdout.close()
        print("the regular focus check releases keys and keeps the pointer position")

        # Without Hyprland a focus loss still forgets it.
        set_focus(env, target.xid)
        stream = desktop(env)
        stream.send(INPUT, payload=motion(50, 60))
        processed(stream)
        set_focus(env, other.xid)
        processed(stream)
        stream.send(INPUT, payload=button(1, 1))
        processed(stream)
        assert not button_down(env, 1), "another desktop pressed at a forgotten position"
        assert stream.close() == 0
        print("other desktops press only after a new motion")

        # A menu's window is unmapped when it closes and mapped again later.
        wm.send_signal(signal.SIGCONT)
        set_focus(env, target.xid)
        stream = desktop(env)
        subprocess.run(["xdotool", "windowunmap", "--sync", str(target.xid)], env=env, check=True, timeout=5)
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        time.sleep(0.5)
        assert stream.process.poll() is None, "input for an unmapped window ended the stream"
        assert not button_down(env, 1), "a button was pressed for an unmapped window"
        subprocess.run(["xdotool", "windowmap", "--sync", str(target.xid)], env=env, check=True, timeout=5)
        time.sleep(0.5)
        presses = len(target.records("ButtonPress"))
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=button(1, 1))
        stream.send(INPUT, payload=button(1, 0))
        settle(lambda: len(target.records("ButtonPress")) > presses, "the mapped window was not clicked")
        assert stream.close() == 0
        print("input for an unmapped window is dropped and the stream carries on")

        wm.send_signal(signal.SIGCONT)
        set_focus(env, target.xid)
        stream = attach()
        unfocus()
        stream.send(INPUT, payload=motion(50, 60))
        stream.send(INPUT, payload=button(1, 1))
        processed(stream)
        assert calls() == 0 and not button_down(env, 1), "--window mode changed"
        assert stream.close() == 0
        print("--window mode does not focus on click")
    finally:
        wm.send_signal(signal.SIGCONT)
        for window in (target, other):
            if window:
                window.stop()
        wm.terminate()
        wm.wait(timeout=5)


# Stands in for Chromium: drops its environment and locks its data directory.
CHROMIUM = """#!/bin/sh
for arg; do
    case "$arg" in --user-data-dir=*) profile=${arg#*=} ;; esac
done
echo "$0 $*" > "$BROWSER_TEST_DIR/args"
mkdir -p "$profile"
ln -sfn "$(cat /proc/sys/kernel/hostname)-$$" "$profile/SingletonLock"
name=app
[ -e "$BROWSER_TEST_DIR/generic" ] && name="chromium ($profile)"
exec env -i DISPLAY="$DISPLAY" XAUTHORITY="$XAUTHORITY" \\
    "$BROWSER_TEST_DIR/real/chromium" -name "$name" -title "${0##*/} window" \\
    -e sh -c "sleep 600" sh "--user-data-dir=$profile"
"""


# Detaches, so that its parent is gone, then keeps none of its environment, as
# Chromium's browser process does by overwriting it.
DETACHED = """import os, sys
if os.fork():
    os._exit(0)
keep = {name: os.environ[name] for name in ("DISPLAY", "XAUTHORITY")}
os.execve("/usr/bin/xterm", ["xterm", "-title", sys.argv[1], "-e", "sleep", "600"], keep)
"""


def check_detached(env, work):
    home = Path(work, "detached")
    apps = home / "data/applications"
    apps.mkdir(parents=True)
    (home / "app.py").write_text(DETACHED)
    for name in ("one", "two"):
        (apps / f"{name}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName={name}\nExec=python3 {home / 'app.py'} detached-{name}\n")
    env = dict(env, XDG_DATA_HOME=str(home / "data"), XDG_DATA_DIRS="/nowhere")
    one, two = "4" * 32, "5" * 32
    tokens = [digit * 32 for digit in "456789"]

    def attached(token, xid):
        stream = Stream(env, xid, allow_input=True, command=[BLOOD_AGENT, "--desktop", "attach", token, str(xid)])
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        return stream.close() == 0

    def refused(token, xid):
        return subprocess.run([BLOOD_AGENT, "--desktop", "attach", token, str(xid)],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode != 0

    def keepers():
        found = []
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                if b"\0--keep\0" in path.read_bytes() and any(
                        f"X11_BRIDGE_LAUNCH_ID={token}".encode() in (path.parent / "environ").read_bytes()
                        for token in tokens):
                    found.append(int(path.parent.name))
            except OSError:
                pass
        return found

    watches = []

    def watching(*args, **options):
        watches.append(Watch(env, *args, **options))
        return watches[-1]

    def stop_launches():
        for keeper in keepers():
            below = [keeper]
            for pid in below:
                below += [child for child, _ in children_of(pid)]
            for pid in reversed(below):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        for watch in watches:
            if watch.process.poll() is None:
                watch.process.kill()

    def close(xid):
        subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5, stdout=subprocess.DEVNULL)

    def zombies(pid):
        return [child for child, state in children_of(pid) if state == "Z"]

    (apps / "test.bus.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName=Bus\nDBusActivatable=true\nExec=python3 {home / 'app.py'} detached-bus\n")
    (apps / "plain.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Plain\nExec=xterm -title kept-alone -e sleep 600\n")

    stranger = subprocess.Popen(["xterm", "-title", "unrelated", "-e", "sleep", "600"], env=env)
    try:
        bus = watching("launch", "6" * 32, "test.bus.desktop")
        xid = bus.window()
        assert xid and xid == wait_for_title(env, "detached-bus"), "D-Bus activatable entry's window not reported"
        close(xid)
        settle(lambda: not keepers() and not zombies(bus.process.pid), "an exited keeper was left a zombie")
        assert bus.finish()[0] == 0
        settle(lambda: not keepers(), "a keeper outlived a D-Bus activatable entry")

        pair = [watching("launch", token, "one.desktop") for token in (one, two)]
        both = [watch.window() for watch in pair]
        assert all(both) and both[0] != both[1], f"launches at once: {both}"
        assert all(watch.window(timeout=1) is None for watch in pair), "a launch claimed the other's window"
        assert refused(one, both[1]) and refused(two, both[0])
        for watch, xid in zip(pair, both):
            close(xid)
            assert watch.finish()[0] == 0
        settle(lambda: not keepers(), "a keeper outlived its application")

        alone = watching("launch", one, "plain.desktop", preexec=deny_subreaper)
        xid = alone.window()
        assert xid and xid == wait_for_title(env, "kept-alone"), "not launched when prctl fails"
        close(xid)
        status, error = alone.finish()
        assert status == 0 and error == ("x11-bridge-agent: cannot keep this launch together; "
                                         "its windows are recognised by its mark alone\n"), error
        settle(lambda: not keepers(), "a keeper that adopts nothing stayed")

        first = watching("launch", one, "one.desktop")
        xid = first.window()
        assert xid and xid == wait_for_title(env, "detached-one"), "detached window not reported"
        second = watching("launch", two, "two.desktop")
        other = second.window()
        assert other and other == wait_for_title(env, "detached-two"), "second launch not reported"
        assert attached(one, xid)
        assert refused(one, other), "another launch's window was attached"
        assert refused(two, xid), "another launch's window was attached"
        assert refused(one, wait_for_title(env, "unrelated")), "an unrelated window was attached"
        assert first.window(timeout=1) is None, "an unrelated window was reported"
        # Hanging up leaves the applications and their keepers running.
        assert first.finish()[0] == 0 and second.finish()[0] == 0
        assert len(keepers()) == 2 and attached(one, xid), keepers()
        for window in (xid, other):
            subprocess.run(["xkill", "-id", str(window)], env=env, check=True, timeout=5, stdout=subprocess.DEVNULL)
        settle(lambda: not keepers(), "a keeper outlived its application")

        # The agent dies while a slow launcher is still running.
        (home / "bin").mkdir()
        (home / "bin/gio").write_text(f"#!/bin/sh\nsleep 3\nexec {shutil.which('gio')} \"$@\"\n")
        (home / "bin/gio").chmod(0o755)
        dying = Watch(dict(env, PATH=f"{home / 'bin'}:{env['PATH']}"), "launch", "7" * 32, "one.desktop")
        watches.append(dying)
        time.sleep(1)
        dying.process.kill()
        dying.process.wait(timeout=5)
        xid = wait_for_title(env, "detached-one")
        later = watching("watch", "7" * 32)
        assert later.window() == xid, "a launch whose agent died was lost"
        close(xid)
        assert later.finish()[0] == 0
        settle(lambda: not keepers(), "a keeper outlived its application")

        # A launch made from inside another keeps its windows.
        (home / "nest.py").write_text(
            "import subprocess, sys, time\n"
            "inner = subprocess.Popen([sys.argv[1], '--desktop', 'launch', sys.argv[2], 'one.desktop'],\n"
            "                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)\n"
            "time.sleep(600)\n")
        (apps / "nest.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=Nest\nExec=python3 {home / 'nest.py'} {BLOOD_AGENT} {'9' * 32}\n")
        outer = watching("launch", "8" * 32, "nest.desktop")
        xid = wait_for_title(env, "detached-one")
        assert outer.window(timeout=2) is None, "the outer launch claimed the inner launch's window"
        assert refused("8" * 32, xid) and attached("9" * 32, xid)
        close(xid)

        # Descent does not reach another user's process.
        if os.geteuid() == 0:
            cookie = home / "cookie"
            shutil.copy(env["XAUTHORITY"], cookie)
            cookie.chmod(0o644)
            for folder in (home, *home.parents):
                if str(folder).startswith(str(work)):
                    folder.chmod(0o711)
            (home / "other.py").write_text(DETACHED.replace(
                'os.execve(', 'keep["XAUTHORITY"] = sys.argv[2]\nos.setuid(65534)\nos.execve('))
            (apps / "other.desktop").write_text(
                f"[Desktop Entry]\nType=Application\nName=Other\nExec=python3 {home / 'other.py'} other-user {cookie}\n")
            user = watching("launch", one, "other.desktop")
            xid = wait_for_title(env, "other-user")
            assert user.window(timeout=2) is None and refused(one, xid), "another user's window was accepted"
            close(xid)
        else:
            print("SKIPPED: another user's window (not root)")
    finally:
        stop_launches()
        stranger.terminate()
        stranger.wait(timeout=5)
    print("a detached application that drops its environment is still recognised")


# What a launched program can see of how it was started.
SEEN = """import json, os, sys
def link(fd):
    try:
        return os.readlink(f"/proc/self/fd/{fd}").split(":[")[0]
    except OSError:
        return None
pid = os.getpid()
json.dump({"env": open("/proc/self/environ", "rb").read().decode().split("\\0"), "argv": sys.argv[1:],
           "cwd": os.getcwd(), "fds": {fd: link(fd) for fd in os.listdir("/proc/self/fd") if link(fd)},
           "session leader": os.getsid(0) == pid, "group leader": os.getpgrp() == pid}, open(sys.argv[1], "w"))
"""
# Many detached processes that all exit at the same moment.
MANY = """import os, time
end = time.monotonic() + 2
for _ in range(200):
    child = os.fork()
    if not child:
        if os.fork():
            os._exit(0)
        time.sleep(max(0, end - time.monotonic()))
        os._exit(0)
    os.waitpid(child, 0)
time.sleep(600)
"""


def children_of(pid):
    """(process, state) for each child."""
    found = []
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            state, parent = path.read_text().rsplit(") ", 1)[1].split()[:2]
        except OSError:
            continue
        if int(parent) == pid:
            found.append((int(path.parent.name), state))
    return found


def keep(mode, argv, **options):
    """Start a keeper as the agent does, with the command in a pipe."""
    read, write = os.pipe()
    keeper = subprocess.Popen([BLOOD_AGENT, "--keep", mode, str(read)], pass_fds=(read,), **options)
    os.close(read)
    os.write(write, b"".join(arg.encode() + b"\0" for arg in argv))
    os.close(write)
    return keeper


def refuses_commands(env, home):
    """--keep takes nothing from the command line or the standard three."""
    made = home / "made"
    line = f"touch\0{made}\0".encode()
    (home / "command").write_bytes(line)

    def refused(args, **options):
        result = subprocess.run([BLOOD_AGENT, "--keep", *args], env=env, capture_output=True, timeout=10, **options)
        assert result.returncode == 2 and b"agent's own use" in result.stderr and not result.stdout, (args, result)
        assert not made.exists(), args

    for args in ([], ["touch", str(made)], ["wait", "touch", str(made)], ["wait"], ["wait", str(home / "command")]):
        refused(args, stdin=subprocess.DEVNULL)
    for mode in ("wait", "detach"):
        for where in ("0", "/proc/self/fd/0", "-1", "99"):
            refused([mode, where], input=line)
    for number in ("1", "2"):
        refused(["wait", number], input=line)
    # A file, and standard input again under another number.
    with open(home / "command", "rb") as file:
        refused(["wait", str(file.fileno())], pass_fds=(file.fileno(),), stdin=subprocess.DEVNULL)
    read, write = os.pipe()
    os.write(write, line)
    os.close(write)
    copy = os.dup(read)
    refused(["wait", str(copy)], stdin=read, pass_fds=(copy,))
    os.close(read)
    os.close(copy)
    print("--keep runs no command given to it from outside")


def check_keeper(env, work):
    home = Path(work, "keeper")
    home.mkdir()
    (home / "seen.py").write_text(SEEN)
    env = dict(env, X11_BRIDGE_TEST="a b=c", EMPTY="")

    def inherited():
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])

    def run(mode, argv):
        options = dict(env=env, cwd=home, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       start_new_session=True, preexec_fn=inherited)
        if mode is None:
            assert subprocess.run(argv, stdout=subprocess.DEVNULL, timeout=20, **options).returncode == 0
            return None
        keeper = keep(mode, argv, stdout=subprocess.PIPE, **options)
        return keeper.communicate(timeout=20)[0]

    refuses_commands(env, home)
    seen = {}
    for mode in (None, "wait", "detach"):
        out, status = home / f"seen.{mode}", home / f"status.{mode}"
        report = run(mode, ["python3", str(home / "seen.py"), str(out), "two words", ""])
        assert report in (None, b"y0"), report
        run(mode, ["cp", "/proc/self/status", str(status)])
        data = json.loads(out.read_text())
        data["argv"] = data["argv"][1:]
        # Signals 32 and 33 are glibc's own. It leaves them ignored in whatever it
        # spawns, as it did when the agent started applications itself.
        data["signals"] = {name: int(value, 16) & ~(0b11 << 31) for name, value in (
            line.split(":") for line in status.read_text().splitlines()
            if line.startswith(("SigBlk", "SigIgn", "SigCgt")))}
        seen[mode] = data
    for mode in ("wait", "detach"):
        for key, value in seen[None].items():
            assert seen[mode][key] == value, (mode, key, value, seen[mode][key])
    assert run("wait", ["false"]) == b"y1"
    print("a kept program sees what a directly started one sees, but for its parent")

    many = keep("detach", ["python3", "-c", MANY], env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, start_new_session=True)
    try:
        assert many.stdout.read(2) == b"y0"
        settle(lambda: len(children_of(many.pid)) > 100, "orphans were not adopted")
        settle(lambda: len(children_of(many.pid)) == 1, f"left: {children_of(many.pid)[:5]}")
        (left, state), = children_of(many.pid)
        assert state != "Z"
        os.kill(left, signal.SIGKILL)
        assert many.wait(timeout=5) == 0
    finally:
        many.kill()
        many.stdout.close()
    print("a keeper reaps many processes that exit at once")


def deny_subreaper():
    """A seccomp filter under which prctl(PR_SET_CHILD_SUBREAPER) fails."""
    number = {"x86_64": 157, "aarch64": 167}[os.uname().machine]

    class Instruction(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(Instruction))]

    code = (Instruction * 6)((0x20, 0, 0, 0), (0x15, 0, 3, number), (0x20, 0, 0, 16), (0x15, 0, 1, 36),
                             (0x06, 0, 0, 0x50001), (0x06, 0, 0, 0x7fff0000))
    libc = ctypes.CDLL(None, use_errno=True)
    program = Program(6, code)
    if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(program)):
        os._exit(97)


def check_app_owners(env, work):
    home = Path(work, "owners")
    tools, apps, real = home / "tools", home / "data/applications", home / "real"
    for path in (tools, apps, real):
        path.mkdir(parents=True)
    shutil.copy("/usr/bin/xterm", real / "chromium")
    for name in ("chromium", "omarchy-launch-webapp"):
        (tools / name).write_text(CHROMIUM)
    (tools / "omarchy-cmd-default-browser").write_text("#!/bin/sh\necho ${DEFAULT_BROWSER-chromium.desktop}\n")
    for path in tools.iterdir():
        path.chmod(0o755)
    env = dict(env, PATH=f"{tools}:{env['PATH']}", XDG_DATA_HOME=str(home / "data"),
               XDG_DATA_DIRS="/nowhere", BROWSER_TEST_DIR=str(home))

    def entry(name, command):
        (apps / name).write_text(f"[Desktop Entry]\nType=Application\nName={name}\nExec={command}\n")

    entry("chromium.desktop", "chromium %U")
    entry("site.desktop", "omarchy-launch-webapp https://site.test/")
    tokens = ["1" * 32, "2" * 32, "3" * 32]
    profiles = home / "data/omarchy-launchpad"

    def kill(xid):
        subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5, stdout=subprocess.DEVNULL)

    def attach(token, xid, name):
        stream = Stream(env, xid, allow_input=True,
                        command=[BLOOD_AGENT, "--desktop", "attach-app", token, str(xid), name])
        stream.send(HELLO, window=0, payload=struct.pack("<I", CONTROL))
        stream.frame()
        assert stream.close() == 0

    def rejected(token, xid, name):
        return subprocess.run([BLOOD_AGENT, "--desktop", "attach-app", token, str(xid), name],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode != 0

    browser = Watch(env, "open", tokens[0], "chromium.desktop")
    xid = browser.window()
    assert xid and xid == wait_for_title(env, "chromium window"), "Chromium window not reported"
    assert (home / "args").read_text().split() == [
        str(tools / "chromium"), "--ozone-platform=x11", f"--user-data-dir={profiles}/chromium"]
    site = Watch(env, "open", tokens[1], "site.desktop")
    page = site.window()
    assert page and page == wait_for_title(env, "omarchy-launch-webapp window"), "web app window not reported"
    assert (home / "args").read_text().split() == [
        str(tools / "omarchy-launch-webapp"), "https://site.test/", "--ozone-platform=x11",
        f"--user-data-dir={profiles}/webapps/site.desktop"]
    attach(tokens[0], xid, "chromium.desktop")
    attach(tokens[1], page, "site.desktop")
    assert rejected(tokens[0], page, "chromium.desktop"), "a web app window passed as the browser"
    assert rejected(tokens[1], xid, "site.desktop"), "a browser window passed as the web app"
    # A second launch finds the running browser instead of starting another.
    (home / "args").unlink()
    again = Watch(env, "open", tokens[2], "chromium.desktop")
    assert again.window() == xid, "the running browser was not found"
    assert again.window(timeout=1) is None, "a window was reported twice"
    assert not (home / "args").exists(), "a second browser was started"
    for watch in (again, browser, site):
        assert watch.finish()[0] == 0
    # A stale lock that now names another browser does not hand it over.
    lock = profiles / "chromium/SingletonLock"
    owned = os.readlink(lock)
    lock.unlink()
    lock.symlink_to(os.readlink(profiles / "webapps/site.desktop/SingletonLock"))
    assert rejected(tokens[2], page, "chromium.desktop"), "a stale lock matched another browser"
    lock.unlink()
    lock.symlink_to(owned)
    kill(page)
    kill(xid)

    # The web app's profile opened an ordinary browser window.
    (home / "generic").touch()
    popup = Watch(env, "launch", tokens[1], "site.desktop")
    page = wait_for_title(env, "omarchy-launch-webapp window")
    assert popup.window(timeout=2) is None, "a browser popup was reported as the web app"
    assert rejected(tokens[1], page, "site.desktop"), "a browser popup was streamed as the web app"
    assert popup.finish()[0] == 0
    kill(page)
    print("Chromium and web apps run in their own profiles")

    # Another default browser gets no Chromium options.
    entry("plain.desktop", "omarchy-launch-webapp https://plain.test/")
    (home / "args").unlink()
    other = Watch(dict(env, DEFAULT_BROWSER="firefox.desktop"), "launch", tokens[1], "plain.desktop")
    settle(lambda: (home / "args").exists() and (home / "args").read_text(), "web app was not launched")
    assert "--user-data-dir" not in (home / "args").read_text()
    other.finish()

    check_appimage(env, home, entry, rejected, attach)


def check_appimage(env, home, entry, rejected, attach):
    """A file system server named like an AppImage, serving one program."""
    image, inside, mount = home / "Fixture.AppImage", home / "inside", home / "mount"
    shutil.copy(shutil.which("bindfs"), image)
    inside.mkdir()
    mount.mkdir()
    shutil.copy("/usr/bin/xev", inside / "Fixture")
    entry("fixture.desktop", f"{image} --no-sandbox %U")
    server = subprocess.Popen([image, "-f", inside, mount], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while not (mount / "Fixture").exists() and server.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if not (mount / "Fixture").exists():
            print("SKIPPED: AppImage ownership (no FUSE mounts here)")
            return
        details = "".join(path.read_text() for path in Path(f"/proc/{server.pid}/fdinfo").iterdir())
        if "fuse_connection:" not in details:
            print("SKIPPED: AppImage ownership (this kernel does not report FUSE connections)")
            return
        # The same program outside the image must not match.
        copy = subprocess.Popen([inside / "Fixture", "-name", "blood-copy"], env=env, stdout=subprocess.DEVNULL)
        stray = wait_for_title(env, "blood-copy")
        running = subprocess.Popen([mount / "Fixture", "-name", "blood-image"], env=env, stdout=subprocess.DEVNULL)
        xid = wait_for_title(env, "blood-image")
        found = Watch(env, "open", "4" * 32, "fixture.desktop")
        assert found.window() == xid, "the running AppImage was not found"
        assert found.window(timeout=1) is None, "a window outside the AppImage was reported"
        assert found.finish()[0] == 0
        attach("4" * 32, xid, "fixture.desktop")
        assert rejected("4" * 32, stray, "fixture.desktop"), "a window outside the AppImage was streamed"
        for process in (running, copy):
            process.terminate()
            process.wait(timeout=5)
        print("AppImage windows are matched to their image")
    finally:
        subprocess.run(["umount", "-l", mount], stderr=subprocess.DEVNULL)
        server.terminate()
        server.wait(timeout=5)


def children_of(pid):
    """The process IDs and states of a process's children, zombies included."""
    found = []
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = stat.read_text().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[1]) == pid:
            found.append((int(stat.parent.name), fields[0]))
    return found


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def check_launching(env, work):
    """What launching leaves behind: processes, descriptors and hangs."""
    home, tools = Path(work, "launching"), Path(work, "launching/tools")
    applications = home / "data/applications"
    applications.mkdir(parents=True)
    tools.mkdir()
    env = dict(env, XDG_DATA_HOME=str(home / "data"), XDG_DATA_DIRS="/nowhere")
    token = "ef" * 16
    report = home / "descriptors"
    script = home / "app"
    script.write_text(f"#!/bin/sh\nls -l /proc/$$/fd > {report}\n"
                      "exec xev -name blood-reaped -geometry 200x150+300+200\n")
    script.chmod(0o755)
    (applications / "bus.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName=Bus\nDBusActivatable=true\nExec={script}\n")
    (applications / "stuck.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Stuck\nExec=true\n")

    # Closing a D-Bus application leaves no zombie while the agent runs on.
    # The agent's parent also hands it a descriptor that survives exec.
    secret = os.open(home / "parents-file", os.O_CREAT | os.O_RDONLY, 0o600)
    bus = Watch(env, "launch", token, "bus.desktop", pass_fds=(secret,))
    os.close(secret)
    xid = bus.window()
    assert "parents-file" not in report.read_text(), report.read_text()
    assert xid and children_of(bus.process.pid), "nothing was launched"
    subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5,
                   stdout=subprocess.DEVNULL)
    deadline = time.monotonic() + 2.5
    while children_of(bus.process.pid):
        assert time.monotonic() < deadline, f"left behind: {children_of(bus.process.pid)}"
        time.sleep(0.05)
    assert bus.process.poll() is None, "the agent ended before the check"
    assert bus.finish()[0] == 0
    print("a closed D-Bus application is reaped")

    # Stand-ins that hang. gio's also starts an application, which must survive.
    def stand_in(name, body):
        path = tools / name
        path.write_text(f"#!/bin/sh\necho $$ > {home}/{name}.pid\n{body}exec sleep 600\n")
        path.chmod(0o755)

    stand_in("systemd-run", "")
    stand_in("gio", f"sleep 600 >/dev/null 2>&1 &\necho $! > {home}/app.pid\n")
    env = dict(env, PATH=f"{tools}:{env['PATH']}")
    remote = dict(env)
    del remote["DISPLAY"]
    for helper, session, args, limit in (("systemd-run", remote, ["list"], 10),
                                         ("gio", env, ["launch", token, "stuck.desktop"], 30)):
        began = time.monotonic()
        result = subprocess.run([BLOOD_AGENT, "--desktop", *args], env=session, stdin=subprocess.PIPE,
                                capture_output=True, timeout=limit + 15)
        took = time.monotonic() - began
        assert result.returncode == 1 and helper.encode() in result.stderr and b"seconds" in result.stderr, result
        assert limit - 1 < took < limit + 5, (helper, took)
        assert not Path(f"/proc/{(home / (helper + '.pid')).read_text().strip()}").exists(), f"{helper} was left"
    # The launcher has started something, then its keeper stops answering.
    stand_in("gio", f"sleep 600 >/dev/null 2>&1 &\necho $! > {home}/started.pid\nkill -STOP $PPID\nsleep 600\n")
    began = time.monotonic()
    result = subprocess.run([BLOOD_AGENT, "--desktop", "launch", token, "stuck.desktop"], env=env,
                            stdin=subprocess.PIPE, capture_output=True, timeout=60)
    took = time.monotonic() - began
    assert result.returncode == 1 and b"did not answer within 35 seconds" in result.stderr, result
    assert 34 < took < 40, took
    assert not alive(int((home / "gio.pid").read_text())), "the hung launcher was left"
    started = int((home / "started.pid").read_text())
    assert alive(started), "what the launcher had started was stopped"
    os.kill(started, signal.SIGKILL)
    # Neither gio that cannot be run nor a keeper that dies is a time limit.
    missing = subprocess.run([BLOOD_AGENT, "--desktop", "launch", token, "stuck.desktop"],
                             env=dict(env, PATH="/nowhere"), stdin=subprocess.PIPE, capture_output=True, timeout=20)
    assert (missing.returncode, missing.stderr) == (1, b"x11-bridge-agent: cannot start gio\n"), missing
    stand_in("gio", "kill -KILL $PPID\n")
    crashed = subprocess.run([BLOOD_AGENT, "--desktop", "launch", token, "stuck.desktop"],
                             env=env, stdin=subprocess.PIPE, capture_output=True, timeout=20)
    assert crashed.returncode == 1 and b"ended before gio finished" in crashed.stderr, crashed
    os.kill(int((home / "gio.pid").read_text()), signal.SIGKILL)
    print("a hung or dead keeper and a missing gio are reported as such")
    application = int((home / "app.pid").read_text())
    assert alive(application), "the launched application was killed with gio"
    os.kill(application, signal.SIGKILL)
    print("hung launch helpers are stopped, and what they started is not")


def check_wayland(env, work):
    """Wayland windows, agent choices and terminal launches, with stand-ins for
    hyprctl, systemd-run, Omarchy and the streaming agent."""
    home = Path(work, "wayland")
    tools, data, runtime = home / "tools", home / "data", home / "runtime"
    applications = data / "applications"
    for folder in (tools, applications, runtime):
        folder.mkdir(parents=True)

    def program(path, body):
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    listing = home / "clients.json"

    def show(*windows):
        fresh = home / "clients.new"
        fresh.write_text(json.dumps([dict(
            {"mapped": True, "hidden": False, "xwayland": False, "title": "t"}, **w) for w in windows]))
        fresh.rename(listing)

    manager = {"PATH": f"{tools}:/usr/bin:/bin", "FROM_MANAGER": "yes", "HOME": str(home),
               "XDG_DATA_HOME": str(data), "XDG_DATA_DIRS": "/nowhere", "DISPLAY": DISPLAY,
               "XAUTHORITY": env["XAUTHORITY"], "XDG_RUNTIME_DIR": str(runtime),
               "HYPRLAND_INSTANCE_SIGNATURE": "fixture", "WAYLAND_DISPLAY": "wayland-9"}
    (home / "manager.env").write_text("".join(f"{k}={v}\0" for k, v in manager.items()))
    program(tools / "systemd-run", f"cat {home}/manager.env\n")
    program(tools / "hyprctl", f"cat {listing}\n")
    # A terminal launcher: records its environment and stays, unless told to fail.
    program(tools / "omarchy-launch-tui",
            f'[ -e {home}/broken ] && {{ printf "first\\n\\033[31mopencode is not installed\\033[0m\\n" >&2; exit 1; }}\n'
            f"env > {home}/env.$$\nmv {home}/env.$$ {home}/launched.$$\nexec sleep 600\n")
    program(tools / "omarchy-agent", f"exec {tools}/omarchy-launch-tui\n")
    program(tools / "omarchy-default-agent",
            f'case "$1" in\n'
            f'"") cat {home}/default 2>/dev/null; true ;;\n'
            f'--help) echo "Usage: omarchy-default-agent <claude|codex>"; exit 1 ;;\n'
            f'*) echo "$1" > {home}/default; exec omarchy-agent ;;\nesac\n')

    def entry(name, body):
        (applications / name).write_text(f"[Desktop Entry]\nType=Application\nName={name}\n{body}")

    entry("herdr.desktop", "Exec=omarchy-launch-tui\nStartupWMClass=org.omarchy.herdr\n")
    entry("agent.desktop", "Exec=omarchy-agent --pick\nStartupWMClass=org.omarchy.agent\n"
          "X-Omarchy-Dock-Click=new\n")

    ssh = dict(env, XDG_DATA_HOME=str(data), XDG_DATA_DIRS="/nowhere", XDG_RUNTIME_DIR=str(runtime),
               PATH=f"{tools}:{env['PATH']}", SSH_CONNECTION="a b c d", HYPRLAND_INSTANCE_SIGNATURE="fixture",
               WAYLAND_DISPLAY="wayland-9")
    opted = dict(ssh, X11_BRIDGE_WAYLAND="1")
    token, other = "12" * 16, "34" * 16
    processes = []

    def launched():
        """The next process the launcher started, with its environment."""
        settle(lambda: list(home.glob("launched.*")), "nothing was launched")
        path = next(iter(home.glob("launched.*")))
        pid = int(path.suffix[1:])
        variables = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        path.unlink()
        processes.append(pid)
        return pid, variables

    def window(number, pid, kind):
        return {"address": f"0x55aa{number:08x}", "pid": pid, "class": f"org.omarchy.{kind}"}

    def desktop(*args, env=opted, command=BLOOD_AGENT):
        return subprocess.run([command, "--desktop", *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60)

    # A copy of the agent with a stand-in for the Wayland one beside it.
    installed = home / "installed"
    installed.mkdir()
    shutil.copy(BLOOD_AGENT, installed / "x11-bridge-agent")
    agent = str(installed / "x11-bridge-agent")

    try:
        show()
        watch = Watch(opted, "open", token, "herdr.desktop")
        first, variables = launched()
        assert variables["X11_BRIDGE_LAUNCH_ID"] == token and variables["FROM_MANAGER"] == "yes", variables
        assert not {"GDK_BACKEND", "QT_QPA_PLATFORM", "SSH_CONNECTION", "X11_BRIDGE_WAYLAND"} & set(variables), variables
        show(window(1, first, "herdr"), dict(window(2, first, "herdr"), xwayland=True))
        assert watch.line() == "wl:1"
        assert watch.line(timeout=1) is None, "announced twice"
        show()
        status, error = watch.finish()
        assert status == 0, error
        assert not list(runtime.iterdir()), "the launch log was left"
        print("Wayland windows of a launch are reported")

        show(window(1, first, "herdr"))
        watch = Watch(opted, "watch", token)
        assert watch.line() == "wl:1" and watch.finish()[0] == 0

        missing = desktop("attach-app", token, "wl:1", "herdr.desktop", command=agent)
        assert missing.returncode == 1 and b"Set up access" in missing.stderr, missing
        program(installed / "wayland-bridge-agent", 'echo "$@"\n')
        handed = desktop("attach-app", token, "wl:1", "herdr.desktop", command=agent)
        assert handed.stdout.decode().split() == [
            "--wayland-display", "wayland-9", "--instance", "fixture", "--window", "1",
            "--pid", str(first), "--allow-input"], handed
        for args in (["attach-app", other, "wl:2", "herdr.desktop"], ["attach-app", token, "wl:1", "agent.desktop", "x"],
                     ["attach", other, "wl:1"], ["attach-app", token, "wl:x", "herdr.desktop"]):
            assert desktop(*args, command=agent).returncode == 1, args
        old = desktop("attach-app", token, "wl:1", "herdr.desktop", env=ssh, command=agent)
        assert old.stderr == b"x11-bridge-agent: invalid window identity\n", old
        old = desktop("open-agent", token, "agent.desktop", "claude", env=ssh)
        assert old.stderr == b"x11-bridge-agent: invalid desktop operation\n", old
        print("a Wayland window is handed to the Wayland agent")

        # Another launch of a running application shows it and starts nothing.
        watch = Watch(opted, "open", other, "herdr.desktop")
        assert watch.line() == "wl:1"
        assert desktop("attach-app", other, "wl:1", "herdr.desktop", command=agent).returncode == 0
        assert not list(home.glob("launched.*")), "a second copy was launched"
        assert watch.finish()[0] == 0
        print("open reuses a running Wayland application")

        # An entry whose Dock click opens another starts one instead.
        (home / "default").write_text("claude\n")
        show(window(3, first, "agent"))
        watch = Watch(opted, "open", other, "agent.desktop")
        assert watch.line() == "dock-new"
        second, variables = launched()
        show(window(3, first, "agent"), window(4, second, "agent"))
        assert watch.line() == "wl:4" and watch.line(timeout=1) is None
        refused = desktop("attach-app", other, "wl:3", "agent.desktop", command=agent)
        assert b"no longer belongs" in refused.stderr, refused
        assert watch.finish()[0] == 0
        print("an entry that opens another window is not reused")

        (home / "default").unlink()
        show()
        offered = desktop("open", token, "agent.desktop")
        assert (offered.returncode, offered.stdout) == (0, b"dock-new\nchoose\nagent\tclaude\nagent\tcodex\n"), offered
        for agent_id in ("gemini", "claude;true", "--help"):
            refused = desktop("open-agent", token, "agent.desktop", agent_id)
            assert refused.returncode == 1 and b"does not offer" in refused.stderr, refused
        assert desktop("open-agent", token, "herdr.desktop", "claude").returncode == 1
        assert not (home / "default").exists() and not list(home.glob("launched.*"))
        watch = Watch(opted, "open-agent", token, "agent.desktop", "codex")
        chosen, variables = launched()
        assert variables["X11_BRIDGE_LAUNCH_ID"] == token
        assert (home / "default").read_text() == "codex\n"
        show(window(5, chosen, "agent"))
        assert watch.line() == "wl:5"
        assert watch.finish()[0] == 0
        print("an agent is chosen when Omarchy has no default")

        show()
        (home / "broken").write_text("")
        watch = Watch(opted, "open", token, "agent.desktop")
        assert watch.line() == "dock-new"
        assert watch.line(timeout=30) is None
        status, error = watch.finish()
        assert (status, error) == (1, "x11-bridge-agent: No window appeared for this launch. "
                                      "Last message: opencode is not installed\n"), error
        assert not list(runtime.iterdir()), "the launch log was left"
        (home / "broken").unlink()
        print("a launch without a window says why")

        # Of several windows of a running application, the one last focused.
        show(dict(window(6, first, "herdr"), focusHistoryID=4), dict(window(7, first, "herdr"), focusHistoryID=1),
             dict(window(8, first, "herdr"), focusHistoryID=2))
        watch = Watch(opted, "open", other, "herdr.desktop")
        assert watch.line() == "wl:7" and watch.line(timeout=1) is None
        assert watch.finish()[0] == 0
        print("one window of a running Wayland application is shown")

        # A slow hyprctl neither starts a second copy nor hides a window.
        program(tools / "hyprctl", f"sleep 1\ncat {listing}\n")
        watch = Watch(opted, "open", other, "herdr.desktop")
        assert watch.line(timeout=10) == "wl:7" and not list(home.glob("launched.*"))
        assert watch.finish()[0] == 0
        program(tools / "hyprctl", f"sleep 3\ncat {listing}\n")
        (home / "default").write_text("claude\n")
        show()
        watch = Watch(opted, "open", token, "agent.desktop")
        assert watch.line() == "dock-new"
        slow, _ = launched()
        show(window(9, slow, "agent"))
        assert watch.line(timeout=40) == "wl:9", "a window behind a slow hyprctl was given up on"
        assert watch.finish()[0] == 0
        (home / "default").unlink()
        program(tools / "hyprctl", "exec sleep 600\n")
        unknown = desktop("open", token, "herdr.desktop")
        assert unknown.returncode == 1 and b"already open is unknown" in unknown.stderr, unknown
        assert not list(home.glob("launched.*"))
        program(tools / "hyprctl", f"cat {listing}\n")
        print("a slow hyprctl neither duplicates nor loses a window")

        # A terminal, and a chosen agent, that leave their parent and drop their environment.
        program(tools / "wipes",
                f"( env -i sh -c 'echo $$ > {home}/wiped.pid; exec /bin/sleep 600' >/dev/null 2>&1 & )\n")
        program(tools / "omarchy-launch-tui", f"exec {tools}/wipes\n")
        for number, args in ((11, ("open", token, "herdr.desktop")), (12, ("open-agent", token, "agent.desktop", "codex"))):
            (home / "default").unlink(missing_ok=True)
            (home / "wiped.pid").unlink(missing_ok=True)
            show()
            watch = Watch(opted, *args)
            settle(lambda: (home / "wiped.pid").exists() and (home / "wiped.pid").read_text(), "nothing was launched")
            wiped = int((home / "wiped.pid").read_text())
            processes.append(wiped)
            show(window(number, wiped, "herdr" if number == 11 else "agent"))
            assert watch.line() == f"wl:{number}", args
            assert watch.finish()[0] == 0
            os.kill(wiped, signal.SIGKILL)
        print("terminal entries and chosen agents are recognised after dropping their environment")

        # What a terminal writes is bounded, and never stops it.
        program(tools / "noisy",
                f"head -c 3000000 /dev/zero >&2 && echo ok > {home}/survived\nexec sleep 600\n")
        program(tools / "omarchy-launch-terminal", f"echo $$ > {home}/terminal.pid\nexec {tools}/noisy\n")
        entry("noisy.desktop", "Exec=omarchy-launch-terminal\nStartupWMClass=org.omarchy.noisy\n")
        show()
        watch = Watch(opted, "open", token, "noisy.desktop")
        settle(lambda: (home / "survived").exists(), "a chatty program was blocked or killed")
        terminal = int((home / "terminal.pid").read_text())
        processes.append(terminal)
        sizes = []
        for link in Path("/proc").glob("[0-9]*/fd/*"):
            try:
                if "x11-bridge-" in os.readlink(link):
                    sizes.append(os.stat(link).st_size)
            except OSError:
                pass
        assert sizes and max(sizes) <= 65536, sizes
        assert os.readlink(f"/proc/{terminal}/fd/2").startswith("pipe:")
        show(window(10, terminal, "noisy"))
        assert watch.line() == "wl:10" and watch.finish()[0] == 0
        print("a terminal's messages are bounded")

        # A browser that is already running takes the request and exits, so the
        # window belongs to a process without the launch's mark.
        running = 4000000
        program(tools / "hyprctl",
                f'if [ "$1" = eval ]; then printf "%s\\n" "$2" >> {home}/evals; echo ok; else cat {listing}; fi\n')
        program(tools / "google-chrome-stable", f'printf "%s\\n" "$@" > {home}/args.new; mv {home}/args.new {home}/args\n')
        entry("google-chrome.desktop", "Exec=google-chrome-stable %U\nStartupWMClass=google-chrome\n")
        theirs = {"address": "0x55aa00000020", "pid": running, "class": "google-chrome", "focusHistoryID": 0}
        chrome = dict(theirs, address="0x55aa00000021", focusHistoryID=1)
        show(theirs)
        watch = Watch(opted, "open", token, "google-chrome.desktop", command=agent)
        assert watch.line() == "dock-new"
        settle(lambda: (home / "args").exists(), "the browser was not asked for a window")
        asked = (home / "args").read_text().splitlines()
        (home / "args").unlink()
        marker = f"x11-bridge-{token}"
        assert asked[0] == "--new-window" and f"<title>{marker}</title>" in asked[1], asked
        # The person opens a window at the same moment.
        other_theirs = dict(theirs, address="0x55aa00000022")
        show(theirs, other_theirs, dict(chrome, title="about:blank", initialTitle=f"{marker} - Google Chrome"))
        assert watch.line() == "wl:33" and watch.line(timeout=1) is None
        recorded = (home / "evals").read_text()
        assert "address:0x55aa00000021" in recorded and f"+x11bridge-{token}" in recorded, recorded
        entry_tag = "x11bridge-app-" + b"google-chrome.desktop".hex()
        assert f"+{entry_tag}" in recorded, recorded
        assert watch.finish()[0] == 0
        show(theirs, dict(chrome, tags=[f"x11bridge-{token}"]))
        again = Watch(opted, "watch", token)
        assert again.line() == "wl:33" and again.line(timeout=1) is None and again.finish()[0] == 0
        assert desktop("attach-app", token, "wl:33", "google-chrome.desktop", command=agent).returncode == 0
        for args in (["attach-app", token, "wl:32", "google-chrome.desktop"],
                     ["attach-app", other, "wl:33", "google-chrome.desktop"]):
            assert b"no longer belongs" in desktop(*args, command=agent).stderr, args
        print("a running browser's new window is recognised, and no other")

        # The agent streaming it says which windows its consumer opened there.
        shown = dict(chrome, tags=[f"x11bridge-{token}"])
        popup = dict(theirs, address="0x55aa00000024", title="Sign in")
        directory = runtime / "omsubsys-streamed"
        directory.mkdir(mode=0o700, exist_ok=True)
        (home / "evals").unlink(missing_ok=True)
        with open(directory / "fixture_55aa00000021", "wb+", buffering=0) as mark:
            mark.write(struct.pack("<QQ", 0x55aa00000024, 0x55aa00000025))
            show(theirs, shown)
            watch = Watch(opted, "watch", token, command=agent)
            assert watch.line() == "wl:33"
            # Without a stream that holds the mark, it says nothing.
            show(theirs, shown, popup)
            assert watch.line(timeout=1) is None
            fcntl.fcntl(mark, fcntl.F_OFD_SETLK, struct.pack("hhqqi4x", fcntl.F_RDLCK, 0, 0, 0, 0))
            assert watch.line() == "wl:36"
            recorded = (home / "evals").read_text()
            assert "address:0x55aa00000024" in recorded and f"+x11bridge-{token}" in recorded, recorded
            assert "x11bridge-app-" not in recorded and "0x55aa00000020" not in recorded, recorded
            # The person's own window, and another application's, stay out.
            show(theirs, shown, popup, other_theirs, dict(popup, address="0x55aa00000025", **{"class": "other"}))
            assert watch.line(timeout=1) is None
            assert watch.finish()[0] == 0
        print("a popup the consumer opened is streamed, and the person's windows are not")

        def mine(number, focus, owner):
            return dict(theirs, address=f"0x55aa{number:08x}", focusHistoryID=focus,
                        tags=[entry_tag, f"x11bridge-{owner}"])

        def opened(operation="open", owner=other):
            """What another open of the entry shows: an earlier window's line, or
            None when it asks the browser for a new one."""
            (home / "args").unlink(missing_ok=True)
            (home / "evals").unlink(missing_ok=True)
            watch = Watch(opted, operation, owner, "google-chrome.desktop", command=agent)
            if operation == "open":
                assert watch.line() == "dock-new"
            line = watch.line(timeout=3)
            return watch, line, (home / "args").exists()

        old, older = "56" * 16, "78" * 16
        spares = (theirs, mine(0x21, 5, old), mine(0x23, 2, older))
        show(*spares)
        first_watch, line, asked_for_one = opened()
        assert (line, asked_for_one) == ("wl:35", False), (line, asked_for_one)
        recorded = (home / "evals").read_text()
        assert f"-x11bridge-{older}" in recorded and f"+x11bridge-{other}" in recorded, recorded
        # While that viewer is there, the next one gets the other window, and
        # the one after that a new one.
        second_watch, line, asked_for_one = opened(owner="9a" * 16)
        assert (line, asked_for_one) == ("wl:33", False), (line, asked_for_one)
        third_watch, line, asked_for_one = opened(owner="bc" * 16)
        assert (line, asked_for_one) == (None, True), (line, asked_for_one)
        # A launch still waiting for its window goes on after a hang-up, so that
        # the window it asked for is tagged and can be used again.
        for watch in (first_watch, second_watch, third_watch):
            watch.finish(timeout=30)
        # A stream marks the window it takes input for.
        marks = runtime / "omsubsys-streamed"
        marks.mkdir(mode=0o700, exist_ok=True)
        with open(marks / "fixture_55aa00000023", "w+") as mark:
            fcntl.fcntl(mark, fcntl.F_OFD_SETLK, struct.pack("hhqqi4x", fcntl.F_RDLCK, 0, 0, 0, 0))
            watch, line, asked_for_one = opened()
            assert (line, asked_for_one) == ("wl:33", False), (line, asked_for_one)
            watch.finish()
        # `launch` always opens another, and so does an entry with no window of
        # its own: the person's is not taken.
        for operation, listed in (("launch", spares), ("open", (theirs,))):
            show(*listed)
            watch, line, asked_for_one = opened(operation)
            assert (line, asked_for_one) == (None, True), (operation, line, asked_for_one)
            watch.finish(timeout=30)
        # A `watch` that takes over holds the window too.
        show(theirs, mine(0x21, 1, old))
        resumed = Watch(opted, "watch", old, command=agent)
        assert resumed.line() == "wl:33"
        watch, line, asked_for_one = opened()
        assert (line, asked_for_one) == (None, True), (line, asked_for_one)
        watch.finish(timeout=30)
        resumed.finish()
        print("an earlier window that no viewer has is used again")

        entry("video.desktop", "Exec=omarchy-launch-webapp https://video.test/\n"
              "StartupWMClass=chrome-video.test__-Default\n")
        program(tools / "omarchy-launch-webapp", f"echo $1 > {home}/webapp\n")
        app = {"pid": running, "class": "chrome-video.test__-Default"}
        theirs = dict(app, address="0x55aa00000030")
        for opened, expected in (((0x31,), "wl:49"), ((0x32, 0x33), None)):
            (home / "webapp").unlink(missing_ok=True)
            show(theirs)
            watch = Watch(opted, "open", token, "video.desktop", command=agent)
            assert watch.line() == "dock-new"
            settle(lambda: (home / "webapp").exists(), "the web app was not launched")
            show(theirs, *[dict(app, address=f"0x55aa{n:08x}") for n in opened])
            assert watch.line(timeout=10) == expected
            status, error = watch.finish()
            assert (status == 0) if expected else ("Several windows" in error), (status, error)
        assert not list(runtime.glob("x11-bridge-*.log")), "a log was left"
        print("a web app's new window is recognised, and two are not guessed between")

        # Launches get the desktop's locale, under whatever the login set.
        manager["LANG"] = "en_US.UTF-8"
        manager["LC_TIME"] = "de_DE.UTF-8"
        (home / "manager.env").write_text("".join(f"{k}={v}\0" for k, v in manager.items()))
        program(tools / "dumps", f"env > {home}/locale.new; mv {home}/locale.new {home}/locale\nexec sleep 1\n")
        entry("plain.desktop", "Exec=dumps\n")
        plain = {k: v for k, v in ssh.items() if k != "LANG" and not k.startswith("LC_")}
        for login, expected in (({}, {"LANG": "en_US.UTF-8", "LC_TIME": "de_DE.UTF-8"}),
                                ({"LANG": "C.UTF-8", "LC_TIME": ""}, {"LANG": "C.UTF-8", "LC_TIME": "de_DE.UTF-8"})):
            (home / "locale").unlink(missing_ok=True)
            watch = Watch(dict(plain, **login), "launch", token, "plain.desktop")
            settle(lambda: (home / "locale").exists(), "nothing was launched")
            got = dict(line.split("=", 1) for line in (home / "locale").read_text().splitlines() if "=" in line)
            assert {k: got.get(k) for k in expected} == expected, got
            watch.finish()
        print("a launch gets the session's locale")

        # Nor does the bound wear out: it is met every 48 KB or so, here some
        # sixty times with sixteen open files allowed.
        kept = home / "relay.log"
        with open(kept, "ab") as out:
            relay = subprocess.run(["bash", "-c", f"ulimit -n 16; exec {BLOOD_AGENT} --relay-log"], env=env,
                                   input=b"x" * 3_000_000 + b"the end", stdout=out, timeout=30)
        text = kept.read_bytes()
        assert relay.returncode == 0 and len(text) <= 65536 and text.endswith(b"the end"), len(text)
        print("a relay truncates its file for as long as it runs")

        # However the messages arrive, the last one explains the failure.
        program(tools / "noisy", "for i in $(seq 1 4000); do echo \"warning $i\" >&2; done\n"
                                 "echo the real error >&2\n")
        show()
        # The consumer stays: one that hangs up is told of nothing.
        watch = Watch(opted, "open", token, "noisy.desktop")
        assert watch.line(timeout=40) is None
        status, error = watch.finish()
        assert status == 1 and error.endswith("Last message: the real error\n"), (status, error)
        print("the last of many short lines explains a launch")

        # gio's own message may arrive after it has exited.
        program(tools / "gio", "(sleep 0.4; echo gio said why >&2) &\nexit 1\n")
        failed = desktop("open", token, "noisy.desktop")
        assert failed.returncode == 1 and failed.stderr.endswith(b"Last message: gio said why\n"), failed
        (tools / "gio").unlink()
        print("a late message from a failed gio launch is waited for")

        # A login with a display but no Hyprland variables gives X11 launches
        # what it gave them before.
        program(tools / "records", f"env > {home}/env.$$\nmv {home}/env.$$ {home}/launched.$$\nexec sleep 600\n")
        entry("records.desktop", "Exec=records\n")
        bare = {k: v for k, v in opted.items() if k not in ("HYPRLAND_INSTANCE_SIGNATURE", "WAYLAND_DISPLAY")}
        watch = Watch(bare, "open", token, "records.desktop")
        _, variables = launched()
        assert not {"WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE", "X11_BRIDGE_ADDED"} & set(variables), variables
        watch.finish()
        print("an X11 launch gains no Wayland display")

        # A hyprctl that hangs must not hold back X11 windows.
        program(tools / "hyprctl", "exec sleep 600\n")
        entry("x.desktop", "Exec=xev -name blood-beside-hyprctl -geometry 100x100+0+0\n")
        began = time.monotonic()
        watch = Watch(opted, "open", token, "x.desktop")
        xid = watch.window()
        assert xid and time.monotonic() - began < 5, "a hung hyprctl delayed an X11 window"
        subprocess.run(["xkill", "-id", str(xid)], env=env, check=True, timeout=5, stdout=subprocess.DEVNULL)
        assert watch.finish()[0] == 0
        print("a hung hyprctl leaves X11 windows as they were")
    finally:
        for pid in processes:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def spawn_logged(env, command, path):
    with open(path, "wb") as output:
        return subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)


def main():
    work = tempfile.mkdtemp(prefix="blood-e2e.")
    log = open(os.path.join(work, "servers.log"), "wb")
    authority = os.path.join(work, "authority")
    Path(authority).touch()
    cookie = os.urandom(16).hex()
    subprocess.run(["xauth", "-f", authority, "add", DISPLAY, ".", cookie], check=True)
    env = dict(os.environ, DISPLAY=DISPLAY, XAUTHORITY=authority)
    children = []
    try:
        # Without -noreset, Xvfb resets whenever its last client leaves. An
        # xprop poll below can be that client and make Openbox fail to connect.
        xserver = subprocess.Popen(
            ["Xvfb", DISPLAY, "-screen", "0", "1024x768x24",
             "-nolisten", "tcp", "-noreset", "-auth", authority],
            stdout=log, stderr=log,
        )
        children.append(xserver)
        deadline = time.time() + 15
        while not Path(f"/tmp/.X11-unix/X{DISPLAY[1:]}").exists():
            assert time.time() < deadline and xserver.poll() is None, "Xvfb did not start"
            time.sleep(0.05)
        wm = subprocess.Popen(["openbox"], env=env, stdout=log, stderr=log)
        children.append(wm)
        deadline = time.monotonic() + 15
        while True:
            prop = subprocess.run(["xprop", "-root", "_NET_SUPPORTING_WM_CHECK"],
                                  env=env, capture_output=True, timeout=3)
            if b"window id #" in prop.stdout:
                break
            assert time.monotonic() < deadline and wm.poll() is None, (
                f"Openbox did not start (exit status {wm.poll()}):\n"
                + Path(log.name).read_text(errors="replace")[-2000:]
            )
            time.sleep(0.1)
        for title in ("blood-fixture-a", "blood-fixture-b"):
            children.append(subprocess.Popen(
                ["xterm", "-title", title], env=env, stdout=log, stderr=log,
            ))
        expected = wait_for_windows(env, 2)
        assert any("blood-fixture-a" in w[3] for w in expected)
        assert any("blood-fixture-b" in w[3] for w in expected)

        assert len({w[0] for w in expected}) == len(expected)
        for xid, width, height, title in expected:
            info = subprocess.check_output(
                ["xwininfo", "-id", str(xid)], env=env, text=True, timeout=5
            )
            assert f'"{title}"' in info
            assert f"Width: {width}" in map(str.strip, info.splitlines())
            assert f"Height: {height}" in map(str.strip, info.splitlines())
        print("catalogue matches xwininfo")

        check_minimised_and_order(env, children, log)

        def spawn(command, **options):
            child = subprocess.Popen(command, env=env, stdout=log, stderr=log, **options)
            children.append(child)
            return child

        check_streaming(env, spawn)
        check_damage(env, spawn)
        check_held_focus(env, spawn)
        check_stream_errors(env, spawn)
        check_interrupted_captures(env)
        check_resize_burst(env)
        check_race_limit(env, spawn)
        check_slow_refusals(env, spawn)
        check_input(env, spawn, work)
        check_popup_keys(env, work)
        check_unmapped_keys(env, work)
        check_release_paths(env, spawn, work)
        check_child_focus(env, work, wm)
        check_grabs(env, work)
        check_modifiers(env, work)
        check_input_burst(env, spawn, work)
        check_waiting(env, work, xserver)
        check_clipboard(env, spawn)
        check_clipboard_order(env, spawn)
        check_large_copies(env, spawn)
        check_desktop(env, spawn, work)
        check_keys_after_switch(env, work)
        check_hyprland(env, work)
        check_keeper(env, work)
        check_detached(env, work)
        check_app_owners(env, work)
        check_launching(env, work)
        check_wayland(env, work)
        check_click_focus(env, work, wm)

        for args in (["--allow-input"], ["--window", "0"], ["--window", "not-a-xid"]):
            run_agent(BLOOD_AGENT, env, args, expect_success=False)

        # The X server cookie is required, even for a local fixture process.
        missing = dict(env, XAUTHORITY=os.path.join(work, "missing-authority"))
        Path(missing["XAUTHORITY"]).touch()
        run_agent(BLOOD_AGENT, missing, [], expect_success=False)
        print("unauthenticated X11 access rejected")
    finally:
        for child in reversed(children):
            child.terminate()
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
        log.close()
        shutil.rmtree(work, ignore_errors=True)
    print("Blood agent checks passed")


if __name__ == "__main__":
    main()
