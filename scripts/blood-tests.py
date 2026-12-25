"""Check the Blood agent on authenticated Xvfb."""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BLOOD_AGENT = "/usr/local/bin/x11-bridge-agent"
DISPLAY = ":99"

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
        xserver = subprocess.Popen(
            ["Xvfb", DISPLAY, "-screen", "0", "1024x768x24",
             "-nolisten", "tcp", "-auth", authority],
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
            assert time.monotonic() < deadline and wm.poll() is None, "Openbox did not start"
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
    print("Blood agent stage 1 checks passed")


if __name__ == "__main__":
    main()
