"""Compare agent CPU time and repaint latency per frame on Xvfb.

Usage: bench-frames.py [--runs N] [--frames N] NAME=AGENT [NAME=AGENT ...]

Agents take turns, in a new order each run, and stream the same window. CPU time
is the kernel's run time for the agent process. Latency is from the repaint
request to the last byte of a frame that shows it.
"""
import argparse
import ctypes as c
import os
import random
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

DISPLAY = ":95"
WARM_UP = 5
SIZES = ((1920, 1080), (3840, 2160))


class Window:
    def __init__(self, width, height):
        self.x = x = c.CDLL("libX11.so.6")
        x.XOpenDisplay.restype = c.c_void_p
        x.XDefaultRootWindow.restype = x.XCreateSimpleWindow.restype = c.c_ulong
        self.display = c.c_void_p(x.XOpenDisplay(DISPLAY.encode()))
        root = c.c_ulong(x.XDefaultRootWindow(self.display))
        self.id = x.XCreateSimpleWindow(self.display, root, 0, 0, width, height, 0, c.c_ulong(0), c.c_ulong(0))
        x.XMapWindow(self.display, c.c_ulong(self.id))
        x.XSync(self.display, 0)

    def paint(self, pixel):
        self.x.XSetWindowBackground(self.display, c.c_ulong(self.id), c.c_ulong(pixel))
        self.x.XClearWindow(self.display, c.c_ulong(self.id))
        self.x.XFlush(self.display)

    def close(self):
        self.x.XDestroyWindow(self.display, c.c_ulong(self.id))
        self.x.XCloseDisplay(self.display)


def cpu_ns(pid):
    return sum(int(Path(task, "schedstat").read_text().split()[0]) for task in Path(f"/proc/{pid}/task").iterdir())


def measure(agent, env, window, size, frames):
    process = subprocess.Popen([agent, "--display", DISPLAY, "--window", str(window.id)],
                               env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    buffer = bytearray(size[0] * size[1] * 4 + 4096)
    view = memoryview(buffer)

    def fill(count):
        at = 0
        while at < count:
            got = process.stdout.readinto(view[at:count])
            assert got, "the agent stopped"
            at += got

    def read():
        fill(32)
        _, _, kind, length, _, generation, _ = struct.unpack_from("<4sHHIIQQ", buffer)
        fill(length)
        return kind, length, generation

    def until(pixel):
        """Read to the first frame filled with `pixel`; returns the number of frames read."""
        want, count = bytes((pixel >> 16, pixel >> 8 & 255, pixel & 255, 255)), 0
        while True:
            kind, length, _ = read()
            if kind == 4:
                count += 1
                assert length == 8 + size[0] * size[1] * 4
                if buffer[8:12] == want and buffer[length - 4:length] == want:
                    return count

    kind, length, generation = read()
    assert kind == 1
    process.stdin.write(struct.pack("<4sHHIIQQ", b"SEAM", 1, 1, 4, 0, generation, 0) + struct.pack("<I", 1))
    latencies, seen = [], 0
    for index in range(WARM_UP + frames):
        if index == WARM_UP:
            began, seen = cpu_ns(process.pid), 0
        pixel = 0x102030 + index * 0x010203
        start = time.perf_counter()
        window.paint(pixel)
        seen += until(pixel)
        latencies.append(time.perf_counter() - start)
        # Let the agent go idle, so that its work is not split across samples.
        time.sleep(0.005)
    cpu = (cpu_ns(process.pid) - began) / seen / 1e6
    process.stdin.close()
    while process.stdout.readinto(view):
        pass
    assert process.wait(timeout=10) == 0
    return cpu, statistics.median(latencies[WARM_UP:]) * 1000, seen


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--frames", type=int, default=40)
    parser.add_argument("agents", nargs="+")
    options = parser.parse_args()
    agents = [agent.split("=", 1) for agent in options.agents]
    with tempfile.TemporaryDirectory() as directory:
        env = {**os.environ, "DISPLAY": DISPLAY, "XAUTHORITY": f"{directory}/authority"}
        os.environ.update(env)
        cookie = subprocess.check_output(["mcookie"], text=True).strip()
        subprocess.run(["xauth", "-q", "add", DISPLAY, ".", cookie], env=env, check=True, stderr=subprocess.DEVNULL)
        server = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", "3840x2160x24", "-nolisten", "tcp",
                                   "-auth", env["XAUTHORITY"]], stderr=subprocess.DEVNULL)
        try:
            while not Path(f"/tmp/.X11-unix/X{DISPLAY[1:]}").exists():
                time.sleep(0.02)
            print(f"{options.runs} runs of {options.frames} repaints; median [lowest, highest]")
            for size in SIZES:
                samples = {name: [] for name, _ in agents}
                for run in range(options.runs):
                    for name, agent in random.sample(agents, len(agents)):
                        window = Window(*size)
                        samples[name].append(measure(agent, env, window, size, options.frames))
                        window.close()
                for name, runs in samples.items():
                    cpu, latency, seen = zip(*runs)
                    print(f"{size[0]}x{size[1]} {name:8}"
                          f" CPU/frame {statistics.median(cpu):6.2f} ms [{min(cpu):.2f}, {max(cpu):.2f}]"
                          f"  latency {statistics.median(latency):6.2f} ms [{min(latency):.2f}, {max(latency):.2f}]"
                          f"  frames {sum(seen)}", flush=True)
        finally:
            server.terminate()
            server.wait()


if __name__ == "__main__":
    main()
