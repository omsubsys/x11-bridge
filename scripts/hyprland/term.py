"""Run inside xterm: record every byte typed or reported. Usage: term.py LOG [mouse]"""

import os
import sys
import termios
import tty

log = open(sys.argv[1], "wb", buffering=0)
tty.setraw(0)
# The size in cells, so that a test can find the cell under a pixel.
columns, rows = os.get_terminal_size()
log.write(f"size {columns} {rows}\n".encode())
os.write(1, b"\033[2J\033[HALPHA BRAVO CHARLIE\r\n")
if sys.argv[2:] == ["mouse"]:
    os.write(1, b"\033[?1002h\033[?1006h")  # button and drag reporting
while data := os.read(0, 4096):
    log.write(data)
