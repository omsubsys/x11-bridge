# x11-bridge

The Blood workspace contains the SEAM v1 protocol, the `x11` package (the X server
connection, for any Blood X client) and a Linux X11 agent.
The agent lists windows on an authenticated local display and streams one
window, with opt-in input, resize and plain-text clipboard. It can also launch
installed applications and stream their windows.
Keep existing deployments pinned until the [streaming requirements](#streaming)
pass and release publishing resumes.

## Test and build

Run `sh scripts/test-blood-e2e.sh` with Docker on Linux ARM64 or x86-64.
The image pins Blood 0.0.23, runs the packages' tests, checks and lint,
and verifies that the agent is statically linked. The isolated Xvfb test
checks catalogue output against xwininfo and `_NET_CLIENT_LIST`, and rejects invalid options and
missing X authority.

`sh scripts/test-hyprland.sh` checks the agent against a real Hyprland with
xterm, GTK 3 and Chromium under XWayland. It needs an x86-64 Linux host with
the virtual display and input drivers loaded (`sudo modprobe -a vkms uinput`).
It also builds `wayland-bridge-agent` at the commit named in that script, installs
it beside this agent and checks the two together on native `foot` windows. The
Omarchy launchers there are stand-ins, without `uwsm-app` or systemd.
Set `XWAYLAND=24.1.15-1` to run it against that xorg-xwayland release.

To extract the binary for the Docker host architecture, run

```sh
id=$(docker create x11-bridge-blood-test)
docker cp "$id:/usr/local/bin/x11-bridge-agent" .
docker rm "$id"
```

On Linux, run `./x11-bridge-agent --display "$DISPLAY" > catalogue.bin`
with the display owner's X authority. Only local displays (`:0`, `:0.0`) are
supported; TCP displays are rejected. Stdout carries binary Hello and Window
packets. Catalogue window identities are XIDs.

Run `./x11-bridge-agent --display "$DISPLAY" --window XID` to stream one window.
The consumer speaks on stdin. The server needs the Composite and DAMAGE
extensions. Add `--allow-input` to accept keys, clicks and resize requests;
this also needs XTEST.
Plain-text clipboard sharing is offered too when the server has XFIXES.

## Streaming

The agent sends Hello with a fresh random generation and window identity 0. The
consumer replies with the same generation and a supported set of capabilities,
including capture. The window then has identity 1, whatever its XID.
Generations and subscriptions are never reused.

Each update is a Window followed by a full Frame. Unmapping sends Pause, and a
later Window and Frame resume. Destroying the window ends the subscription, and
EOF ends the transport; applications keep running. A consumer Pause stops
capture, and Resume asks for a new frame. A malformed message, stale identity,
unsupported direction or rejected input ends the transport. Text is limited to
4096 bytes, packets to 32 MiB and consumer payloads to 1 MiB. Clipboard text is
UTF-8 of up to 1 MiB, with no images or rich text. Text from the
consumer makes the agent own the X11 `CLIPBOARD` selection, and text another X11
client copies is sent to the consumer, including a large copy that arrives in
parts (`INCR`).

The agent offers `CAP_NOTICE` (32) with the clipboard. A consumer that accepts it
may be sent `Error` while the stream goes on, with text for the user: a copy was
over the limit, or its application sent nothing more of it for 10 seconds. The
consumer's clipboard is then left as it was. Without `CAP_NOTICE` the reason only
goes to standard error.

### Placement and popups

The agent offers `CAP_PLACE` (16) on a server with XRes 1.2. A consumer that
accepts it is sent `Place`, kind 11, before the first frame and again whenever
any field changes, within about 100 ms of the window or its parent moving. Other
consumers and older agents are unaffected. The header names window 1 and the
payload is 13 bytes, little-endian:

| Offset | Type | Field |
| --- | --- | --- |
| 0 | u8 | Kind: 0 ordinary window, 1 menu or similar popup, 2 tooltip |
| 1 | i32 | x of the content's origin, relative to the parent's |
| 5 | i32 | y, likewise |
| 9 | u32 | XID of the parent, as desktop operations print it, or 0 |

Kinds 1 and 2 are override-redirect windows. Kind 2 is one whose
`_NET_WM_WINDOW_TYPE` is tooltip, notification or drag image; without a type a
popup is kind 1. Decoders refuse other values.

The parent is `WM_TRANSIENT_FOR` when that names a window on screen of the same
process without going in circles. Otherwise, for a popup, it is the window that
had the focus when the popup appeared, and failing that the focused window of
its process. With parent 0, `x` and `y` are relative to the screen.

A popup leaves the focus where it was. Its stream takes keys only while the
focus is in a window it belongs to, all as the X server reports processes:

- With `WM_TRANSIENT_FOR`: a window the hint leads to from the popup, that is
  the menus it came from and the first ordinary window, all on screen and of the
  popup's process.
- Without it, as Chromium's menus are: the window that had the focus when the
  popup appeared, if of the popup's process. The desktop operation that
  announces the popup follows the server's focus and map events, and records
  that window each time the popup appears, taking it away when it goes. Where
  the order of events cannot settle it, nothing is recorded. A desktop operation
  that starts erases the records of its own application's popups, so a popup
  open at that moment takes no keys until it is opened again. A popup streamed
  with `--window` and never announced takes no keys.

A tooltip takes no keys, and neither does any popup on a server without XRes
1.2. A focus loss is noticed within about 10 ms, by asking. The pointer hovers
over a popup under the same rule as its keys, and only at a point of it that
nothing covers. A `Resize` of a popup is ignored.

### Input limitations

XTEST input is global, so **do not allow input while the desktop may be
locked**. Keyboard input, and any input on a `--window` stream, needs focus on
the selected window or one of its children. Before moving the pointer or pressing
a button, the agent checks that the window is on top at that point. It accepts
level-zero keysyms with explicit modifiers and buttons 1 to 5. A key or button
already held elsewhere is not adopted: its press is ignored. Held input is
released on pause, unmap, focus loss, protocol failure and EOF. Physical input,
grabs by other applications, keyboard layouts and compositor policies still
affect delivery.

A character with no key in the keymap, sent as a Latin-1 keysym or as
`0x01000000` plus its code point, is typed by giving it an unused keycode with
ChangeKeyboardMapping, with its capital under Shift where a small letter has
one. Up to 32 keycodes are kept until the stream ends, so that
a slow client can still look a key up, then emptied; past that the least recently
typed is reused. Every client on the display can read the characters so mapped.
A root property names each mapped keycode, so the next agent that allows input
empties what a killed one left. Any other key the keymap lacks, or one with no
unused keycode left, is ignored and logged. Under XWayland the compositor owns
the keymap and may replace it at any time.

A keyboard grab by another client leaves the focus where it was, so injected
keys go to the grabbing client: a screen locker, a launcher such as rofi, or a
window manager. The agent releases held keys when a grab starts, but keeps held
buttons, and does not reject later input. It cannot tell such a grab from the
application's own: a GTK context menu and another client's override-redirect
window can produce the same FocusOut (mode Grab, detail NonlinearVirtual), and
X11 has no request that names the holder. A probe grab fails in both cases, and
when it succeeds it sends focus events to the application.

If the agent is killed or the X server fails, input cleanup is not guaranteed.
What a killed agent held stays down, and a held key goes on repeating, until the
next agent that allows input starts. That agent releases it and restores the
repeat, even if a person at the desktop is holding the key then, until they
press it again. For this, a root window property names each keycode only while
it is held. Keycodes are never logged. A server that ran an agent without these
records keeps what that one left until the X server restarts. Under XWayland the
first agent that allows input also leaves `_SEAM_FIRST_KEY` on the root window,
which tells any client that such an agent has run since the X server started,
but nothing about what was typed.

## Desktop applications

`--desktop` operations use `DISPLAY`. When it is unset, as in most SSH logins,
the agent takes the desktop variables from the user's systemd manager. `TOKEN` is
32 hex digits chosen by the consumer; it marks the processes of one launch.

| Operation | Result |
| --- | --- |
| `--desktop list` | One `ID<TAB>name` line per application |
| `--desktop open TOKEN ID` | Reuses a running copy or launches one, then prints each window's XID |
| `--desktop launch TOKEN ID` | Always launches, then prints each window's XID |
| `--desktop watch TOKEN` | Prints the windows of an earlier launch |
| `--desktop attach TOKEN XID` | Streams a window of that launch |
| `--desktop attach-app TOKEN XID ID` | Also accepts a window of the running application |
| `--desktop close TOKEN wl:N` | Closes `N` if it is a popup of that launch ([browsers](#browsers-and-web-apps)); otherwise does nothing |

Printing continues until every window has closed or standard input closes.
Launching needs `gio`, and `dbus-run-session` for D-Bus activated entries. The X
server needs XRes 1.2. A click may land on an unfocused
window; keys need focus, on the window or one of its children.

A consumer that switches between its windows, with Alt+Tab say, only starts
typing into another stream. So where the focus is on a window that another
stream has open, a new key press moves it to this stream's window: through
`hyprctl` under Hyprland, where the other may be a
[`wayland-bridge-agent`](https://github.com/omsubsys/wayland-bridge) stream of a
native Wayland window, and otherwise by asking the window manager with
`_NET_ACTIVE_WINDOW`, between desktop streams of this agent. A repeat, or a key
held since before, does not. Focus on any other window, such as one picked on
the guest itself, stays there, and keys are dropped until a click. So are those
for a window that has a modal dialog, which a toolkit would give them to.

Under Hyprland the agent uses `hyprctl` to resize windows, to raise a covered
window before a click, to focus an unfocused one that is clicked, which may switch
workspace, and to move one that hangs off its monitor back onto it.

### Streamed window marks

Under Hyprland, `x11-bridge-agent` and `wayland-bridge-agent` share one record of
which windows are being streamed, so that typing follows a consumer from either
kind of window to the other. Each repository carries the same
`src/agent/streamed.c`; a change to the contract belongs in both.

- A window's mark is the file
  `$XDG_RUNTIME_DIR/omsubsys-streamed/<HYPRLAND_INSTANCE_SIGNATURE>_<address>`,
  the Hyprland window address in lower-case hex without `0x`.
- The directory is this user's, mode 0700. Neither it nor a mark may be a
  symbolic link. Otherwise nothing is marked and nothing counts as marked.
- A transport that takes input holds a read lock on the file that belongs to its
  open file description (`fcntl` `F_OFD_SETLK`), so several can hold it and the
  kernel drops it when the process goes, however it goes. A mark is live only
  while such a lock is held, which `F_OFD_GETLK` tells without taking one. The
  file is left behind and means nothing without the lock.
- `wayland-bridge-agent` writes in the file which windows were opened from the
  marked one by its consumer: their Hyprland addresses, 8 bytes each,
  little-endian, at most 64. `x11-bridge-agent` streams those of a browser it is
  already showing. A transport that starts empties the file.
- `wayland-bridge-agent` also records beside the mark what input of its own the
  compositor has handled, for the other agents of the same consumer. This agent
  names the consumer to it by the launch's token, in
  `WAYLAND_BRIDGE_CONSUMER`. Its README says what the file holds.
- A new key press, not a repeat or a key held since before, moves the focus to
  the transport's window only while Hyprland's active window has a live mark,
  and never under a session lock. A dialog or launcher that holds the keyboard
  keeps it: Hyprland refuses the request and the key is dropped.
- An agent from before this neither marks nor looks, so a switch to or from its
  windows needs a click, as it did.

Between its own X11 windows the agent also marks each desktop stream with the
selection `_X11_BRIDGE_STREAM_<window id>`, which works with any window manager.

### Wayland windows

A consumer that sets `X11_BRIDGE_WAYLAND=1` for an operation also gets Hyprland's
native Wayland windows, such as Omarchy's Agent and Herdr terminals. Without it
every operation behaves as above.

| Line or operation | Meaning |
| --- | --- |
| `wl:N` | A Wayland window of this launch; `N` is the low 32 bits of its Hyprland address |
| `popup wl:N wl:M` | Ahead of `wl:N`, when `X11_BRIDGE_POPUPS=1` is set too: it is a popup, opened from `wl:M` (left out if that is not known) |
| `dock-new` | First line of `open` for an `X-Omarchy-Dock-Click=new` or browser entry: opening it again means another window |
| `--desktop attach-app TOKEN wl:N ID` | Streams it with `wayland-bridge-agent` |
| `choose`, then `agent<TAB>ID` lines | Omarchy has no default agent; nothing was launched |
| `--desktop open-agent TOKEN APPID AGENTID` | Runs `omarchy-default-agent AGENTID`, then prints the windows |

`attach-app` replaces itself with the `wayland-bridge-agent` installed in the
same folder. It needs one that accepts `--pid`.

A window belongs to a launch when its process, or one it descends from, carries
the launch's mark. An application can overwrite its own environment, as
Chromium does, so X11 entries, terminal entries and `open-agent` are started
under a second copy of the agent, which adopts what they detach and stays until
all of it has exited. What an application hands to a process that was already
running, to D-Bus activation or to systemd does not descend from it. The nearest
mark decides: apps started from inside a launched app belong to that launch,
unless they are a launch of their own. Descent alone never matches a process of
another user, such as an app started through `sudo`. Where
Linux refuses `prctl`, the agent says so and goes by the mark alone. `open`
also shows one already open window, the most recently focused, when its class is exactly the entry's
`StartupWMClass` and, unless the class starts with `org.omarchy.`, its program is
the entry's. An entry with `X-Omarchy-Dock-Click=new` always starts another, as
it does from Omarchy's launcher.

Terminal entries are those whose command runs `omarchy-agent`,
`omarchy-launch-terminal`, `omarchy-launch-terminal-herdr`, `omarchy-launch-tui`,
`omarchy-launch-or-focus-tui`, `omarchy-launch-floating-terminal-with-presentation`
or `xdg-terminal-exec`. For these alone, the launch gets the user manager's
environment instead of the SSH login's, no X11 toolkit overrides, and its
standard error is kept to explain a window that never appears. A second copy of
the agent relays it, keeping the latest and never more than 64 KiB, so the
terminal neither blocks nor fills `XDG_RUNTIME_DIR`.

`hyprctl` gets half a second while X11 windows may be waiting and two seconds for
a terminal entry, is left alone for two seconds after it hangs, and is asked once
more before a launch is given up on. If it will not list the windows before
opening a terminal entry that could be reused, `open` fails rather than start a
second copy. A login without `DISPLAY` takes the desktop's variables,
`WAYLAND_DISPLAY` included, from the user manager, as it always has; a login with
a display has no `WAYLAND_DISPLAY` added to its X11 launches.

### Browsers and web apps

This applies to clients that set `X11_BRIDGE_WAYLAND=1`, under Hyprland. A
running Chromium browser takes a new launch's command line and the new process
exits, so the window belongs to a process without the launch's mark. The browser
keeps the user's profile and logins.

`open`, which consumers use each time an application is opened, first looks for a
window that this agent opened earlier for the same entry and that no viewer has,
and shows the most recently focused one. Otherwise it asks for a new window, as
`launch` always does. A window the person at the desktop opened is never used.

- The window is used as it is, wherever it is: it may be on another workspace,
  and may show whatever the person at the desktop has since navigated to or added
  to it in other tabs.
- A viewer has a window while its `open` or `watch` runs, which holds a lock on
  it under `$XDG_RUNTIME_DIR/x11-bridge-held`, and while a stream that takes
  input marks it ([streamed window marks](#streamed-window-marks)). So opening
  again beside a live viewer gives another window. This also holds for a window
  the consumer closed while the same `watch` still shows others.
- If a connection is lost without the desktop noticing, its `watch` holds the
  window until `sshd` ends the session, and opening meanwhile makes a new one.

- A browser entry (Google Chrome, Brave, Edge, Vivaldi, or
  `omarchy-launch-browser`) is asked for a window whose first tab is titled with
  the launch's token. That tab closes itself after two seconds and leaves
  `about:blank`: the new tab page cannot be named on a command line. Its `data:`
  URL stays in the browser's history.
- A web app (a `chrome-*` `StartupWMClass`, or `omarchy-launch-webapp`) is found
  as the one new window of its class, so launches of web apps take turns. If two
  such windows appear within a second, as when the person at the desktop opens
  the same app just then, the launch fails and leaves both open.

A new window is given the Hyprland tags `x11bridge-app-ENTRY`, the desktop entry
ID in hex, and `x11bridge-TOKEN`, which `watch` and `attach-app` go by. A window
used again has the old token's tag replaced. The browser process is not marked, so only that window is
streamed, and windows that the consumer opens from it, such as a sign-in popup.
Those are the ones `wayland-bridge-agent` records in the window's
[mark](#streamed-window-marks), if they have its process and class. They are
given the tag `x11bridge-TOKEN` too, but never used again for another `open`.
A consumer that closes its window of a popup asks with `--desktop close`, as the
popup would otherwise stay open over the page that opened it. Only a window with
the launch's tag and no entry's is closed, so closing an application's own window
still only ends the view of it.
A window opened at the desktop is not recorded, and neither is a popup that
appears while somebody uses the desktop. Closing the viewer leaves the window
open for the next `open`.

Stock `chromium.desktop` and its web apps run in their own data directory under
`$XDG_DATA_HOME/omarchy-launchpad` instead. A running AppImage is found through
its FUSE mount, which needs a kernel that reports `fuse_connection` in `fdinfo`.

### Locale

A launched application gets `LANG`, `LANGUAGE` and `LC_*` from the user's
systemd manager, which holds the desktop session's. A variable set, and not
empty, in the agent's own environment wins, including one `sshd` accepted from
the client. If that sets `LANG` or `LC_ALL`, the session's `LC_ALL` and
`LANGUAGE` are left out, as they would override it. An application already
running keeps its own locale.

## Releases

Push a tag that matches the version in `src/agent/package.blood`, such as
`v0.1.0`, on a commit that is on `main`. A suffix, as in `v0.1.0-rc.1`, makes a
pre-release. The Release workflow runs the end-to-end tests on ARM64 and x86-64,
then publishes:

- the tested static agents, `x11-bridge-agent-aarch64` and
  `x11-bridge-agent-x86_64`
- `THIRD-PARTY-NOTICES.txt`, with the licenses of the code in the agents
- `glibc-source.tar`, the source of the glibc package they contain
- a `.sha256` file for each of these

Check that a file was built by this workflow with
`gh attestation verify x11-bridge-agent-aarch64 --repo omsubsys/x11-bridge`.
Running the workflow by hand builds and tests without publishing.

## Protocol

Run `cd src/protocol && blood test --release` with Blood 0.0.23.
The tests decode and re-encode all 25 messages in the frozen
`tests/fixtures/seam_v1.bin` corpus and check session behaviour.
