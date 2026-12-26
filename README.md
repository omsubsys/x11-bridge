# x11-bridge

The Blood workspace contains the SEAM v1 protocol and a Linux X11 agent.
The agent lists windows on an authenticated local display and streams one
window, with opt-in input, resize and plain-text clipboard. It can also launch
installed applications and stream their windows.
Keep existing deployments pinned until the [streaming requirements](HANDOFF.md)
pass and release publishing resumes.

## Test and build

Run `sh scripts/test-blood-e2e.sh` with Docker on Linux ARM64 or x86-64.
The image pins Blood 0.0.23, runs both packages' tests, checks and lint,
and verifies that the agent is statically linked. The isolated Xvfb test
checks catalogue output against xwininfo and `_NET_CLIENT_LIST`, and rejects invalid options and
missing X authority.

`sh scripts/test-hyprland.sh` checks the agent against a real Hyprland with
xterm, GTK 3 and Chromium under XWayland. It needs an x86-64 Linux host with
the virtual display and input drivers loaded (`sudo modprobe -a vkms uinput`).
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

Printing continues until every window has closed or standard input closes.
Launching needs `gio`, and `dbus-run-session` for D-Bus activated entries. The X
server needs XRes 1.2. A click may land on an unfocused
window; keys need focus, on the window or one of its children.

Under Hyprland the agent uses `hyprctl` to resize windows, to raise a covered
window before a click, to focus an unfocused one that is clicked, which may switch
workspace, and to move one that hangs off its monitor back onto it.

Chromium and Omarchy web apps each run in their own data directory under
`$XDG_DATA_HOME/omarchy-launchpad`, because Chromium would otherwise hand the
request to a browser that is already running. A running AppImage is found through
its FUSE mount, which needs a kernel that reports `fuse_connection` in `fdinfo`.

## Releases

Push a tag that matches the version in `blood/agent/package.blood`, such as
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

Run `cd blood/protocol && blood test --release` with Blood 0.0.23.
The tests decode and re-encode all 25 messages in the frozen
`tests/fixtures/seam_v1.bin` corpus and check session behaviour.
