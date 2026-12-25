# x11-bridge

The Blood workspace contains the SEAM v1 protocol and a Linux X11 agent.
The agent lists windows on an authenticated local display and streams one
window, with opt-in input, resize and plain-text clipboard. Desktop-entry
launch is still pending.
Keep existing deployments pinned until the [streaming requirements](HANDOFF.md)
pass and release publishing resumes.

## Test and build

Run `sh scripts/test-blood-e2e.sh` with Docker on Linux ARM64 or x86-64.
The image pins Blood 0.0.19, runs both packages' tests, checks and lint,
and verifies that the agent is statically linked. The isolated Xvfb test
checks catalogue output against xwininfo and `_NET_CLIENT_LIST`, and rejects invalid options and
missing X authority.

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

## Protocol

Run `cd blood/protocol && blood test --release` with Blood 0.0.19.
The tests decode and re-encode all 25 messages in the frozen
`tests/fixtures/seam_v1.bin` corpus and check session behaviour.
