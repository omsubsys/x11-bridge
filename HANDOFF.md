# Remaining streaming requirements for OMS-42

These describe the previous agent and are acceptance criteria for the Blood port.

In streaming
mode, the agent sends Hello with a fresh random generation and window identity 0.
The consumer replies with Hello using that generation and a supported capability
subset that includes capture. The selected window then has identity 1 for that
transport, regardless of its XID. Generations and subscriptions cannot be reused.

Each update contains Window metadata followed by a full Frame. Resize and remap
obtain fresh Composite pixmap references. Unmap releases held input and emits
Pause; a later Window/Frame pair resumes the visible image. Destroy terminates
the subscription. EOF ends the transport. Applications survive disconnect.

Consumer Pause stops capture and releases input. Resume requests a fresh frame.
Malformed messages, stale identities, unsupported directions and rejected input
terminate the transport and release held input. Text is limited to 4096 bytes;
packets are limited to 32 MiB, consumer payloads to 1 MiB.

With `--allow-input` and XFIXES, the agent offers the clipboard capability.
Either side may then send Clipboard, plain UTF-8 text of up to 1 MiB. Consumer
text makes the agent own the X11 `CLIPBOARD` selection; text another X11 client
copies is sent to the consumer. Images, rich text and INCR transfers are not
supported.

XTEST is global input. Keyboard input and raw `--window` streams require the
selected window or one of its descendants to hold keyboard focus. Desktop-entry
viewers can click an unfocused X11 window. The agent checks the X11 stacking
order at the requested point before moving the pointer and checks the actual
target before pressing a button. These checks and injection run under one X
server grab. It accepts level-zero keysyms with explicit modifiers and core
buttons 1 through 5. A key or button already held elsewhere is not adopted:
its press is ignored. Held input is released on pause, unmap, focus loss, protocol
failure and transport EOF. Physical input, grabs by other applications, keyboard
layouts and compositor policies still affect delivery. Abrupt process
termination or X server failure cannot guarantee input cleanup. A killed agent's
modifiers, buttons and repeat settings are recorded on the server, and the next
agent to allow input releases and restores them; its other keys stay down until
something releases them.

A keyboard grab by another client leaves the focus where it was, so injected
keys go to the grabbing client: a screen locker, a launcher such as rofi, or a
window manager. The agent releases held keys when a grab starts, but keeps held
buttons, and does not reject later input. It cannot tell such a grab from the
application's own: a GTK context menu and another client's override-redirect
window can produce the same FocusOut (mode Grab, detail NonlinearVirtual), and
X11 has no request that names the holder. A probe grab fails in both cases, and
when it succeeds it sends focus events to the application. Do not allow input
while the desktop may be locked.
