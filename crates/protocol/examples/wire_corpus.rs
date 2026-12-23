//! Writes the deterministic SEAM v1 wire corpus consumed by the Blood codec
//! tests (`blood/protocol/corpus_tests.blood`). Regenerate with:
//! `cargo run -p x11-bridge-protocol --example wire_corpus -- tests/fixtures/seam_v1.bin`
use std::io::Write;
use x11_bridge_protocol::messages::{Input, MAX_TEXT, Message};

fn corpus() -> Vec<(u64, u64, Message)> {
    vec![
        (1, 0, Message::Hello { capabilities: 0 }),
        (1, 0, Message::Hello { capabilities: 15 }),
        (
            7,
            1,
            Message::Window {
                width: 1,
                height: 1,
                title: "fixture".into(),
            },
        ),
        (
            7,
            1,
            Message::Window {
                width: 16384,
                height: 16384,
                title: "窓".into(),
            },
        ),
        (
            7,
            1,
            Message::Window {
                width: 1,
                height: 1,
                title: String::new(),
            },
        ),
        (
            7,
            1,
            Message::Window {
                width: 800,
                height: 600,
                title: "x".repeat(MAX_TEXT),
            },
        ),
        (7, 1, Message::Destroy),
        (7, 1, Message::Pause),
        (7, 1, Message::Resume),
        (
            7,
            1,
            Message::Frame {
                width: 1,
                height: 1,
                rgba: vec![255, 0, 0, 255],
            },
        ),
        (
            7,
            1,
            Message::Frame {
                width: 2,
                height: 1,
                rgba: vec![0; 8],
            },
        ),
        (
            7,
            1,
            Message::Frame {
                width: 3,
                height: 2,
                rgba: vec![7; 24],
            },
        ),
        (
            7,
            1,
            Message::Resize {
                width: 800,
                height: 600,
            },
        ),
        (
            7,
            1,
            Message::Resize {
                width: 1,
                height: 1,
            },
        ),
        (7, 1, Message::Error("failure".into())),
        (7, 0, Message::Error(String::new())),
        (7, 1, Message::Error("x".repeat(MAX_TEXT))),
        (7, 1, Message::Clipboard(String::new())),
        (7, 1, Message::Clipboard("copied 文字".into())),
        (7, 1, Message::Input(Input::Motion { x: 12, y: 34 })),
        (
            7,
            1,
            Message::Input(Input::Key {
                keysym: 0xff0d,
                pressed: true,
            }),
        ),
        (
            7,
            1,
            Message::Input(Input::Button {
                button: 1,
                pressed: false,
            }),
        ),
        (
            7,
            1,
            Message::Input(Input::Button {
                button: 7,
                pressed: true,
            }),
        ),
        (7, 1, Message::Input(Input::ReleaseAll)),
        (u64::MAX, u64::MAX, Message::Pause),
    ]
}

fn corpus_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    for (generation, window, message) in corpus() {
        message
            .packet(generation, window)
            .expect("corpus message must be valid")
            .write(&mut bytes)
            .expect("corpus packet must write");
    }
    bytes
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: wire_corpus OUTPUT");
    let mut file = std::fs::File::create(&path).expect("create corpus file");
    file.write_all(&corpus_bytes()).expect("write corpus file");
}

#[cfg(test)]
mod tests {
    use super::*;
    use x11_bridge_protocol::protocol::Packet;

    #[test]
    fn corpus_roundtrips_through_the_rust_codec() {
        let bytes = corpus_bytes();
        let mut input = bytes.as_slice();
        for (generation, window, message) in corpus() {
            let packet = Packet::read(&mut input).unwrap().expect("packet");
            assert_eq!(packet.generation, generation);
            assert_eq!(packet.window, window);
            assert_eq!(Message::decode(&packet).unwrap(), message);
        }
        assert!(Packet::read(&mut input).unwrap().is_none());
    }
}
