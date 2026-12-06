#![no_main]

use bearnet_gateway::MAX_FRAME_BYTES;
use libfuzzer_sys::fuzz_target;
use std::io::{self, Read, Write};
use tungstenite::{
    protocol::{Role, WebSocketConfig},
    WebSocket,
};

struct Input<'a>(&'a [u8]);

impl Read for Input<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Input<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|input: &[u8]| {
    let config = WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(MAX_FRAME_BYTES)
        .max_write_buffer_size(2 * MAX_FRAME_BYTES)
        .max_frame_size(Some(MAX_FRAME_BYTES))
        .max_message_size(Some(MAX_FRAME_BYTES));
    let mut websocket = WebSocket::from_raw_socket(Input(input), Role::Server, Some(config));
    for _ in 0..32 {
        let Ok(message) = websocket.read() else {
            break;
        };
        assert!(message.len() <= MAX_FRAME_BYTES);
    }
});
