//! `tcp.connect` version 1: a stream to one of the targets named on the command line.
//!
//! The parameters are the target, octet for octet one of the grants. `Opened` follows the TCP connect; `Data` goes
//! both ways under the credit rules; end of stream closes the channel. When the client closes the channel, what it had
//! sent is written to the socket first; before `Opened`, the connection attempt is abandoned.

use std::boxed::Box;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::string::String;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use std::vec::Vec;

use super::capability::{Capability, Channel, Fault, Sink};
use crate::proto::Code;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The capability. It connects to nothing that is not in its list.
#[derive(Clone, Debug)]
pub struct TcpConnect {
    targets: Vec<String>,
}

impl TcpConnect {
    /// Grants these `host:port` targets.
    #[must_use]
    pub fn new(targets: Vec<String>) -> Self {
        Self { targets }
    }
}

/// How long one write to the target may block, so that a closed channel is always let go.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

struct Tcp {
    queue: mpsc::Sender<Vec<u8>>,
    sink: Sink,
}

impl Channel for Tcp {
    fn data(&mut self, data: Vec<u8>) -> Result<(), Fault> {
        // The queue holds no more than the window: the session refuses what has no credit.
        self.queue
            .send(data)
            .map_err(|_| Fault::new(Code::Io, "the connection is gone"))
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        // Dropping the queue with it tells the writer to finish and shut the socket.
        self.sink.end();
    }
}

fn connect(target: &str) -> Option<TcpStream> {
    target
        .to_socket_addrs()
        .ok()?
        .find_map(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).ok())
}

fn run(target: &str, sink: &Sink, queue: mpsc::Receiver<Vec<u8>>) {
    let failed = || Fault::new(Code::Io, "the connection failed");
    let Some(mut reader) = connect(target) else {
        sink.fail(failed());
        return;
    };
    let _ = reader.set_nodelay(true);
    let Ok(mut writer) = reader.try_clone() else {
        sink.fail(failed());
        return;
    };
    let _ = writer.set_write_timeout(Some(WRITE_TIMEOUT));
    if sink.is_closed() {
        return;
    }
    sink.opened();
    let up = sink.clone();
    thread::spawn(move || {
        for data in queue {
            if writer.write_all(&data).is_err() {
                up.close();
                break;
            }
            up.grant(data.len());
        }
        // Also what releases the read below.
        let _ = writer.shutdown(Shutdown::Both);
    });
    let mut chunk = std::vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if !sink.data(&chunk[..n]) {
                    break;
                }
            }
        }
    }
    sink.close();
}

impl Capability for TcpConnect {
    fn name(&self) -> &'static str {
        "tcp.connect"
    }

    fn version(&self) -> u16 {
        1
    }

    fn grants(&self) -> Vec<String> {
        self.targets.clone()
    }

    fn open(&self, params: &[u8], sink: Sink) -> Result<Box<dyn Channel>, Fault> {
        // The stored string is what is resolved, never the client's.
        let Some(target) = self.targets.iter().find(|t| t.as_bytes() == params) else {
            return Err(Fault::new(Code::NotGranted, "that target was not granted"));
        };
        let target = target.clone();
        let (queue, received) = mpsc::channel();
        let channel = Tcp {
            queue,
            sink: sink.clone(),
        };
        thread::spawn(move || run(&target, &sink, received));
        Ok(Box::new(channel))
    }
}
