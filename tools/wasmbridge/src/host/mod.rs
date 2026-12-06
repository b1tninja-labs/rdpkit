//! The native side: a loopback web server that serves an application and offers it capabilities.
//!
//! ```no_run
//! use wasmbridge::host::{Host, TcpConnect};
//!
//! # fn entropy() -> [u8; 16] { unimplemented!() }
//! let running = Host::new(entropy()) // 16 octets from the operating system's secure generator
//!     .static_dir("web")
//!     .capability(TcpConnect::new(vec!["127.0.0.1:3389".into()]))
//!     .start(0)?;
//! println!("{}", running.url());
//! running.wait();
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! The token comes from the caller because `std` has no secure generator and this crate takes no dependency.

mod capability;
mod fsread;
mod http;
pub mod safepath;
mod session;
mod sha1;
mod tcp;
pub mod ws;

use std::boxed::Box;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::string::String;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::vec::Vec;

pub use capability::{Capability, Channel, Fault, Sink};
pub use fsread::{FsRead, LIST, READ};
pub use tcp::TcpConnect;

/// The most connections served at once, pages and sockets together.
pub const MAX_CONNECTIONS: usize = 32;

/// The glue script, served as `wasmbridge.js`.
const GLUE: &str = include_str!("../../js/wasmbridge.js");

struct File {
    name: String,
    content_type: &'static str,
    body: Vec<u8>,
}

/// What every connection reads.
struct Shared {
    token: String,
    port: u16,
    static_dir: Option<PathBuf>,
    files: Vec<File>,
    capabilities: Vec<Box<dyn Capability>>,
}

/// A host being set up. Nothing is granted but what is added here.
pub struct Host {
    shared: Shared,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Host({} capabilities, token redacted)",
            self.shared.capabilities.len()
        )
    }
}

impl Host {
    /// A host whose URL token is `token`, which must be fresh secure random octets for each run.
    #[must_use]
    pub fn new(token: [u8; 16]) -> Self {
        use std::fmt::Write as _;
        let token = token.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        Self {
            shared: Shared {
                token,
                port: 0,
                static_dir: None,
                files: Vec::new(),
                capabilities: Vec::new(),
            },
        }
    }

    /// Serves the files under `dir` (`index.html` for the root).
    #[must_use]
    pub fn static_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.shared.static_dir = Some(dir.into());
        self
    }

    /// Serves `body` from memory as `name`, before the static directory is looked at.
    #[must_use]
    pub fn file(mut self, name: &str, content_type: &'static str, body: Vec<u8>) -> Self {
        self.shared.files.push(File {
            name: name.into(),
            content_type,
            body,
        });
        self
    }

    /// Offers a capability.
    #[must_use]
    pub fn capability(mut self, capability: impl Capability + 'static) -> Self {
        self.shared.capabilities.push(Box::new(capability));
        self
    }

    /// Listens on `127.0.0.1:port` (0 for any free port) and serves on threads of its own.
    ///
    /// # Errors
    /// The listener's.
    pub fn start(mut self, port: u16) -> io::Result<Running> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let addr = listener.local_addr()?;
        self.shared.port = addr.port();
        let shared = Arc::new(self.shared);
        let stop = Arc::new(AtomicBool::new(false));
        let accept = {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            thread::spawn(move || accept(&listener, &shared, &stop))
        };
        Ok(Running {
            addr,
            shared,
            stop,
            accept: Some(accept),
        })
    }
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept(listener: &TcpListener, shared: &Arc<Shared>, stop: &AtomicBool) {
    let busy = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(stream) = stream else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let full = busy.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS;
        let slot = Slot(Arc::clone(&busy));
        if full {
            continue;
        }
        let shared = Arc::clone(shared);
        thread::spawn(move || {
            let _slot = slot;
            http::serve(stream, &shared);
        });
    }
}

/// A running host. Dropping it stops accepting; open connections end when their peers do.
pub struct Running {
    addr: SocketAddr,
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Running({}, token redacted)", self.addr)
    }
}

impl Running {
    /// The listening address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The URL token. As private as everything the capabilities reach.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.shared.token
    }

    /// The URL to open.
    #[must_use]
    pub fn url(&self) -> String {
        std::format!("http://{}/{}/", self.addr, self.shared.token)
    }

    /// Serves until the process ends.
    pub fn wait(mut self) {
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(t) = self.accept.take() {
            self.stop.store(true, Ordering::SeqCst);
            // Wakes the blocked accept.
            let _ = TcpStream::connect(self.addr);
            let _ = t.join();
        }
    }
}
