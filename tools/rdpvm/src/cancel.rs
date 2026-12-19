//! Interrupting a connection from another thread.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Default)]
struct State {
    cancelled: AtomicBool,
    socket: Mutex<Option<Arc<TcpStream>>>,
}

/// Stops the connection it was given to, from any thread. Clones share one state, and once cancelled it stays so: a
/// cancelled `Canceller` refuses every later connection.
///
/// [`Canceller::cancel`] shuts the socket down, so a read or write in progress returns. The host name lookup and the
/// TCP connect are abandoned, not stopped: they finish on their own thread within the connect timeout. An SSPI call in
/// progress is not interrupted; the cancellation is seen when it returns.
#[derive(Debug, Clone, Default)]
pub struct Canceller(Arc<State>);

impl Canceller {
    /// Cancels. It does not block on the connection and may be called more than once.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        if let Some(socket) = self.socket().as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Whether [`Canceller::cancel`] was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    fn socket(&self) -> MutexGuard<'_, Option<Arc<TcpStream>>> {
        self.0.socket.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `stream` for [`Canceller::cancel`]. It is the same socket, not a duplicate: on Windows a duplicate of a
    /// socket that had only just connected reported "not connected", and shutting it down did nothing.
    pub(crate) fn attach(&self, stream: &Shared) {
        let mut socket = self.socket();
        if self.is_cancelled() {
            let _ = stream.0.shutdown(Shutdown::Both);
        }
        *socket = Some(Arc::clone(&stream.0));
    }

    /// Drops the handle kept, without which the socket would stay open after its connection is gone.
    pub(crate) fn detach(&self) {
        *self.socket() = None;
    }
}

/// A connection that [`Canceller`] can cut while the thread that uses it is in a read or a write.
#[derive(Debug)]
pub(crate) struct Shared(Arc<TcpStream>);

impl Shared {
    pub(crate) fn new(stream: TcpStream) -> Self {
        Self(Arc::new(stream))
    }
}

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

    /// A connection made a moment ago, and cut at once, must reach the other end as an end of stream. A duplicate of a
    /// socket that had only just connected could report "not connected" on Windows, and the cut then did nothing.
    #[test]
    fn cancel_cuts_a_connection_made_a_moment_ago() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        for round in 0..300 {
            let client = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let cancel = Canceller::default();
            let client = Shared::new(client);
            cancel.attach(&client);
            cancel.cancel();
            let mut byte = [0u8; 1];
            assert_eq!(server.read(&mut byte).unwrap(), 0, "round {round}");
            drop(client);
        }
    }
}
