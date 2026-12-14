//! Interrupting a connection from another thread.

use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Default)]
struct State {
    cancelled: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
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

    fn socket(&self) -> MutexGuard<'_, Option<TcpStream>> {
        self.0.socket.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a second handle to `stream` for [`Canceller::cancel`].
    pub(crate) fn attach(&self, stream: &TcpStream) -> io::Result<()> {
        let second = stream.try_clone()?;
        let mut socket = self.socket();
        if self.is_cancelled() {
            let _ = second.shutdown(Shutdown::Both);
        }
        *socket = Some(second);
        Ok(())
    }

    /// Drops the second handle, without which the socket would stay open after its connection is gone.
    pub(crate) fn detach(&self) {
        *self.socket() = None;
    }
}
