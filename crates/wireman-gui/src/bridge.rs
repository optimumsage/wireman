//! Async bridge to the daemon. Lightweight worker threads own persistent
//! IPC connections; the UI never blocks on the socket.
//!
//! Two lanes: tunnel operations that can take seconds (connect, disconnect)
//! run on their own connection, so status polls and everything else keep
//! flowing meanwhile instead of queueing behind them.

use std::sync::OnceLock;
use std::sync::mpsc;

use iced::futures::channel::oneshot;
use wireman_core::ipc::{Client, ClientError, Request, Response};

struct Job {
    req: Request,
    reply: oneshot::Sender<Result<Response, Error>>,
}

#[derive(Debug, Clone)]
pub enum Error {
    /// Service not installed / not running.
    Unavailable(String),
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unavailable(s) | Error::Other(s) => f.write_str(s),
        }
    }
}

static TX: OnceLock<[mpsc::Sender<Job>; 2]> = OnceLock::new();

fn lane(name: &str) -> mpsc::Sender<Job> {
    let (tx, rx) = mpsc::channel::<Job>();
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(256 * 1024)
        .spawn(move || worker(rx))
        .expect("spawn ipc thread");
    tx
}

fn sender(req: &Request) -> &'static mpsc::Sender<Job> {
    let lanes = TX.get_or_init(|| [lane("wireman-ipc"), lane("wireman-ipc-ops")]);
    let slow = matches!(
        req,
        Request::Connect { .. } | Request::Disconnect { .. } | Request::DisconnectAll | Request::SetCredentials { .. }
    );
    &lanes[usize::from(slow)]
}

fn worker(rx: mpsc::Receiver<Job>) {
    let mut client: Option<Client> = None;
    while let Ok(job) = rx.recv() {
        let mut result = run(&mut client, &job.req);
        // A stale connection (daemon restarted) gets one transparent retry,
        // for requests that are safe to repeat.
        if matches!(result, Err(Error::Other(_))) && client.is_none() && idempotent(&job.req) {
            result = run(&mut client, &job.req);
        }
        let _ = job.reply.send(result);
    }
}

/// Requests that do no harm when sent twice (a new profile, saved without
/// an id, would be created twice if the first attempt reached the daemon).
fn idempotent(req: &Request) -> bool {
    !matches!(req, Request::SaveProfile { profile } if profile.id.is_empty())
}

fn run(client: &mut Option<Client>, req: &Request) -> Result<Response, Error> {
    if client.is_none() {
        *client = Some(Client::connect().map_err(|e| Error::Unavailable(e.to_string()))?);
    }
    let c = client.as_mut().unwrap();
    match c.request(req) {
        Ok(r) => Ok(r),
        Err(ClientError::Daemon(m)) => Err(Error::Other(m)),
        Err(e @ (ClientError::Io(_) | ClientError::Protocol(_))) => {
            *client = None;
            Err(Error::Other(e.to_string()))
        }
        Err(ClientError::Unavailable(e)) => {
            *client = None;
            Err(Error::Unavailable(e.to_string()))
        }
    }
}

/// Send a request to the daemon.
pub async fn call(req: Request) -> Result<Response, Error> {
    let (tx, rx) = oneshot::channel();
    if sender(&req).send(Job { req, reply: tx }).is_err() {
        return Err(Error::Other("IPC worker stopped".into()));
    }
    rx.await.unwrap_or_else(|_| Err(Error::Other("IPC worker dropped request".into())))
}

/// Run blocking work (file dialogs' I/O, elevation prompts) on its own
/// thread: iced's executor has a single worker, and blocking it stalls every
/// poll and timer of the app.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.await.expect("blocking worker panicked")
}

/// Send a request that only needs success/failure.
pub async fn simple(req: Request) -> Result<(), String> {
    match call(req).await {
        Ok(Response::Error { message }) => Err(message),
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
