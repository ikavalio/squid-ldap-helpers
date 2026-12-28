//! Squid helper wire protocol: line requests on stdin, line replies on
//! stdout. Requests may carry a channel-ID prefix when squid.conf sets
//! `concurrency=N`; requests run concurrently and replies are written as
//! they complete (squid matches replies by channel ID, and without IDs only
//! one request is ever in flight).

use std::future::Future;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::Result;

/// A reply to squid. Which keywords are valid depends on the helper scheme:
/// basic auth uses Ok/Err/Broken, digest adds NotAvailable, ACL helpers use
/// Ok/Err.
#[derive(Debug)]
pub enum Reply {
    /// OK: request processed successfully (valid credentials, member, ...).
    Ok,
    /// ERR: request processed and denied (bad credentials, non-member, ...),
    /// with an optional description squid can log or show.
    Err(Option<String>),
    /// BH: helper malfunction, described to squid.
    Broken(String),
    /// NA: credentials unavailable (digest scheme).
    NotAvailable,
}

impl Reply {
    fn keyword(&self) -> &str {
        match self {
            Self::Ok => "OK",
            Self::Err(_) => "ERR",
            Self::Broken(_) => "BH",
            Self::NotAvailable => "NA",
        }
    }
}

impl std::fmt::Display for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keyword = self.keyword();
        match self {
            // Replies are single lines; newlines in a message would
            // desynchronize the protocol.
            Self::Broken(msg) | Self::Err(Some(msg)) if !msg.is_empty() => {
                let msg = sanitize(msg);
                if msg.is_empty() {
                    write!(f, "{keyword}")
                } else {
                    write!(f, "{keyword} {msg}")
                }
            }
            _ => write!(f, "{keyword}"),
        }
    }
}

fn sanitize(msg: &str) -> String {
    msg.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A parsed request line.
#[derive(Debug)]
pub struct Request {
    /// Channel ID, present only when the helper runs with --concurrency > 0.
    pub channel: Option<u64>,
    pub payload: String,
}

/// Parse a request line; the channel-ID prefix is only recognized when
/// channel IDs are enabled, so digit usernames stay intact. The payload is
/// taken verbatim: passwords may contain leading/trailing whitespace.
pub fn parse_request(line: &str, allow_channel: bool) -> Request {
    let (first, rest) = match line.split_once(' ') {
        Some(parts) => parts,
        None => {
            return Request {
                channel: None,
                payload: line.to_string(),
            };
        }
    };
    let channel = allow_channel.then(|| first.parse::<u64>().ok()).flatten();
    if let Some(id) = channel {
        return Request {
            channel: Some(id),
            payload: rest.to_string(),
        };
    }
    Request {
        channel: None,
        payload: line.to_string(),
    }
}

/// Format a reply, prefixing the channel ID when one was present.
pub fn format_reply(channel: Option<u64>, reply: Reply) -> String {
    let message = reply.to_string();
    match channel {
        Some(id) => format!("{id} {message}"),
        None => message,
    }
}

/// Read requests from stdin, run `handler` on each with bounded concurrency,
/// and write replies to stdout as they complete. Returns when stdin closes.
/// Failures are logged and mapped to a reply via `on_error`; both helpers
/// report backend failures as `BH`, native parity.
pub async fn run_fallible<F, Fut, E, M>(concurrency: usize, handler: F, on_error: M) -> Result<()>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<Reply, E>> + Send + 'static,
    E: std::fmt::Display,
    M: Fn(&E) -> Reply + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let on_error = Arc::new(on_error);
    handler_run(
        concurrency,
        move |req| {
            let handler = handler.clone();
            let on_error = on_error.clone();
            async move {
                match handler(req).await {
                    Ok(reply) => reply,
                    Err(e) => {
                        tracing::warn!("request failed: {e}");
                        on_error(&e)
                    }
                }
            }
        },
        tokio::io::stdin(),
        tokio::io::stdout(),
    )
    .await
}

async fn handler_run<F, Fut, R, W>(
    concurrency: usize,
    handler: F,
    stdin: R,
    stdout: W,
) -> Result<()>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Reply> + Send + 'static,
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let handler = Arc::new(handler);
    let capacity = concurrency.max(1);
    let permits = Arc::new(Semaphore::new(capacity));
    let mut stdin = BufReader::new(stdin);
    let mut buf = Vec::new();
    let mut stdout = stdout;
    let mut tasks = JoinSet::new();
    // Replies travel with their permits from the handler tasks to the write
    // loop below. Unbounded is safe: permits cap in-flight requests, so the
    // queue never outgrows the write loop by more than `capacity` entries.
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(String, OwnedSemaphorePermit)>();
    // squid only prefixes channel IDs when the helper runs with --concurrency > 0.
    let allow_channel = concurrency > 0;
    // Held between reading a line and its reply being written, so the number
    // of outstanding requests never exceeds capacity.
    let mut permit: Option<OwnedSemaphorePermit> = None;

    loop {
        tokio::select! {
            read = stdin.read_until(b'\n', &mut buf), if permit.is_some() => {
                if read? == 0 {
                    break; // EOF
                }
                // Strip one \n then one \r. Invalid UTF-8 is lossy-decoded:
                // a malformed line must fail its own request, not kill the
                // helper (one reply per line).
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                }
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                let line = String::from_utf8_lossy(buf.as_slice());
                // Parsing stays in the reader loop; the spawned task
                // is purely the handler and its reply. Blank lines go to
                // the handler too: the protocol requires a reply for every
                // line, and the handler answers unusable payloads with ERR.
                let req = parse_request(&line, allow_channel);
                drop(line);
                buf.clear();
                let permit = permit.take().expect("permit held");
                let handler = handler.clone();
                let reply_tx = reply_tx.clone();
                tasks.spawn(async move {
                    let channel = req.channel;
                    // The handler runs in a nested task so a panic is
                    // caught and answered with BH instead of tearing
                    // down the helper.
                    let reply = match tokio::spawn(handler(req)).await {
                        Ok(reply) => reply,
                        Err(e) => {
                            let msg = match e.try_into_panic() {
                                Ok(payload) => panic_message(payload),
                                Err(_) => "handler task cancelled".to_string(),
                            };
                            tracing::error!("request handler failed: {msg}");
                            Reply::Broken(format!("internal error: {msg}"))
                        }
                    };
                    tracing::debug!(?channel, "replying");
                    let _ = reply_tx.send((format_reply(channel, reply), permit));
                });
            }
            // Backpressure: while saturated, stop reading stdin until a
            // reply is written and its permit released.
            Ok(fresh) = permits.clone().acquire_owned(), if permit.is_none() => {
                permit = Some(fresh);
            }
            Some((reply, done)) = reply_rx.recv() => {
                write_reply(&mut stdout, reply).await?;
                drop(done);
            }
        }
    }

    // Drain outstanding tasks after EOF, then their replies. Dropping our
    // sender first is what terminates the drain: recv() returns None once
    // every task's reply has been taken and all senders are gone.
    drop(reply_tx);
    while let Some(res) = tasks.join_next().await {
        res?;
    }
    while let Some((reply, done)) = reply_rx.recv().await {
        write_reply(&mut stdout, reply).await?;
        drop(done);
    }
    Ok(())
}

async fn write_reply<W: AsyncWrite + Unpin>(stdout: &mut W, reply: String) -> Result<()> {
    // Replies are line-delimited; squid reads them line by line.
    let mut line = reply;
    line.push('\n');
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

/// Extract the panic payload's message, if it carries one.
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        return (*msg).to_string();
    }
    if let Some(msg) = payload.downcast_ref::<String>() {
        return msg.clone();
    }
    "panic".to_string()
}

/// Split a payload like "user password" on the first space.
/// The remainder stays intact (passwords may contain spaces).
pub fn split_payload(payload: &str) -> Option<(&str, &str)> {
    payload.split_once(' ')
}

/// Split an ACL payload "user group" with an optional third "extra" field
/// (the base DN extension used with -g) into its fields.
pub fn split3(payload: &str) -> Option<(&str, &str, Option<&str>)> {
    let (user, rest) = payload.split_once(' ')?;
    Some(match rest.split_once(' ') {
        Some((group, extra)) => (user, group, Some(extra)),
        None => (user, rest, None),
    })
}

/// Decode RFC 1738 %xx escapes; invalid sequences pass through unchanged.
pub fn unescape_rfc1738(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Mirror the native helpers' login sanity checks: no leading/trailing
/// whitespace, no consecutive whitespace, only plain spaces inside.
pub fn valid_username(user: &str) -> bool {
    let ws = |c: char| c.is_ascii_whitespace();
    if user.is_empty() || user.starts_with(ws) || user.ends_with(ws) {
        return false;
    }
    let mut prev_ws = false;
    for c in user.chars() {
        if ws(c) && (c != ' ' || prev_ws) {
            return false;
        }
        prev_ws = ws(c);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::duplex;
    use tokio::sync::oneshot;

    type RunnerHandle = tokio::task::JoinHandle<Result<()>>;

    /// Start the runner over in-memory duplex pipes; returns the request
    /// writer and a buffered reader for replies.
    async fn spawn_runner<F, Fut>(
        concurrency: usize,
        handler: F,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::BufReader<tokio::io::DuplexStream>,
        RunnerHandle,
    )
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Reply> + Send + 'static,
    {
        let (req_client, req_server) = duplex(1024);
        let (rep_server, rep_client) = duplex(1024);
        let handle = tokio::spawn(handler_run(concurrency, handler, req_server, rep_server));
        (req_client, tokio::io::BufReader::new(rep_client), handle)
    }

    async fn send_line(w: &mut tokio::io::DuplexStream, line: &str) {
        w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    }

    async fn read_reply(r: &mut tokio::io::BufReader<tokio::io::DuplexStream>) -> String {
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        line.trim_end().to_string()
    }

    #[tokio::test]
    async fn replies_follow_completion_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Handlers block on per-request gates; the test releases them in
        // reverse order to force completion order 1, 2, 0.
        let gates: Arc<tokio::sync::Mutex<HashMap<usize, oneshot::Receiver<()>>>> =
            Default::default();
        let started = Arc::new(AtomicUsize::new(0));
        let handler = {
            let (gates, started) = (gates.clone(), started.clone());
            move |req: Request| {
                let (gates, started) = (gates.clone(), started.clone());
                async move {
                    let idx: usize = req.payload.parse().unwrap();
                    let gate = gates.lock().await.remove(&idx).unwrap();
                    started.fetch_add(1, Ordering::SeqCst);
                    gate.await.unwrap();
                    Reply::Broken(format!("r{idx}"))
                }
            }
        };
        let (mut req, mut rep, handle) = spawn_runner(4, handler).await;

        let mut txs: Vec<Option<oneshot::Sender<()>>> = Vec::new();
        {
            let mut g = gates.lock().await;
            for i in 0..3 {
                let (tx, rx) = oneshot::channel();
                g.insert(i, rx);
                txs.push(Some(tx));
            }
        }
        for i in 0..3 {
            send_line(&mut req, &i.to_string()).await;
        }
        while started.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
        // Squid matches replies by channel ID, so replies go out as they
        // complete: a finished reply must not wait for an earlier request.
        txs[1].take().unwrap().send(()).unwrap();
        assert_eq!(read_reply(&mut rep).await, "BH r1");
        txs[2].take().unwrap().send(()).unwrap();
        assert_eq!(read_reply(&mut rep).await, "BH r2");
        txs[0].take().unwrap().send(()).unwrap();
        assert_eq!(read_reply(&mut rep).await, "BH r0");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn panicking_handler_becomes_a_broken_reply() {
        let (mut req, mut rep, handle) = spawn_runner(2, |req: Request| async move {
            if req.payload == "boom" {
                panic!("boom");
            }
            Reply::Ok
        })
        .await;
        send_line(&mut req, "boom").await;
        send_line(&mut req, "fine").await;
        let broken = read_reply(&mut rep).await;
        assert!(broken.starts_with("BH internal error"), "{broken}");
        // The helper survives the panic and keeps serving.
        assert_eq!(read_reply(&mut rep).await, "OK");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn channel_ids_are_echoed() {
        let (mut req, mut rep, handle) = spawn_runner(2, |_| async { Reply::Ok }).await;
        send_line(&mut req, "7 someuser secret").await;
        assert_eq!(read_reply(&mut rep).await, "7 OK");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn digit_username_without_channel_ids() {
        // With -c 0 the first token is always the username, even if numeric.
        let (mut req, mut rep, handle) =
            spawn_runner(0, |req| async move { Reply::Broken(req.payload) }).await;
        send_line(&mut req, "123 hunter2").await;
        assert_eq!(read_reply(&mut rep).await, "BH 123 hunter2");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn every_line_gets_a_reply() {
        // Blank and whitespace-only lines are unusable payloads, but the
        // protocol requires one reply per line, so the handler still sees
        // them.
        let (mut req, mut rep, handle) = spawn_runner(1, |req: Request| async move {
            match split_payload(&req.payload) {
                Some((user, password)) if valid_username(user) => {
                    Reply::Broken(format!("{user}|{password}"))
                }
                Some(_) => Reply::Err(Some("Invalid username".into())),
                None => Reply::Err(Some("Invalid request".into())),
            }
        })
        .await;
        send_line(&mut req, "").await;
        send_line(&mut req, "   ").await;
        send_line(&mut req, "u p").await;
        assert_eq!(read_reply(&mut rep).await, "ERR Invalid request");
        assert_eq!(read_reply(&mut rep).await, "ERR Invalid username");
        assert_eq!(read_reply(&mut rep).await, "BH u|p");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn non_utf8_lines_fail_their_request_without_killing_the_helper() {
        let (mut req, mut rep, handle) = spawn_runner(1, |req: Request| async move {
            match split_payload(&req.payload) {
                Some((user, password)) if valid_username(user) => {
                    Reply::Broken(format!("{user}|{password}"))
                }
                Some(_) => Reply::Err(Some("Invalid username".into())),
                None => Reply::Err(Some("Invalid request".into())),
            }
        })
        .await;
        req.write_all(b"\xff\xfe bad\n").await.unwrap();
        req.flush().await.unwrap();
        // The replacement characters keep the line a parseable request;
        // the helper answers it and keeps serving.
        assert_eq!(read_reply(&mut rep).await, "BH \u{FFFD}\u{FFFD}|bad");
        send_line(&mut req, "u p").await;
        assert_eq!(read_reply(&mut rep).await, "BH u|p");
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn handles_a_request_flood() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Handlers block on per-request gates so the test saturates the
        // runner well past its capacity before releasing anything.
        let gates: Arc<tokio::sync::Mutex<HashMap<usize, oneshot::Receiver<()>>>> =
            Default::default();
        let started = Arc::new(AtomicUsize::new(0));
        let handler = {
            let (gates, started) = (gates.clone(), started.clone());
            move |req: Request| {
                let (gates, started) = (gates.clone(), started.clone());
                async move {
                    let idx: usize = req.payload.parse().unwrap();
                    let gate = gates.lock().await.remove(&idx).unwrap();
                    started.fetch_add(1, Ordering::SeqCst);
                    gate.await.unwrap();
                    Reply::Broken(format!("r{idx}"))
                }
            }
        };
        let capacity = 4;
        let total = 50;
        let (mut req, mut rep, handle) = spawn_runner(capacity, handler).await;

        let mut txs: Vec<Option<oneshot::Sender<()>>> = Vec::new();
        for i in 0..total {
            let (tx, rx) = oneshot::channel();
            gates.lock().await.insert(i, rx);
            txs.push(Some(tx));
            send_line(&mut req, &i.to_string()).await;
        }
        // Reading stopped at capacity: the runner consumes no more lines
        // until replies free permits, so exactly `capacity` handlers are
        // running while the rest of the backlog sits in the pipe.
        while started.load(Ordering::SeqCst) < capacity {
            tokio::task::yield_now().await;
        }
        for (i, tx) in txs.iter_mut().enumerate() {
            tx.take().unwrap().send(()).unwrap();
            assert_eq!(read_reply(&mut rep).await, format!("BH r{i}"));
        }
        drop(req); // close stdin so the runner sees EOF and returns
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn parse_request_channel_handling() {
        let req = parse_request("42 alice secret", true);
        assert_eq!(req.channel, Some(42));
        assert_eq!(req.payload, "alice secret");

        // Non-numeric head stays payload even in channel mode.
        let req = parse_request("alice secret", true);
        assert_eq!(req.channel, None);
        assert_eq!(req.payload, "alice secret");

        // Channel IDs disabled: the whole line is the payload.
        let req = parse_request("42 alice secret", false);
        assert_eq!(req.channel, None);
        assert_eq!(req.payload, "42 alice secret");

        // No space at all.
        let req = parse_request("just-a-token", true);
        assert_eq!(req.channel, None);
        assert_eq!(req.payload, "just-a-token");

        // Payloads keep leading/trailing whitespace (passwords may contain it).
        let req = parse_request("alice secret ", false);
        assert_eq!(req.payload, "alice secret ");
    }

    #[test]
    fn reply_display() {
        assert_eq!(Reply::Ok.to_string(), "OK");
        assert_eq!(Reply::Err(None).to_string(), "ERR");
        assert_eq!(Reply::Err(Some("denied".into())).to_string(), "ERR denied");
        assert_eq!(Reply::Broken("boom".into()).to_string(), "BH boom");
        assert_eq!(Reply::Broken(String::new()).to_string(), "BH");
        // Newlines are sanitized: replies are single lines.
        assert_eq!(Reply::Broken("a\nb".into()).to_string(), "BH a b");
        assert_eq!(Reply::Err(Some("x\r\ny".into())).to_string(), "ERR x y");
        // A whitespace-only message collapses to the bare keyword.
        assert_eq!(Reply::Broken(" \n".into()).to_string(), "BH");
        assert_eq!(Reply::NotAvailable.to_string(), "NA");
        assert_eq!(format_reply(Some(7), Reply::Ok), "7 OK");
        assert_eq!(format_reply(None, Reply::Ok), "OK");
    }

    #[test]
    fn split_payload_keeps_remainder() {
        assert_eq!(split_payload("u p w"), Some(("u", "p w")));
        assert_eq!(split_payload("nospace"), None);
    }

    #[test]
    fn split3_parses_acl_query() {
        assert_eq!(split3("u g"), Some(("u", "g", None)));
        assert_eq!(
            split3("u g cn=extra,dc=x"),
            Some(("u", "g", Some("cn=extra,dc=x")))
        );
        assert_eq!(split3("onlyuser"), None);
    }

    #[test]
    fn unescape_rfc1738_decodes_escapes() {
        assert_eq!(unescape_rfc1738("plain"), "plain");
        assert_eq!(unescape_rfc1738("a%20b"), "a b");
        assert_eq!(unescape_rfc1738("p%40ss%25word"), "p@ss%word");
        // Invalid sequences pass through unchanged.
        assert_eq!(unescape_rfc1738("a%2"), "a%2");
        assert_eq!(unescape_rfc1738("a%zz"), "a%zz");
    }

    #[test]
    fn valid_username_mirrors_native_checks() {
        assert!(valid_username("alice"));
        assert!(valid_username("DOMAIN\\alice"));
        assert!(valid_username("ali ce")); // single internal space is fine (native parity)
        assert!(!valid_username(""));
        assert!(!valid_username(" alice"));
        assert!(!valid_username("alice "));
        assert!(!valid_username("ali  ce"));
        assert!(!valid_username("ali\tce"));
    }
}
