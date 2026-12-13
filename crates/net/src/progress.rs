//! An idle bound for an exchange of unknown length. A vault's history may take minutes
//! through a relay that throttles the connection, so no deadline fits the whole of
//! it; what a working transfer never does is stand still.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use n0_future::time::{Sleep, sleep};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Marks the `io::Error` of a read or write that [`Progress`] gave up on.
#[derive(Debug, thiserror::Error)]
#[error("no bytes moved for {0:?}")]
struct Stalled(Duration);

/// Whether `error` is a [`Progress`] stream's stall, not the stream's own failure.
pub(crate) fn stalled(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Stalled>())
}

/// A stream whose reads and writes must each move bytes within `idle`. The clock
/// runs only while one of them is pending and starts over whenever bytes move, so
/// it measures neither the length of the exchange (a frame can be megabytes) nor
/// the time this side spends between them.
pub(crate) struct Progress<S> {
    stream: S,
    idle: Duration,
    waiting: Option<Pin<Box<Sleep>>>,
}

impl<S> Progress<S> {
    pub(crate) fn new(stream: S, idle: Duration) -> Self {
        Self {
            stream,
            idle,
            waiting: None,
        }
    }

    /// Passes on what the stream said, or the stall once it has said nothing for `idle`.
    fn bound<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.waiting = None;
            return poll;
        }
        let idle = self.idle;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(sleep(idle)));
        if waiting.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.waiting = None;
        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, Stalled(idle))))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Progress<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.bound(cx, poll)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Progress<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.bound(cx, poll)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_flush(cx);
        self.bound(cx, poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.bound(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const IDLE: Duration = Duration::from_secs(60);

    /// A megabyte that trickles in for far longer than `IDLE` arrives whole: only
    /// standing still counts, and each byte that moves starts the clock over.
    #[tokio::test(start_paused = true)]
    async fn a_slow_transfer_that_keeps_moving_never_stalls() {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let mut near = Progress::new(near, IDLE);
        let chunk = vec![7u8; 16 * 1024];
        let feed = async {
            for _ in 0..64 {
                tokio::time::sleep(IDLE - Duration::from_secs(1)).await;
                far.write_all(&chunk).await.unwrap();
            }
        };
        let mut frame = vec![0u8; 64 * chunk.len()];
        let started = tokio::time::Instant::now();
        let read = async { near.read_exact(&mut frame).await.unwrap() };
        tokio::join!(read, feed);
        assert!(started.elapsed() > 60 * IDLE, "{:?}", started.elapsed());
        assert!(frame.iter().all(|byte| *byte == 7));
    }

    /// A read that gets nothing, and a write nobody takes, each fail at `IDLE`,
    /// as a stall and not as an error of the stream.
    #[tokio::test(start_paused = true)]
    async fn a_read_or_write_that_stands_still_stalls_at_the_bound() {
        let (near, mut far) = tokio::io::duplex(8);
        let mut near = Progress::new(near, IDLE);
        far.write_all(b"abc").await.unwrap();
        let started = tokio::time::Instant::now();
        let error = near.read_exact(&mut [0u8; 4]).await.unwrap_err();
        assert!(stalled(&error), "{error:?}");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), IDLE);

        // Eight bytes fit the pipe; the rest waits for a reader that never comes.
        let started = tokio::time::Instant::now();
        let error = near.write_all(&[0u8; 64]).await.unwrap_err();
        assert!(stalled(&error), "{error:?}");
        assert_eq!(started.elapsed(), IDLE);

        // The stream's own end is its own error.
        drop(far);
        let error = near.write_all(b"x").await.unwrap_err();
        assert!(!stalled(&error), "{error:?}");
    }

    /// The clock stops between reads: what this side does with the bytes it has
    /// (checking a whole welcome) is not the peer standing still.
    #[tokio::test(start_paused = true)]
    async fn time_between_reads_does_not_count() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut near = Progress::new(near, IDLE);
        far.write_all(b"ab").await.unwrap();
        assert_eq!(near.read_u8().await.unwrap(), b'a');
        tokio::time::sleep(10 * IDLE).await;
        assert_eq!(near.read_u8().await.unwrap(), b'b');
    }
}
