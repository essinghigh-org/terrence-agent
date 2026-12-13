use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::client::Client;

const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(750);
const LOG_QUEUE_CAPACITY: usize = 64;
const LOG_CHUNK_BYTES: usize = 64 * 1024;
const MAX_SPOOL_BYTES: u64 = 64 * 1024 * 1024;
// Four full 64 MiB spools of 64 KiB chunks fit in this index. Sparse
// output can produce many more tiny chunks, so keep only the oldest window.
const MAX_SPOOL_INDEX: usize = 4096;
const CLEANUP_MARKER: &str = ".acknowledged";
const SPOOL_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Remove only old, inactive spools. Recent spools remain available
/// for replay after a transient control-plane outage.
pub fn cleanup_stale_spools(root: &Path) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    let now = SystemTime::now();
    for entry in fs::read_dir(root).with_context(|| format!("read log spool {}", root.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > SPOOL_RETENTION);
        if stale {
            fs::remove_dir_all(entry.path())
                .with_context(|| format!("remove stale log spool {}", entry.path().display()))?;
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct LogDelivery {
    pub incomplete: bool,
}

#[derive(Clone)]
pub struct LogWriter {
    sender: mpsc::Sender<Vec<u8>>,
    incomplete: Arc<AtomicBool>,
}

impl LogWriter {
    pub async fn append(&self, bytes: Vec<u8>) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.sender.send(bytes).await.is_err() {
            // Logging must not turn a successful Terraform run into a failed
            // run just because the uploader stopped.
            self.incomplete.store(true, Ordering::Release);
        }
        Ok(())
    }
}

pub struct LogStream {
    writer: LogWriter,
    closing: CancellationToken,
    task: JoinHandle<Result<LogDelivery>>,
}

impl LogStream {
    pub fn new(client: Client, url: String, spool_dir: PathBuf) -> Self {
        Self::start(client, url, move || Spool::open(spool_dir))
    }

    fn start(
        client: Client,
        url: String,
        open: impl FnOnce() -> io::Result<Spool> + Send + 'static,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(LOG_QUEUE_CAPACITY);
        let incomplete = Arc::new(AtomicBool::new(false));
        let writer = LogWriter {
            sender,
            incomplete: incomplete.clone(),
        };
        let closing = CancellationToken::new();
        let drain = closing.clone();
        let (uploads, mut requests) = mpsc::channel::<Upload>(1);
        let (done, result) = oneshot::channel();

        // A filesystem sync cannot be aborted. Keep all spool I/O on one
        // dedicated thread, without a client or a runtime shutdown dependency.
        let runtime = tokio::runtime::Handle::current();
        let worker = std::thread::Builder::new()
            .name("log-spool".into())
            .spawn(move || {
                let spool = match open() {
                    Ok(spool) => spool,
                    Err(error) => {
                        warn!(%error, "failed to open durable log spool");
                        let _ = done.send(LogDelivery { incomplete: true });
                        return;
                    }
                };
                runtime.block_on(async {
                    let mut stream = SpoolWriter::new(spool, receiver, uploads, drain, incomplete);
                    if let Err(error) = stream.run().await {
                        warn!(%error, "log delivery interrupted");
                        stream.incomplete.store(true, Ordering::Release);
                        stream.drain().await;
                    }
                    let _ = done.send(LogDelivery {
                        incomplete: stream.incomplete.load(Ordering::Acquire),
                    });
                });
            });
        if let Err(error) = worker {
            warn!(%error, "failed to start log spool thread");
        }

        // Only this task can issue requests. A late disk write cannot start
        // an upload once finish has aborted the network task.
        let task = tokio::spawn(async move {
            while let Some(request) = requests.recv().await {
                request.send(&client, &url).await;
            }
            result.await.context("log spool worker stopped")
        });
        Self {
            writer,
            closing,
            task,
        }
    }

    pub fn writer(&self) -> LogWriter {
        self.writer.clone()
    }

    pub async fn finish(mut self, max_wait: Duration) -> Result<LogDelivery> {
        self.closing.cancel();
        match time::timeout(max_wait, &mut self.task).await {
            Ok(result) => result.context("join log uploader")?,
            Err(_) => Err(anyhow!("timed out waiting for log uploads")),
        }
    }
}

impl Drop for LogStream {
    fn drop(&mut self) {
        self.task.abort();
        self.closing.cancel();
    }
}

struct Upload {
    sequence: u64,
    kind: ChunkKind,
    bytes: Vec<u8>,
    reply: oneshot::Sender<Result<Vec<u8>>>,
}

impl Upload {
    async fn send(self, client: &Client, url: &str) {
        let Self {
            sequence,
            kind,
            bytes,
            reply,
        } = self;
        let result = match kind {
            ChunkKind::Chunk => {
                retry_log(sequence, || {
                    client.patch_log_chunk(url, sequence, bytes.clone())
                })
                .await
            }
            ChunkKind::Terminator => {
                retry_log(sequence, || {
                    client.put_log_chunk(url, sequence, bytes.clone())
                })
                .await
            }
        };
        let _ = reply.send(result.map(|()| bytes));
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ChunkKind {
    Chunk,
    Terminator,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PendingChunk {
    sequence: u64,
    kind: ChunkKind,
    path: PathBuf,
    size: u64,
}

struct Spool {
    path: PathBuf,
    bytes: u64,
    next_sequence: u64,
    pending: BTreeSet<PendingChunk>,
    more_pending: bool,
    // ACKs arrive in replay order. One cursor covers all earlier failed
    // unlinks without an unbounded collection of file names.
    cleanup_through: Option<(u64, ChunkKind)>,
}

impl Spool {
    fn open(path: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let cleanup_through = recover_temporary_files(&path)?;
        Self::scan(path, 1, cleanup_through)
    }

    // Only this uploader writes its spool. Recover order from disk on open,
    // then maintain the index after each successful rename or unlink.
    fn scan(
        path: PathBuf,
        mut next_sequence: u64,
        cleanup_through: Option<(u64, ChunkKind)>,
    ) -> io::Result<Self> {
        let mut cleanup_pending = false;
        if let Some((sequence, _)) = cleanup_through {
            next_sequence = next_sequence.max(sequence.saturating_add(1));
        }
        let mut pending = BTreeSet::new();
        let mut more_pending = false;
        let mut bytes = 0_u64;
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some((sequence, kind)) = parse_name(&name) else {
                continue;
            };
            let size = entry.metadata()?.len();
            if cleanup_through.is_some_and(|ack| (sequence, kind) <= ack) {
                if let Err(error) = fs::remove_file(entry.path())
                    && error.kind() != io::ErrorKind::NotFound
                {
                    cleanup_pending = true;
                    bytes = bytes.saturating_add(size);
                }
                continue;
            }
            bytes = bytes.saturating_add(size);
            next_sequence = next_sequence.max(sequence.saturating_add(1));
            pending.insert(PendingChunk {
                sequence,
                kind,
                path: entry.path(),
                size,
            });
            if pending.len() > MAX_SPOOL_INDEX {
                pending.pop_last();
                more_pending = true;
            }
        }
        if cleanup_through.is_some() && !cleanup_pending {
            let _ = fs::remove_file(path.join(CLEANUP_MARKER));
        }
        Ok(Self {
            path,
            bytes,
            next_sequence,
            pending,
            more_pending,
            cleanup_through: cleanup_through.filter(|_| cleanup_pending),
        })
    }

    fn rescan(&mut self) -> io::Result<()> {
        // Failed writes can consume sequences without a committed file.
        *self = Self::scan(self.path.clone(), self.next_sequence, self.cleanup_through)?;
        Ok(())
    }

    fn next_for_replay(&mut self) -> io::Result<Option<&PendingChunk>> {
        if self.pending.is_empty() && self.more_pending {
            self.rescan()?;
        }
        // finish_log owns the final PUT. Replaying it here as well would
        // generate an extra empty terminator with a different sequence.
        Ok(self.pending.first().filter(|chunk| {
            chunk.kind == ChunkKind::Chunk || self.pending.len() > 1 || self.more_pending
        }))
    }

    fn store(&mut self, sequence: u64, kind: ChunkKind, bytes: &[u8]) -> io::Result<()> {
        let size = bytes.len() as u64;
        if self.cleanup_through.is_some() && self.bytes.saturating_add(size) > MAX_SPOOL_BYTES {
            self.rescan()?;
        }
        if self.bytes.saturating_add(size) > MAX_SPOOL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                "log spool is full",
            ));
        }
        let suffix = match kind {
            ChunkKind::Chunk => "chunk",
            ChunkKind::Terminator => "terminator",
        };
        let name = format!("{sequence:020}.{suffix}");
        let path = self.path.join(name);
        let temporary = self.path.join(format!(".{sequence:020}.{suffix}.tmp"));
        write_atomic(&temporary, &path, bytes)?;
        self.bytes = self.bytes.saturating_add(size);
        // Newly allocated sequences always follow any unindexed files.
        if !self.more_pending && self.pending.len() < MAX_SPOOL_INDEX {
            self.pending.insert(PendingChunk {
                sequence,
                kind,
                path,
                size,
            });
        } else {
            self.more_pending = true;
        }
        Ok(())
    }

    fn acknowledge_first(&mut self) -> io::Result<()> {
        let first = self
            .pending
            .pop_first()
            .expect("only pending chunks are acknowledged");
        if let Err(error) = fs::remove_file(&first.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            // Keep the charge until cleanup succeeds. If the directory still
            // accepts writes, a restart can skip this ACK as well.
            self.cleanup_through = Some((first.sequence, first.kind));
            let name = first.path.file_name().expect("spool chunk has a name");
            let temporary = self
                .path
                .join(format!(".{}.ack.tmp", name.to_string_lossy()));
            if let Err(save_error) = write_atomic(
                &temporary,
                &self.path.join(CLEANUP_MARKER),
                name.as_encoded_bytes(),
            ) {
                warn!(error = %save_error, "failed to persist log cleanup position");
            }
            return Err(error);
        }
        self.bytes = self.bytes.saturating_sub(first.size);
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty() && !self.more_pending
    }

    fn allocate_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        sequence
    }
}

fn write_atomic(temporary: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)
}

fn recover_temporary_files(path: &Path) -> io::Result<Option<(u64, ChunkKind)>> {
    let mut cleanup_through = None;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == CLEANUP_MARKER {
            let mut marker = String::new();
            fs::File::open(entry.path())?
                .take(64)
                .read_to_string(&mut marker)?;
            cleanup_through = parse_name(&marker);
            continue;
        }
        let Some(final_name) = name
            .strip_prefix('.')
            .and_then(|name| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        if parse_name(final_name).is_none() {
            continue;
        }
        let final_path = path.join(final_name);
        if final_path.try_exists()? {
            fs::remove_file(entry.path())?;
        } else {
            fs::rename(entry.path(), final_path)?;
        }
    }
    Ok(cleanup_through)
}

fn parse_name(name: &str) -> Option<(u64, ChunkKind)> {
    let (sequence, suffix) = name.split_once('.')?;
    let sequence = sequence.parse().ok()?;
    let kind = match suffix {
        "chunk" => ChunkKind::Chunk,
        "terminator" => ChunkKind::Terminator,
        _ => return None,
    };
    Some((sequence, kind))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flush {
    Full,
    Timer,
    End,
}

// The server decodes each PATCH independently. Only the last three bytes
// can be a partial UTF-8 scalar. Pass invalid input through unchanged.
fn complete_prefix(bytes: &[u8]) -> usize {
    let offset = bytes.len().saturating_sub(3);
    let tail = &bytes[offset..];
    let Some(start) = tail.iter().rposition(|byte| byte & 0xc0 != 0x80) else {
        return bytes.len();
    };
    if std::str::from_utf8(&tail[start..]).is_err_and(|err| err.error_len().is_none()) {
        offset + start
    } else {
        bytes.len()
    }
}

fn take_chunk(buffer: &mut Vec<u8>, flush: Flush) -> Option<Vec<u8>> {
    let end = if buffer.len() >= LOG_CHUNK_BYTES {
        complete_prefix(&buffer[..LOG_CHUNK_BYTES])
    } else {
        match flush {
            Flush::Full => return None,
            Flush::Timer => complete_prefix(buffer),
            Flush::End => buffer.len(),
        }
    };
    match end {
        0 => None,
        n if n == buffer.len() => Some(std::mem::take(buffer)),
        n => Some(buffer.drain(..n).collect()),
    }
}

struct SpoolWriter {
    spool: Spool,
    input: mpsc::Receiver<Vec<u8>>,
    uploads: mpsc::Sender<Upload>,
    closing: CancellationToken,
    incomplete: Arc<AtomicBool>,
    ticker: time::Interval,
    buffer: Vec<u8>,
    eof: bool,
}

impl SpoolWriter {
    fn new(
        spool: Spool,
        input: mpsc::Receiver<Vec<u8>>,
        uploads: mpsc::Sender<Upload>,
        closing: CancellationToken,
        incomplete: Arc<AtomicBool>,
    ) -> Self {
        let mut ticker = time::interval(LOG_FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        Self {
            spool,
            input,
            uploads,
            closing,
            incomplete,
            ticker,
            buffer: Vec::with_capacity(LOG_CHUNK_BYTES),
            eof: false,
        }
    }

    fn persist(&mut self, flush: Flush) {
        while let Some(bytes) = take_chunk(&mut self.buffer, flush) {
            let sequence = self.spool.allocate_sequence();
            if let Err(error) = self.spool.store(sequence, ChunkKind::Chunk, &bytes) {
                self.incomplete.store(true, Ordering::Release);
                warn!(sequence, %error, "failed to persist log chunk");
            }
        }
    }

    // Close the bounded handoff before draining. A full upload window must
    // never prevent accepted reads or the final partial chunk reaching disk.
    async fn drain(&mut self) {
        self.input.close();
        while let Some(bytes) = self.input.recv().await {
            self.buffer.extend(bytes);
            self.persist(Flush::Full);
        }
        self.persist(Flush::End);
        self.eof = true;
    }

    async fn receive(&mut self, can_read: bool) -> Flush {
        tokio::select! {
            biased;
            _ = self.closing.cancelled() => Flush::End,
            _ = self.ticker.tick(), if can_read => Flush::Timer,
            bytes = self.input.recv(), if can_read => match bytes {
                Some(bytes) => {
                    self.buffer.extend(bytes);
                    Flush::Full
                }
                None => Flush::End,
            }
        }
    }

    async fn flush(&mut self, flush: Flush) {
        if flush == Flush::End {
            self.drain().await;
        } else {
            self.persist(flush);
        }
    }

    async fn upload(&mut self, sequence: u64, kind: ChunkKind, bytes: Vec<u8>) -> Result<Vec<u8>> {
        let (reply, mut response) = oneshot::channel();
        self.uploads
            .send(Upload {
                sequence,
                kind,
                bytes,
                reply,
            })
            .await
            .map_err(|_| anyhow!("log uploader stopped"))?;
        loop {
            // Only one request can be in flight. Persist a bounded window
            // behind it, then let the subprocess pipes apply backpressure.
            let can_read = self.spool.pending.len() < LOG_QUEUE_CAPACITY;
            tokio::select! {
                biased;
                result = &mut response => return result.context("log uploader stopped")?,
                flush = self.receive(can_read), if !self.eof => self.flush(flush).await,
            }
        }
    }

    fn acknowledge(&mut self, sequence: u64) {
        if let Err(error) = self.spool.acknowledge_first() {
            self.incomplete.store(true, Ordering::Release);
            warn!(sequence, %error, "failed to remove acknowledged log chunk");
        }
    }

    async fn replay_pending(&mut self, last_acked: &mut Option<(u64, Vec<u8>)>) -> Result<()> {
        while let Some(chunk) = self.spool.next_for_replay()? {
            let (sequence, kind) = (chunk.sequence, chunk.kind);
            let bytes =
                fs::read(&chunk.path).with_context(|| format!("read log chunk {sequence}"))?;
            let bytes = self.upload(sequence, kind, bytes).await?;
            self.acknowledge(sequence);
            if kind == ChunkKind::Chunk {
                *last_acked = Some((sequence, bytes));
            }
        }
        Ok(())
    }

    async fn run(&mut self) -> Result<()> {
        let mut last_acked = None;
        loop {
            // Retry a failed read or upload on the next tick, or at EOF.
            // Keep accepting output while there is room in the spool.
            let retry = match self.replay_pending(&mut last_acked).await {
                Ok(()) if self.eof => return self.finish_log(last_acked).await,
                Ok(()) => false,
                Err(error) if self.eof || self.uploads.is_closed() => return Err(error),
                Err(error) => {
                    warn!(%error, "log replay failed; will retry");
                    true
                }
            };
            loop {
                let flush = self.receive(true).await;
                self.flush(flush).await;
                if !retry || flush != Flush::Full {
                    break;
                }
            }
        }
    }

    async fn finish_log(&mut self, last_acked: Option<(u64, Vec<u8>)>) -> Result<()> {
        // next_for_replay left at most one final terminator.
        let (sequence, bytes) = match self.spool.pending.first() {
            Some(pending) => (pending.sequence, fs::read(&pending.path)?),
            None => {
                let (sequence, bytes) =
                    last_acked.unwrap_or_else(|| (self.spool.allocate_sequence(), Vec::new()));
                if let Err(error) = self.spool.store(sequence, ChunkKind::Terminator, &bytes) {
                    // A read-only spool may still hold the exact payload of
                    // the last ACK. The PUT repeats it with the same sequence,
                    // so losing write access need not prevent finalization.
                    if self.spool.cleanup_through != Some((sequence, ChunkKind::Chunk)) {
                        return Err(error.into());
                    }
                    warn!(sequence, %error, "reusing acknowledged log chunk for final PUT");
                }
                (sequence, bytes)
            }
        };
        self.upload(sequence, ChunkKind::Terminator, bytes).await?;
        if !self.spool.is_empty() {
            self.acknowledge(sequence);
        }
        if self.spool.cleanup_through.is_some() {
            self.spool.rescan()?;
        }
        if self.spool.is_empty()
            && let Err(error) = fs::remove_dir(&self.spool.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error).context("remove completed log spool");
        }
        Ok(())
    }
}

async fn retry_log<F, Fut>(sequence: u64, mut request: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<u64>, crate::client::ClientError>>,
{
    let mut delay = Duration::from_millis(100);
    let mut last_error = None;
    for attempt in 0..3 {
        match request().await {
            Ok(Some(ack)) if ack != sequence => {
                last_error = Some(anyhow!(
                    "server acknowledged log sequence {ack}, expected {sequence}"
                ));
            }
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(anyhow!("{error}")),
        }
        if attempt == 2 {
            break;
        }
        time::sleep(delay).await;
        delay = delay.saturating_mul(2);
    }
    Err(last_error.expect("retry has an error"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn full_chunks_preserve_utf8_at_every_scalar_boundary() {
        for scalar in ["x", "ø", "香", "🌏"] {
            for split in 0..=scalar.len() {
                let prefix = "a".repeat(LOG_CHUNK_BYTES - split);
                let mut buffer = format!("{prefix}{scalar}港").into_bytes();
                let first = take_chunk(&mut buffer, Flush::Full).unwrap();
                if split == scalar.len() {
                    assert_eq!(first.len(), LOG_CHUNK_BYTES);
                    assert!(first.ends_with(scalar.as_bytes()));
                    assert_eq!(buffer, "港".as_bytes());
                } else {
                    assert_eq!(first, prefix.as_bytes());
                    assert_eq!(buffer, format!("{scalar}港").as_bytes());
                }
                assert!(take_chunk(&mut buffer, Flush::Full).is_none());
            }
        }
    }

    #[test]
    fn timer_keeps_only_an_incomplete_scalar_until_more_bytes_or_eof() {
        let scalar = "🌏".as_bytes();
        for split in 1..scalar.len() {
            let mut buffer = b"plan: ".to_vec();
            buffer.extend_from_slice(&scalar[..split]);
            assert_eq!(take_chunk(&mut buffer, Flush::Timer).unwrap(), b"plan: ");
            assert!(take_chunk(&mut buffer, Flush::Timer).is_none());
            let mut truncated = buffer.clone();
            assert_eq!(
                take_chunk(&mut truncated, Flush::End).unwrap(),
                scalar[..split]
            );
            assert!(truncated.is_empty());
            buffer.extend_from_slice(&scalar[split..]);
            assert_eq!(take_chunk(&mut buffer, Flush::Timer).unwrap(), scalar);
            assert!(buffer.is_empty());
        }
    }

    #[test]
    fn invalid_utf8_always_makes_bounded_progress_without_byte_loss() {
        let input = [0x80, 0xff, 0xf5, 0x80, 0xc0, 0xed, 0xa0, 0xf0, 0x90, 0x80];
        let mut buffer = Vec::new();
        let mut output = Vec::new();
        for byte in input {
            buffer.push(byte);
            if let Some(chunk) = take_chunk(&mut buffer, Flush::Timer) {
                output.extend(chunk);
            }
            assert!(buffer.len() <= 3);
        }
        output.extend(take_chunk(&mut buffer, Flush::End).unwrap());
        assert_eq!(output, input);
        let mut invalid = vec![0x80; LOG_CHUNK_BYTES];
        assert_eq!(
            take_chunk(&mut invalid, Flush::Full).unwrap().len(),
            LOG_CHUNK_BYTES
        );
    }

    #[test]
    fn sparse_backlog_replays_in_sequence_across_index_windows() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("run");
        fs::create_dir(&path).unwrap();
        // Leave gaps, as a failed write may already have allocated a sequence.
        let count = MAX_SPOOL_INDEX as u64 + 2;
        for i in (1..=count).rev() {
            fs::write(path.join(format!("{}.chunk", 2 * i)), b"x").unwrap();
        }
        let mut spool = Spool::open(path).unwrap();
        assert_eq!(spool.pending.len(), MAX_SPOOL_INDEX);
        assert_eq!(spool.bytes, count);
        for i in 1..=count {
            assert!(!spool.is_empty());
            let pending = spool.next_for_replay().unwrap().unwrap();
            assert_eq!(pending.sequence, 2 * i);
            spool.acknowledge_first().unwrap();
            if i == 1 {
                // A newly persisted entry cannot jump ahead of unindexed files.
                let sequence = spool.allocate_sequence();
                assert_eq!(sequence, 2 * count + 1);
                spool.store(sequence, ChunkKind::Chunk, b"new").unwrap();
                // A failed write can leave its exclusive temporary file
                // behind. A later index refill must not reuse that sequence.
                let failed = spool.allocate_sequence();
                let temporary = spool.path.join(format!(".{failed:020}.chunk.tmp"));
                fs::write(temporary, b"partial").unwrap();
                assert_eq!(
                    spool
                        .store(failed, ChunkKind::Chunk, b"lost")
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::AlreadyExists
                );
            }
        }
        let last = spool.next_for_replay().unwrap().unwrap();
        assert_eq!(fs::read(&last.path).unwrap(), b"new");
        assert_eq!(spool.bytes, 3);
        spool.acknowledge_first().unwrap();
        let sequence = spool.allocate_sequence();
        spool
            .store(sequence, ChunkKind::Chunk, b"after refill")
            .unwrap();
        assert_eq!(sequence, 2 * count + 3);
        spool.acknowledge_first().unwrap();
        assert!(spool.is_empty());
        assert_eq!(spool.bytes, 0);
    }

    #[test]
    fn quota_release_and_empty_terminator_survive_recovery() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("run");
        fs::create_dir(&path).unwrap();
        let file = fs::File::create(path.join("1.chunk")).unwrap();
        file.set_len(MAX_SPOOL_BYTES).unwrap();
        let mut spool = Spool::open(path.clone()).unwrap();
        let error = spool.store(2, ChunkKind::Chunk, b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::QuotaExceeded);
        let chunk = path.join("1.chunk");
        let held = path.join("held");
        fs::rename(&chunk, &held).unwrap();
        fs::create_dir(&chunk).unwrap();
        assert!(spool.acknowledge_first().is_err());
        assert!(spool.is_empty());
        assert_eq!(spool.bytes, MAX_SPOOL_BYTES);
        fs::remove_dir(&chunk).unwrap();
        fs::rename(held, chunk).unwrap();
        let mut spool = Spool::open(path.clone()).unwrap();
        assert!(spool.is_empty());
        assert_eq!(spool.bytes, 0);
        spool.store(2, ChunkKind::Terminator, b"").unwrap();
        let mut spool = Spool::open(path).unwrap();
        assert_eq!(spool.bytes, 0);
        assert!(!spool.is_empty());
        assert!(spool.next_for_replay().unwrap().is_none());
        let terminator = spool.pending.first().unwrap();
        assert_eq!(terminator.kind, ChunkKind::Terminator);
        assert_eq!(terminator.sequence, 2);
        spool.acknowledge_first().unwrap();
        assert!(spool.is_empty());
    }

    #[tokio::test]
    async fn an_acknowledged_chunk_awaiting_cleanup_does_not_block_the_next_upload() {
        use crate::config::tests::test_config;
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let temp = tempdir().unwrap();
        let spool = temp.path().join("run");
        fs::create_dir(&spool).unwrap();
        let dir = spool.clone();
        let first = spool.join("1.chunk");
        let held = spool.join("held");
        fs::write(&first, b"first").unwrap();
        fs::write(spool.join("2.chunk"), b"second").unwrap();

        let server = MockServer::start().await;
        Mock::given(path("/logs"))
            .respond_with(move |request: &Request| {
                let sequence = request.headers["tfc-agent-log-sequence"].to_str().unwrap();
                // Make unlink fail even under root, then return the file to
                // its original name once the next upload reaches the server.
                if sequence == "1" && first.is_file() {
                    fs::rename(&first, &held).unwrap();
                    fs::create_dir(&first).unwrap();
                } else if sequence == "2" && held.exists() {
                    fs::remove_dir(&first).unwrap();
                    fs::rename(&held, &first).unwrap();
                    // Losing write access can prevent both the second unlink
                    // and creation of a separate terminator file.
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
                } else if request.method == "PUT" {
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                }
                ResponseTemplate::new(200).insert_header("tfc-agent-log-ack", sequence)
            })
            .mount(&server)
            .await;
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        let stream = LogStream::new(client, "/logs".to_owned(), spool.clone());
        stream.finish(Duration::from_secs(5)).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let sent: Vec<_> = requests
            .iter()
            .map(|r| {
                (
                    r.method.as_str(),
                    r.headers["tfc-agent-log-sequence"].to_str().unwrap(),
                    r.body.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                ("PATCH", "1", b"first\x02".as_slice()),
                ("PATCH", "2", b"second\x02".as_slice()),
                ("PUT", "2", b"second\x03".as_slice()),
            ]
        );
        assert!(!spool.exists());
    }

    #[tokio::test]
    async fn blocked_spool_cannot_hold_completion_or_upload_when_it_resumes() {
        use crate::config::tests::test_config;
        use wiremock::MockServer;

        let temp = tempdir().unwrap();
        let path = temp.path().join("run");
        let server = MockServer::start().await;
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        let (entered, blocked) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let spool = path.clone();
        let stream = LogStream::start(client, "/logs".to_owned(), move || {
            let spool = Spool::open(spool)?;
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(spool)
        });
        let network = stream.task.abort_handle();
        stream.writer().append(b"late disk".to_vec()).await.unwrap();
        blocked.await.unwrap();
        time::timeout(
            Duration::from_secs(1),
            stream.finish(Duration::from_millis(10)),
        )
        .await
        .expect("finish waited for the blocked filesystem")
        .unwrap_err();
        release.send(()).unwrap();
        // The outstanding write may finish, but only the local file can
        // change. Even the first PATCH must not start after the timeout.
        time::timeout(Duration::from_secs(2), async {
            while !network.is_finished() || !path.join("00000000000000000001.chunk").exists() {
                time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("spool did not finish the accepted write");
        assert_eq!(
            fs::read(path.join("00000000000000000001.chunk")).unwrap(),
            b"late disk"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_upload_window_backpressures_then_drains_the_bounded_queue_on_close() {
        use crate::config::tests::test_config;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let temp = tempdir().unwrap();
        let path = temp.path().join("run");
        let server = MockServer::start().await;
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        let stalled = Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let stream = LogStream::new(client, "/logs".to_owned(), path.clone());
        let writer = stream.writer();
        let total = LOG_QUEUE_CAPACITY * 2;
        time::timeout(Duration::from_secs(5), async {
            for i in 0..total {
                writer.append(vec![i as u8; LOG_CHUNK_BYTES]).await.unwrap();
            }
            stalled.wait_until_satisfied().await;
        })
        .await
        .expect("could not fill the upload window and queue");
        assert!(
            time::timeout(
                Duration::from_millis(20),
                writer.append(b"overflow".to_vec())
            )
            .await
            .is_err()
        );
        // The network budget is already exhausted when the producer stops.
        assert!(stream.finish(Duration::ZERO).await.is_err());
        time::timeout(Duration::from_secs(5), async {
            while !path.join(format!("{total:020}.chunk")).exists() {
                time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("accepted output did not reach disk");
        for i in 0..total {
            let chunk = fs::read(path.join(format!("{:020}.chunk", i + 1))).unwrap();
            assert_eq!(chunk.len(), LOG_CHUNK_BYTES);
            assert!(chunk.iter().all(|&byte| byte == i as u8));
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn stalled_upload_stops_and_replays_unacknowledged_output_on_reopen() {
        use crate::config::tests::test_config;
        use wiremock::matchers::{body_bytes, header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let temp = tempdir().unwrap();
        let spool = temp.path().join("run");
        let server = MockServer::start().await;
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        let open = || LogStream::new(client.clone(), "/logs".to_owned(), spool.clone());
        let stalled = Mock::given(method("PATCH"))
            .and(path("/logs"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let stream = open();
        let handle = stream.task.abort_handle();
        let mut output = vec![b'x'; LOG_CHUNK_BYTES];
        stream.writer().append(output.clone()).await.unwrap();
        time::timeout(Duration::from_secs(5), stalled.wait_until_satisfied())
            .await
            .expect("log upload never reached the sink");
        let mut tail = b"output while the first PATCH is in flight".to_vec();
        stream.writer().append(tail.clone()).await.unwrap();
        assert!(stream.finish(Duration::from_millis(100)).await.is_err());
        time::timeout(Duration::from_secs(1), async {
            while !handle.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("HTTP task was not canceled");
        assert_eq!(
            fs::read(spool.join("00000000000000000002.chunk")).unwrap(),
            tail
        );
        drop(stalled);

        // The first replay gets a stale ACK. Retry the same durable bytes and
        // sequence before sending a single final PUT to a legacy endpoint.
        output.push(0x02);
        for ack in ["0", "1"] {
            Mock::given(method("PATCH"))
                .and(path("/logs"))
                .and(header("tfc-agent-log-protocol-version", "1"))
                .and(header("tfc-agent-log-sequence", "1"))
                .and(body_bytes(output.clone()))
                .respond_with(ResponseTemplate::new(200).insert_header("tfc-agent-log-ack", ack))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
        }
        tail.push(0x02);
        Mock::given(method("PATCH"))
            .and(path("/logs"))
            .and(header("tfc-agent-log-sequence", "2"))
            .and(body_bytes(tail.clone()))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        *tail.last_mut().unwrap() = 0x03;
        Mock::given(method("PUT"))
            .and(path("/logs"))
            .and(header("tfc-agent-log-sequence", "2"))
            .and(body_bytes(tail))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let delivery = open().finish(Duration::from_secs(5)).await.unwrap();
        assert!(!delivery.incomplete);
        assert!(!spool.exists());
        server.verify().await;
    }

    #[test]
    fn spool_recovers_interrupted_atomic_write() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("run");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join(".00000000000000000001.chunk.tmp"), b"hello").unwrap();
        fs::write(path.join(".junk.tmp"), b"unrelated").unwrap();
        let spool = Spool::open(path.clone()).unwrap();
        assert_eq!(spool.pending.len(), 1);
        assert_eq!(spool.next_sequence, 2);
        assert!(path.join(".junk.tmp").exists());
        assert_eq!(
            fs::read(path.join("00000000000000000001.chunk")).unwrap(),
            b"hello"
        );
    }
}
