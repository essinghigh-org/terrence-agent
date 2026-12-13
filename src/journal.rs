use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::ExecutionManifest;
use crate::protocol::{APPLY_NOT_STARTED, AgentJobPayload, CompletionData, CompletionJob, Phase};

const JOURNAL_DIR: &str = "journal";
const JOURNAL_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const IDLE_RESCAN: Duration = Duration::from_secs(15 * 60);
const MAX_JOURNAL_RECORD_BYTES: u64 = 16 * 1024 * 1024;

/// Durable local execution states.  A record with a completion is safe to
/// resend; no state below `completion_pending` may execute the job again.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    Claimed,
    Executing,
    CompletionPending,
    CompletionAcked,
    CleanupDone,
    /// Side effects lack a replayable lease identity. Preserve the completion
    /// and local artifacts for operator reconciliation without retrying them.
    RecoveryRequired,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredCompletion {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    data: CompletionData,
}

impl StoredCompletion {
    fn from_completion(completion: &CompletionJob) -> Self {
        Self {
            status: completion.status.to_owned(),
            error: completion.error.clone(),
            data: completion.data.clone(),
        }
    }

    fn into_completion(self) -> Result<CompletionJob> {
        let status = match self.status.as_str() {
            "finished" => "finished",
            "errored" => "errored",
            "canceled" => "canceled",
            value => bail!("unsupported journal completion status: {value}"),
        };
        Ok(CompletionJob {
            status,
            error: self.error,
            data: self.data,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct JournalFile {
    manifest: ExecutionManifest,
    state: JournalState,
    /// Older agents could execute an apply without recording its directory.
    /// Only a positive marker proves commands could not have started.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    awaiting_work_dir: bool,
    /// A bound standard apply is still downloading or verifying its plan.
    /// Absence means "possibly started", including on older journals.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    preparing_apply: bool,
    /// Keep the opaque run directory after the completion ACK for an
    /// operator/state-recovery workflow. Older records default to cleanup.
    #[serde(default)]
    retain_work_dir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion: Option<StoredCompletion>,
}

/// A safe, local-only view of one journal record.
#[derive(Clone)]
pub struct JournalEntry {
    pub manifest: ExecutionManifest,
    pub state: JournalState,
    pub retain_work_dir: bool,
    awaiting_work_dir: bool,
    preparing_apply: bool,
    completion: Option<CompletionJob>,
}

impl JournalEntry {
    pub fn completion(&self) -> Option<&CompletionJob> {
        self.completion.as_ref()
    }

    pub fn apply_may_have_started(&self) -> bool {
        self.manifest.phase == "apply"
            && self.state == JournalState::Executing
            && if self.manifest.work_dir.is_none() {
                !self.awaiting_work_dir
            } else {
                self.manifest.native_policy || !self.preparing_apply
            }
    }

    // Legacy controllers can use one job ID for both phases. Only a fully
    // acknowledged, cleaned plan can advance. Replacing its record atomically
    // makes this a one-way transition: neither phase can then run twice.
    fn accepts_legacy_apply(&self, job: &AgentJobPayload) -> bool {
        self.state == JournalState::CleanupDone
            && !self.retain_work_dir
            && self.manifest.phase == "plan"
            && !self.manifest.native_policy
            && job.phase == Phase::Apply
            && job.data.operation == "apply"
            && job.apply.is_some()
            && job.data.plan_job_id.is_none()
            && job.data.native_policy_url.is_none()
            && job.data.native_result_url.is_none()
            && job.data.fencing_token >= self.manifest.fencing_token
            && job.matches_plan_source(&self.manifest.run_id, &self.manifest.job_id)
    }

    /// Unfenced effects must never be relabeled with a newer claim's fence.
    /// A status endpoint may reject or ignore them, neither of which is an ACK.
    pub fn needs_unfenced_recovery(&self) -> bool {
        match self.state {
            JournalState::Executing => self.manifest.fencing_token == 0,
            JournalState::CompletionPending => {
                self.manifest.fencing_token == 0
                    || self.completion.as_ref().is_some_and(|completion| {
                        completion.data.fencing_token != Some(self.manifest.fencing_token)
                    })
            }
            _ => false,
        }
    }
}

pub struct Journal {
    root: PathBuf,
    // Only cache the absence of pending work. Retry payloads and credentials
    // are never kept here. Each process starts with an unconditional scan.
    idle: Mutex<Option<(SystemTime, Instant)>>,
}

impl Journal {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let root = data_dir.join(JOURNAL_DIR);
        fs::create_dir_all(&root)
            .with_context(|| format!("create execution journal {}", root.display()))?;
        set_private_permissions(&root, 0o700)?;
        let journal = Self {
            root,
            idle: Mutex::new(None),
        };
        journal.prune_expired()?;
        Ok(journal)
    }

    pub fn claim(&self, payload: &AgentJobPayload) -> Result<JournalEntry> {
        self.start_claim(ExecutionManifest::from_payload(payload)?, Some(payload))
    }

    #[cfg(test)]
    pub fn start(&self, manifest: ExecutionManifest) -> Result<JournalEntry> {
        self.start_claim(manifest, None)
    }

    fn start_claim(
        &self,
        mut manifest: ExecutionManifest,
        payload: Option<&AgentJobPayload>,
    ) -> Result<JournalEntry> {
        let path = self.path_for_job(&manifest.job_id);
        if path.try_exists()? {
            let mut existing = self.read(&path)?;
            if payload.is_some_and(|job| existing.accepts_legacy_apply(job)) {
                existing.manifest = manifest;
                return self.update(&existing, JournalState::Claimed, None);
            }
            if let Some(payload) = payload
                && !existing.manifest.fingerprint.starts_with("v2:")
            {
                manifest.include_previous_fingerprints(payload)?;
            }
            let legacy = existing.manifest.fencing_token == 0
                && !existing.manifest.native_policy
                && !manifest.native_policy
                && manifest.legacy_fingerprint.as_deref()
                    == Some(existing.manifest.fingerprint.as_str());
            let previous = manifest.fenced_fingerprint.as_deref()
                == Some(existing.manifest.fingerprint.as_str());
            if existing.manifest.job_id != manifest.job_id
                || existing.manifest.run_id != manifest.run_id
                || existing.manifest.phase != manifest.phase
                || existing.manifest.native_policy != manifest.native_policy
                || (!legacy
                    && (existing.manifest.fencing_token != manifest.fencing_token
                        || (!previous && existing.manifest.fingerprint != manifest.fingerprint)))
            {
                bail!(
                    "job {} has a different execution fingerprint in the local journal",
                    manifest.job_id
                );
            }
            // Only a claimed record is known to have had no side effects.
            // Adopt its current lease before first execution; all later legacy
            // states retain their original record and are never executed again.
            if (legacy || previous) && existing.state == JournalState::Claimed {
                existing.manifest = manifest;
                return self.update(&existing, JournalState::Claimed, None);
            }
            return Ok(existing);
        }
        let file = JournalFile {
            manifest,
            state: JournalState::Claimed,
            awaiting_work_dir: false,
            preparing_apply: false,
            retain_work_dir: false,
            completion: None,
        };
        self.write(&path, &file)?;
        self.to_entry(file)
    }

    pub fn mark_executing(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        self.update(entry, JournalState::Executing, None)
    }

    /// Bind the opaque directory durably before a command can mutate
    /// infrastructure. A crash must not lose the only path to its state.
    pub fn bind_work_dir(&self, manifest: &ExecutionManifest, directory: &Path) -> Result<()> {
        let mut entry = self.read(&self.path_for_job(&manifest.job_id))?;
        if entry.state != JournalState::Executing
            || entry.manifest.fingerprint != manifest.fingerprint
            || entry
                .manifest
                .work_dir
                .as_deref()
                .is_some_and(|path| path != directory)
        {
            bail!("execution directory does not match its durable claim");
        }
        if entry.awaiting_work_dir && entry.manifest.work_dir.is_none() {
            entry.preparing_apply =
                entry.manifest.phase == "apply" && !entry.manifest.native_policy;
        }
        entry.manifest.work_dir = Some(directory.to_owned());
        self.update(&entry, JournalState::Executing, None)?;
        Ok(())
    }

    /// Cross the point of no return before dispatching a standard apply.
    /// Never regenerate the preparation marker on redelivery or a rebind.
    pub fn begin_standard_apply(
        &self,
        manifest: &ExecutionManifest,
        directory: &Path,
    ) -> Result<()> {
        let mut entry = self.read(&self.path_for_job(&manifest.job_id))?;
        if entry.state != JournalState::Executing
            || !entry.preparing_apply
            || entry.manifest.fingerprint != manifest.fingerprint
            || entry.manifest.work_dir.as_deref() != Some(directory)
        {
            bail!("standard apply does not match a prepared execution");
        }
        entry.preparing_apply = false;
        self.update(&entry, JournalState::Executing, None)?;
        Ok(())
    }

    pub fn record_completion(
        &self,
        entry: &JournalEntry,
        completion: &CompletionJob,
        work_dir: Option<PathBuf>,
        retain_work_dir: bool,
    ) -> Result<JournalEntry> {
        let manifest = entry.manifest.clone().with_work_dir(work_dir);
        let entry = JournalEntry {
            manifest,
            state: entry.state,
            awaiting_work_dir: false,
            preparing_apply: false,
            retain_work_dir,
            completion: entry.completion.clone(),
        };
        self.update(
            &entry,
            JournalState::CompletionPending,
            Some(StoredCompletion::from_completion(completion)),
        )
    }

    pub fn mark_completion_acked(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        // Once the server has acknowledged the completion, no retry payload
        // is needed; keep only the manifest until the run directory is gone.
        if !entry.retain_work_dir
            && entry.manifest.phase == "apply"
            && entry.manifest.work_dir.is_some()
            && entry.completion.as_ref().is_some_and(|job| {
                job.data.state_recovery_required
                    || (matches!(job.status, "errored" | "canceled")
                        && !job.data.state_recovered
                        && job.data.lifecycle.as_deref() != Some(APPLY_NOT_STARTED))
            })
        {
            // An older journal can report a false or absent recovery flag
            // without proving it never ran. Acknowledge the original wire
            // payload, but don't remove the operator's only local evidence.
            let mut retained = entry.clone();
            retained.retain_work_dir = true;
            return self.update(&retained, JournalState::CompletionAcked, None);
        }
        self.update(entry, JournalState::CompletionAcked, None)
    }

    /// Stop automatic replay while preserving the original completion and
    /// workspace. This is deliberately not a control-plane acknowledgement.
    pub fn quarantine_unfenced(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        if !entry.needs_unfenced_recovery() {
            bail!("only unfenced execution records may be quarantined");
        }
        self.retain_for_recovery(entry)
    }

    /// Preserve a completion explicitly rejected by the server as stale. It
    /// must not be acknowledged, cleaned up or replayed under a different lease.
    pub fn quarantine_stale_completion(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        if entry.state != JournalState::CompletionPending || entry.completion.is_none() {
            bail!("only pending completions may be quarantined after lease rejection");
        }
        self.retain_for_recovery(entry)
    }

    fn retain_for_recovery(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        let mut retained = entry.clone();
        retained.retain_work_dir = true;
        self.update(
            &retained,
            JournalState::RecoveryRequired,
            entry
                .completion
                .as_ref()
                .map(StoredCompletion::from_completion),
        )
    }

    pub fn mark_cleanup_done(&self, entry: &JournalEntry) -> Result<JournalEntry> {
        // The control-plane ACK makes the completion payload disposable. Keep
        // only the manifest/fingerprint so a duplicate claim cannot execute.
        let entry = self.update(entry, JournalState::CleanupDone, None)?;
        self.prune_expired()?;
        Ok(entry)
    }

    /// Return records that still need a control-plane acknowledgement or local
    /// cleanup. Every journal write is an atomic rename. Directory changes
    /// trigger a rescan, with a periodic fallback for external modifications.
    pub fn unfinished(&self) -> Result<Vec<JournalEntry>> {
        let mut idle = self.idle.lock().unwrap_or_else(|lock| lock.into_inner());
        let modified = fs::metadata(&self.root)?.modified()?;
        if idle.is_some_and(|(seen, at)| modified == seen && at.elapsed() < IDLE_RESCAN) {
            return Ok(Vec::new());
        }
        *idle = None;
        let mut entries = Vec::new();
        for item in fs::read_dir(&self.root)
            .with_context(|| format!("read execution journal {}", self.root.display()))?
        {
            let item = item?;
            if item.file_type()?.is_file()
                && item.path().extension().and_then(|value| value.to_str()) == Some("json")
            {
                let entry = self.read(&item.path())?;
                if matches!(
                    entry.state,
                    JournalState::Executing | JournalState::CompletionPending
                ) || (entry.state == JournalState::CompletionAcked && !entry.retain_work_dir)
                {
                    entries.push(entry);
                }
            }
        }
        if entries.is_empty() && fs::metadata(&self.root)?.modified()? == modified {
            *idle = Some((modified, Instant::now()));
        }
        entries.sort_by(|left, right| left.manifest.job_id.cmp(&right.manifest.job_id));
        Ok(entries)
    }

    fn update(
        &self,
        entry: &JournalEntry,
        state: JournalState,
        completion: Option<StoredCompletion>,
    ) -> Result<JournalEntry> {
        let file = JournalFile {
            manifest: entry.manifest.clone(),
            state,
            // bind_work_dir clears this marker in the same atomic write
            // that publishes the directory, before the runner can proceed.
            awaiting_work_dir: state == JournalState::Executing
                && entry.manifest.work_dir.is_none(),
            preparing_apply: state == JournalState::Executing && entry.preparing_apply,
            retain_work_dir: entry.retain_work_dir,
            completion,
        };
        let path = self.path_for_job(&file.manifest.job_id);
        self.write(&path, &file)?;
        self.to_entry(file)
    }

    fn to_entry(&self, file: JournalFile) -> Result<JournalEntry> {
        Ok(JournalEntry {
            manifest: file.manifest,
            state: file.state,
            awaiting_work_dir: file.awaiting_work_dir,
            preparing_apply: file.preparing_apply,
            retain_work_dir: file.retain_work_dir,
            completion: file
                .completion
                .map(StoredCompletion::into_completion)
                .transpose()?,
        })
    }

    fn read(&self, path: &Path) -> Result<JournalEntry> {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            bail!(
                "refusing to read symlinked journal record {}",
                path.display()
            );
        }
        let file =
            File::open(path).with_context(|| format!("open journal record {}", path.display()))?;
        if file.metadata()?.len() > MAX_JOURNAL_RECORD_BYTES {
            bail!(
                "journal record {} exceeds the {} byte limit",
                path.display(),
                MAX_JOURNAL_RECORD_BYTES
            );
        }
        let raw: JournalFile = serde_json::from_reader(BufReader::new(file))
            .with_context(|| format!("decode journal record {}", path.display()))?;
        self.to_entry(raw)
    }

    fn write(&self, path: &Path, record: &JournalFile) -> Result<()> {
        let temporary = path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        set_private_mode(&mut options, 0o600);
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("open temporary journal record {}", temporary.display()))?;
        serde_json::to_writer(&mut file, record).context("encode execution journal record")?;
        file.write_all(b"\n")?;
        file.sync_all().context("sync execution journal record")?;
        drop(file);
        // Invalidate even on filesystems whose timestamp resolution cannot
        // distinguish successive writes inside one poll interval.
        let mut idle = self.idle.lock().unwrap_or_else(|lock| lock.into_inner());
        *idle = None;
        fs::rename(&temporary, path)
            .with_context(|| format!("commit execution journal record {}", path.display()))?;
        // A stale preparation marker after a power loss could misclassify
        // an apply that already changed infrastructure. Fail before dispatch
        // if the rename cannot be made durable.
        #[cfg(unix)]
        File::open(&self.root)?
            .sync_all()
            .context("sync execution journal directory")?;
        Ok(())
    }

    fn path_for_job(&self, job_id: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(job_id.as_bytes());
        self.root.join(format!("{:x}.json", hasher.finalize()))
    }

    fn prune_expired(&self) -> Result<()> {
        let now = SystemTime::now();
        for item in fs::read_dir(&self.root)? {
            let item = item?;
            if item.file_type()?.is_symlink()
                || item.path().extension().and_then(|value| value.to_str()) != Some("json")
            {
                continue;
            }
            let Some(age) = item
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
            else {
                continue;
            };
            if age <= JOURNAL_RETENTION {
                continue;
            }
            let Ok(entry) = self.read(&item.path()) else {
                continue;
            };
            if entry.state == JournalState::CleanupDone && !entry.retain_work_dir {
                let _ = fs::remove_file(item.path());
            }
        }
        Ok(())
    }
}

fn set_private_permissions(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn set_private_mode(options: &mut OpenOptions, mode: u32) {
    #[cfg(unix)]
    options.mode(mode);
    #[cfg(not(unix))]
    let _ = (options, mode);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ExecutionManifest;
    use crate::protocol::{CompletionData, CompletionJob};
    use tempfile::tempdir;

    fn manifest(root: &Path) -> ExecutionManifest {
        ExecutionManifest {
            legacy_fingerprint: None,
            fenced_fingerprint: None,
            fencing_token: 1,
            native_policy: false,
            job_id: "job-1".to_owned(),
            run_id: "run-1".to_owned(),
            phase: "apply".to_owned(),
            fingerprint: "f".repeat(64),
            work_dir: Some(root.join("runs/run-1")),
        }
    }

    fn completion() -> CompletionJob {
        CompletionJob {
            status: "finished",
            error: None,
            data: CompletionData {
                fencing_token: None,
                run_id: "run-1".to_owned(),
                operation: "apply".to_owned(),
                has_changes: true,
                generated_configuration: false,
                resource_additions: Some(1),
                resource_changes: Some(0),
                resource_destructions: Some(0),
                resource_imports: Some(0),
                action_failures: 0,
                action_invocations: 1,
                state: Some("{}".to_owned()),
                json_state: Some("{}".to_owned()),
                json_state_outputs: Some("{}".to_owned()),
                provenance_digest: None,
                log_incomplete: None,
                state_recovered: false,
                state_recovery_required: false,
                apply_error: None,
                state_recovery_error: None,
                lifecycle: None,
                state_digest: None,
                state_bytes: None,
                state_artifact: None,
            },
        }
    }

    #[test]
    fn acknowledging_legacy_apply_error_preserves_local_work_without_claiming_not_started() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let mut job = manifest(directory.path());
        for (name, lifecycle, state_recovered, requires_recovery, retain) in [
            (
                "legacy-restart",
                Some("agent_restarted"),
                false,
                false,
                true,
            ),
            ("legacy-error", None, false, false, true),
            ("upload-error", None, true, true, true),
            ("proved", Some(APPLY_NOT_STARTED), false, false, false),
        ] {
            job.job_id = name.to_owned();
            let mut original = completion();
            original.status = "errored";
            original.data.lifecycle = lifecycle.map(str::to_owned);
            original.data.state_recovered = state_recovered;
            original.data.state_recovery_required = requires_recovery;
            original.data.state = None;
            original.data.json_state = None;
            original.data.fencing_token = Some(job.fencing_token);
            let claim = journal.start(job.clone()).unwrap();
            journal
                .record_completion(&claim, &original, job.work_dir.clone(), false)
                .unwrap();
            let reopened = Journal::open(directory.path()).unwrap();
            let pending = reopened.start(job.clone()).unwrap();
            let wire = serde_json::to_value(pending.completion().unwrap()).unwrap();
            assert_eq!(wire["data"]["lifecycle"].as_str(), lifecycle);
            assert_eq!(wire["data"]["state_recovery_required"], requires_recovery);
            assert_eq!(wire["data"]["state_recovered"], state_recovered);
            assert!(wire["data"].get("state").is_none());
            let acked = reopened.mark_completion_acked(&pending).unwrap();
            assert_eq!(acked.retain_work_dir, retain);
            assert!(acked.completion().is_none());
        }
    }

    #[tokio::test]
    async fn unfenced_effects_are_retained_without_replay_cleanup_or_reexecution() {
        for pending in [false, true] {
            let directory = tempdir().unwrap();
            let journal = Journal::open(directory.path()).unwrap();
            let mut old = manifest(directory.path());
            old.fencing_token = 0;
            old.fingerprint = "released-fingerprint".to_owned();
            let work_dir = old.work_dir.as_ref().unwrap();
            fs::create_dir_all(work_dir).unwrap();
            fs::write(work_dir.join("terraform.tfstate"), "retained-state").unwrap();
            let claimed = journal.start(old.clone()).unwrap();
            let mut entry = journal.mark_executing(&claimed).unwrap();
            if pending {
                entry = journal
                    .record_completion(&entry, &completion(), old.work_dir.clone(), false)
                    .unwrap();
            }
            // A nonregistered client cannot acknowledge completion. Recovery
            // must return without any network submission or directory cleanup.
            let config =
                crate::config::tests::test_config("https://example.test", directory.path());
            let client = crate::client::Client::new(config).unwrap();
            let runner = crate::runner::Runner::new(client.clone());
            crate::finish_journal_entry(
                &client,
                &runner,
                &journal,
                entry,
                &crate::observability::Metrics::new(),
                false,
            )
            .await
            .unwrap();
            let reopened = Journal::open(directory.path()).unwrap();
            assert!(reopened.unfinished().unwrap().is_empty());
            let mut redelivery = old.clone();
            redelivery.fencing_token = 7;
            redelivery.legacy_fingerprint = Some(old.fingerprint.clone());
            redelivery.fingerprint = "current-fingerprint".to_owned();
            let retained = reopened.start(redelivery).unwrap();
            assert_eq!(retained.state, JournalState::RecoveryRequired);
            assert_eq!(retained.manifest.fencing_token, 0);
            assert!(retained.retain_work_dir);
            assert_eq!(retained.manifest.work_dir, old.work_dir);
            assert_eq!(retained.completion().is_some(), pending);
            if pending {
                assert_eq!(
                    retained.completion().unwrap().data.state.as_deref(),
                    Some("{}")
                );
                assert_eq!(retained.completion().unwrap().data.fencing_token, None);
            }
            assert_eq!(
                fs::read_to_string(work_dir.join("terraform.tfstate")).unwrap(),
                "retained-state"
            );
            // Quarantine is terminal for this job, not for unrelated claims.
            let mut unrelated = manifest(directory.path());
            unrelated.job_id = "another-job".to_owned();
            assert_eq!(
                reopened.start(unrelated).unwrap().state,
                JournalState::Claimed
            );
        }
    }

    #[test]
    fn fenced_completion_is_replayable_only_with_its_original_lease() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let claimed = journal.start(manifest(directory.path())).unwrap();
        let executing = journal.mark_executing(&claimed).unwrap();
        assert!(!executing.needs_unfenced_recovery());
        assert!(journal.quarantine_unfenced(&executing).is_err());
        let mut finished = completion();
        finished.data.fencing_token = Some(1);
        let pending = journal
            .record_completion(&executing, &finished, None, false)
            .unwrap();
        assert!(!pending.needs_unfenced_recovery());
        finished.data.fencing_token = Some(2);
        let mismatched = journal
            .record_completion(&executing, &finished, None, false)
            .unwrap();
        assert!(mismatched.needs_unfenced_recovery());
    }

    #[test]
    fn legacy_claim_adopts_its_first_fence_but_completed_work_is_only_deduplicated() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let mut old = manifest(directory.path());
        old.fencing_token = 0;
        old.fingerprint = "released-fingerprint".to_owned();
        let claimed = journal.start(old.clone()).unwrap();
        let mut current = old.clone();
        current.fingerprint = "current-fenced-fingerprint".to_owned();
        current.fencing_token = 7;
        current.legacy_fingerprint = Some(old.fingerprint.clone());
        let mut native = current.clone();
        native.native_policy = true;
        assert!(journal.start(native).is_err());
        let adopted = journal.start(current.clone()).unwrap();
        assert_eq!(adopted.state, JournalState::Claimed);
        assert_eq!(adopted.manifest.fencing_token, 7);
        let mut changed = current;
        changed.fencing_token = 8;
        assert!(journal.start(changed).is_err());
        let reopened = Journal::open(directory.path()).unwrap();
        assert_eq!(
            reopened
                .read(&reopened.path_for_job(&old.job_id))
                .unwrap()
                .manifest
                .fencing_token,
            7
        );

        old.job_id = "legacy-completed".to_owned();
        let started = journal.start(old.clone()).unwrap();
        let pending = journal
            .record_completion(&started, &completion(), None, false)
            .unwrap();
        let acked = journal.mark_completion_acked(&pending).unwrap();
        journal.mark_cleanup_done(&acked).unwrap();
        old.legacy_fingerprint = Some(old.fingerprint.clone());
        old.fingerprint = "new-fingerprint".to_owned();
        old.fencing_token = 7;
        assert_eq!(journal.start(old).unwrap().state, JournalState::CleanupDone);
        assert_eq!(claimed.state, JournalState::Claimed);
    }

    #[test]
    fn native_directory_survives_restart_and_cannot_be_rebound() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let mut intended = manifest(directory.path());
        intended.work_dir = None;
        let claimed = journal.start(intended.clone()).unwrap();
        let path = directory.path().join("runs/native-directory");
        assert!(journal.bind_work_dir(&claimed.manifest, &path).is_err());
        let executing = journal.mark_executing(&claimed).unwrap();
        journal.bind_work_dir(&executing.manifest, &path).unwrap();
        let reopened = Journal::open(directory.path()).unwrap();
        let loaded = reopened.unfinished().unwrap().remove(0);
        assert_eq!(loaded.manifest.work_dir.as_deref(), Some(path.as_path()));
        assert!(
            reopened
                .bind_work_dir(&intended, &directory.path().join("another-directory"))
                .is_err()
        );
        intended.fingerprint = "a-different-claim".to_owned();
        assert!(reopened.bind_work_dir(&intended, &path).is_err());
    }

    #[test]
    fn completion_survives_reopen_and_fingerprint_mismatch_is_rejected() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let first = journal.start(manifest(directory.path())).unwrap();
        assert!(journal.unfinished().unwrap().is_empty());
        let executing = journal.mark_executing(&first).unwrap();
        assert_eq!(journal.unfinished().unwrap().len(), 1);
        let pending = journal
            .record_completion(
                &executing,
                &completion(),
                executing.manifest.work_dir.clone(),
                false,
            )
            .unwrap();
        assert_eq!(pending.state, JournalState::CompletionPending);
        assert_eq!(pending.completion().unwrap().status, "finished");

        let reopened = Journal::open(directory.path()).unwrap();
        let loaded = reopened.unfinished().unwrap().into_iter().next().unwrap();
        assert_eq!(loaded.state, JournalState::CompletionPending);
        assert_eq!(loaded.completion().unwrap().data.run_id, "run-1");

        let mut different = loaded.manifest.clone();
        different.fingerprint = "different".to_owned();
        assert!(reopened.start(different).is_err());
    }

    #[test]
    fn ack_and_cleanup_states_are_distinct() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let entry = journal.start(manifest(directory.path())).unwrap();
        let pending = journal
            .record_completion(
                &entry,
                &completion(),
                entry.manifest.work_dir.clone(),
                false,
            )
            .unwrap();
        let acked = journal.mark_completion_acked(&pending).unwrap();
        assert_eq!(acked.state, JournalState::CompletionAcked);
        assert!(acked.completion().is_none());
        let done = journal.mark_cleanup_done(&acked).unwrap();
        assert_eq!(done.state, JournalState::CleanupDone);
        assert!(done.completion().is_none());
        assert!(journal.unfinished().unwrap().is_empty());
    }

    #[test]
    fn idle_poll_never_hides_our_writes_or_a_pending_recovery() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let entry = journal.start(manifest(dir.path())).unwrap();
        assert!(journal.unfinished().unwrap().is_empty());
        let scanned = fs::metadata(&journal.root).unwrap().modified().unwrap();
        let executing = journal.mark_executing(&entry).unwrap();
        // Simulate several commits landing during one filesystem tick.
        File::open(&journal.root)
            .unwrap()
            .set_modified(scanned)
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                journal.unfinished().unwrap()[0].state,
                JournalState::Executing
            );
        }
        let pending = journal
            .record_completion(&executing, &completion(), None, false)
            .unwrap();
        let acked = journal.mark_completion_acked(&pending).unwrap();
        assert_eq!(
            journal.unfinished().unwrap()[0].state,
            JournalState::CompletionAcked
        );
        journal.mark_cleanup_done(&acked).unwrap();
        assert!(journal.unfinished().unwrap().is_empty());
        assert!(journal.unfinished().unwrap().is_empty());

        let external = Journal::open(dir.path()).unwrap();
        let mut second = manifest(dir.path());
        second.job_id = "another-job".into();
        let claimed = external.start(second).unwrap();
        external.mark_executing(&claimed).unwrap();
        File::open(&journal.root)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(
            journal.unfinished().unwrap()[0].manifest.job_id,
            "another-job"
        );
    }

    #[test]
    #[ignore = "manual journal benchmark with 5000 recent completed jobs"]
    fn idle_poll_benchmark() {
        use std::time::Instant;
        let dir = tempdir().unwrap();
        let seed = Journal::open(dir.path()).unwrap();
        for id in 0..5000 {
            let mut job = manifest(dir.path());
            job.job_id = format!("job-{id}");
            let record = JournalFile {
                manifest: job,
                state: JournalState::CleanupDone,
                awaiting_work_dir: false,
                preparing_apply: false,
                retain_work_dir: false,
                completion: None,
            };
            fs::write(
                seed.path_for_job(&record.manifest.job_id),
                serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
        }
        let start = Instant::now();
        let journal = Journal::open(dir.path()).unwrap();
        assert!(journal.unfinished().unwrap().is_empty());
        let first = start.elapsed();
        let mut polls = [Duration::ZERO; 15];
        for p in &mut polls {
            let start = Instant::now();
            assert!(journal.unfinished().unwrap().is_empty());
            *p = start.elapsed();
        }
        polls.sort();
        eprintln!(
            "5000 completed jobs, first scan {first:?}, median idle poll {:?}",
            polls[7]
        );
    }

    #[test]
    fn retained_completion_ack_does_not_cleanup_or_requeue() {
        let directory = tempdir().unwrap();
        let journal = Journal::open(directory.path()).unwrap();
        let entry = journal.start(manifest(directory.path())).unwrap();
        let pending = journal
            .record_completion(&entry, &completion(), entry.manifest.work_dir.clone(), true)
            .unwrap();
        assert!(pending.retain_work_dir);
        let acked = journal.mark_completion_acked(&pending).unwrap();
        assert!(acked.retain_work_dir);
        assert!(journal.unfinished().unwrap().is_empty());
        let reopened = Journal::open(directory.path()).unwrap();
        let loaded = reopened.start(acked.manifest.clone()).unwrap();
        assert_eq!(loaded.state, JournalState::CompletionAcked);
        assert!(loaded.retain_work_dir);
    }
}
