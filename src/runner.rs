use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Url;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::archive::{
    ArchiveRoot, extract_tar_gz_file, flatten_single_directory, pack_tar_gz_file,
};
use crate::client::Client;
use crate::config::{
    Config, ensure_private_dir, is_loader_variable, validate_environment_entry,
    validate_existing_private_file, validate_secure_executable,
};
use crate::journal::Journal;
use crate::logs::{LogStream, LogWriter};
use crate::manifest::ExecutionManifest;
use crate::native::{NativeSession, PrivateDirectory};
use crate::observability::Metrics;
use crate::protocol::{
    APPLY_NOT_STARTED, AgentJobPayload, CompletionData, CompletionJob, JobContainer, JobData,
    Phase, PlanCounts, StateArtifact, state_outputs,
};
use crate::provenance::{
    AgentMetadata, ExecutionManifest as ProvenanceManifest, SandboxMetadata, ToolMetadata,
    file_digest, input_state_digest, lock_file_digest, now_unix_seconds, persist, provider_digests,
    read, safe_environment, snapshot_digest,
};
use crate::provider_cache::ProviderCache;
use crate::sandbox::{Sandbox, terminate_child};
use crate::toolchain::{Product, ToolchainResolver};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const HEARTBEAT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const JOB_CONTROL_INTERVAL: Duration = Duration::from_secs(5);
const CANCEL_STATE_TIMEOUT: Duration = Duration::from_secs(30);
// A slow log sink must leave time to report completion and publish state.
const LOG_DRAIN_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MIN_JOB_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_JOB_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
const MAX_STATE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_INLINE_STATE_BYTES: u64 = 8 * 1024 * 1024;
const APPLY_EXECUTION_MARKER: &str = ".terrence-apply-execution-finished";
const STATE_FILE: &str = "terraform.tfstate";
const STATE_ARTIFACT_FILE: &str = ".terrence-state.json.gz";

pub struct Runner {
    client: Client,
    config: Config,
    sandbox: Sandbox,
    toolchain: ToolchainResolver,
    metrics: Metrics,
    shutdown: CancellationToken,
    force_shutdown: CancellationToken,
}

pub struct JobOutcome {
    pub completion: CompletionJob,
    pub work_dir: Option<PathBuf>,
}

struct Preparation {
    config_digest: Option<String>,
    manifest: Option<ProvenanceManifest>,
    manifest_digest: Option<String>,
}

#[derive(Clone)]
struct ExecutionControl {
    remote: CancellationToken,
    shutdown: CancellationToken,
    force_shutdown: CancellationToken,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CancelReason {
    Remote,
    Shutdown,
    ForceShutdown,
}

#[derive(Debug)]
struct JobCanceled {
    reason: CancelReason,
    state: Option<Value>,
}

impl std::fmt::Display for JobCanceled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self.reason {
            CancelReason::Remote => "canceled by Terrence",
            CancelReason::Shutdown => "canceled during agent shutdown",
            CancelReason::ForceShutdown => "force-canceled during agent shutdown",
        };
        write!(formatter, "{reason}")
    }
}

impl std::error::Error for JobCanceled {}

impl ExecutionControl {
    fn reason(&self) -> Option<CancelReason> {
        if self.force_shutdown.is_cancelled() {
            Some(CancelReason::ForceShutdown)
        } else if self.remote.is_cancelled() {
            Some(CancelReason::Remote)
        } else if self.shutdown.is_cancelled() {
            Some(CancelReason::Shutdown)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
struct JobDeadline {
    deadline: Instant,
}

impl JobDeadline {
    fn parse(timeout_text: &str) -> Result<Self> {
        let timeout = parse_job_timeout(timeout_text)?;
        Ok(Self {
            deadline: Instant::now() + timeout,
        })
    }

    fn remaining(self, stage: &str) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| anyhow!("job execution deadline exceeded during {stage}"))
    }

    fn expires_at(self) -> time::Instant {
        time::Instant::from_std(self.deadline)
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct PlanMetadata {
    additions: u64,
    changes: u64,
    destructions: u64,
    imports: u64,
}

impl From<&PlanCounts> for PlanMetadata {
    fn from(counts: &PlanCounts) -> Self {
        Self {
            additions: counts.additions,
            changes: counts.changes,
            destructions: counts.destructions,
            imports: counts.imports,
        }
    }
}

impl PlanMetadata {
    fn counts(&self) -> PlanCounts {
        PlanCounts {
            additions: self.additions,
            changes: self.changes,
            destructions: self.destructions,
            imports: self.imports,
        }
    }
}

impl Runner {
    #[allow(dead_code)]
    pub fn new(client: Client) -> Self {
        Self::with_metrics(client, Metrics::new())
    }

    pub fn with_metrics(client: Client, metrics: Metrics) -> Self {
        let config = client.config().clone();
        let sandbox = Sandbox::new(&config);
        let toolchain = ToolchainResolver::new(config.cache_dir.clone());
        Self {
            client,
            config,
            sandbox,
            toolchain,
            metrics,
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        }
    }

    #[allow(dead_code)]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    #[allow(dead_code)]
    pub fn force_shutdown_token(&self) -> CancellationToken {
        self.force_shutdown.clone()
    }

    async fn await_deadline<T, E, F>(
        &self,
        deadline: JobDeadline,
        stage: &str,
        future: F,
    ) -> Result<T>
    where
        E: Into<anyhow::Error> + Send + 'static,
        F: Future<Output = std::result::Result<T, E>>,
    {
        let remaining = deadline.remaining(stage)?;
        match time::timeout(remaining, future).await {
            Ok(result) => result.map_err(Into::into),
            Err(_) => bail!("job execution deadline exceeded during {stage}"),
        }
    }

    pub async fn run(
        &self,
        payload: &AgentJobPayload,
        journal: &Journal,
        claim: &ExecutionManifest,
    ) -> JobOutcome {
        // Native execution keeps its existing admission boundary. For a
        // standard apply, setup errors are safe until the durable handoff.
        let mut needs_recovery = payload.phase == Phase::Apply && claim.native_policy;
        let control = ExecutionControl {
            remote: CancellationToken::new(),
            shutdown: self.shutdown.clone(),
            force_shutdown: self.force_shutdown.clone(),
        };
        let (result, work_dir) = if let Some(workload) = payload.phase.unsupported() {
            (Err(anyhow!("unsupported_workload: {workload}")), None)
        } else if let Err(error) = validate_payload_identifiers(payload) {
            (Err(error), None)
        } else {
            match RunDirectory::create(&self.config.data_dir) {
                Ok(run_directory) => {
                    let work_dir = run_directory.path().to_owned();
                    (
                        match journal.bind_work_dir(claim, &work_dir) {
                            Ok(()) => {
                                // The lease also covers snapshot download, tool setup
                                // and log replay after the command has exited.
                                let heartbeat = self.start_heartbeat(
                                    &payload.job_id,
                                    payload.data.fencing_token,
                                    control.remote.clone(),
                                );
                                let result = self
                                    .run_inner(payload, &work_dir, control, || {
                                        // A mismatched or uncertain journal is
                                        // not proof that apply never started.
                                        needs_recovery = true;
                                        journal.begin_standard_apply(claim, &work_dir)
                                    })
                                    .await;
                                heartbeat.abort();
                                let _ = heartbeat.await;
                                result
                            }
                            Err(error) => {
                                needs_recovery = payload.phase == Phase::Apply;
                                Err(error)
                            }
                        },
                        Some(work_dir),
                    )
                }
                Err(error) => (Err(error), None),
            }
        };
        match result {
            Ok(result) => JobOutcome {
                completion: completion_from_result(payload, result),
                work_dir,
            },
            Err(error) => {
                let lifecycle = (payload.phase == Phase::Apply).then(|| {
                    if needs_recovery {
                        "applied_state_recovery_required"
                    } else {
                        APPLY_NOT_STARTED
                    }
                    .to_owned()
                });
                if let Some(canceled) = error.downcast_ref::<JobCanceled>() {
                    let mut message = canceled.to_string();
                    if needs_recovery {
                        message.push_str(
                            "; the apply may have left a Terraform state lock; verify no agent process remains before considering `terraform force-unlock`",
                        );
                    }
                    let state = canceled.state.as_ref().map(Value::to_string);
                    let json_state_outputs = canceled.state.as_ref().map(state_outputs);
                    warn!(phase = payload.phase.as_str(), run_id = %payload.data.run_id, reason = %message, "job canceled");
                    return JobOutcome {
                        completion: CompletionJob {
                            status: "errored",
                            error: Some(message),
                            data: CompletionData {
                                fencing_token: Some(payload.data.fencing_token),
                                run_id: payload.data.run_id.clone(),
                                operation: payload.phase.as_str().to_owned(),
                                has_changes: false,
                                generated_configuration: false,
                                resource_additions: None,
                                resource_changes: None,
                                resource_destructions: None,
                                resource_imports: None,
                                action_failures: 0,
                                action_invocations: 0,
                                state: state.clone(),
                                json_state: state,
                                json_state_outputs,
                                provenance_digest: None,
                                log_incomplete: None,
                                state_recovered: false,
                                state_recovery_required: needs_recovery,
                                apply_error: None,
                                state_recovery_error: None,
                                lifecycle,
                                state_digest: None,
                                state_bytes: None,
                                state_artifact: None,
                            },
                        },
                        work_dir,
                    };
                }
                let message = format_error(&error);
                warn!(phase = payload.phase.as_str(), run_id = %payload.data.run_id, error = %message, "job failed");
                JobOutcome {
                    completion: CompletionJob {
                        status: "errored",
                        error: Some(message),
                        data: CompletionData {
                            fencing_token: Some(payload.data.fencing_token),
                            run_id: payload.data.run_id.clone(),
                            operation: payload.phase.as_str().to_owned(),
                            has_changes: false,
                            generated_configuration: false,
                            resource_additions: None,
                            resource_changes: None,
                            resource_destructions: None,
                            resource_imports: None,
                            action_failures: 1,
                            action_invocations: 1,
                            state: None,
                            json_state: None,
                            json_state_outputs: None,
                            provenance_digest: None,
                            log_incomplete: None,
                            state_recovered: false,
                            state_recovery_required: needs_recovery,
                            apply_error: None,
                            state_recovery_error: None,
                            lifecycle,
                            state_digest: None,
                            state_bytes: None,
                            state_artifact: None,
                        },
                    },
                    work_dir,
                }
            }
        }
    }

    pub async fn cleanup_manifest(&self, manifest: &ExecutionManifest) -> Result<()> {
        let Some(path) = manifest.work_dir.as_deref() else {
            return Ok(());
        };
        let result = RunDirectory::cleanup_path(&self.config.data_dir, path).await;
        if result.is_ok() {
            self.metrics.timeline(
                "cleanup.finished",
                Some(&manifest.run_id),
                Some(&manifest.phase),
            );
        }
        result
    }

    async fn run_inner(
        &self,
        payload: &AgentJobPayload,
        work_dir: &Path,
        control: ExecutionControl,
        begin_standard_apply: impl FnOnce() -> Result<()>,
    ) -> Result<RunResult> {
        validate_payload_identifiers(payload)?;
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        // Parse once so all stages share one monotonic execution deadline.
        // Completion/log delivery remains outside this TTL.
        let deadline = JobDeadline::parse(&payload.data.timeout)?;
        let container = payload.container()?;
        let mut native = self
            .await_deadline(
                deadline,
                "prepare native policy runtime",
                NativeSession::prepare(&self.config, &self.client, payload),
            )
            .await?;
        ensure_private_dir(work_dir, "run directory")?;

        let exec_dir = working_directory(work_dir, &payload.data.working_directory)?;
        self.metrics
            .stage_event(
                "configuration.download.started",
                &payload.data.run_id,
                payload.phase.as_str(),
            )
            .await;
        let preparation = match &payload.phase {
            Phase::Plan => Preparation {
                config_digest: Some(
                    self.prepare_plan(payload, container, work_dir, &exec_dir, deadline)
                        .await?,
                ),
                manifest: None,
                manifest_digest: None,
            },
            Phase::Apply => {
                let (manifest, manifest_digest) = self
                    .prepare_apply(payload, container, work_dir, &exec_dir, deadline)
                    .await?;
                Preparation {
                    config_digest: None,
                    manifest: Some(manifest),
                    manifest_digest: Some(manifest_digest),
                }
            }
            Phase::Unsupported(workload) => bail!("unsupported_workload: {workload}"),
        };
        self.metrics
            .stage_event(
                "configuration.download.finished",
                &payload.data.run_id,
                payload.phase.as_str(),
            )
            .await;
        if let Some(session) = native.as_ref() {
            session.install_state(&exec_dir)?;
        }

        let binary_name = match payload.data.iac_binary.as_deref().unwrap_or("terraform") {
            "terraform" => "terraform",
            "tofu" => "tofu",
            value => bail!("unsupported IaC binary requested by Terrence: {value}"),
        };
        let environment = execution_environment(payload, container, work_dir, self.config.sandbox)?;
        let binary = if let Some(session) = native.as_ref() {
            session.engine().to_owned()
        } else {
            self.resolve_binary(binary_name, &payload.data, container, deadline)
                .await?
        };
        self.metrics
            .stage_event("tool.resolve", &payload.data.run_id, payload.phase.as_str())
            .await;
        if self.config.sandbox {
            self.metrics
                .stage_event(
                    "sandbox.created",
                    &payload.data.run_id,
                    payload.phase.as_str(),
                )
                .await;
        }
        let log_stream = LogStream::new(
            self.client.clone(),
            payload.data.terraform_log_url.clone(),
            log_spool_path(&self.config.data_dir, payload),
        );
        let mut execution = self
            .execute_phase(
                payload,
                container,
                work_dir,
                &exec_dir,
                &binary,
                &environment,
                &preparation,
                native.as_mut(),
                log_stream.writer(),
                deadline,
                &control,
                begin_standard_apply,
            )
            .await;
        let log_result = log_stream.finish(LOG_DRAIN_TIMEOUT).await;
        match log_result {
            Ok(log_result) => {
                if let Ok(result) = &mut execution {
                    result.log_incomplete = log_result.incomplete;
                }
            }
            Err(error) => {
                warn!(error = %error, "log uploader stopped with an error");
                if let Ok(result) = &mut execution {
                    result.log_incomplete = true;
                }
            }
        }
        execution
    }

    fn start_heartbeat(
        &self,
        job_id: &str,
        fencing_token: u64,
        remote: CancellationToken,
    ) -> JoinHandle<()> {
        let client = self.client.clone();
        let metrics = self.metrics.clone();
        let job_id = job_id.to_owned();
        tokio::spawn(async move {
            let mut interval = time::interval(JOB_CONTROL_INTERVAL);
            let mut last_liveness = Instant::now();
            loop {
                interval.tick().await;
                match client.job_status_fenced(&job_id, Some(fencing_token)).await {
                    Ok(status) if status.execution_revoked() => {
                        remote.cancel();
                        return;
                    }
                    Ok(_) => {}
                    Err(error) if error.execution_revoked() => {
                        warn!(error = %error, "job authority revoked; stopping execution");
                        remote.cancel();
                        return;
                    }
                    Err(error) => warn!(error = %error, "job cancellation poll failed"),
                }
                if last_liveness.elapsed() >= HEARTBEAT_INTERVAL {
                    match time::timeout(HEARTBEAT_REQUEST_TIMEOUT, client.put_status("busy", None))
                        .await
                    {
                        Ok(Ok(())) => metrics.heartbeat_succeeded().await,
                        Ok(Err(error)) => {
                            metrics.heartbeat_failed();
                            warn!(error = %error, "agent heartbeat failed");
                        }
                        Err(_) => {
                            metrics.heartbeat_failed();
                            warn!("agent heartbeat timed out");
                        }
                    }
                    last_liveness = Instant::now();
                }
            }
        })
    }

    fn agent_metadata(&self) -> AgentMetadata {
        AgentMetadata {
            name: self.config.display_name.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            os: crate::config::operating_system().to_owned(),
            arch: crate::config::architecture().to_owned(),
            process_id: std::process::id(),
        }
    }

    fn sandbox_metadata(&self) -> SandboxMetadata {
        SandboxMetadata {
            enabled: self.config.sandbox,
            mode: if self.config.sandbox {
                "landlock".to_owned()
            } else {
                "none".to_owned()
            },
            abi: if self.config.sandbox {
                self.sandbox.probe().ok().flatten()
            } else {
                None
            },
        }
    }

    fn tool_metadata(&self, name: &str, version: &str, binary: &Path) -> Result<ToolMetadata> {
        Ok(ToolMetadata {
            name: name.to_owned(),
            version: if version.is_empty() {
                "unknown".to_owned()
            } else {
                version.to_owned()
            },
            path: binary.display().to_string(),
            digest: file_digest(binary)?,
        })
    }

    async fn prepare_plan(
        &self,
        payload: &AgentJobPayload,
        container: &JobContainer,
        work_dir: &Path,
        exec_dir: &Path,
        deadline: JobDeadline,
    ) -> Result<String> {
        // Keep the download separate from any tmp/ supplied by the project.
        let download = PrivateDirectory::new(work_dir)?;
        let archive_path = download.path().join("configuration.tar.gz");
        self.await_deadline(
            deadline,
            "download configuration archive",
            self.client
                .get_artifact_file(&payload.data.configuration_version_url, &archive_path),
        )
        .await
        .context("download configuration archive")?;
        let config_digest = crate::provenance::file_digest(&archive_path)?;
        let root = extract_tar_gz_file(&archive_path, work_dir)
            .context("extract configuration archive")?;
        drop(download);
        // Terrence repacks its normalized root as ".". Only raw Git archives
        // lacking that marker may still have an outer repository directory.
        if root == ArchiveRoot::Implicit {
            flatten_single_directory(work_dir, exec_dir.strip_prefix(work_dir)?)
                .context("flatten configuration archive")?;
        }
        prepare_execution_directory(payload, container, work_dir, exec_dir)?;
        Ok(config_digest)
    }

    async fn prepare_apply(
        &self,
        payload: &AgentJobPayload,
        container: &JobContainer,
        work_dir: &Path,
        exec_dir: &Path,
        deadline: JobDeadline,
    ) -> Result<(ProvenanceManifest, String)> {
        let download = PrivateDirectory::new(work_dir)?;
        let snapshot_path = download.path().join("plan-snapshot.tar.gz");
        self.await_deadline(
            deadline,
            "download plan filesystem snapshot",
            self.client
                .get_artifact_file(&payload.data.filesystem_url, &snapshot_path),
        )
        .await
        .context("download plan filesystem snapshot")?;
        extract_tar_gz_file(&snapshot_path, work_dir)
            .context("extract plan filesystem snapshot")?;
        drop(download);
        prepare_execution_directory(payload, container, work_dir, exec_dir)?;
        read(work_dir).context("read execution manifest from plan snapshot")
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_phase(
        &self,
        payload: &AgentJobPayload,
        container: &JobContainer,
        work_dir: &Path,
        exec_dir: &Path,
        binary: &Path,
        environment: &[(String, String)],
        preparation: &Preparation,
        mut native: Option<&mut NativeSession>,
        log_writer: LogWriter,
        deadline: JobDeadline,
        control: &ExecutionControl,
        begin_standard_apply: impl FnOnce() -> Result<()>,
    ) -> Result<RunResult> {
        match &payload.phase {
            Phase::Plan => {
                let phase_started_at = now_unix_seconds();
                let init_args = vec![
                    "init".to_owned(),
                    "-reconfigure".to_owned(),
                    "-no-color".to_owned(),
                    "-input=false".to_owned(),
                ];
                self.metrics
                    .stage_event("init.started", &payload.data.run_id, payload.phase.as_str())
                    .await;
                let init_status = self
                    .run_phase_command(
                        native.as_deref_mut(),
                        binary,
                        &init_args,
                        exec_dir,
                        work_dir,
                        environment,
                        &log_writer,
                        deadline,
                        control,
                    )
                    .await
                    .context("run terraform init")?;
                if !init_status {
                    bail!("terraform init failed");
                }
                self.metrics
                    .stage_event(
                        "init.finished",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;

                let mut plan_args = vec![
                    "plan".to_owned(),
                    "-no-color".to_owned(),
                    "-input=false".to_owned(),
                    "-out=tfplan".to_owned(),
                ];
                if container.destroy {
                    plan_args.push("-destroy".to_owned());
                } else if container.refresh_only {
                    plan_args.push("-refresh-only".to_owned());
                }
                if let Some(parallelism) = container.parallelism {
                    if parallelism == 0 {
                        bail!("parallelism must be greater than zero");
                    }
                    let bounded = parallelism.min(self.config.max_parallelism);
                    if bounded != parallelism {
                        warn!(
                            requested = parallelism,
                            maximum = self.config.max_parallelism,
                            "clamping Terraform parallelism to agent maximum"
                        );
                    }
                    plan_args.push(format!("-parallelism={bounded}"));
                }
                for target in &container.target_addrs {
                    plan_args.push(format!("-target={target}"));
                }
                for replace in &container.replace_addrs {
                    plan_args.push(format!("-replace={replace}"));
                }
                self.metrics
                    .stage_event("plan.started", &payload.data.run_id, payload.phase.as_str())
                    .await;
                let plan_status = self
                    .run_phase_command(
                        native.as_deref_mut(),
                        binary,
                        &plan_args,
                        exec_dir,
                        work_dir,
                        environment,
                        &log_writer,
                        deadline,
                        control,
                    )
                    .await
                    .context("run terraform plan")?;
                if !plan_status {
                    bail!("terraform plan failed");
                }
                self.metrics
                    .stage_event(
                        "plan.finished",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;

                let plan_json = if let Some(session) = native.as_ref() {
                    session
                        .plan_json
                        .clone()
                        .context("native owner omitted protected plan JSON")?
                } else {
                    self.capture_json(
                        binary,
                        &["show", "-json", "tfplan"],
                        exec_dir,
                        work_dir,
                        environment,
                        deadline,
                        control,
                    )
                    .await
                    .context("capture terraform plan JSON")?
                };
                let counts = PlanCounts::from_plan(&plan_json);
                self.await_deadline(
                    deadline,
                    "upload plan JSON",
                    self.client.put_text(
                        &payload.data.json_plan_url,
                        plan_json.to_string(),
                        "application/json",
                    ),
                )
                .await
                .context("upload plan JSON")?;
                self.metrics
                    .stage_event(
                        "plan_json.uploaded",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;

                if let Some(session) = native.as_ref() {
                    self.await_deadline(
                        deadline,
                        "upload native plan evidence",
                        session.upload(&self.client, payload),
                    )
                    .await?;
                    session.copy_plan(&exec_dir.join("tfplan"))?;
                } else {
                    match self
                        .capture_json(
                            binary,
                            &["providers", "schema", "-json"],
                            exec_dir,
                            work_dir,
                            environment,
                            deadline,
                            control,
                        )
                        .await
                    {
                        Ok(schemas) => {
                            let path = payload.provider_schemas_url();
                            if let Err(error) = self
                                .await_deadline(
                                    deadline,
                                    "upload provider schemas",
                                    self.client.put_text(
                                        &path,
                                        schemas.to_string(),
                                        "application/json",
                                    ),
                                )
                                .await
                            {
                                warn!(error = %error, "provider schema upload failed");
                            }
                        }
                        Err(error) => warn!(error = %error, "provider schema capture failed"),
                    }
                }

                fs::write(
                    work_dir.join(".terrence-agent-plan-metadata.json"),
                    serde_json::to_vec(&PlanMetadata::from(&counts))?,
                )?;
                let plan_digest = file_digest(&exec_dir.join("tfplan"))?;
                let manifest = ProvenanceManifest {
                    schema_version: 2,
                    run_id: payload.data.run_id.clone(),
                    job_id: payload.job_id.clone(),
                    phase: "plan".to_owned(),
                    status: "finished".to_owned(),
                    agent: self.agent_metadata(),
                    tool: self.tool_metadata(
                        payload.data.iac_binary.as_deref().unwrap_or("terraform"),
                        &container.terraform_version,
                        binary,
                    )?,
                    config_digest: preparation
                        .config_digest
                        .clone()
                        .context("plan preparation did not record configuration digest")?,
                    lock_file_digest: lock_file_digest(exec_dir)?,
                    plan_digest: Some(plan_digest),
                    snapshot_digest: Some(snapshot_digest(work_dir)?),
                    provider_digests: provider_digests(exec_dir)?,
                    working_directory: payload.data.working_directory.clone(),
                    cli_args: plan_args,
                    environment: safe_environment(environment),
                    sandbox: self.sandbox_metadata(),
                    input_state_digest: input_state_digest(exec_dir)?,
                    output_state_digest: None,
                    source_manifest_digest: None,
                    started_at: phase_started_at,
                    completed_at: now_unix_seconds().max(phase_started_at.saturating_add(1)),
                };
                let provenance_digest = persist(&manifest, work_dir)?;
                // The packer deliberately rejects an archive inside its source.
                // Keep the bounded upload in a separate owned run directory.
                let snapshots = PrivateDirectory::new(&self.config.data_dir)?;
                let snapshot_path = snapshots.path().join("plan-snapshot.tar.gz");
                let publication: Result<()> = async {
                    pack_tar_gz_file(work_dir, &snapshot_path)
                        .context("pack plan filesystem snapshot")?;
                    self.await_deadline(
                        deadline,
                        "upload plan filesystem snapshot",
                        self.client.put_artifact_file(
                            &payload.data.filesystem_url,
                            &snapshot_path,
                            "application/gzip",
                        ),
                    )
                    .await
                    .context("upload plan filesystem snapshot")
                }
                .await;
                publication?;
                self.metrics
                    .stage_event(
                        "snapshot.uploaded",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;
                Ok(RunResult {
                    counts,
                    state: None,
                    json_state: None,
                    json_state_outputs: None,
                    provenance_digest: Some(provenance_digest),
                    log_incomplete: false,
                    apply_error: None,
                    state_recovered: false,
                    state_recovery_required: false,
                    state_recovery_error: None,
                    state_digest: None,
                    state_bytes: None,
                    state_artifact: None,
                })
            }
            Phase::Apply => {
                let phase_started_at = now_unix_seconds();
                let counts = read_plan_metadata(work_dir).unwrap_or_else(|| {
                    warn!(
                        run_id = %payload.data.run_id,
                        "plan metadata missing from snapshot; reporting zero resource counts"
                    );
                    PlanCounts::default()
                });
                let apply_args = vec![
                    "apply".to_owned(),
                    "-no-color".to_owned(),
                    "-input=false".to_owned(),
                    "tfplan".to_owned(),
                ];
                self.metrics
                    .stage_event(
                        "apply.started",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;
                let plan_manifest = preparation
                    .manifest
                    .as_ref()
                    .context("plan filesystem snapshot is missing its execution manifest")?;
                let mut native_init_error = None;
                if native.is_none() {
                    self.verify_plan_manifest(
                        payload,
                        container,
                        work_dir,
                        exec_dir,
                        binary,
                        environment,
                        plan_manifest,
                    )?;
                    if let Some(reason) = control.reason() {
                        return Err(anyhow::Error::new(JobCanceled {
                            reason,
                            state: None,
                        }));
                    }
                    deadline.remaining("apply")?;
                    begin_standard_apply()?;
                    // The journal sync itself may consume the last of the
                    // execution budget; never start a new apply after it.
                    deadline.remaining("apply dispatch")?;
                } else {
                    let init_args = vec![
                        "init".to_owned(),
                        "-no-color".to_owned(),
                        "-input=false".to_owned(),
                    ];
                    match self
                        .run_phase_command(
                            native.as_deref_mut(),
                            binary,
                            &init_args,
                            exec_dir,
                            work_dir,
                            environment,
                            &log_writer,
                            deadline,
                            control,
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            native_init_error =
                                Some("native apply initialization failed".to_owned())
                        }
                        Err(error) => native_init_error = Some(format_error(&error)),
                    }
                }
                let marker = work_dir.join(APPLY_EXECUTION_MARKER);
                let mut apply_error = if native_init_error.is_some() {
                    native_init_error
                } else if marker.is_file() {
                    read_apply_error(&marker)
                } else {
                    let result = self
                        .run_phase_command(
                            native.as_deref_mut(),
                            binary,
                            &apply_args,
                            exec_dir,
                            work_dir,
                            environment,
                            &log_writer,
                            deadline,
                            control,
                        )
                        .await;
                    let mut apply_error = match result {
                        Ok(true) => None,
                        Ok(false) => Some("terraform apply failed".to_owned()),
                        Err(error) => {
                            if let Some(canceled) = error.downcast_ref::<JobCanceled>() {
                                let state = if canceled.reason == CancelReason::ForceShutdown {
                                    None
                                } else {
                                    let recovery_control = ExecutionControl {
                                        remote: CancellationToken::new(),
                                        shutdown: CancellationToken::new(),
                                        force_shutdown: CancellationToken::new(),
                                    };
                                    self.capture_json(
                                        binary,
                                        &["state", "pull"],
                                        exec_dir,
                                        work_dir,
                                        environment,
                                        JobDeadline {
                                            deadline: Instant::now() + CANCEL_STATE_TIMEOUT,
                                        },
                                        &recovery_control,
                                    )
                                    .await
                                    .ok()
                                };
                                if !marker.is_file()
                                    && let Err(marker_error) =
                                        persist_apply_marker(&marker, Some(&format_error(&error)))
                                {
                                    warn!(
                                        path = %marker.display(),
                                        error = %marker_error,
                                        "failed to persist canceled apply marker"
                                    );
                                }
                                return Err(anyhow::Error::new(JobCanceled {
                                    reason: canceled.reason,
                                    state,
                                }));
                            }
                            Some(format_error(&error))
                        }
                    };
                    if let Some(session) = native.as_ref()
                        && let Err(error) = self
                            .await_deadline(
                                deadline,
                                "upload native apply evidence",
                                session.upload(&self.client, payload),
                            )
                            .await
                    {
                        let upload = format!("native apply evidence upload failed: {error}");
                        apply_error = Some(match apply_error.take() {
                            Some(original) => format!("{original}; {upload}"),
                            None => upload,
                        });
                    }
                    if let Err(error) = persist_apply_marker(&marker, apply_error.as_deref()) {
                        warn!(
                            path = %marker.display(),
                            error = %error,
                            "failed to persist apply execution marker"
                        );
                    }
                    apply_error
                };
                self.metrics
                    .stage_event(
                        "apply.execution_finished",
                        &payload.data.run_id,
                        payload.phase.as_str(),
                    )
                    .await;

                // State recovery is deliberately attempted regardless of the
                // apply exit status. Providers may commit resources before a
                // later operation fails.
                // Capture into trusted storage outside the workspace. Opening
                // the backend's own terraform.tfstate would truncate it before
                // `state pull` could read it, including after a failed apply.
                let state_capture_directory = PrivateDirectory::new(&self.config.data_dir)?;
                let state_path = state_capture_directory.path().join(STATE_FILE);
                let state_capture = self
                    .capture_state_file(
                        binary,
                        &["state", "pull"],
                        exec_dir,
                        work_dir,
                        environment,
                        if native.is_some() {
                            JobDeadline {
                                deadline: Instant::now() + CANCEL_STATE_TIMEOUT,
                            }
                        } else {
                            deadline
                        },
                        &state_path,
                        control,
                    )
                    .await;
                let state_capture = match state_capture {
                    Ok(capture) => capture,
                    Err(error) => {
                        if let Some(canceled) = error.downcast_ref::<JobCanceled>() {
                            let state = if canceled.reason == CancelReason::ForceShutdown {
                                None
                            } else {
                                let recovery_control = ExecutionControl {
                                    remote: CancellationToken::new(),
                                    shutdown: CancellationToken::new(),
                                    force_shutdown: CancellationToken::new(),
                                };
                                self.capture_json(
                                    binary,
                                    &["state", "pull"],
                                    exec_dir,
                                    work_dir,
                                    environment,
                                    JobDeadline {
                                        deadline: Instant::now() + CANCEL_STATE_TIMEOUT,
                                    },
                                    &recovery_control,
                                )
                                .await
                                .ok()
                            };
                            return Err(anyhow::Error::new(JobCanceled {
                                reason: canceled.reason,
                                state,
                            }));
                        }
                        StateCapture {
                            command_error: Some(format_error(&error)),
                            bytes: fs::metadata(&state_path)
                                .map(|metadata| metadata.len())
                                .unwrap_or(0),
                        }
                    }
                };
                let state_recovered =
                    state_capture.bytes > 0 && validate_state_file(&state_path).is_ok();
                let state_recovery_error = state_capture.command_error.clone();
                if state_recovered {
                    self.metrics
                        .stage_event(
                            "state.recovered",
                            &payload.data.run_id,
                            payload.phase.as_str(),
                        )
                        .await;
                }

                let mut state_digest = None;
                let mut state_bytes = None;
                let mut state_artifact = None;
                let mut state_text = None;
                let mut json_state_outputs = None;
                let mut state_commit_error = None;

                if state_recovered {
                    match persist_state_artifact(&state_path, &work_dir.join(STATE_ARTIFACT_FILE)) {
                        Ok(metadata) => {
                            state_digest = Some(metadata.raw_digest);
                            state_bytes = Some(metadata.raw_bytes);
                            let state_artifact_url = payload
                                .data
                                .state_artifact_url
                                .as_deref()
                                .or(container.state_artifact_url.as_deref())
                                .filter(|url| !url.is_empty());
                            if let Some(url) = state_artifact_url {
                                match self
                                    .await_deadline(
                                        deadline,
                                        "upload state artifact",
                                        self.client.put_artifact_file(
                                            url,
                                            &work_dir.join(STATE_ARTIFACT_FILE),
                                            "application/gzip",
                                        ),
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        state_artifact = Some(StateArtifact {
                                            // Signed query parameters are bearer
                                            // credentials; only expose the path.
                                            reference: artifact_reference(url),
                                            digest: metadata.artifact_digest,
                                            bytes: metadata.artifact_bytes,
                                        });
                                    }
                                    Err(error) => {
                                        state_commit_error = Some(format_error(&anyhow!(error)));
                                    }
                                }
                            } else if metadata.raw_bytes <= MAX_INLINE_STATE_BYTES {
                                match read_inline_state(&state_path) {
                                    Ok((state, outputs)) => {
                                        state_text = Some(state);
                                        json_state_outputs = Some(outputs);
                                    }
                                    Err(error) => state_commit_error = Some(format_error(&error)),
                                }
                            } else {
                                state_commit_error = Some(format!(
                                    "state is {} bytes and this server did not provide a dedicated state artifact endpoint",
                                    metadata.raw_bytes
                                ));
                            }
                        }
                        Err(error) => state_commit_error = Some(format_error(&error)),
                    }
                }

                let json_state = state_text.clone();
                let state_recovery_required = !state_recovered
                    || state_recovery_error.is_some()
                    || state_commit_error.is_some();
                let state_recovery_error = state_commit_error.or(state_recovery_error);
                if native.is_some() && apply_error.is_some() {
                    apply_error = Some(format!(
                        "{}; infrastructure may already have changed. {}; no rollback was performed",
                        apply_error.as_deref().unwrap_or("Native apply failed"),
                        if state_recovered {
                            "Captured state was retained"
                        } else {
                            "State recovery is required"
                        }
                    ));
                }
                if state_recovery_required {
                    self.metrics
                        .stage_event(
                            "state.recovery_required",
                            &payload.data.run_id,
                            payload.phase.as_str(),
                        )
                        .await;
                }
                let mut manifest = plan_manifest.clone();
                manifest.phase = "apply".to_owned();
                manifest.job_id = payload.job_id.clone();
                manifest.status = if apply_error.is_some() || state_recovery_required {
                    "errored".to_owned()
                } else {
                    "finished".to_owned()
                };
                manifest.agent = self.agent_metadata();
                manifest.tool = self.tool_metadata(
                    payload.data.iac_binary.as_deref().unwrap_or("terraform"),
                    &container.terraform_version,
                    binary,
                )?;
                manifest.cli_args = apply_args;
                manifest.sandbox = self.sandbox_metadata();
                manifest.output_state_digest = state_digest.clone();
                manifest.source_manifest_digest = preparation.manifest_digest.clone();
                manifest.started_at = phase_started_at;
                manifest.completed_at = now_unix_seconds().max(phase_started_at.saturating_add(1));
                let provenance_digest = persist(&manifest, work_dir)?;
                Ok(RunResult {
                    counts,
                    apply_error,
                    state_recovered,
                    state_recovery_required,
                    state_recovery_error,
                    state: state_text,
                    json_state,
                    json_state_outputs,
                    provenance_digest: Some(provenance_digest),
                    log_incomplete: false,
                    state_digest,
                    state_bytes,
                    state_artifact,
                })
            }
            Phase::Unsupported(workload) => bail!("unsupported_workload: {workload}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_plan_manifest(
        &self,
        payload: &AgentJobPayload,
        container: &JobContainer,
        work_dir: &Path,
        exec_dir: &Path,
        binary: &Path,
        environment: &[(String, String)],
        manifest: &ProvenanceManifest,
    ) -> Result<()> {
        if manifest.schema_version != 2 {
            bail!(
                "unsupported execution manifest schema {}",
                manifest.schema_version
            );
        }
        if manifest.phase != "plan" {
            bail!("execution manifest phase is not plan");
        }
        if !payload.matches_plan_source(&manifest.run_id, &manifest.job_id) {
            bail!("execution manifest run identity does not match apply job");
        }
        let os = crate::config::operating_system();
        if manifest.agent.os != os {
            bail!(
                "execution fingerprint mismatch: OS planned on {}, apply agent is {}",
                manifest.agent.os,
                os
            );
        }
        let arch = crate::config::architecture();
        if manifest.agent.arch != arch {
            bail!(
                "execution fingerprint mismatch: architecture planned on {}, apply agent is {}",
                manifest.agent.arch,
                arch
            );
        }
        let sandbox = self.sandbox_metadata();
        if manifest.sandbox.enabled != sandbox.enabled
            || manifest.sandbox.mode != sandbox.mode
            || manifest.sandbox.abi != sandbox.abi
        {
            bail!("execution fingerprint mismatch: sandbox mode or ABI changed");
        }
        let requested_tool = payload.data.iac_binary.as_deref().unwrap_or("terraform");
        if manifest.tool.name != requested_tool {
            bail!("execution fingerprint mismatch: IaC tool changed");
        }
        let binary_digest = file_digest(binary)?;
        if manifest.tool.digest != binary_digest {
            bail!("execution fingerprint mismatch: IaC executable digest changed");
        }
        if !container.terraform_version.is_empty()
            && manifest.tool.version != container.terraform_version
        {
            bail!("execution fingerprint mismatch: IaC version changed");
        }
        let plan_path = exec_dir.join("tfplan");
        let expected_plan = manifest
            .plan_digest
            .as_deref()
            .context("execution manifest is missing its saved-plan digest")?;
        if expected_plan != file_digest(&plan_path)? {
            bail!("execution fingerprint mismatch: saved plan changed");
        }
        let expected_snapshot = manifest
            .snapshot_digest
            .as_deref()
            .context("execution manifest is missing its snapshot digest")?;
        if expected_snapshot != snapshot_digest(work_dir)? {
            bail!("execution fingerprint mismatch: filesystem snapshot changed");
        }
        if manifest.lock_file_digest != lock_file_digest(exec_dir)? {
            bail!("execution fingerprint mismatch: provider lock file changed");
        }
        if manifest.input_state_digest != input_state_digest(exec_dir)? {
            bail!("execution fingerprint mismatch: input state changed");
        }
        if manifest.provider_digests != provider_digests(exec_dir)? {
            bail!("execution fingerprint mismatch: provider package changed");
        }
        if manifest.working_directory != payload.data.working_directory {
            bail!("execution fingerprint mismatch: working directory changed");
        }
        if manifest.environment != safe_environment(environment) {
            bail!("execution fingerprint mismatch: execution environment changed");
        }
        Ok(())
    }

    async fn resolve_binary(
        &self,
        name: &str,
        data: &JobData,
        container: &JobContainer,
        deadline: JobDeadline,
    ) -> Result<PathBuf> {
        let product = match name {
            "terraform" => Product::Terraform,
            "tofu" => Product::OpenTofu,
            _ => bail!("unsupported IaC binary requested by Terrence: {name}"),
        };
        let configured = match name {
            "terraform" => self.config.terraform_path.as_deref(),
            "tofu" => self.config.tofu_path.as_deref(),
            _ => None,
        };
        let installed = configured
            .map(PathBuf::from)
            .or_else(|| find_in_path(name))
            .or_else(|| {
                [
                    PathBuf::from(format!("/opt/iac/{name}")),
                    PathBuf::from(format!("/usr/local/bin/{name}")),
                ]
                .into_iter()
                .find(|path| path.is_file())
            });
        let installed = installed
            .map(|path| validate_secure_executable(&path, "IaC binary", false))
            .transpose()?;
        self.await_deadline(
            deadline,
            "resolve IaC toolchain",
            self.toolchain.resolve(
                &self.client,
                product,
                &container.terraform_version,
                installed.as_deref(),
                &data.terraform_url,
                &data.terraform_checksum,
            ),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_phase_command(
        &self,
        native: Option<&mut NativeSession>,
        binary: &Path,
        args: &[String],
        cwd: &Path,
        work_dir: &Path,
        environment: &[(String, String)],
        logs: &LogWriter,
        deadline: JobDeadline,
        control: &ExecutionControl,
    ) -> Result<bool> {
        let Some(native) = native else {
            return self
                .run_streamed(
                    binary,
                    args,
                    cwd,
                    work_dir,
                    environment,
                    logs,
                    deadline,
                    control,
                )
                .await;
        };
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        let canceled = CancellationToken::new();
        let cancel_signal = canceled.clone();
        let observed = control.clone();
        let monitor = tokio::spawn(async move {
            tokio::select! { _=observed.remote.cancelled()=>{}, _=observed.shutdown.cancelled()=>{}, _=observed.force_shutdown.cancelled()=>{} }
            cancel_signal.cancel();
        });
        let result = native
            .stage(
                args.first().context("native stage has no command")?,
                args,
                cwd,
                work_dir,
                environment,
                logs,
                deadline.remaining("native execution")?,
                canceled,
            )
            .await;
        monitor.abort();
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_streamed(
        &self,
        binary: &Path,
        args: &[String],
        cwd: &Path,
        work_dir: &Path,
        environment: &[(String, String)],
        logs: &LogWriter,
        deadline: JobDeadline,
        control: &ExecutionControl,
    ) -> Result<bool> {
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        let mut command =
            self.sandbox
                .choose_command(&self.config, binary, args, cwd, work_dir, environment)?;
        deadline.remaining("IaC command")?;
        let mut child = command.spawn().context("spawn IaC command")?;
        let stdout = child.stdout.take().context("capture command stdout")?;
        let stderr = child.stderr.take().context("capture command stderr")?;
        let stdout_task = tokio::spawn(read_to_log(stdout, logs.clone()));
        let stderr_task = tokio::spawn(read_to_log(stderr, logs.clone()));
        enum WaitOutcome {
            Exited(std::process::ExitStatus),
            Canceled(CancelReason),
            TimedOut,
        }
        let outcome = tokio::select! {
            status = child.wait() => match status {
                Ok(status) => WaitOutcome::Exited(status),
                Err(error) => return Err(anyhow!("wait for IaC command: {error}")),
            },
            _ = control.force_shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::ForceShutdown),
            _ = control.remote.cancelled() => WaitOutcome::Canceled(CancelReason::Remote),
            _ = control.shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::Shutdown),
            // Once a child exists, an already-expired deadline must go
            // through termination, not an early return.
            _ = time::sleep_until(deadline.expires_at()) => WaitOutcome::TimedOut,
        };
        let status = match outcome {
            WaitOutcome::Exited(status) => status,
            WaitOutcome::Canceled(reason) => {
                terminate_child(&mut child).await;
                drain_task(stdout_task, "stdout reader").await;
                drain_task(stderr_task, "stderr reader").await;
                return Err(anyhow::Error::new(JobCanceled {
                    reason,
                    state: None,
                }));
            }
            WaitOutcome::TimedOut => {
                terminate_child(&mut child).await;
                drain_task(stdout_task, "stdout reader").await;
                drain_task(stderr_task, "stderr reader").await;
                bail!("IaC command exceeded the job execution deadline");
            }
        };
        stdout_task.await.context("join stdout reader")??;
        stderr_task.await.context("join stderr reader")??;
        Ok(status.success())
    }

    #[allow(clippy::too_many_arguments)]
    async fn capture_state_file(
        &self,
        binary: &Path,
        args: &[&str],
        cwd: &Path,
        work_dir: &Path,
        environment: &[(String, String)],
        deadline: JobDeadline,
        output_path: &Path,
        control: &ExecutionControl,
    ) -> Result<StateCapture> {
        if output_path.starts_with(work_dir) {
            bail!("state capture output must be outside the run workspace");
        }
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        let owned_args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let mut command = self.sandbox.choose_command(
            &self.config,
            binary,
            &owned_args,
            cwd,
            work_dir,
            environment,
        )?;
        deadline.remaining("Terraform state pull")?;
        let mut child = command.spawn().context("spawn terraform state pull")?;
        let stdout = child.stdout.take().context("capture state stdout")?;
        let stderr = child.stderr.take().context("capture state stderr")?;
        let stdout_task = tokio::spawn(write_limited_file(
            stdout,
            output_path.to_owned(),
            MAX_STATE_BYTES,
        ));
        let stderr_task = tokio::spawn(read_limited_async(stderr, 1 << 20));
        let mut command_error = None;
        enum WaitOutcome {
            Exited(std::io::Result<std::process::ExitStatus>),
            Canceled(CancelReason),
            TimedOut,
        }
        let outcome = tokio::select! {
            status = child.wait() => WaitOutcome::Exited(status),
            _ = control.force_shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::ForceShutdown),
            _ = control.remote.cancelled() => WaitOutcome::Canceled(CancelReason::Remote),
            _ = control.shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::Shutdown),
            _ = time::sleep_until(deadline.expires_at()) => WaitOutcome::TimedOut,
        };
        let status = match outcome {
            WaitOutcome::Exited(status) => match status {
                Ok(status) => Some(status),
                Err(error) => {
                    command_error = Some(format!("wait for terraform state pull: {error}"));
                    None
                }
            },
            WaitOutcome::Canceled(reason) => {
                terminate_child(&mut child).await;
                drain_task(stdout_task, "state stdout reader").await;
                drain_task(stderr_task, "state stderr reader").await;
                return Err(anyhow::Error::new(JobCanceled {
                    reason,
                    state: None,
                }));
            }
            WaitOutcome::TimedOut => {
                terminate_child(&mut child).await;
                command_error =
                    Some("terraform state pull exceeded the job execution deadline".to_owned());
                None
            }
        };
        let output_result = match stdout_task.await {
            Ok(result) => result,
            Err(error) => Err(anyhow!("join state stdout reader: {error}")),
        };
        let stderr = stderr_task.await.context("join state stderr reader")??;
        if let Err(error) = output_result {
            command_error = Some(format_error(&error));
        }
        if status.is_some_and(|status| !status.success()) {
            let detail = String::from_utf8_lossy(&stderr).trim().to_owned();
            command_error = Some(if detail.is_empty() {
                format!(
                    "terraform state pull failed with exit status {}",
                    status.and_then(|status| status.code()).unwrap_or(-1)
                )
            } else {
                format!("terraform state pull failed: {detail}")
            });
        }
        if let Err(error) = fs::set_permissions(output_path, fs::Permissions::from_mode(0o600)) {
            command_error.get_or_insert_with(|| format!("set state file permissions: {error}"));
        }
        let bytes = fs::metadata(output_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        Ok(StateCapture {
            command_error,
            bytes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn capture_json(
        &self,
        binary: &Path,
        args: &[&str],
        cwd: &Path,
        work_dir: &Path,
        environment: &[(String, String)],
        deadline: JobDeadline,
        control: &ExecutionControl,
    ) -> Result<Value> {
        if let Some(reason) = control.reason() {
            return Err(anyhow::Error::new(JobCanceled {
                reason,
                state: None,
            }));
        }
        let owned_args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let mut command = self.sandbox.choose_command(
            &self.config,
            binary,
            &owned_args,
            cwd,
            work_dir,
            environment,
        )?;
        deadline.remaining("JSON capture command")?;
        let mut child = command.spawn().context("spawn JSON capture command")?;
        let stdout = child.stdout.take().context("capture JSON stdout")?;
        let stderr = child.stderr.take().context("capture JSON stderr")?;
        let stdout_task = tokio::spawn(read_limited_async(stdout, MAX_CAPTURE_BYTES));
        let stderr_task = tokio::spawn(read_limited_async(stderr, 1 << 20));
        enum WaitOutcome {
            Exited(std::process::ExitStatus),
            Canceled(CancelReason),
            TimedOut,
        }
        let outcome = tokio::select! {
            status = child.wait() => match status {
                Ok(status) => WaitOutcome::Exited(status),
                Err(error) => return Err(anyhow!("wait for JSON capture command: {error}")),
            },
            _ = control.force_shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::ForceShutdown),
            _ = control.remote.cancelled() => WaitOutcome::Canceled(CancelReason::Remote),
            _ = control.shutdown.cancelled() => WaitOutcome::Canceled(CancelReason::Shutdown),
            _ = time::sleep_until(deadline.expires_at()) => WaitOutcome::TimedOut,
        };
        let status = match outcome {
            WaitOutcome::Exited(status) => status,
            WaitOutcome::Canceled(reason) => {
                terminate_child(&mut child).await;
                drain_task(stdout_task, "JSON stdout reader").await;
                drain_task(stderr_task, "JSON stderr reader").await;
                return Err(anyhow::Error::new(JobCanceled {
                    reason,
                    state: None,
                }));
            }
            WaitOutcome::TimedOut => {
                terminate_child(&mut child).await;
                drain_task(stdout_task, "JSON stdout reader").await;
                drain_task(stderr_task, "JSON stderr reader").await;
                bail!("JSON capture command exceeded the job execution deadline");
            }
        };
        let stdout = stdout_task.await.context("join JSON stdout reader")??;
        let stderr = stderr_task.await.context("join JSON stderr reader")??;
        if !status.success() {
            bail!(
                "{} failed with exit status {}: {}",
                args.join(" "),
                status.code().unwrap_or(-1),
                String::from_utf8_lossy(&stderr).trim()
            );
        }
        serde_json::from_slice(&stdout)
            .with_context(|| format!("parse JSON from {}", args.join(" ")))
    }
}

struct RunResult {
    counts: PlanCounts,
    state: Option<String>,
    json_state: Option<String>,
    json_state_outputs: Option<String>,
    provenance_digest: Option<String>,
    log_incomplete: bool,
    apply_error: Option<String>,
    state_recovered: bool,
    state_recovery_required: bool,
    state_recovery_error: Option<String>,
    state_digest: Option<String>,
    state_bytes: Option<u64>,
    state_artifact: Option<StateArtifact>,
}

fn completion_from_result(payload: &AgentJobPayload, result: RunResult) -> CompletionJob {
    let status = if payload.phase == Phase::Apply
        && (result.apply_error.is_some() || result.state_recovery_required)
    {
        "errored"
    } else {
        "finished"
    };
    let lifecycle = if payload.phase != Phase::Apply {
        None
    } else if result.state_recovery_required {
        Some("applied_state_recovery_required".to_owned())
    } else if result.apply_error.is_some() {
        Some("apply_execution_finished".to_owned())
    } else {
        Some("applied".to_owned())
    };
    let error = result
        .apply_error
        .clone()
        .or_else(|| result.state_recovery_error.clone());
    CompletionJob {
        status,
        error,
        data: CompletionData {
            fencing_token: Some(payload.data.fencing_token),
            run_id: payload.data.run_id.clone(),
            operation: payload.phase.as_str().to_owned(),
            has_changes: result.counts.has_changes(),
            generated_configuration: false,
            resource_additions: Some(result.counts.additions),
            resource_changes: Some(result.counts.changes),
            resource_destructions: Some(result.counts.destructions),
            resource_imports: Some(result.counts.imports),
            action_failures: 0,
            action_invocations: 0,
            state: result.state,
            json_state: result.json_state,
            json_state_outputs: result.json_state_outputs,
            provenance_digest: result.provenance_digest,
            log_incomplete: result.log_incomplete.then_some(true),
            state_recovered: result.state_recovered,
            state_recovery_required: result.state_recovery_required,
            apply_error: result.apply_error,
            state_recovery_error: result.state_recovery_error,
            lifecycle,
            state_digest: result.state_digest,
            state_bytes: result.state_bytes,
            state_artifact: result.state_artifact,
        },
    }
}

fn execution_environment(
    payload: &AgentJobPayload,
    container: &JobContainer,
    work_dir: &Path,
    sandbox_enabled: bool,
) -> Result<Vec<(String, String)>> {
    const MAX_JOB_ENV_VARS: usize = 256;
    const MAX_TOTAL_ENV_VARS: usize = MAX_JOB_ENV_VARS + 4;
    const MAX_ENV_BYTES: usize = 512 * 1024;

    if payload.data.environment.len() > MAX_JOB_ENV_VARS {
        bail!("job environment contains too many variables");
    }
    let mut env = HashMap::new();
    for (key, value) in &payload.data.environment {
        validate_environment_entry(key, value)?;
        if is_loader_variable(key)
            || matches!(
                key.as_str(),
                "PATH"
                    | "HOME"
                    | "TMPDIR"
                    | "TF_CLI_CONFIG_FILE"
                    | "TF_IN_AUTOMATION"
                    | "TERRENCE_ADDRESS"
            )
        {
            continue;
        }
        env.insert(key.clone(), value.clone());
    }
    env.insert(
        "TF_CLI_CONFIG_FILE".to_owned(),
        work_dir
            .join("secrets/terraform.tfrc")
            .display()
            .to_string(),
    );
    if let Some(api_address) = &container.api_address {
        validate_environment_entry("TERRENCE_ADDRESS", api_address)?;
        env.entry("TERRENCE_ADDRESS".to_owned())
            .or_insert_with(|| api_address.clone());
    }
    if let Some(cache) = ProviderCache::from_env()? {
        if !sandbox_enabled {
            bail!("Terraform provider cache requires the Landlock sandbox");
        }
        cache.apply_to_environment(&mut env);
    } else {
        ProviderCache::remove_from_environment(&mut env);
    }
    let mut values = env.into_iter().collect::<Vec<_>>();
    values.sort_by(|left, right| left.0.cmp(&right.0));
    let total_bytes = values
        .iter()
        .map(|(key, value)| key.len() + 1 + value.len() + 1)
        .sum::<usize>();
    if values.len() > MAX_TOTAL_ENV_VARS || total_bytes > MAX_ENV_BYTES {
        bail!("job environment exceeds the configured size limit");
    }
    #[cfg(unix)]
    {
        let arg_max = unsafe { libc::sysconf(libc::_SC_ARG_MAX) };
        if arg_max > 0 && total_bytes.saturating_add(8 * 1024) > arg_max as usize {
            bail!("job environment exceeds the host ARG_MAX limit");
        }
    }
    Ok(values)
}

fn registry_hostname(payload: &AgentJobPayload, container: &JobContainer) -> String {
    for value in [
        container.agent_host_url.as_deref(),
        container.api_address.as_deref(),
        Some(payload.data.filesystem_url.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(url) = Url::parse(value)
            && let Some(host) = url.host_str()
        {
            return host.to_owned();
        }
    }
    "terraform.example.com".to_owned()
}

fn run_token<'a>(payload: &'a AgentJobPayload, container: &'a JobContainer) -> &'a str {
    container
        .access_token
        .as_deref()
        .filter(|token| !token.is_empty())
        .unwrap_or(&payload.data.token)
}

fn write_cli_config(work_dir: &Path, hostname: String, token: &str) -> Result<()> {
    let secrets = work_dir.join("secrets");
    ensure_private_dir(&secrets, "secrets directory")?;
    let path = secrets.join("terraform.tfrc");
    if fs::symlink_metadata(&path).is_ok() {
        validate_existing_private_file(&path, "Terraform CLI config")?;
    }
    let content = format!(
        "credentials {} {{\n  token = {}\n}}\n",
        hcl_quote(&hostname),
        hcl_quote(token)
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("create Terraform CLI config {}", path.display()))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn hcl_quote(value: &str) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".to_owned())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn read_plan_metadata(work_dir: &Path) -> Option<PlanCounts> {
    let bytes = fs::read(work_dir.join(".terrence-agent-plan-metadata.json")).ok()?;
    serde_json::from_slice::<PlanMetadata>(&bytes)
        .ok()
        .map(|metadata| metadata.counts())
}

struct StateCapture {
    command_error: Option<String>,
    bytes: u64,
}

struct StateArtifactMetadata {
    raw_digest: String,
    raw_bytes: u64,
    artifact_digest: String,
    artifact_bytes: u64,
}

fn persist_apply_marker(path: &Path, apply_error: Option<&str>) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create apply execution marker {}", path.display()))?;
    if let Some(error) = apply_error {
        file.write_all(error.as_bytes())?;
    }
    file.sync_all()?;
    Ok(())
}

fn read_apply_error(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn persist_state_artifact(
    state_path: &Path,
    artifact_path: &Path,
) -> Result<StateArtifactMetadata> {
    let (raw_digest, raw_bytes) = digest_file(state_path)?;
    let input = std::fs::File::open(state_path)
        .with_context(|| format!("open persisted state {}", state_path.display()))?;
    let output = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(artifact_path)
        .with_context(|| format!("create state artifact {}", artifact_path.display()))?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    std::io::copy(&mut BufReader::new(input), &mut encoder).context("compress persisted state")?;
    let output = encoder.finish().context("finish compressed state")?;
    output.sync_all()?;
    let artifact_bytes = output.metadata()?.len();
    let (artifact_digest, _) = digest_file(artifact_path)?;
    Ok(StateArtifactMetadata {
        raw_digest,
        raw_bytes,
        artifact_digest,
        artifact_bytes,
    })
}

fn digest_file(path: &Path) -> Result<(String, u64)> {
    let mut input =
        std::fs::File::open(path).with_context(|| format!("open state file {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes.saturating_add(read as u64);
    }
    Ok((format!("{:x}", hasher.finalize()), bytes))
}

fn validate_state_file(path: &Path) -> Result<()> {
    let input =
        std::fs::File::open(path).with_context(|| format!("open state file {}", path.display()))?;
    let mut deserializer = serde_json::Deserializer::from_reader(BufReader::new(input));
    let _: IgnoredAny =
        IgnoredAny::deserialize(&mut deserializer).context("parse persisted Terraform state")?;
    deserializer.end().context("parse trailing state data")?;
    Ok(())
}

fn read_inline_state(path: &Path) -> Result<(String, String)> {
    let state = fs::read_to_string(path)
        .with_context(|| format!("read persisted state {}", path.display()))?;
    let parsed: Value = serde_json::from_str(&state).context("parse persisted Terraform state")?;
    Ok((state, state_outputs(&parsed)))
}

// A run can have plan, apply and replacement jobs. Never replay another
// lease's pending chunks against the current signed URL. A fixed-length key
// fits even maximum-length IDs. '~' cannot prefix a legacy run-ID directory.
fn log_spool_path(data_dir: &Path, payload: &AgentJobPayload) -> PathBuf {
    let mut key = Sha256::new();
    for id in [
        payload.data.run_id.as_str(),
        &payload.job_id,
        payload.phase.as_str(),
    ] {
        key.update(id.as_bytes());
        key.update([0]);
    }
    key.update(payload.data.fencing_token.to_le_bytes());
    data_dir
        .join("log-spool")
        .join(format!("~{:x}", key.finalize()))
}

fn artifact_reference(value: &str) -> String {
    Url::parse(value)
        .map(|url| url.path().to_owned())
        .unwrap_or_else(|_| value.to_owned())
}

fn prepare_execution_directory(
    payload: &AgentJobPayload,
    container: &JobContainer,
    work_dir: &Path,
    exec_dir: &Path,
) -> Result<()> {
    // A missing project after a move or rename must never become an empty plan.
    if !exec_dir.is_dir() {
        bail!("configured working directory is missing from the archive");
    }
    ensure_private_dir(&work_dir.join("tmp"), "run temporary directory")?;
    write_cli_config(
        work_dir,
        registry_hostname(payload, container),
        run_token(payload, container),
    )
}

fn working_directory(work_dir: &Path, value: &str) -> Result<PathBuf> {
    let relative = Path::new(value);
    if relative.is_absolute() {
        bail!("working directory must be relative: {value}");
    }
    let mut result = work_dir.to_path_buf();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(component) => result.push(component),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                bail!("working directory contains an unsafe path: {value}");
            }
        }
    }
    Ok(result)
}

fn validate_identifier(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 200
        || value.bytes().all(|byte| byte == b'.')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("invalid {label}");
    }
    Ok(())
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file()
            && is_executable(&candidate)
            && let Ok(path) = validate_secure_executable(&candidate, "PATH IaC binary", false)
        {
            return Some(path);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn parse_job_timeout(value: &str) -> Result<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(DEFAULT_JOB_TIMEOUT);
    }
    let (number, multiplier) = if let Some(value) = value.strip_suffix('h') {
        (value, 3_600)
    } else if let Some(value) = value.strip_suffix('m') {
        (value, 60)
    } else if let Some(value) = value.strip_suffix('s') {
        (value, 1)
    } else {
        bail!("invalid job timeout {value:?}; expected a whole number with s, m, or h suffix");
    };
    let seconds = number.parse::<u64>().with_context(|| {
        format!("invalid job timeout {value:?}; expected a whole number with s, m, or h suffix")
    })?;
    Ok(Duration::from_secs(seconds.saturating_mul(multiplier))
        .max(MIN_JOB_TIMEOUT)
        .min(MAX_JOB_TIMEOUT))
}

struct RunDirectory {
    root: PathBuf,
    path: PathBuf,
}

impl RunDirectory {
    fn create(data_dir: &Path) -> Result<Self> {
        ensure_private_dir(data_dir, "data directory")?;
        let runs = data_dir.join("runs");
        ensure_private_dir(&runs, "runs directory")?;
        let root = fs::canonicalize(&runs)
            .with_context(|| format!("resolve run directory {}", runs.display()))?;

        for _ in 0..8 {
            let path = root.join(format!("{:032x}", rand::random::<u128>()));
            match fs::create_dir(&path) {
                Ok(()) => {
                    set_private_permissions(&path)?;
                    return Ok(Self { root, path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        bail!("unable to allocate a unique local run directory")
    }

    fn path(&self) -> &Path {
        &self.path
    }

    async fn cleanup(&self) -> Result<()> {
        assert_cleanup_target(&self.root, &self.path)?;
        let canonical = match fs::canonicalize(&self.path) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        assert_cleanup_target(&self.root, &canonical)?;
        if fs::symlink_metadata(&self.path)?.file_type().is_symlink() {
            bail!(
                "refusing to remove symlink run directory {}",
                self.path.display()
            );
        }
        remove_dir(&self.path).await
    }

    async fn cleanup_path(data_dir: &Path, path: &Path) -> Result<()> {
        let runs = data_dir.join("runs");
        match fs::symlink_metadata(&runs) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("refusing to clean through a symlinked runs directory")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let root = fs::canonicalize(&runs)
            .with_context(|| format!("resolve run directory {}", runs.display()))?;
        let run_directory = Self {
            root,
            path: path.to_path_buf(),
        };
        run_directory.cleanup().await
    }
}

fn assert_cleanup_target(root: &Path, target: &Path) -> Result<()> {
    let relative = target.strip_prefix(root).with_context(|| {
        format!(
            "cleanup target {} is outside {}",
            target.display(),
            root.display()
        )
    })?;
    if relative.as_os_str().is_empty()
        || relative.components().count() != 1
        || !matches!(
            relative.components().next(),
            Some(std::path::Component::Normal(_))
        )
    {
        bail!(
            "cleanup target {} is not a run directory beneath {}",
            target.display(),
            root.display()
        );
    }
    Ok(())
}

fn validate_payload_identifiers(payload: &AgentJobPayload) -> Result<()> {
    validate_identifier(&payload.job_id, "job id")?;
    validate_identifier(&payload.data.run_id, "run id")?;
    Ok(())
}

fn set_private_permissions(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set private permissions on {}", path.display()))?;
    Ok(())
}

async fn remove_dir(path: &Path) -> Result<()> {
    match tokio::fs::remove_dir_all(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn format_error(error: &anyhow::Error) -> String {
    error.to_string().chars().take(2_000).collect()
}

const READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

async fn drain_task<T>(task: JoinHandle<Result<T>>, name: &str) {
    let abort = task.abort_handle();
    match time::timeout(READER_DRAIN_TIMEOUT, task).await {
        Ok(Ok(Ok(_))) => {}
        Ok(Ok(Err(error))) => warn!(reader = name, error = %error, "command output reader failed"),
        Ok(Err(error)) => warn!(reader = name, error = %error, "command output reader panicked"),
        Err(_) => {
            abort.abort();
            warn!(
                reader = name,
                "command output reader did not drain before timeout"
            );
        }
    }
}

async fn read_to_log<R>(mut reader: R, logs: LogWriter) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        logs.append(buffer[..read].to_vec()).await?;
    }
}

async fn read_limited_async<R>(mut reader: R, limit: usize) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut output = Vec::new();
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(output);
        }
        if output.len() + read > limit {
            bail!("command output exceeds {limit} bytes");
        }
        output.extend_from_slice(&buffer[..read]);
    }
}

async fn write_limited_file<R>(mut reader: R, path: PathBuf, limit: u64) -> Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
{
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut private = std::fs::OpenOptions::new();
        private.write(true).create(true).truncate(true).mode(0o600);
        private
            .open(&path)
            .with_context(|| format!("create state file {}", path.display()))?;
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut output = options
        .open(&path)
        .await
        .with_context(|| format!("create state file {}", path.display()))?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            output.sync_all().await?;
            return Ok(total);
        }
        total = total.saturating_add(read as u64);
        if total > limit {
            bail!("command output exceeds {limit} bytes");
        }
        output.write_all(&buffer[..read]).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use crate::config::tests::test_config;
    use crate::protocol::{AgentJobPayload, JobContainer, JobData};
    use flate2::read::GzDecoder;
    use serde_json::json;
    use std::collections::HashMap;
    use std::fs;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn parses_job_timeout() {
        assert_eq!(parse_job_timeout("1h").unwrap(), Duration::from_secs(3_600));
        assert_eq!(
            parse_job_timeout("30m").unwrap(),
            Duration::from_secs(1_800)
        );
        assert_eq!(parse_job_timeout("").unwrap(), DEFAULT_JOB_TIMEOUT);
        assert!(parse_job_timeout("bad").is_err());
        assert_eq!(parse_job_timeout("0s").unwrap(), MIN_JOB_TIMEOUT);
        assert_eq!(
            parse_job_timeout("9999999999999999999h").unwrap(),
            MAX_JOB_TIMEOUT
        );
    }

    #[test]
    fn force_shutdown_takes_priority_over_other_cancellation() {
        let control = ExecutionControl {
            remote: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        };
        control.remote.cancel();
        control.shutdown.cancel();
        assert_eq!(control.reason(), Some(CancelReason::Remote));
        control.force_shutdown.cancel();
        assert_eq!(control.reason(), Some(CancelReason::ForceShutdown));
    }

    #[tokio::test]
    async fn command_deadlines_skip_expired_launches_and_reap_running_children() {
        let temp = tempdir().unwrap();
        let work = temp.path().join("work");
        fs::create_dir(&work).unwrap();
        let client = Client::new(test_config("https://example.test", temp.path())).unwrap();
        let runner = Runner::new(client.clone());
        let log_stream = LogStream::new(client, "/logs".to_owned(), temp.path().join("logs"));
        let control = ExecutionControl {
            remote: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        };
        let binary = Path::new("/bin/sh");
        let marker = work.join("launched");
        let args = ["-c", "printf %s \"$$\" > launched; exec /bin/sleep 60"];
        let owned_args = args.map(str::to_owned);
        let expired = JobDeadline {
            deadline: Instant::now(),
        };

        assert!(
            runner
                .run_streamed(
                    binary,
                    &owned_args,
                    &work,
                    &work,
                    &[],
                    &log_stream.writer(),
                    expired,
                    &control
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("deadline")
        );
        assert!(
            runner
                .capture_state_file(
                    binary,
                    &args,
                    &work,
                    &work,
                    &[],
                    expired,
                    &temp.path().join("state"),
                    &control
                )
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("deadline")
        );
        assert!(
            runner
                .capture_json(binary, &args, &work, &work, &[], expired, &control)
                .await
                .unwrap_err()
                .to_string()
                .contains("deadline")
        );
        assert!(!marker.exists());

        let active = JobDeadline {
            deadline: Instant::now() + Duration::from_secs(1),
        };
        let error = runner
            .run_streamed(
                binary,
                &owned_args,
                &work,
                &work,
                &[],
                &log_stream.writer(),
                active,
                &control,
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exceeded the job execution deadline")
        );
        let pid: u32 = fs::read_to_string(marker).unwrap().parse().unwrap();
        assert!(!Path::new("/proc").join(pid.to_string()).exists());
    }

    #[tokio::test]
    async fn standard_apply_handoff_that_exhausts_deadline_does_not_dispatch() {
        let temp = tempdir().unwrap();
        let client = Client::new(test_config("https://example.test", temp.path())).unwrap();
        let runner = Runner::new(client.clone());
        let logs = LogStream::new(client, "/logs".to_owned(), temp.path().join("logs"));
        let control = ExecutionControl {
            remote: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        };
        let directory = RunDirectory::create(temp.path()).unwrap();
        let work = directory.path();
        let executable = temp.path().join("engine");
        fs::write(&executable, b"#!/bin/sh\n: > dispatched\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let plan_file = work.join("tfplan");
        fs::write(&plan_file, b"saved-plan").unwrap();

        let mut payload = test_payload("job-1", "run-1");
        payload.phase = Phase::Apply;
        payload.data.operation = "apply".to_owned();
        payload.data.fencing_token = 7;
        payload.apply = payload.plan.take();
        let preparation = Preparation {
            config_digest: None,
            manifest_digest: None,
            manifest: Some(ProvenanceManifest {
                schema_version: 2,
                job_id: payload.job_id.clone(),
                run_id: payload.data.run_id.clone(),
                phase: "plan".to_owned(),
                status: "finished".to_owned(),
                agent: runner.agent_metadata(),
                tool: runner.tool_metadata("terraform", "", &executable).unwrap(),
                config_digest: String::new(),
                lock_file_digest: None,
                plan_digest: Some(file_digest(&plan_file).unwrap()),
                snapshot_digest: Some(snapshot_digest(work).unwrap()),
                provider_digests: Default::default(),
                working_directory: String::new(),
                cli_args: Vec::new(),
                environment: Vec::new(),
                sandbox: runner.sandbox_metadata(),
                input_state_digest: None,
                output_state_digest: None,
                source_manifest_digest: None,
                started_at: 0,
                completed_at: 1,
            }),
        };
        let journal = Journal::open(temp.path()).unwrap();
        let claimed = journal.claim(&payload).unwrap();
        let executing = journal.mark_executing(&claimed).unwrap();
        journal.bind_work_dir(&executing.manifest, work).unwrap();
        let deadline = JobDeadline::parse("1s").unwrap();
        let result = runner
            .execute_phase(
                &payload,
                payload.container().unwrap(),
                work,
                work,
                &executable,
                &[],
                &preparation,
                None,
                logs.writer(),
                deadline,
                &control,
                || {
                    journal.begin_standard_apply(&executing.manifest, work)?;
                    // Model a slow durability barrier after clearing preparation.
                    std::thread::sleep(deadline.deadline.saturating_duration_since(Instant::now()));
                    Ok(())
                },
            )
            .await;
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("during apply dispatch")
        );
        assert!(!work.join("dispatched").exists());
        let reopened = Journal::open(temp.path()).unwrap();
        assert!(reopened.claim(&payload).unwrap().apply_may_have_started());
    }

    #[tokio::test]
    async fn cleanup_after_restart_rejects_a_replaced_run_directory() {
        let temp = tempdir().unwrap();
        let data = temp.path().join("data");
        let run = RunDirectory::create(&data).unwrap();
        let sibling = RunDirectory::create(&data).unwrap();
        let state = sibling.path().join("terraform.tfstate");
        fs::write(&state, b"retained").unwrap();

        // A recorded path may have changed since the original execution.
        fs::remove_dir(run.path()).unwrap();
        std::os::unix::fs::symlink(sibling.path(), run.path()).unwrap();
        assert!(RunDirectory::cleanup_path(&data, run.path()).await.is_err());
        assert!(run.path().is_symlink());
        assert_eq!(fs::read(state).unwrap(), b"retained");
    }

    #[tokio::test]
    async fn run_directory_is_opaque_private_and_contained() {
        let temp = tempdir().unwrap();
        let run = RunDirectory::create(temp.path()).unwrap();
        let root = fs::canonicalize(temp.path().join("runs")).unwrap();
        assert_eq!(run.root, root);
        assert_eq!(run.path.parent(), Some(root.as_path()));
        assert!(
            run.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
        assert_eq!(
            fs::metadata(&run.path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for target in [temp.path(), root.as_path()] {
            assert!(
                RunDirectory::cleanup_path(temp.path(), target)
                    .await
                    .is_err()
            );
        }
        RunDirectory::cleanup_path(temp.path(), run.path())
            .await
            .unwrap();
        assert!(!run.path.exists());
    }

    async fn prepare_configuration(files: &[&str], directory: &str) -> Result<tempfile::TempDir> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let work = tempdir().unwrap();
        let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for &name in files {
            if name == "." {
                archive.append_dir(".", work.path()).unwrap();
            } else {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o600);
                header.set_size(name.len() as u64);
                archive
                    .append_data(&mut header, name, name.as_bytes())
                    .unwrap();
            }
        }
        let bytes = archive.into_inner().unwrap().finish().unwrap();
        let digest = crate::provenance::bytes_digest(&bytes);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new(test_config(server.uri(), work.path())).unwrap();
        let runner = Runner::new(client);
        let mut payload = test_payload("job-1", "run-1");
        payload.data.working_directory = directory.to_owned();
        let exec = working_directory(work.path(), directory).unwrap();
        let actual = runner
            .prepare_plan(
                &payload,
                payload.container().unwrap(),
                work.path(),
                &exec,
                JobDeadline::parse("10s").unwrap(),
            )
            .await?;
        assert_eq!(actual, digest);
        Ok(work)
    }

    #[tokio::test]
    async fn plan_resolves_the_working_directory_inside_a_git_wrapper() {
        let work = prepare_configuration(
            &[
                "repo-abc123/infra/main.tf",
                "repo-abc123/.terraformignore",
                "repo-abc123/tmp/input",
            ],
            "infra",
        )
        .await
        .unwrap();
        assert!(work.path().join("infra/main.tf").is_file());
        assert!(work.path().join(".terraformignore").is_file());
        assert!(work.path().join("tmp/input").is_file());
        assert!(!work.path().join("repo-abc123").exists());
    }

    #[tokio::test]
    async fn plan_keeps_the_controller_root_and_an_explicit_working_directory() {
        // The controller repacks the project with tar -C project . after
        // removing any Git wrapper. Never lift its only module into the root.
        for (files, directory) in [
            (&[".", "infra/main.tf"][..], ""),
            (&["infra/main.tf"][..], "infra"),
        ] {
            let work = prepare_configuration(files, directory).await.unwrap();
            assert!(work.path().join("infra/main.tf").is_file());
            assert!(!work.path().join("main.tf").exists());
        }
    }

    #[tokio::test]
    async fn plan_download_cannot_shadow_a_project_file_under_tmp() {
        let work = prepare_configuration(
            &[
                ".",
                "main.tf",
                ".terraformignore",
                "tmp/configuration.tar.gz",
            ],
            "",
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read(work.path().join("tmp/configuration.tar.gz")).unwrap(),
            b"tmp/configuration.tar.gz"
        );
        assert!(work.path().join(".terraformignore").is_file());
    }

    #[tokio::test]
    async fn missing_project_directory_cannot_produce_an_empty_plan() {
        let result = prepare_configuration(&[".", "infra/main.tf"], "retired").await;
        let error = result.unwrap_err();
        assert!(error.to_string().contains("working directory"));
    }

    #[test]
    fn cli_credentials_are_private() {
        let temp = tempdir().unwrap();
        let work_dir = temp.path().join("run");
        fs::create_dir(&work_dir).unwrap();
        write_cli_config(&work_dir, "terraform.example.com".to_owned(), "token").unwrap();
        assert_eq!(
            fs::metadata(work_dir.join("secrets"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(work_dir.join("secrets/terraform.tfrc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn filters_security_sensitive_job_environment() {
        let mut payload = test_payload("job-1", "run-1");
        payload
            .data
            .environment
            .insert("TF_VAR_region".to_owned(), "eu-west-2".to_owned());
        payload
            .data
            .environment
            .insert("LD_PRELOAD".to_owned(), "/tmp/inject.so".to_owned());
        payload
            .data
            .environment
            .insert("PATH".to_owned(), "/tmp/bin".to_owned());
        let values = execution_environment(
            &payload,
            payload.plan.as_ref().unwrap(),
            Path::new("/tmp/run"),
            false,
        )
        .unwrap()
        .into_iter()
        .collect::<HashMap<_, _>>();
        assert_eq!(
            values.get("TF_VAR_region").map(String::as_str),
            Some("eu-west-2")
        );
        assert!(!values.contains_key("LD_PRELOAD"));
        assert!(!values.contains_key("PATH"));
    }

    #[test]
    fn rejects_job_environment_that_decodes_but_exceeds_process_budget() {
        let mut payload = test_payload("job-1", "run-1");
        // Several individually valid values can exceed the 512 KiB process limit.
        for index in 0..9 {
            payload.data.environment.insert(
                format!("TF_VAR_{index}"),
                "x".repeat(crate::protocol::MAX_ENVIRONMENT_VALUE_LENGTH),
            );
        }
        let payload: AgentJobPayload = serde_json::from_value(json!(payload)).unwrap();
        let error = execution_environment(
            &payload,
            payload.container().unwrap(),
            Path::new("/tmp/run"),
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("size limit"));
    }

    #[test]
    fn same_job_apply_can_follow_only_a_cleaned_plan_and_cannot_reexecute() {
        use crate::journal::JournalState;
        let temp = tempdir().unwrap();
        let journal = Journal::open(temp.path()).unwrap();
        let mut plan = test_payload("job-1", "run-1");
        plan.data.fencing_token = 3;
        let mut apply = plan.clone();
        apply.phase = Phase::Apply;
        apply.data.operation = "apply".to_owned();
        apply.apply = apply.plan.take();

        let claimed = journal.claim(&plan).unwrap();
        assert!(journal.claim(&apply).is_err());
        let executing = journal.mark_executing(&claimed).unwrap();
        assert!(journal.claim(&apply).is_err());
        let acked = journal.mark_completion_acked(&executing).unwrap();
        assert!(journal.claim(&apply).is_err());
        journal.mark_cleanup_done(&acked).unwrap();

        let reopened = Journal::open(temp.path()).unwrap();
        let mut other = apply.clone();
        other.data.run_id = "run-2".to_owned();
        assert!(reopened.claim(&other).is_err());
        let mut other = apply.clone();
        other.data.plan_job_id = Some(serde_json::from_str("\"another-job\"").unwrap());
        assert!(reopened.claim(&other).is_err());
        let mut stale = apply.clone();
        stale.data.fencing_token = 2;
        assert!(reopened.claim(&stale).is_err());
        let mut malformed = apply.clone();
        malformed.apply = None;
        assert!(reopened.claim(&malformed).is_err());

        let claimed = reopened.claim(&apply).unwrap();
        assert_eq!(claimed.state, JournalState::Claimed);
        assert_eq!(claimed.manifest.phase, "apply");
        assert!(reopened.claim(&plan).is_err());
        let executing = reopened.mark_executing(&claimed).unwrap();
        let reopened = Journal::open(temp.path()).unwrap();
        assert_eq!(
            reopened.claim(&apply).unwrap().state,
            JournalState::Executing
        );
        let acked = reopened.mark_completion_acked(&executing).unwrap();
        reopened.mark_cleanup_done(&acked).unwrap();
        assert_eq!(
            reopened.claim(&apply).unwrap().state,
            JournalState::CleanupDone
        );
        assert!(reopened.claim(&plan).is_err());
        apply.data.fencing_token += 1;
        assert!(reopened.claim(&apply).is_err());
    }

    #[tokio::test]
    async fn restart_during_busy_status_distinguishes_unstarted_applies_from_legacy_records() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let temp = tempdir().unwrap();
        let server = MockServer::start().await;
        let config = test_config(server.uri(), temp.path());
        let client = Client::new(config.clone()).unwrap();
        let runner = Runner::new(client.clone());
        let metrics = Metrics::new();
        let shutdown = CancellationToken::new();
        let mut payload = test_payload("job-1", "run-1");
        payload.phase = Phase::Apply;
        payload.data.operation = "apply".to_owned();
        payload.data.fencing_token = 7;
        payload.apply = payload.plan.take();
        Mock::given(method("POST"))
            .and(path("/api/agent/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id":"agent-1", "agent_pool_id":"pool-1"
            })))
            .mount(&server)
            .await;
        client.register().await.unwrap();
        Mock::given(method("GET"))
            .and(path("/api/agent/jobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&payload))
            .expect(1)
            .mount(&server)
            .await;
        let busy = Mock::given(method("PUT"))
            .and(path("/api/agent/status"))
            .and(body_partial_json(json!({"status":"busy"})))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let journal = Journal::open(temp.path()).unwrap();
        tokio::select! {
            _ = busy.wait_until_satisfied() => {}
            result = crate::poll_once(&client, &runner, &journal, &config, &metrics, &shutdown) =>
                panic!("job did not pause while reporting busy: {result:?}"),
            _ = time::sleep(Duration::from_secs(5)) => panic!("agent never reported busy"),
        }
        drop(busy);
        // Older agents could execute without binding a directory, even with
        // the same fingerprint format. Replay both records against the API.
        let record = fs::read_dir(temp.path().join("journal"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let original = fs::read(&record).unwrap();
        let legacy = json!({
            "manifest": ExecutionManifest::from_payload(&payload).unwrap(),
            "state": "executing", "retain_work_dir": false
        });
        Mock::given(method("PUT"))
            .and(path("/api/agent/status"))
            .and(body_partial_json(json!({"status":"idle"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(2)
            .mount(&server)
            .await;
        for (bytes, recovery) in [
            (serde_json::to_vec(&legacy).unwrap(), true),
            (original, false),
        ] {
            fs::write(&record, bytes).unwrap();
            let reopened = Journal::open(temp.path()).unwrap();
            assert_eq!(
                crate::poll_once(&client, &runner, &reopened, &config, &metrics, &shutdown)
                    .await
                    .unwrap(),
                crate::PollResult::Idle
            );
            let requests = server.received_requests().await.unwrap();
            let body: Value = requests.last().unwrap().body_json().unwrap();
            let job = &body["job"];
            assert_eq!(job["status"], "errored");
            assert_eq!(job["data"]["fencing_token"], 7);
            assert_eq!(job["data"]["operation"], "apply");
            assert_eq!(job["data"]["state_recovery_required"], recovery);
            assert_eq!(
                job["data"]["lifecycle"],
                if recovery {
                    "agent_restarted"
                } else {
                    APPLY_NOT_STARTED
                }
            );
            assert_eq!(
                job["error"].as_str().unwrap().contains("Check local state"),
                recovery
            );
            let stored = reopened.claim(&payload).unwrap();
            assert_eq!(stored.state, crate::journal::JournalState::CleanupDone);
            assert_eq!(stored.retain_work_dir, recovery);
            assert!(reopened.unfinished().unwrap().is_empty());
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn rejected_apply_snapshot_reports_failure_without_a_recovery_hold() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let temp = tempdir().unwrap();
        let server = MockServer::start().await;
        let config = test_config(server.uri(), temp.path());
        let client = Client::new(config.clone()).unwrap();
        let runner = Runner::new(client.clone());
        let journal = Journal::open(temp.path()).unwrap();
        let mut payload = test_payload("job-1", "run-1");
        payload.phase = Phase::Apply;
        payload.data.operation = "apply".to_owned();
        payload.data.fencing_token = 7;
        payload.apply = payload.plan.take();
        Mock::given(method("POST"))
            .and(path("/api/agent/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id":"agent-1", "agent_pool_id":"pool-1"
            })))
            .mount(&server)
            .await;
        client.register().await.unwrap();
        Mock::given(method("GET"))
            .and(path("/api/agent/jobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&payload))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/filesystem"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"not a snapshot"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/agent/status"))
            .and(body_partial_json(json!({"status":"busy"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/agent/status"))
            .and(body_partial_json(
                json!({"status":"idle","job":{"status":"errored","data":{
                "operation":"apply", "fencing_token":7, "state_recovery_required":false,
                "state_recovered":false, "lifecycle":APPLY_NOT_STARTED
                }}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let result = crate::poll_once(
            &client,
            &runner,
            &journal,
            &config,
            &Metrics::new(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(result, crate::PollResult::Job { single: false });
        let stored = journal.claim(&payload).unwrap();
        assert_eq!(stored.state, crate::journal::JournalState::CleanupDone);
        assert!(!stored.retain_work_dir);
        assert!(!stored.manifest.work_dir.unwrap().exists());
        server.verify().await;
    }

    #[tokio::test]
    async fn interrupted_apply_reports_recovery_and_keeps_local_state_after_ack() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (native, started) in [(false, false), (false, true), (true, true)] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/agent/register"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id":"agent-1", "agent_pool_id":"pool-1"
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path("/api/agent/status"))
                .and(body_partial_json(json!({"job":{"status":"errored","data":{
                    "operation":"apply", "fencing_token":7, "state_recovery_required":started,
                    "state_recovered":false, "lifecycle":if started { "agent_restarted" } else { APPLY_NOT_STARTED }
                }}})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                .expect(1)
                .mount(&server)
                .await;
            let temp = tempdir().unwrap();
            let config = test_config(server.uri(), temp.path());
            let client = Client::new(config).unwrap();
            client.register().await.unwrap();
            let runner = Runner::new(client.clone());
            let directory = RunDirectory::create(temp.path()).unwrap();
            let journal = Journal::open(temp.path()).unwrap();
            let mut payload = test_payload("job-1", "run-1");
            payload.phase = Phase::Apply;
            payload.data.operation = "apply".to_owned();
            payload.data.fencing_token = 7;
            payload.apply = payload.plan.take();
            if native {
                payload.data.native_policy_url = Some("/policy".to_owned());
                payload.data.native_result_url = Some("/result".to_owned());
            }
            let claimed = journal.claim(&payload).unwrap();
            let executing = journal.mark_executing(&claimed).unwrap();
            journal
                .bind_work_dir(&executing.manifest, directory.path())
                .unwrap();
            if !native && started {
                journal
                    .begin_standard_apply(&executing.manifest, directory.path())
                    .unwrap();
                // Rebinding cannot put an executing apply back in preparation.
                journal
                    .bind_work_dir(&executing.manifest, directory.path())
                    .unwrap();
                assert!(
                    journal
                        .begin_standard_apply(&executing.manifest, directory.path())
                        .is_err()
                );
            }
            let state = directory.path().join("terraform.tfstate");
            fs::write(&state, b"retained-state").unwrap();

            let reopened = Journal::open(temp.path()).unwrap();
            let interrupted = reopened.unfinished().unwrap().remove(0);
            crate::finish_journal_entry(
                &client,
                &runner,
                &reopened,
                interrupted,
                &Metrics::new(),
                false,
            )
            .await
            .unwrap();
            let recovered = Journal::open(temp.path()).unwrap();
            assert!(recovered.unfinished().unwrap().is_empty());
            let duplicate = recovered.claim(&payload).unwrap();
            assert_ne!(duplicate.state, crate::journal::JournalState::Claimed);
            assert_eq!(duplicate.retain_work_dir, started);
            assert_eq!(
                duplicate.manifest.work_dir.as_deref(),
                Some(directory.path())
            );
            if started {
                assert_eq!(fs::read(state).unwrap(), b"retained-state");
            } else {
                assert!(!directory.path().exists());
            }
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn fresh_unfenced_completion_works_but_restart_never_replays_it() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for live_completion in [true, false] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/agent/register"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id":"agent-1", "agent_pool_id":"pool-1"
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path("/api/agent/status"))
                .and(body_partial_json(
                    json!({"job":{"data":{"fencing_token":0}}}),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                .expect(u64::from(live_completion))
                .mount(&server)
                .await;
            let temp = tempdir().unwrap();
            let config = test_config(server.uri(), temp.path());
            let client = Client::new(config).unwrap();
            client.register().await.unwrap();
            let runner = Runner::new(client.clone());
            let journal = Journal::open(temp.path()).unwrap();
            let manifest =
                ExecutionManifest::from_payload(&test_payload("job-1", "run-1")).unwrap();
            let claimed = journal.start(manifest.clone()).unwrap();
            let executing = journal.mark_executing(&claimed).unwrap();
            let completion = CompletionJob {
                status: "finished",
                error: None,
                data: serde_json::from_value(json!({
                    "fencing_token":0,"run_id":"run-1","operation":"plan",
                    "has_changes":false,"generated_configuration":false,
                    "action_failures":0,"action_invocations":0
                }))
                .unwrap(),
            };
            let pending = journal
                .record_completion(&executing, &completion, None, false)
                .unwrap();
            let entry = if live_completion {
                pending
            } else {
                Journal::open(temp.path())
                    .unwrap()
                    .unfinished()
                    .unwrap()
                    .remove(0)
            };
            crate::finish_journal_entry(
                &client,
                &runner,
                &journal,
                entry,
                &Metrics::new(),
                live_completion,
            )
            .await
            .unwrap();
            let stored = journal.start(manifest).unwrap();
            assert_eq!(
                stored.state,
                if live_completion {
                    crate::journal::JournalState::CleanupDone
                } else {
                    crate::journal::JournalState::RecoveryRequired
                }
            );
            assert_eq!(stored.completion().is_some(), !live_completion);
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn stale_completion_is_retained_without_blocking_claims_and_other_errors_retry() {
        use crate::journal::JournalState;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for already_pending in [false, true] {
            for (code, body, stale) in [
                (409, json!({"errors":[{"code":"stale-agent-lease"}]}), true),
                (409, json!({"errors":[{"code":"other-conflict"}]}), false),
                (503, json!({"errors":[{"code":"stale-agent-lease"}]}), false),
                (429, json!({"error":"throttled"}), false),
                (401, json!({"error":"unauthorized"}), false),
            ] {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .and(path("/api/agent/register"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "id":"agent-1", "agent_pool_id":"pool-1"
                    })))
                    .mount(&server)
                    .await;
                Mock::given(method("PUT"))
                    .and(path("/api/agent/status"))
                    .respond_with(ResponseTemplate::new(code).set_body_json(body))
                    .expect(1)
                    .mount(&server)
                    .await;
                let temp = tempdir().unwrap();
                let config = test_config(server.uri(), temp.path());
                let client = Client::new(config.clone()).unwrap();
                client.register().await.unwrap();
                let runner = Runner::new(client.clone());
                let journal = Journal::open(temp.path()).unwrap();
                let directory = RunDirectory::create(temp.path()).unwrap();
                let state_path = directory.path().join("terraform.tfstate");
                fs::write(&state_path, b"retained-state").unwrap();
                let mut manifest =
                    ExecutionManifest::from_payload(&test_payload("job-1", "run-1")).unwrap();
                manifest.fencing_token = 7;
                manifest.native_policy = true;
                manifest.phase = "apply".to_owned();
                manifest.work_dir = Some(directory.path().to_owned());
                let claimed = journal.start(manifest.clone()).unwrap();
                let mut entry = journal.mark_executing(&claimed).unwrap();
                if already_pending {
                    let completion = CompletionJob {
                        status: "errored",
                        error: Some("original apply failure".to_owned()),
                        data: serde_json::from_value(json!({
                            "fencing_token":7,"run_id":"run-1","operation":"apply",
                            "has_changes":false,"generated_configuration":false,
                            "action_failures":1,"action_invocations":1,"state":"{\"version\":4}"
                        }))
                        .unwrap(),
                    };
                    entry = journal
                        .record_completion(&entry, &completion, manifest.work_dir.clone(), false)
                        .unwrap();
                }
                let result = crate::finish_journal_entry(
                    &client,
                    &runner,
                    &journal,
                    entry,
                    &Metrics::new(),
                    false,
                )
                .await;
                assert_eq!(result.is_ok(), stale);
                let reopened = Journal::open(temp.path()).unwrap();
                let retained = reopened.start(manifest.clone()).unwrap();
                assert_eq!(retained.manifest.fencing_token, 7);
                assert_eq!(retained.manifest.work_dir, manifest.work_dir);
                assert_eq!(retained.completion().unwrap().data.fencing_token, Some(7));
                if already_pending {
                    assert_eq!(
                        retained.completion().unwrap().error.as_deref(),
                        Some("original apply failure")
                    );
                    assert_eq!(
                        retained.completion().unwrap().data.state.as_deref(),
                        Some("{\"version\":4}")
                    );
                }
                assert_eq!(fs::read(&state_path).unwrap(), b"retained-state");
                if stale {
                    assert_eq!(retained.state, JournalState::RecoveryRequired);
                    assert!(retained.retain_work_dir);
                    assert!(reopened.unfinished().unwrap().is_empty());
                    Mock::given(method("GET"))
                        .and(path("/api/agent/jobs"))
                        .respond_with(ResponseTemplate::new(204))
                        .expect(1)
                        .mount(&server)
                        .await;
                    assert_eq!(
                        crate::poll_once(
                            &client,
                            &runner,
                            &reopened,
                            &config,
                            &Metrics::new(),
                            &CancellationToken::new()
                        )
                        .await
                        .unwrap(),
                        crate::PollResult::Idle
                    );
                } else {
                    assert_eq!(retained.state, JournalState::CompletionPending);
                    assert_eq!(reopened.unfinished().unwrap().len(), 1);
                    server.verify().await;
                    server.reset().await;
                    Mock::given(method("PUT"))
                        .and(path("/api/agent/status"))
                        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                        .expect(1)
                        .mount(&server)
                        .await;
                    crate::finish_journal_entry(
                        &client,
                        &runner,
                        &reopened,
                        retained,
                        &Metrics::new(),
                        false,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        reopened.start(manifest).unwrap().state,
                        JournalState::CleanupDone
                    );
                }
                server.verify().await;
            }
        }
    }

    #[tokio::test]
    async fn heartbeat_cancels_revoked_claims_but_keeps_transient_errors_retryable() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (code, body, revoked) in [
            (200, json!({"status":"claimed","canceled":true}), true),
            (200, json!({"status":"errored","canceled":false}), true),
            (200, json!({"status":"completed"}), true),
            (200, json!({"status":"queued"}), true),
            (200, json!({"status":"canceled"}), true),
            (200, json!({"canceled":true}), true),
            (401, json!({"error":"unauthorized"}), true),
            (403, json!({"error":"forbidden"}), true),
            (404, json!({"error":"not found"}), true),
            (409, json!({"error":"stale lease"}), true),
            (200, json!({"status":"claimed","canceled":false}), false),
            (200, json!({}), false),
            (429, json!({"error":"retry later"}), false),
            (503, json!({"error":"unavailable"}), false),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/agent/register"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id":"agent-1", "agent_pool_id":"pool-1"
                })))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/agent/jobs/job-1/status"))
                .and(query_param("fencing_token", "7"))
                .respond_with(ResponseTemplate::new(code).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let temp = tempdir().unwrap();
            let config = test_config(server.uri(), temp.path());
            let client = Client::new(config).unwrap();
            client.register().await.unwrap();
            let runner = Runner::new(client);
            let canceled = CancellationToken::new();
            let heartbeat = runner.start_heartbeat("job-1", 7, canceled.clone());
            if revoked {
                time::timeout(Duration::from_secs(2), canceled.cancelled())
                    .await
                    .expect("definite lease revocation must cancel active execution");
                heartbeat.await.unwrap();
            } else {
                // The first interval tick is immediate. Wait until the request
                // has arrived, then ensure transient failures leave it active.
                time::timeout(Duration::from_secs(2), async {
                    loop {
                        if server.received_requests().await.unwrap().len() >= 2 {
                            break;
                        }
                        time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                time::sleep(Duration::from_millis(20)).await;
                assert!(!canceled.is_cancelled());
                assert!(!heartbeat.is_finished());
                heartbeat.abort();
                let _ = heartbeat.await;
            }
            server.verify().await;
        }
    }

    fn test_payload(job_id: &str, run_id: &str) -> AgentJobPayload {
        AgentJobPayload {
            phase: Phase::Plan,
            job_id: job_id.to_owned(),
            data: JobData {
                fencing_token: 0,
                native_policy_url: None,
                native_result_url: None,
                organization_name: "org".to_owned(),
                workspace_name: "workspace".to_owned(),
                operation: "plan".to_owned(),
                plan_job_id: None,
                plan_id: "plan".to_owned(),
                run_id: run_id.to_owned(),
                iac_binary: Some("terraform".to_owned()),
                working_directory: String::new(),
                configuration_version_url: "/configuration".to_owned(),
                filesystem_url: "/filesystem".to_owned(),
                terraform_url: String::new(),
                terraform_checksum: String::new(),
                terraform_log_url: "/logs".to_owned(),
                json_plan_url: "/json-plan".to_owned(),
                json_provider_schemas_url: None,
                state_artifact_url: None,
                token: "token".to_owned(),
                timeout: String::new(),
                environment: HashMap::new(),
            },
            plan: Some(JobContainer::default()),
            apply: None,
        }
    }

    #[test]
    fn spool_replays_only_the_same_job_and_lease() {
        let root = Path::new("data");
        let mut claim = test_payload("job", "run");
        let spool = log_spool_path(root, &claim);
        assert_eq!(spool.parent().unwrap(), root.join("log-spool"));
        assert_ne!(spool, root.join("log-spool/run"));
        claim.data.terraform_log_url = "/log?signature=rotated".into();
        assert_eq!(spool, log_spool_path(root, &claim));
        claim.data.fencing_token = 1;
        assert_ne!(spool, log_spool_path(root, &claim));
        claim.data.fencing_token = 0;
        claim.phase = Phase::Apply;
        assert_ne!(spool, log_spool_path(root, &claim));
        assert_ne!(spool, log_spool_path(root, &test_payload("other", "run")));
        assert_ne!(spool, log_spool_path(root, &test_payload("job", "other")));
    }

    #[test]
    fn counts_plan_actions_like_terrence() {
        let value = json!({
            "resource_changes": [
                {"mode": "managed", "change": {"actions": ["create"]}},
                {"mode": "managed", "change": {"actions": ["update"], "importing": {"id": "x"}}},
                {"mode": "managed", "change": {"actions": ["delete", "create"]}},
                {"mode": "data", "change": {"actions": ["read"]}}
            ]
        });
        let counts = PlanCounts::from_plan(&value);
        assert_eq!(counts.additions, 2);
        assert_eq!(counts.changes, 1);
        assert_eq!(counts.destructions, 1);
        assert_eq!(counts.imports, 1);
    }

    #[test]
    fn import_only_plan_counts_as_changes() {
        let counts = PlanCounts::from_plan(&json!({
            "resource_changes": [
                {"mode": "managed", "change": {"actions": ["no-op"], "importing": {"id": "existing"}}}
            ]
        }));
        assert_eq!(counts.imports, 1);
        assert!(counts.has_changes());
    }

    #[test]
    fn persists_state_as_a_gzipped_hashed_artifact() {
        let temp = tempdir().unwrap();
        let state_path = temp.path().join(STATE_FILE);
        let artifact_path = temp.path().join(STATE_ARTIFACT_FILE);
        let state = format!(
            "{{\"version\":4,\"serial\":1,\"outputs\":{{\"value\":{{\"sensitive\":false,\"value\":\"{}\"}}}}}}",
            "x".repeat(10 * 1024 * 1024)
        );
        fs::write(&state_path, &state).unwrap();

        let metadata = persist_state_artifact(&state_path, &artifact_path).unwrap();
        assert_eq!(metadata.raw_bytes, state.len() as u64);
        assert_eq!(
            metadata.raw_digest,
            crate::provenance::bytes_digest(state.as_bytes())
        );
        assert_eq!(
            metadata.artifact_digest,
            file_digest(&artifact_path).unwrap()
        );
        assert_eq!(
            metadata.artifact_bytes,
            fs::metadata(&artifact_path).unwrap().len()
        );
        assert!(metadata.artifact_bytes < metadata.raw_bytes);
        validate_state_file(&state_path).unwrap();

        let compressed = fs::File::open(&artifact_path).unwrap();
        let mut decoder = GzDecoder::new(compressed);
        let mut restored = String::new();
        decoder.read_to_string(&mut restored).unwrap();
        assert_eq!(restored, state);
    }

    #[tokio::test]
    async fn state_capture_preserves_the_local_backend_file() {
        let temp = tempdir().unwrap();
        let work = temp.path().join("work");
        ensure_private_dir(&work, "test work").unwrap();
        let state = br#"{"version":4,"serial":1,"lineage":"proof","resources":[]}"#;
        let backend = work.join("terraform.tfstate");
        fs::write(&backend, state).unwrap();
        let runner =
            Runner::new(Client::new(test_config("https://example.test", temp.path())).unwrap());
        let control = ExecutionControl {
            remote: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        };
        let rejected = runner
            .capture_state_file(
                Path::new("/usr/bin/cat"),
                &["terraform.tfstate"],
                &work,
                &work,
                &[],
                JobDeadline::parse("10s").unwrap(),
                &backend,
                &control,
            )
            .await;
        assert!(rejected.is_err());
        assert_eq!(fs::read(&backend).unwrap(), state);
        let output = temp.path().join("captured.json");
        let captured = runner
            .capture_state_file(
                Path::new("/usr/bin/cat"),
                &["terraform.tfstate"],
                &work,
                &work,
                &[],
                JobDeadline::parse("10s").unwrap(),
                &output,
                &control,
            )
            .await
            .unwrap();
        assert!(captured.command_error.is_none());
        assert_eq!(fs::read(&backend).unwrap(), state);
        assert_eq!(fs::read(&output).unwrap(), state);
    }

    #[test]
    fn state_validation_rejects_partial_or_concatenated_state_documents() {
        let temp = tempdir().unwrap();
        let state_path = temp.path().join(STATE_FILE);
        for bytes in [
            r#"{"version":4,"resources":["#,
            r#"{"version":4}{"version":4}"#,
        ] {
            fs::write(&state_path, bytes).unwrap();
            assert!(validate_state_file(&state_path).is_err());
        }
    }

    #[tokio::test]
    async fn reports_unknown_workload_without_running_iac() {
        let temp = tempdir().unwrap();
        let runner =
            Runner::new(Client::new(test_config("https://example.test", temp.path())).unwrap());
        let mut wire = json!(test_payload("job-1", "run-1"));
        wire["type"] = json!("policy");
        wire["plan"] = json!(null);
        let payload: AgentJobPayload = serde_json::from_value(wire).unwrap();
        let journal = Journal::open(temp.path()).unwrap();
        let claimed = journal.claim(&payload).unwrap();
        let executing = journal.mark_executing(&claimed).unwrap();
        let outcome = runner.run(&payload, &journal, &executing.manifest).await;
        assert_eq!(outcome.completion.status, "errored");
        assert_eq!(
            outcome.completion.error.as_deref(),
            Some("unsupported_workload: policy")
        );
        assert_eq!(outcome.completion.data.operation, "policy");
        assert!(outcome.work_dir.is_none());
        assert!(!temp.path().join("runs").exists());
    }
}
