# terrence-agent

`terrence-agent` is the Rust client for the Terrence agent protocol. It runs
Terraform and OpenTofu jobs claimed from an agent pool and executes IaC inside
a Linux Landlock filesystem sandbox.

Terrence provides a Terraform-compatible remote execution API. See:

- <https://github.com/essinghigh-org/terrence>

The agent is independently implemented. Compatibility means the HTTP protocol,
not tfc-agent's internal implementation or configuration model.

## Quick start

```sh
docker run --rm \
  -e TERRENCE_AGENT_TOKEN=agent-... \
  -e TERRENCE_ADDRESS=https://terraform.example.com \
  -e TERRENCE_AGENT_NAME=agent-01 \
  ghcr.io/essinghigh-org/terrence-agent:latest
```

The packaged image registers both capabilities.

```json
["terraform", "tofu"]
```

Terrence routes jobs by the declared capability. An agent advertises OpenTofu
when it finds a local `tofu` executable. If a job needs another version, the
agent checks its cache and verifies the downloaded archive against the job's
SHA-256 digest or the release checksum manifest. For official OpenTofu
archives and manifests, the agent allows one HTTPS redirect from `github.com`
to `release-assets.githubusercontent.com`. Custom mirrors must serve files
directly.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TERRENCE_ADDRESS` | `https://terraform.example.com` | Terrence API base URL |
| `TERRENCE_AGENT_CA_FILE` | unset | PEM certificate bundle for the Terrence origin and its artifacts |
| `TERRENCE_AGENT_TOKEN` | required | Agent pool token |
| `TERRENCE_AGENT_TOKEN_FILE` | unset | Read the agent token from a file (recommended for Secret/credential mounts) |
| `TERRENCE_AGENT_NAME` | hostname | Registered agent name |
| `TERRENCE_AGENT_DISPLAY_NAME` | `TERRENCE_AGENT_NAME` | Human-readable registered name |
| `TERRENCE_AGENT_HOSTNAME` | system hostname | Host identity reported at registration |
| `TERRENCE_AGENT_INSTANCE_ID` | random UUID | Persistent process-instance identity |
| `TERRENCE_AGENT_DATA_DIR` | `~/.terrence-agent` | Run and binary cache |
| `TERRENCE_AGENT_CACHE_DIR` | `<data_dir>/cache` | IaC binary cache (separate from run data) |
| `TERRENCE_AGENT_SINGLE` | `false` | Claim one job and exit |
| `TERRENCE_AGENT_SANDBOX` | `true` | Require Landlock for IaC commands |
| `TERRENCE_AGENT_NATIVE_POLICY_PROFILE` | unset | Canonical read-only profile for opt-in native tfpolicy execution |
| `TERRENCE_AGENT_SANDBOX_PROFILE` | `compatibility` | `strict`, `provisioner`, or compatibility profile |
| `TERRENCE_AGENT_CHECK_INTERVAL_MS` | `2000` | Empty-pool polling floor |
| `TERRENCE_AGENT_LOG_LEVEL` | `info` | `trace`, `debug`, `info`, `warn`, or `error` |
| `TERRENCE_AGENT_LOG_JSON` | `false` | Emit structured JSON logs |
| `TERRENCE_AGENT_HEALTH_ADDRESS` | unset | Optional loopback `host:port` for `/live`, `/ready`, `/metrics`, and `/doctor` |
| `TERRENCE_AGENT_TERRAFORM` | PATH lookup | Explicit Terraform binary |
| `TERRENCE_AGENT_TOFU` | PATH lookup | Explicit OpenTofu binary |
| `TERRENCE_LANDLOCK_RUNNER` | image helper | Explicit Landlock helper |
| `TERRENCE_AGENT_ALLOW_INSECURE_DIRS` | `false` | Explicitly allow group/world-writable data paths |
| `TERRENCE_AGENT_NO_CORE_DUMPS` | `false` | Disable core dumps for this process |

`TFC_ADDRESS`, `TFC_AGENT_TOKEN`, `TFC_AGENT_NAME`, `TFC_AGENT_DATA_DIR`,
`TFC_AGENT_SINGLE`, and `TFC_AGENT_LOG_LEVEL` are accepted as legacy
compatibility aliases for migration convenience. The wire protocol remains
Terrence's protocol.

If your home lab uses a private certificate authority, mount its public
CA certificate read-only and set `TERRENCE_AGENT_CA_FILE` to that path.
Use the HTTPS hostname on the certificate. The bundle can contain multiple
certificates for rotation and must fit in 1 MiB. Keep private keys off the
agent. Restart the agent after updating the file. Third-party downloads keep
their existing trust settings.

Run `terrence-agent check-config` to validate the bundle and
`terrence-agent connectivity-test` to check the controller’s certificate.

Never put the token in a command line or a checked-in manifest. Mount it as a
0600/0440 file and set `TERRENCE_AGENT_TOKEN_FILE`; the file is read at startup
and reloaded before requests so rotation does not require a restart. Its
contents are never included in logs or support bundles.

The data directory, runs, cache, and per-run secrets are created with private
permissions and should live on encrypted storage. Prefer an ephemeral volume
for short-lived agents so plans, state, and credentials disappear with the
agent. Set `TERRENCE_AGENT_ALLOW_INSECURE_DIRS=true` only for an isolated host
where shared storage is intentional.

The compatibility sandbox profile is the upgrade-safe default: it requires only
Landlock ABI 1 and keeps common provider paths readable. Set
`TERRENCE_AGENT_SANDBOX_PROFILE=strict` for the narrowest filesystem policy, or
`provisioner` when provider installation needs its broader write paths.

The local `/doctor` endpoint is a non-failing health snapshot; use the
`terrence-agent doctor` CLI command for the full diagnostic checks.

## Interrupted jobs

The agent journals its private work directory before running any commands. An interruption before the directory is recorded cannot have started an apply. For a standard apply, the journal also records when the agent is still preparing the saved plan. A rejected snapshot or restart during that preparation fails the job with the explicit `apply_not_started` lifecycle, without requesting state recovery. The agent clears this marker durably before dispatching the apply. Native jobs keep their earlier recovery boundary at directory registration.

If the apply may have started, the agent keeps the directory and requests recovery under the original lease. Older execution records without proof that execution never started are treated the same way. Older pending error reports are sent unchanged; without proof that no apply ran or state was recovered, the agent retains any recorded work directory after acknowledgement. Acknowledging an error report does **not** mean the state was recovered. Stop any surviving process and reconcile local state with the workspace before starting another run. On a matching controller, the original owning agent can submit verified Terraform v4 state using the [recovery completion](#recovery-completion) below. Never rerun the apply to retrieve state.

Some older controllers use one job ID for both plan and apply. The same agent can advance that job to apply once the plan is acknowledged and cleaned up. A different run, a stale lease or a repeated apply cannot restart the job.

### Measuring idle polling

The agent scans the journal when it starts. After an empty scan it can skip reloading completed records until the directory changes or 15 minutes pass. Local writes invalidate the result even on filesystems with coarse timestamps. Pending completions always stay on the retry path.

The TLS integration test uses the OpenSSL 3 command-line tools to issue a temporary certificate and serve it on loopback.

Run `cargo test --release --locked -- idle_poll_benchmark --ignored --nocapture` to create 5,000 synthetic completed records in temporary storage and time 15 idle checks. Five alternating release-build trials on Linux with tmpfs measured a median of 16.72 ms per unchanged check before this change and 0.33 µs after it. Initial discovery still took about 20 ms. These timings cover local journal work only. The agent's polling interval and network traffic are unchanged.

## Native policy

Native tfpolicy execution requires the matching Terrence server update and an operator-supplied licensed plugin. Follow the server's [native runtime setup](https://github.com/essinghigh-org/terrence/blob/491d069af40b4d8333abfd361e28d01f3cfd0e84/tools/tfpolicy-engine/HANDOFF.md), then set `TERRENCE_AGENT_NATIVE_POLICY_PROFILE` to that JSON profile shape on the agent host. Keep `TERRENCE_AGENT_SANDBOX=true`. Linux Landlock ABI 6, zero capabilities, disabled core dumps and an already delegated cgroup with finite PID/memory limits are required. The shipped service/container examples do not establish cgroup delegation automatically.

The owner and runtime bytes must match the server's pins; paths may differ. Native jobs use the pinned strict Terraform 1.17.1 engine. `runtime.runner` is the native helper built by the server repository; `TERRENCE_LANDLOCK_RUNNER` remains this repository's helper for state capture. Registration checks both paths before offering `operation.native-policy.v2`. An invalid configured profile stops registration. With no profile, the agent keeps the legacy capability contract.

Frozen policy sources, the private receipt key and owner captures stay outside the IaC directory and filesystem snapshot. The server authenticates the current job/lease, runtime, source, saved plan and plan JSON before accepting native completion. A public CA bundle may be pinned as `runtime.entitlementCA`; it is also used for the agent's HTTPS requests, with certificate validation enabled.

An apply failure can occur after resources change. The agent captures state into separate trusted storage and reports failure without claiming rollback. If completion or state publication fails, it retains the work directory and durable completion journal. An expired or canceled admitted native apply holds the server's workspace lock until state recovery is acknowledged. Stop the old execution and recover its retained state before using the existing operator recovery/force-unlock workflow; the agent does not automatically rerun that apply.

## Recovery completion

For a standard or native apply, inspect the retained `work_dir` from the journal. Wait for any old execution to stop (including the native cgroup, if applicable). Check `terraform.tfstate` beneath the configured workspace working directory against the actual infrastructure and workspace history. The original owning agent may submit the verified raw JSON state through `PUT /api/agent/status`, authenticated with its existing agent identity and credentials, using the original fencing token:

```json
{
  "status": "idle",
  "job": {
    "status": "errored",
    "error": "Recovered state after agent process death; no rollback occurred",
    "data": {
      "run_id": "<original run ID>",
      "operation": "apply",
      "fencing_token": 1,
      "state": "<raw Terraform state JSON as a JSON string>",
      "state_recovered": true,
      "state_recovery_required": false
    }
  }
}
```

Use the actual journaled fencing token. Recovery preserves the run's errored status and releases the workspace lock only after state publication. Keep larger states and the local directory for the existing operator state-recovery workflow; ordinary inline capture is bounded to 8 MiB. This recovery completion was qualified with all 200 resources retained after an actual process kill. No interrupted apply is automatically requeued.

A replayed legacy journal entry that already started execution but lacks a
matching fencing token is quarantined locally as `recovery_required`. This also
applies after a failed live completion delivery, even without a restart. Its
original completion and work directory are retained for operator reconciliation;
the agent neither submits them under a newer lease nor treats an ignored status
update as an acknowledgement. It can continue polling other jobs, but redelivery
of the quarantined job never executes it again. Reconcile the original run and
state with the server before manually recovering or unlocking its workspace.
Fresh non-native completions against older servers still use their original
unfenced contract; only automatic replay is quarantined.

An explicit `stale-agent-lease` completion rejection is also quarantined with
its original fencing token, completion and work directory retained. It cannot
block unrelated jobs or be treated as a successful acknowledgement. Transport
errors, throttling, server failures and other conflicts remain pending for retry.

## Diagnostics

The binary has local, offline-friendly checks for deployment support:

```sh
terrence-agent --version
terrence-agent check-config
terrence-agent probe-sandbox
terrence-agent list-capabilities
terrence-agent cache verify
terrence-agent cache prune       # removes only incomplete cache entries
terrence-agent connectivity-test
terrence-agent doctor --offline
terrence-agent doctor --support-bundle /tmp/terrence-agent-doctor.json
```

`doctor` reports configuration, Landlock, cgroup v2, disk/inode, IaC binary,
DNS, and control-plane checks. It never prints token or environment values.
Use `--offline` when the control plane is intentionally unreachable. The
support bundle is JSON with mode `0600` and contains only redacted settings.

## Job lifecycle

1. Register with `/api/agent/register` and declare IaC capabilities.
2. Check in with `/api/agent/jobs`. A `204` means that no matching job exists.
3. Download and safely extract the configuration archive.
4. Create a private Terraform CLI credentials file from the run token.
5. Run `init` and `plan` or `apply` through the Landlock helper.
6. Stream command output with bounded backpressure.
7. Upload plan JSON, provider schemas, and the plan filesystem snapshot.
8. Pull the final state after apply and report it to Terrence.
9. Report resource counts, status, errors, and state payloads.

For a saved plan, the controller sends the producing job ID in
`data.plan_job_id`. The agent checks that ID and the run ID against the
snapshot manifest before a standard apply. A controller that omits the field
must use the same job ID for both phases. Upgrade every controller before
the agents so they all accept lease-bound artifact URLs. Separate plan
and apply job IDs require both upgrades.

Log chunks stay in a private spool scoped to the run, job, phase and lease.
A separate disk writer saves output while one upload is in flight. Once
the upload window and input queue fill, the agent slows the subprocess
by pausing reads. At the five-minute drain deadline the agent stops HTTP
uploads and reports incomplete logs. Queued output can finish writing to
the 64 MiB spool without delaying job completion.

The agent retries failed uploads in order. A server that returns
`tfc-agent-log-ack` must echo the chunk sequence, including the final PUT.
Older servers can still acknowledge uploads with a successful HTTP status.
If deleting an acknowledged chunk fails, uploads continue. Its bytes count
toward the spool limit until cleanup succeeds. The agent saves the last
acknowledged position for restart when the directory remains writable.
The agent leaves old run-only spools out of new uploads because they cannot
identify the original lease. Startup removes spools older than seven days.

The agent rejects archive traversal paths, absolute archive paths, hard links,
symlinks, unsupported archive entries, unsafe working directories, and
non-absolute sandboxed binary paths. Credentials are excluded from filesystem
snapshots and removed when a job finishes. A configured working directory must
exist in the configuration and the saved snapshot. After moving a project,
update the workspace path before starting another run.

## Sandbox

The bundled `landlock-runner` helper applies a filesystem allow-list before it
executes Terraform or OpenTofu. The run directory is read/write. IaC binaries
and required system directories are read/execute. `/etc` is read-only. Other
agent data and storage paths are not reachable.

The sandbox does not replace container or host resource limits. Run the agent
with appropriate CPU, memory, PID, and network limits for the workload.

Set `TERRENCE_AGENT_SANDBOX=false` only when the host does not support
Landlock and the execution environment supplies an equivalent boundary.

## Kubernetes

`deploy/kubernetes/terrence-agent.yaml` is a hardened Deployment example. It
runs as UID/GID `65532`, drops all Linux capabilities, uses the RuntimeDefault
seccomp profile, keeps the image root filesystem read-only, mounts run data on
an ephemeral volume, and mounts the binary cache on a PVC. Readiness and
liveness execute `check-config`; the PDB and topology spread rules keep an
agent pool available during maintenance.

Create the token Secret out of band, then apply the example:

```sh
kubectl -n terrence create secret generic terrence-agent-token \
  --from-file=token=/path/to/agent-token
kubectl -n terrence apply -f deploy/kubernetes/terrence-agent.yaml
```

The example uses an RWX-capable PVC for two replicas. If the cluster only
provides RWO storage, use one replica per cache claim (or set `replicas: 1`)
instead of sharing a claim between pods.

## systemd

`deploy/systemd/terrence-agent.service` uses `DynamicUser`, private state and
cache directories, `ProtectSystem=strict`, `NoNewPrivileges`, resource limits,
and `LoadCredential=` for the token. Install the unit and create the root-only
credential file at `/etc/terrence-agent/agent-token`, then enable it:

```sh
sudo install -m 0644 deploy/systemd/terrence-agent.service \
  /etc/systemd/system/terrence-agent.service
sudo install -d -m 0700 /etc/terrence-agent
sudo install -m 0600 ./agent-token /etc/terrence-agent/agent-token
sudo systemctl daemon-reload
sudo systemctl enable --now terrence-agent.service
```

Review `RestrictAddressFamilies` and `SystemCallFilter` against the providers
you run; the unit intentionally leaves common Terraform provider syscalls
available while blocking unrelated kernel-control groups.

## Development

Building requires Rust 1.88 or newer, a C compiler for the Landlock helper and Docker for
image builds.

```sh
cargo fmt --all
cargo check
cargo test --all-targets
cargo build --release
```

Build the image for the local architecture:

```sh
docker build -t terrence-agent:local .
```

The image contains pinned Terraform and OpenTofu versions. Override them when
building a test image:

```sh
docker build \
  --build-arg TERRAFORM_VERSION=1.9.5 \
  --build-arg TOFU_VERSION=1.9.0 \
  -t terrence-agent:local .
```

If either version changes, pass the matching architecture-specific SHA-256
arguments (`TERRAFORM_SHA256_AMD64`, `TERRAFORM_SHA256_ARM64`,
`TOFU_SHA256_AMD64`, and `TOFU_SHA256_ARM64`). The image build rejects an
unlisted release rather than trusting a checksum manifest fetched at build
time.

## Design choices

- Rust 2024 with Tokio for HTTP, cancellation, heartbeats, and subprocesses.
- Reqwest with Rustls for TLS without an OpenSSL runtime dependency.
- A bounded log channel prevents a slow API from growing process memory.
- The existing small C Landlock helper remains a separate security-critical
  component. Porting it is intentionally independent from the agent rewrite.
- Wolfi remains the runtime base because valid Terraform configurations can use
  `local-exec`, shell tools, CA certificates, and provider subprocesses.
