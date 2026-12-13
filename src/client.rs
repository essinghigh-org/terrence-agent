use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr},
    path::Path,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result as AnyhowResult, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::StreamExt;
use reqwest::{Method, RequestBuilder, StatusCode, header, redirect::Policy};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use url::Url;

use crate::config::{
    Config, SecretString, architecture, operating_system, request_forwarding_enabled,
    validate_address,
};
use crate::protocol::{
    AgentId, AgentJobPayload, AgentRegistration, CompletionJob, ForwardedRequest,
    ForwardedResponse, RegisterResponse,
};

const MAX_ERROR_BODY_BYTES: usize = 1 << 20;
const MAX_JOB_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
const CLAIM_TIMEOUT: Duration = Duration::from_secs(130);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const JOB_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ARTIFACT_ATTEMPTS: usize = 3;
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_FORWARD_BODY_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("authentication rejected by Terrence: {0}")]
    Auth(String),
    #[error("Terrence returned HTTP {status} for {path}: {body}")]
    Http {
        path: String,
        status: StatusCode,
        body: String,
    },
    #[error("network request failed for {path}: {source}")]
    Network {
        path: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("invalid Terrence response for {path}: {source}")]
    Decode {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("response from {path} exceeded the {limit} byte limit")]
    ResponseTooLarge { path: String, limit: usize },
    #[error("invalid request forwarding id")]
    InvalidForwardingId,
    #[error("Terrence asked the agent to retry {path} after {delay:?}")]
    RetryAfter { path: String, delay: Duration },
    #[error("unsafe Terrence URL {value}: {reason}")]
    UnsafeUrl { value: String, reason: String },
    #[error("DNS resolution failed for {host}: {reason}")]
    Dns { host: String, reason: String },
    #[error("transport failed for {path}: {reason}")]
    Transport { path: String, reason: String },
    #[error("failed to read artifact {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid job id for {path}")]
    InvalidPath { path: String },
}

#[derive(Clone)]
pub struct Client {
    control_http: reqwest::Client,
    extra_roots: Vec<reqwest::Certificate>,
    artifact_http: reqwest::Client,
    config: Arc<Config>,
    base_url: Url,
    artifact_hosts: Arc<HashSet<String>>,
    allow_insecure_http: bool,
    allow_private_artifacts: bool,
    artifact_idle_timeout: Duration,
    artifact_clients: Arc<StdMutex<HashMap<String, reqwest::Client>>>,
    agent_id: Arc<Mutex<Option<AgentId>>>,
    session_token: Arc<Mutex<Option<SecretString>>>,
    message_index: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct ArtifactUrl(Url);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactRedirects {
    Never,
    OpenTofuRelease,
}

impl std::fmt::Debug for ArtifactUrl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("ArtifactUrl")
            .field(&self.0.path())
            .finish()
    }
}

impl ArtifactUrl {
    pub fn as_url(&self) -> &Url {
        &self.0
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct JobStatus {
    #[serde(default)]
    pub canceled: bool,
    #[serde(default)]
    pub status: Option<String>,
}

impl JobStatus {
    /// Stop effects when the server explicitly reports that the claim is no
    /// longer active. Older responses may only include the cancellation flag.
    pub fn execution_revoked(&self) -> bool {
        self.canceled
            || matches!(
                self.status.as_deref(),
                Some("completed" | "errored" | "canceled" | "queued")
            )
    }
}

impl ClientError {
    /// Only the server's explicit stale-lease code is a terminal completion
    /// rejection. Other conflicts, authentication errors and outages may retry.
    pub fn stale_completion_lease(&self) -> bool {
        let Self::Http { status, body, .. } = self else {
            return false;
        };
        *status == StatusCode::CONFLICT
            && serde_json::from_str::<Value>(body)
                .ok()
                .is_some_and(|body| {
                    body.get("errors")
                        .and_then(Value::as_array)
                        .is_some_and(|errors| {
                            errors.iter().any(|error| {
                                error.get("code").and_then(Value::as_str)
                                    == Some("stale-agent-lease")
                            })
                        })
                })
    }

    /// A definite loss of job authority must stop execution immediately;
    /// transport failures, throttling and server errors remain retryable.
    pub fn execution_revoked(&self) -> bool {
        match self {
            Self::Auth(_) => true,
            Self::Http { status, .. } => matches!(status.as_u16(), 401 | 403 | 404 | 409),
            _ => false,
        }
    }
}

fn add_roots(
    mut builder: reqwest::ClientBuilder,
    certificates: &[reqwest::Certificate],
) -> reqwest::ClientBuilder {
    for certificate in certificates {
        builder = builder.add_root_certificate(certificate.clone());
    }
    builder
}

/// The operator's CA is scoped to the controller, including its artifact
/// paths. Never extend that trust to third-party releases or storage hosts.
pub(crate) fn control_builder(config: &Config) -> reqwest::ClientBuilder {
    add_roots(reqwest::Client::builder(), &config.control_roots).redirect(Policy::none())
}

impl Client {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let allow_insecure_http = env_bool("TERRENCE_ALLOW_INSECURE_HTTP", false)? || cfg!(test);
        let base_url = validate_address(&config.address, allow_insecure_http)?;
        let mut artifact_hosts = env_hosts_any(&[
            "TERRENCE_AGENT_ARTIFACT_HOSTS",
            "TERRENCE_ARTIFACT_HOSTS",
            "TERRENCE_ARTIFACT_ALLOWLIST",
        ]);
        for host in [
            "releases.hashicorp.com",
            "github.com",
            "objects.githubusercontent.com",
        ] {
            artifact_hosts.insert(host.to_owned());
        }
        let allow_private_artifacts = env_bool(
            "TERRENCE_ALLOW_PRIVATE_ARTIFACTS",
            env_bool("TERRENCE_ALLOW_PRIVATE_URLS", false)?,
        )?;
        let artifact_idle_timeout = Duration::from_millis(
            env_u64("TERRENCE_AGENT_ARTIFACT_IDLE_TIMEOUT_MS", 30_000)?.clamp(1_000, 600_000),
        );
        let extra_roots = crate::native::trust_certificates()?;
        let control_http = add_roots(control_builder(&config), &extra_roots)
            .user_agent(format!("terrence-agent/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONTROL_CONNECT_TIMEOUT)
            .timeout(MAX_REQUEST_TIMEOUT)
            .build()?;
        let artifact_http = add_roots(reqwest::Client::builder(), &extra_roots)
            .redirect(Policy::none())
            .user_agent(format!("terrence-agent/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONTROL_CONNECT_TIMEOUT)
            .timeout(MAX_REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            control_http,
            extra_roots,
            artifact_http,
            base_url,
            artifact_hosts: Arc::new(artifact_hosts),
            allow_insecure_http,
            allow_private_artifacts,
            artifact_idle_timeout,
            artifact_clients: Arc::new(StdMutex::new(HashMap::new())),
            config: Arc::new(config),
            agent_id: Arc::new(Mutex::new(None)),
            session_token: Arc::new(Mutex::new(None)),
            message_index: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub async fn register(&self) -> Result<String, ClientError> {
        let native_capabilities = crate::native::registration_capabilities(&self.config)
            .await
            .map_err(|error| ClientError::Transport {
                path: "/api/agent/register".to_owned(),
                reason: error.to_string(),
            })?;
        let body = AgentRegistration {
            name: self.config.display_name.clone(),
            display_name: self.config.display_name.clone(),
            hostname: self.config.hostname.clone(),
            instance_id: self.config.instance_id.clone(),
            session_id: self.config.session_id.clone(),
            arch: architecture().to_owned(),
            os: operating_system().to_owned(),
            iac_binaries: self
                .config
                .iac_binaries()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            accept: self.config.accept.clone(),
            request_forwarding: request_forwarding_enabled(),
            protocol_versions: if native_capabilities.is_some() {
                vec!["1".to_owned()]
            } else {
                vec![]
            },
            capabilities: native_capabilities,
        };
        let request = self
            .control_http
            .post(self.api_url("/api/agent/register"))
            .headers(self.auth_headers().await?)
            .header("content-type", "application/json")
            .header("tfc-agent-version", env!("CARGO_PKG_VERSION"))
            .header("tfc-agent-instance-id", self.config.instance_id.clone())
            .header("tfc-agent-session-id", self.config.session_id.clone())
            .timeout(REGISTER_TIMEOUT)
            .json(&body);
        let result: RegisterResponse = self.send_json(request, "/api/agent/register").await?;
        let agent_id = result.id.clone();
        *self.agent_id.lock().await = Some(agent_id.clone());
        let session_token = match result.session_token {
            Some(value) => Some(SecretString::new(value).map_err(|_| {
                ClientError::Auth("Terrence returned an invalid session token".to_owned())
            })?),
            None => None,
        };
        *self.session_token.lock().await = session_token;
        Ok(agent_id.to_string())
    }

    pub async fn put_status(
        &self,
        status: &str,
        job: Option<&CompletionJob>,
    ) -> Result<(), ClientError> {
        let body = match job {
            Some(job) => json!({ "status": status, "job": job }),
            None => json!({ "status": status }),
        };
        let index = self.message_index.fetch_add(1, Ordering::Relaxed) + 1;
        let timeout = if job.is_some() {
            COMPLETION_TIMEOUT
        } else {
            HEARTBEAT_TIMEOUT
        };
        let request = self
            .control_http
            .put(self.api_url("/api/agent/status"))
            .headers(self.agent_headers().await?)
            .header("content-type", "application/json")
            .header("tfc-agent-message-index", index.to_string())
            .timeout(timeout)
            .json(&body);
        let _: Value = self.send_json(request, "/api/agent/status").await?;
        Ok(())
    }

    pub async fn job_status_fenced(
        &self,
        job_id: &str,
        fencing_token: Option<u64>,
    ) -> Result<JobStatus, ClientError> {
        if crate::protocol::ValidatedId::new(job_id).is_err() {
            return Err(ClientError::InvalidPath {
                path: job_id.to_owned(),
            });
        }
        let path = match fencing_token {
            Some(token) => format!("/api/agent/jobs/{job_id}/status?fencing_token={token}"),
            None => format!("/api/agent/jobs/{job_id}/status"),
        };
        let request = self
            .control_http
            .get(self.api_url(&path))
            .headers(self.agent_headers().await?)
            .timeout(JOB_CONTROL_TIMEOUT);
        self.send_json(request, &path).await
    }

    pub async fn deregister(&self) -> Result<(), ClientError> {
        // The server's agent contract uses a terminal status heartbeat to free
        // the slot. It does not define DELETE /api/agent/register.
        let mut delay = Duration::from_millis(100);
        for attempt in 0..3 {
            match self.put_status("exited", None).await {
                Ok(()) => return Ok(()),
                Err(error @ ClientError::Auth(_)) => return Err(error),
                Err(error @ ClientError::Http { status, .. }) if !status.is_server_error() => {
                    return Err(error);
                }
                Err(error) if attempt == 2 => return Err(error),
                Err(_) => {
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
            }
        }
        unreachable!("deregistration retry loop always returns")
    }

    pub async fn claim(&self) -> Result<Option<AgentJobPayload>, ClientError> {
        let request = self
            .control_http
            .get(self.api_url("/api/agent/jobs"))
            .headers(self.agent_headers().await?)
            .header("tfc-agent-accept", self.config.accept.clone())
            .timeout(CLAIM_TIMEOUT);
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: "/api/agent/jobs".to_owned(),
                source,
            })?;
        if response.status() == StatusCode::NO_CONTENT {
            if let Some(delay) = parse_retry_after(response.headers()) {
                return Err(ClientError::RetryAfter {
                    path: "/api/agent/jobs".to_owned(),
                    delay,
                });
            }
            return Ok(None);
        }
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(ClientError::Auth("/api/agent/jobs".to_owned()));
        }
        if !response.status().is_success() {
            if let Some(delay) = parse_retry_after(response.headers()).filter(|_| {
                response.status() == StatusCode::TOO_MANY_REQUESTS
                    || response.status().is_server_error()
            }) {
                return Err(ClientError::RetryAfter {
                    path: "/api/agent/jobs".to_owned(),
                    delay,
                });
            }
            if response.status() == StatusCode::TOO_MANY_REQUESTS {
                return Err(ClientError::RetryAfter {
                    path: "/api/agent/jobs".to_owned(),
                    delay: Duration::from_secs(1),
                });
            }
            return Err(self.http_error(response, "/api/agent/jobs").await);
        }
        let bytes = limited_bytes(response, "/api/agent/jobs", MAX_JOB_PAYLOAD_BYTES).await?;
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|source| ClientError::Decode {
                path: "/api/agent/jobs".to_owned(),
                source,
            })
    }

    /// Claim and service one existing Terrence request-forwarding item.
    /// Returns false when the queue is empty; all request/response bytes remain
    /// bounded by the server's forwarding limits.
    pub async fn forward_once(&self) -> Result<bool, ClientError> {
        let Some(request) = self.claim_forwarded_request().await? else {
            return Ok(false);
        };
        let completion = match self.execute_forwarded_request(&request).await {
            Ok(response) => ForwardedResponse {
                status: Some(response.status),
                headers: response.headers,
                body: Some(BASE64.encode(response.body)),
                error: None,
            },
            Err(error) => ForwardedResponse {
                status: None,
                headers: Default::default(),
                body: None,
                error: Some(error.to_string().chars().take(2_000).collect()),
            },
        };
        self.complete_forwarded_request(&request.id, &completion)
            .await?;
        Ok(true)
    }

    async fn claim_forwarded_request(&self) -> Result<Option<ForwardedRequest>, ClientError> {
        let request = self
            .control_http
            .get(self.api_url("/api/agent/forwarded-requests"))
            .headers(self.agent_headers().await?)
            .timeout(CLAIM_TIMEOUT);
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: "/api/agent/forwarded-requests".to_owned(),
                source,
            })?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(ClientError::Auth(
                "/api/agent/forwarded-requests".to_owned(),
            ));
        }
        if !response.status().is_success() {
            return Err(self
                .http_error(response, "/api/agent/forwarded-requests")
                .await);
        }
        let bytes = limited_bytes(
            response,
            "/api/agent/forwarded-requests",
            MAX_JOB_PAYLOAD_BYTES,
        )
        .await?;
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|source| ClientError::Decode {
                path: "/api/agent/forwarded-requests".to_owned(),
                source,
            })
    }

    async fn complete_forwarded_request(
        &self,
        request_id: &str,
        response: &ForwardedResponse,
    ) -> Result<(), ClientError> {
        if !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ClientError::InvalidForwardingId);
        }
        let path = format!("/api/agent/forwarded-requests/{request_id}");
        let request = self
            .control_http
            .put(self.api_url(&path))
            .headers(self.agent_headers().await?)
            .header("content-type", "application/json")
            .timeout(COMPLETION_TIMEOUT)
            .json(response);
        let _: Value = self.send_json(request, &path).await?;
        Ok(())
    }

    async fn execute_forwarded_request(
        &self,
        request: &ForwardedRequest,
    ) -> AnyhowResult<ForwardedResult> {
        let url = Url::parse(&request.url).context("parse forwarded request URL")?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            bail!("forwarded request URL must be HTTP(S) without credentials");
        }
        let method = Method::from_bytes(request.method.as_bytes())
            .context("parse forwarded request method")?;
        if method == Method::CONNECT || method == Method::TRACE {
            bail!("forwarded request method is not supported");
        }
        let host = url
            .host_str()
            .context("forwarded request URL must include a host")?;
        if matches!(
            host.trim_end_matches('.').to_ascii_lowercase().as_str(),
            "metadata.google.internal" | "instance-data.ec2.internal"
        ) {
            bail!("forwarded request cannot target cloud metadata");
        }
        let address = self
            .validate_dns(&url, true)
            .await?
            .into_iter()
            .next()
            .context("forwarded request hostname returned no address")?;
        let http = self.artifact_http_for(&ArtifactUrl(url.clone()), address)?;
        let mut builder = http.request(method, url).timeout(Duration::from_secs(120));
        for (name, values) in &request.headers {
            if is_hop_by_hop_header(name) {
                continue;
            }
            let header_name = header::HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid forwarded request header name: {name}"))?;
            for value in values {
                builder = builder.header(
                    &header_name,
                    header::HeaderValue::from_str(value)
                        .with_context(|| format!("invalid forwarded request header: {name}"))?,
                );
            }
        }
        if let Some(encoded) = request.body.as_deref() {
            let body = BASE64
                .decode(encoded)
                .context("decode forwarded request body")?;
            if body.len() > MAX_FORWARD_BODY_BYTES {
                bail!("forwarded request body exceeds {MAX_FORWARD_BODY_BYTES} bytes");
            }
            builder = builder.body(body);
        }
        let response = builder.send().await.context("send forwarded request")?;
        let status = response.status().as_u16();
        if !(100..=599).contains(&status) {
            bail!("forwarded response status is outside HTTP range: {status}");
        }
        let mut headers = std::collections::HashMap::new();
        for (name, value) in response.headers() {
            let name = name.as_str();
            if is_hop_by_hop_header(name) {
                continue;
            }
            let Ok(value) = value.to_str() else {
                continue;
            };
            headers
                .entry(name.to_owned())
                .or_insert_with(Vec::new)
                .push(value.to_owned());
        }
        let body = limited_bytes(
            response,
            "forwarded request response",
            MAX_FORWARD_BODY_BYTES,
        )
        .await
        .map_err(|error| anyhow!(error))?;
        Ok(ForwardedResult {
            status,
            headers,
            body,
        })
    }

    pub async fn get_artifact(
        &self,
        url: &str,
        redirects: ArtifactRedirects,
    ) -> Result<Vec<u8>, ClientError> {
        let artifact = self.resolve_url(url)?;
        let github_release = redirects == ArtifactRedirects::OpenTofuRelease
            && url.starts_with("https://github.com/opentofu/opentofu/releases/download/v")
            && !same_origin(artifact.as_url(), &self.base_url);
        let http = if github_release {
            self.public_release_http(&artifact).await?
        } else {
            let address = self.validate_artifact_url(&artifact).await?;
            self.artifact_http_for(&artifact, address)?
        };
        self.get_artifact_retry(artifact, http, github_release)
            .await
    }

    // Both legs must resolve to public addresses, even if an administrator
    // permits private artifact stores. Pin the checked address for the GET.
    async fn public_release_http(
        &self,
        artifact: &ArtifactUrl,
    ) -> Result<reqwest::Client, ClientError> {
        let addresses = self.validate_dns(artifact.as_url(), false).await?;
        self.artifact_http_for(artifact, addresses[0])
    }

    fn opentofu_redirect(&self, headers: &header::HeaderMap) -> Result<ArtifactUrl, ClientError> {
        let mut locations = headers.get_all(header::LOCATION).iter();
        let target = locations
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| Url::parse(value).ok())
            .filter(|url| {
                locations.next().is_none()
                    && url.scheme() == "https"
                    && url.host_str() == Some("release-assets.githubusercontent.com")
                    && url.port().is_none()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && url.path().starts_with("/github-production-release-asset/")
                    && !same_origin(url, &self.base_url)
            })
            .ok_or_else(|| ClientError::UnsafeUrl {
                value: "OpenTofu release".to_owned(),
                reason: "unexpected GitHub release redirect".to_owned(),
            })?;
        Ok(ArtifactUrl(target))
    }

    /// Stream an artifact to a private file, resuming a partial response with
    /// a byte range instead of retaining the archive in memory.
    pub async fn get_artifact_file(&self, url: &str, file_path: &Path) -> Result<(), ClientError> {
        let artifact = self.resolve_url(url)?;
        let address = self.validate_artifact_url(&artifact).await?;
        let http = self.artifact_http_for(&artifact, address)?;
        let path = url_label_url(artifact.as_url());
        let mut offset = tokio::fs::metadata(file_path)
            .await
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        let mut last_error = None;
        for attempt in 0..MAX_ARTIFACT_ATTEMPTS {
            let mut request = http.get(artifact.as_url().clone());
            if offset > 0 {
                request = request.header(header::RANGE, format!("bytes={offset}-"));
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(source) => {
                    last_error = Some(ClientError::Network {
                        path: path.clone(),
                        source,
                    });
                    if attempt + 1 < MAX_ARTIFACT_ATTEMPTS {
                        sleep_retry(attempt, None).await;
                        continue;
                    }
                    break;
                }
            };
            if response.status() == StatusCode::UNAUTHORIZED {
                return Err(ClientError::Auth(path));
            }
            if !response.status().is_success() {
                let error = self.http_error(response, &path).await;
                if attempt + 1 < MAX_ARTIFACT_ATTEMPTS {
                    last_error = Some(error);
                    sleep_retry(attempt, None).await;
                    continue;
                }
                return Err(error);
            }
            if offset > 0 && response.status() == StatusCode::OK {
                offset = 0;
            }
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create(true);
            if offset == 0 {
                options.truncate(true);
            } else {
                options.append(true);
            }
            let mut file = options
                .open(file_path)
                .await
                .map_err(|source| ClientError::Io {
                    path: file_path.display().to_string(),
                    source,
                })?;
            let mut stream = response.bytes_stream();
            let mut failed = None;
            while let Some(chunk) = stream.next().await {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(source) => {
                        failed = Some(ClientError::Network {
                            path: path.clone(),
                            source,
                        });
                        break;
                    }
                };
                offset = offset.saturating_add(chunk.len() as u64);
                if offset > MAX_ARTIFACT_BYTES as u64 {
                    return Err(ClientError::ResponseTooLarge {
                        path,
                        limit: MAX_ARTIFACT_BYTES,
                    });
                }
                file.write_all(&chunk)
                    .await
                    .map_err(|source| ClientError::Io {
                        path: file_path.display().to_string(),
                        source,
                    })?;
            }
            file.sync_all().await.map_err(|source| ClientError::Io {
                path: file_path.display().to_string(),
                source,
            })?;
            if let Some(error) = failed {
                last_error = Some(error);
                if attempt + 1 < MAX_ARTIFACT_ATTEMPTS {
                    sleep_retry(attempt, None).await;
                    continue;
                }
                break;
            }
            return Ok(());
        }
        Err(last_error.unwrap_or_else(|| ClientError::Transport {
            path,
            reason: "artifact file request failed".to_owned(),
        }))
    }

    /// Upload a file without buffering the complete artifact in memory.
    pub async fn put_artifact_file(
        &self,
        url: &str,
        file_path: &Path,
        content_type: &str,
    ) -> Result<(), ClientError> {
        let artifact = self.resolve_url(url)?;
        let address = self.validate_artifact_url(&artifact).await?;
        let path = url_label_url(artifact.as_url());
        let file = tokio::fs::File::open(file_path)
            .await
            .map_err(|source| ClientError::Io {
                path: file_path.display().to_string(),
                source,
            })?;
        let stream = futures_util::stream::try_unfold(file, |mut file| async move {
            let mut chunk = vec![0_u8; 64 * 1024];
            let read = file.read(&mut chunk).await?;
            if read == 0 {
                Ok::<_, std::io::Error>(None)
            } else {
                chunk.truncate(read);
                Ok(Some((chunk, file)))
            }
        });
        let request = self
            .artifact_http_for(&artifact, address)?
            .put(artifact.as_url().clone())
            .header("content-type", content_type)
            .body(reqwest::Body::wrap_stream(stream));
        self.send_empty(request, &path).await
    }

    /// Native manifests contain owner-only credentials; use the authenticated
    /// control origin and never follow redirects or send them to artifact hosts.
    pub async fn native_json(
        &self,
        url: &str,
        value: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let artifact = self.resolve_url(url)?;
        if artifact.as_url().origin() != self.base_url.origin() {
            return Err(ClientError::UnsafeUrl {
                value: "native artifact".to_owned(),
                reason: "native artifacts must use the control origin".to_owned(),
            });
        }
        let path = artifact.as_url().path().to_owned();
        let mut request = self
            .control_http
            .request(
                if value.is_some() {
                    Method::PUT
                } else {
                    Method::GET
                },
                artifact.as_url().clone(),
            )
            .headers(self.agent_headers().await?)
            .timeout(Duration::from_secs(60));
        if let Some(value) = value {
            request = request.json(value);
        }
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: path.clone(),
                source,
            })?;
        if !response.status().is_success() {
            return Err(self.http_error(response, &path).await);
        }
        let bytes = limited_bytes(response, &path, 64 * 1024 * 1024).await?;
        serde_json::from_slice(&bytes).map_err(|source| ClientError::Decode { path, source })
    }

    pub async fn put_text(
        &self,
        url: &str,
        text: String,
        content_type: &str,
    ) -> Result<(), ClientError> {
        let artifact = self.resolve_url(url)?;
        let address = self.validate_artifact_url(&artifact).await?;
        let path = url_label_url(artifact.as_url());
        let request = self
            .artifact_http_for(&artifact, address)?
            .put(artifact.as_url().clone())
            .header("content-type", content_type)
            .body(text);
        self.send_empty(request, &path).await
    }

    pub async fn patch_log_chunk(
        &self,
        url: &str,
        sequence: u64,
        bytes: Vec<u8>,
    ) -> Result<Option<u64>, ClientError> {
        self.send_log(url, "PATCH", sequence, bytes, '\u{0002}')
            .await
    }

    pub async fn put_log_chunk(
        &self,
        url: &str,
        sequence: u64,
        bytes: Vec<u8>,
    ) -> Result<Option<u64>, ClientError> {
        self.send_log(url, "PUT", sequence, bytes, '\u{0003}').await
    }

    fn api_url(&self, path: &str) -> Url {
        self.base_url
            .join(path)
            .expect("static API paths must be valid URLs")
    }

    fn resolve_url(&self, value: &str) -> Result<ArtifactUrl, ClientError> {
        let url = self
            .base_url
            .join(value)
            .map_err(|error| ClientError::UnsafeUrl {
                value: url_label(value),
                reason: format!("invalid URL: {error}"),
            })?;
        if url.username() != "" || url.password().is_some() {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(&url),
                reason: "userinfo is not allowed".to_owned(),
            });
        }
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(&url),
                reason: "only HTTP(S) URLs are allowed".to_owned(),
            });
        }
        if url.host_str().is_none() {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(&url),
                reason: "URL must include a host".to_owned(),
            });
        }
        if url.host_str().is_some_and(|host| host.contains('%')) {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(&url),
                reason: "host contains percent-encoded bytes".to_owned(),
            });
        }
        Ok(ArtifactUrl(url))
    }

    async fn validate_artifact_url(&self, artifact: &ArtifactUrl) -> Result<IpAddr, ClientError> {
        let url = artifact.as_url();
        let same_origin = same_origin(url, &self.base_url);
        let host = normalized_host(url).ok_or_else(|| ClientError::UnsafeUrl {
            value: url_label_url(url),
            reason: "URL must include a host".to_owned(),
        })?;
        let allowlisted = self.artifact_hosts.contains(&host);
        if !same_origin && !allowlisted && !self.allow_private_artifacts {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(url),
                reason: "artifact host is not the Terrence origin or an allowlisted object store"
                    .to_owned(),
            });
        }
        if url.scheme() != "https" && !(self.allow_insecure_http && same_origin) {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(url),
                reason: "HTTPS is required for artifacts".to_owned(),
            });
        }
        if let Some(reason) = literal_private_host_reason(url) {
            let metadata = is_metadata_reason(reason);
            if metadata || (!same_origin && !allowlisted && !self.allow_private_artifacts) {
                return Err(ClientError::UnsafeUrl {
                    value: url_label_url(url),
                    reason: reason.to_owned(),
                });
            }
        }
        let allow_private = same_origin || allowlisted || self.allow_private_artifacts;
        self.validate_dns(url, allow_private)
            .await
            .map(|addresses| addresses[0])
    }

    async fn validate_dns(
        &self,
        url: &Url,
        allow_private: bool,
    ) -> Result<Vec<IpAddr>, ClientError> {
        let Some(host) = url.host_str() else {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(url),
                reason: "URL must include a host".to_owned(),
            });
        };
        if let Some(ip) = literal_ip(host) {
            if !allow_private {
                if let Some(reason) = private_ip_reason(ip) {
                    return Err(ClientError::UnsafeUrl {
                        value: url_label_url(url),
                        reason: reason.to_owned(),
                    });
                }
            } else if is_metadata_ip(ip) {
                return Err(ClientError::UnsafeUrl {
                    value: url_label_url(url),
                    reason: "cloud metadata addresses are never allowed".to_owned(),
                });
            }
            return Ok(vec![ip]);
        }
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ClientError::Dns {
                host: host.to_owned(),
                reason: "URL has no known port".to_owned(),
            })?;
        let lookup = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| ClientError::Dns {
                host: host.to_owned(),
                reason: "resolution timed out".to_owned(),
            })?
            .map_err(|error| ClientError::Dns {
                host: host.to_owned(),
                reason: error.to_string(),
            })?;
        let addresses: Vec<IpAddr> = lookup.map(|address| address.ip()).collect();
        if addresses.is_empty() {
            return Err(ClientError::Dns {
                host: host.to_owned(),
                reason: "no addresses returned".to_owned(),
            });
        }
        if addresses.iter().any(|ip| is_metadata_ip(*ip)) {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(url),
                reason: "cloud metadata addresses are never allowed".to_owned(),
            });
        }
        if !allow_private
            && let Some(reason) = addresses.iter().find_map(|ip| private_ip_reason(*ip))
        {
            return Err(ClientError::UnsafeUrl {
                value: url_label_url(url),
                reason: reason.to_owned(),
            });
        }
        Ok(addresses)
    }

    fn artifact_http_for(
        &self,
        artifact: &ArtifactUrl,
        address: IpAddr,
    ) -> Result<reqwest::Client, ClientError> {
        let host = artifact
            .as_url()
            .host_str()
            .ok_or_else(|| ClientError::UnsafeUrl {
                value: url_label_url(artifact.as_url()),
                reason: "URL must include a host".to_owned(),
            })?;
        let control = same_origin(artifact.as_url(), &self.base_url);
        if literal_ip(host).is_some() {
            return Ok(if control {
                self.control_http.clone()
            } else {
                self.artifact_http.clone()
            });
        }
        let port = artifact
            .as_url()
            .port_or_known_default()
            .ok_or_else(|| ClientError::Dns {
                host: host.to_owned(),
                reason: "URL has no known port".to_owned(),
            })?;
        let key = format!("{control}:{host}:{port}:{address}");
        if let Some(client) = self
            .artifact_clients
            .lock()
            .map_err(|_| ClientError::Transport {
                path: url_label_url(artifact.as_url()),
                reason: "artifact client cache is poisoned".to_owned(),
            })?
            .get(&key)
            .cloned()
        {
            return Ok(client);
        }
        let builder = if control {
            control_builder(&self.config)
        } else {
            reqwest::Client::builder().redirect(Policy::none())
        };
        let client = add_roots(builder, &self.extra_roots)
            .user_agent(format!("terrence-agent/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONTROL_CONNECT_TIMEOUT)
            .timeout(MAX_REQUEST_TIMEOUT)
            .resolve(
                host.trim_start_matches('[').trim_end_matches(']'),
                (address, port).into(),
            )
            .build()
            .map_err(|error| ClientError::Transport {
                path: url_label_url(artifact.as_url()),
                reason: format!("build pinned artifact client: {error}"),
            })?;
        self.artifact_clients
            .lock()
            .map_err(|_| ClientError::Transport {
                path: url_label_url(artifact.as_url()),
                reason: "artifact client cache is poisoned".to_owned(),
            })?
            .insert(key, client.clone());
        Ok(client)
    }

    async fn get_artifact_retry(
        &self,
        mut artifact: ArtifactUrl,
        mut http: reqwest::Client,
        github_release: bool,
    ) -> Result<Vec<u8>, ClientError> {
        let path = url_label_url(artifact.as_url());
        let mut may_redirect = github_release;
        let mut output = Vec::new();
        let mut last_error = None;
        let mut retry_after = None;
        for attempt in 0..MAX_ARTIFACT_ATTEMPTS {
            let send = |http: &reqwest::Client, artifact: &ArtifactUrl| {
                let mut request = http.get(artifact.as_url().clone());
                if !output.is_empty() {
                    request = request.header(header::RANGE, format!("bytes={}-", output.len()));
                }
                request.send()
            };
            let mut result = send(&http, &artifact).await;
            if may_redirect
                && let Ok(response) = &result
                && response.status() == StatusCode::FOUND
            {
                artifact = self.opentofu_redirect(response.headers())?;
                http = self.public_release_http(&artifact).await?;
                may_redirect = false;
                // A new GET carries neither Terrence headers nor a Referer.
                // Retrying a partial download resumes directly at this URL.
                result = send(&http, &artifact).await;
            }
            let response = match result {
                Ok(response) => response,
                Err(source) => {
                    last_error = Some(ClientError::Network {
                        path: path.clone(),
                        source: source.without_url(),
                    });
                    if attempt + 1 == MAX_ARTIFACT_ATTEMPTS {
                        break;
                    }
                    sleep_retry(attempt, retry_after.take()).await;
                    continue;
                }
            };
            if response.status() == StatusCode::UNAUTHORIZED {
                return Err(ClientError::Auth(path));
            }
            if !response.status().is_success() {
                let transient = is_transient(response.status());
                retry_after = parse_retry_after(response.headers());
                // GitHub's redirect body or a CDN error can echo a signed URL.
                let error = if github_release || response.status().is_redirection() {
                    ClientError::Http {
                        path: path.clone(),
                        status: response.status(),
                        body: "artifact download failed".to_owned(),
                    }
                } else {
                    self.http_error(response, &path).await
                };
                if !transient || attempt + 1 == MAX_ARTIFACT_ATTEMPTS {
                    return Err(error);
                }
                last_error = Some(error);
                sleep_retry(attempt, retry_after.take()).await;
                continue;
            }
            if !output.is_empty() && response.status() == StatusCode::OK {
                output.clear();
            }
            if !output.is_empty() && response.status() == StatusCode::PARTIAL_CONTENT {
                let expected = format!("bytes {}-", output.len());
                let valid_range = response
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.starts_with(&expected));
                if !valid_range {
                    return Err(ClientError::Transport {
                        path,
                        reason: "artifact server returned an invalid range".to_owned(),
                    });
                }
            }
            if response.content_length().is_some_and(|length| {
                output.len().saturating_add(length as usize) > MAX_ARTIFACT_BYTES
            }) {
                return Err(ClientError::ResponseTooLarge {
                    path,
                    limit: MAX_ARTIFACT_BYTES,
                });
            }
            let mut stream = response.bytes_stream();
            let mut failed = false;
            loop {
                let next = tokio::time::timeout(self.artifact_idle_timeout, stream.next()).await;
                let Some(chunk) = (match next {
                    Ok(chunk) => chunk,
                    Err(_) => {
                        last_error = Some(ClientError::Transport {
                            path: path.clone(),
                            reason: "artifact idle timeout".to_owned(),
                        });
                        failed = true;
                        break;
                    }
                }) else {
                    break;
                };
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(source) => {
                        last_error = Some(ClientError::Network {
                            path: path.clone(),
                            source: source.without_url(),
                        });
                        failed = true;
                        break;
                    }
                };
                if output.len() + chunk.len() > MAX_ARTIFACT_BYTES {
                    return Err(ClientError::ResponseTooLarge {
                        path,
                        limit: MAX_ARTIFACT_BYTES,
                    });
                }
                output.extend_from_slice(&chunk);
            }
            if !failed {
                return Ok(output);
            }
            if attempt + 1 < MAX_ARTIFACT_ATTEMPTS {
                sleep_retry(attempt, retry_after.take()).await;
            }
        }
        Err(last_error.unwrap_or_else(|| ClientError::Transport {
            path,
            reason: "artifact request failed".to_owned(),
        }))
    }

    async fn auth_headers(&self) -> Result<reqwest::header::HeaderMap, ClientError> {
        let config = Arc::clone(&self.config);
        let token = tokio::task::spawn_blocking(move || config.current_token())
            .await
            .map_err(|error| ClientError::Auth(format!("unable to load agent token: {error}")))?
            .map_err(|error| ClientError::Auth(format!("unable to load agent token: {error:#}")))?;
        self.token_headers(&token)
    }

    fn token_headers(
        &self,
        token: &SecretString,
    ) -> Result<reqwest::header::HeaderMap, ClientError> {
        let mut headers = reqwest::header::HeaderMap::new();
        let authorization =
            header::HeaderValue::from_str(&format!("Bearer {}", token.expose_secret())).map_err(
                |_| ClientError::Auth("agent token is not a valid HTTP header value".to_owned()),
            )?;
        headers.insert(header::AUTHORIZATION, authorization);
        Ok(headers)
    }

    async fn agent_headers(&self) -> Result<reqwest::header::HeaderMap, ClientError> {
        let agent_id = self.agent_id.lock().await.clone();
        let Some(agent_id) = agent_id else {
            return Err(ClientError::Auth("agent is not registered".to_owned()));
        };
        let session_token = self.session_token.lock().await.clone();
        let mut headers = match session_token {
            Some(token) => self.token_headers(&token)?,
            None => self.auth_headers().await?,
        };
        headers.insert(
            "tfc-agent-id",
            header::HeaderValue::from_str(agent_id.as_str()).map_err(|_| {
                ClientError::Auth("registered agent id is not a valid HTTP header value".to_owned())
            })?,
        );
        headers.insert(
            "tfc-agent-instance-id",
            header::HeaderValue::from_str(&self.config.instance_id).map_err(|_| {
                ClientError::Auth("agent instance id is not a valid HTTP header value".to_owned())
            })?,
        );
        headers.insert(
            "tfc-agent-session-id",
            header::HeaderValue::from_str(&self.config.session_id).map_err(|_| {
                ClientError::Auth("agent session id is not a valid HTTP header value".to_owned())
            })?,
        );
        Ok(headers)
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        path: &str,
    ) -> Result<T, ClientError> {
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: path.to_owned(),
                source,
            })?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(ClientError::Auth(path.to_owned()));
        }
        if !response.status().is_success() {
            return Err(self.http_error(response, path).await);
        }
        let bytes = limited_bytes(response, path, MAX_ERROR_BODY_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|source| ClientError::Decode {
            path: path.to_owned(),
            source,
        })
    }

    async fn send_empty(&self, request: RequestBuilder, path: &str) -> Result<(), ClientError> {
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: path.to_owned(),
                source,
            })?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(ClientError::Auth(path.to_owned()));
        }
        if !response.status().is_success() {
            return Err(self.http_error(response, path).await);
        }
        Ok(())
    }

    async fn send_log(
        &self,
        url: &str,
        method: &str,
        sequence: u64,
        bytes: Vec<u8>,
        marker: char,
    ) -> Result<Option<u64>, ClientError> {
        let artifact = self.resolve_url(url)?;
        let address = self.validate_artifact_url(&artifact).await?;
        let path = url_label_url(artifact.as_url());
        let mut body = bytes;
        body.push(marker as u8);
        let http = self.artifact_http_for(&artifact, address)?;
        let request = match method {
            "PATCH" => http.patch(artifact.as_url().clone()),
            "PUT" => http.put(artifact.as_url().clone()),
            _ => unreachable!("only PATCH and PUT are valid log methods"),
        }
        .header("content-type", "application/octet-stream")
        // These headers are ignored by older Terrence servers. Newer servers
        // can use them to ACK and deduplicate chunks without changing the body
        // format used by tfc-agent.
        .header("tfc-agent-log-protocol-version", "1")
        .header("tfc-agent-log-sequence", sequence.to_string())
        .timeout(self.artifact_idle_timeout)
        .body(body);
        let response = request
            .send()
            .await
            .map_err(|source| ClientError::Network {
                path: path.clone(),
                source,
            })?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(ClientError::Auth(path));
        }
        if !response.status().is_success() {
            return Err(self.http_error(response, &path).await);
        }
        let mut values = response.headers().get_all("tfc-agent-log-ack").iter();
        let Some(value) = values.next() else {
            // Legacy servers signal success only with the status code.
            return Ok(None);
        };
        let ack = value
            .to_str()
            .ok()
            .and_then(|text| text.parse::<u64>().ok());
        if values.next().is_some()
            || ack.is_none()
            || !value.as_bytes().iter().all(u8::is_ascii_digit)
        {
            return Err(ClientError::Transport {
                path,
                reason: "invalid log acknowledgement".to_owned(),
            });
        }
        Ok(ack)
    }

    async fn http_error(&self, response: reqwest::Response, path: &str) -> ClientError {
        let status = response.status();
        let body = limited_bytes(response, path, MAX_ERROR_BODY_BYTES)
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|_| "<unable to read response body>".to_owned());
        ClientError::Http {
            path: path.to_owned(),
            status,
            body,
        }
    }
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host() == right.host()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn env_bool(name: &str, fallback: bool) -> anyhow::Result<bool> {
    let Some(value) = std::env::var(name).ok().filter(|value| !value.is_empty()) else {
        return Ok(fallback);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => anyhow::bail!("invalid boolean value for {name}: {value}"),
    }
}

fn env_u64(name: &str, fallback: u64) -> anyhow::Result<u64> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|error| anyhow::anyhow!("invalid integer value for {name}: {error}"))
        })
        .transpose()
        .map(|value| value.unwrap_or(fallback))
}

fn env_hosts(name: &str) -> HashSet<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

fn env_hosts_any(names: &[&str]) -> HashSet<String> {
    names.iter().flat_map(|name| env_hosts(name)).collect()
}

fn normalized_host(url: &Url) -> Option<String> {
    url.host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
}

fn literal_ip(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

fn is_metadata_ip(ip: IpAddr) -> bool {
    // AWS/GCP/Azure/OpenStack: 169.254.169.254. Alibaba Cloud serves instance
    // metadata at 100.100.100.200, which sits inside the shared-CGNAT range
    // and needs its own explicit entry — private_ip_reason alone does not run
    // on paths that allow private addresses.
    let octets = |ip: &IpAddr| -> Option<[u8; 4]> {
        match ip {
            IpAddr::V4(v4) => Some(v4.octets()),
            IpAddr::V6(v6) => v6.to_ipv4().map(|v4| v4.octets()),
        }
    };
    if matches!(
        octets(&ip),
        Some([169, 254, 169, 254] | [100, 100, 100, 200])
    ) {
        return true;
    }
    // AWS also exposes IMDS over native IPv6 at fd00:ec2::254, which the
    // IPv4-mapping above cannot see.
    matches!(ip, IpAddr::V6(v6) if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254))
}

fn private_ip_reason(ip: IpAddr) -> Option<&'static str> {
    if is_metadata_ip(ip) {
        return Some("cloud metadata address");
    }
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let private = ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || octets[0] >= 240;
            if !private {
                return None;
            }
            if ip.is_loopback() {
                Some("loopback address")
            } else if ip.is_link_local() {
                Some("link-local address")
            } else {
                Some("private or reserved address")
            }
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return Some("loopback address");
            }
            if let Some(mapped) = ip.to_ipv4() {
                return private_ip_reason(IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            if ip.is_unspecified()
                || ip.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
            {
                Some("private or reserved address")
            } else {
                None
            }
        }
    }
}

fn literal_private_host_reason(url: &Url) -> Option<&'static str> {
    let host = normalized_host(url)?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some("loopback address");
    }
    literal_ip(&host).and_then(private_ip_reason)
}

fn is_metadata_reason(reason: &str) -> bool {
    reason.contains("metadata")
}

fn is_transient(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_EARLY
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn parse_retry_after(headers: &header::HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|seconds| Duration::from_secs(seconds.min(300)))
}

async fn sleep_retry(attempt: usize, retry_after: Option<Duration>) {
    let exponential_ms = 100_u64.saturating_mul(1_u64 << attempt.min(8));
    let jitter_ms = rand::random::<u64>() % (exponential_ms + 1);
    tokio::time::sleep(retry_after.unwrap_or_else(|| Duration::from_millis(jitter_ms))).await;
}

async fn limited_bytes(
    response: reqwest::Response,
    path: &str,
    limit: usize,
) -> Result<Vec<u8>, ClientError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(ClientError::ResponseTooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    let mut stream = response.bytes_stream();
    let mut output = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|source| ClientError::Network {
            path: path.to_owned(),
            source,
        })?;
        if output.len() + chunk.len() > limit {
            return Err(ClientError::ResponseTooLarge {
                path: path.to_owned(),
                limit,
            });
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

fn url_label(value: &str) -> String {
    url::Url::parse(value)
        .map(|url| url.path().to_owned())
        .unwrap_or_else(|_| "<invalid URL>".to_owned())
}

fn url_label_url(value: &Url) -> String {
    value.path().to_owned()
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

struct ForwardedResult {
    status: u16,
    headers: std::collections::HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::test_config;
    use crate::protocol::CompletionJob;
    use serde_json::json;
    use tempfile::tempdir;
    use wiremock::matchers::{body_partial_json, body_string, header, headers, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn malformed_log_ack_is_never_treated_as_an_absent_legacy_header() {
        let server = MockServer::start().await;
        let temp = tempdir().unwrap();
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        for (index, ack) in ["broken", "18446744073709551616", "+1", "1,2"]
            .iter()
            .enumerate()
        {
            let route = format!("/logs/{index}");
            Mock::given(method("PATCH"))
                .and(path(&route))
                .respond_with(ResponseTemplate::new(200).insert_header("tfc-agent-log-ack", *ack))
                .expect(1)
                .mount(&server)
                .await;
            let result = client.patch_log_chunk(&route, 1, b"output".to_vec()).await;
            assert!(matches!(result, Err(ClientError::Transport { .. })));
        }
    }

    #[tokio::test]
    async fn modern_protocol_round_trip_uses_expected_endpoints() {
        let server = MockServer::start().await;
        let temp = tempdir().unwrap();
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();

        Mock::given(method("POST"))
            .and(path("/api/agent/register"))
            .and(header("authorization", "Bearer agent-test"))
            .and(header(
                "tfc-agent-instance-id",
                "11111111-1111-4111-8111-111111111111",
            ))
            .and(header(
                "tfc-agent-session-id",
                "22222222-2222-4222-8222-222222222222",
            ))
            .and(body_partial_json(json!({
                "name": "test",
                "display_name": "test",
                "hostname": "test-host",
                "os": std::env::consts::OS,
                "arch": match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    other => other,
                },
                "instance_id": "11111111-1111-4111-8111-111111111111",
                "session_id": "22222222-2222-4222-8222-222222222222",
                "accept": "plan,apply"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "agent-test",
                "agent_pool_id": "pool-test",
                "session_token": "session-secret"
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/agent/status"))
            .and(header("authorization", "Bearer session-secret"))
            .and(header("tfc-agent-message-index", "1"))
            .and(body_partial_json(json!({
                "status": "idle",
                "job": {"status": "finished", "data": {
                    "run_id": "run-test", "operation": "plan", "fencing_token": 7
                }}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/agent/jobs"))
            .and(header("authorization", "Bearer session-secret"))
            .and(header("tfc-agent-id", "agent-test"))
            .and(headers("tfc-agent-accept", vec!["plan", "apply"]))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type": "plan",
                "job_id": "job-test",
                "data": {
                    "fencing_token": 7,
                    "organization_name": "org",
                    "workspace_name": "workspace",
                    "operation": "plan",
                    "plan_id": "run-test",
                    "run_id": "run-test",
                    "working_directory": "",
                    "configuration_version_url": format!("{}/config", server.uri()),
                    "filesystem_url": format!("{}/filesystem", server.uri()),
                    "terraform_url": "https://example.test/terraform.zip",
                    "terraform_checksum": "00",
                    "terraform_log_url": format!("{}/log", server.uri()),
                    "json_plan_url": format!("{}/plan-json", server.uri()),
                    "token": "run-token",
                    "timeout": "1h",
                    "environment": {}
                },
                "plan": {
                    "current_operation": "plan",
                    "terraform_version": "1.9.5",
                    "variables": {},
                    "api_address": server.uri(),
                    "access_token": "run-token"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/config"))
            .and(|request: &wiremock::Request| !request.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"archive"))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plan-json"))
            .and(header("content-type", "application/json"))
            .and(body_string("{}"))
            .and(|request: &wiremock::Request| !request.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let agent_id = client.register().await.unwrap();
        assert_eq!(agent_id, "agent-test");
        let payload = client.claim().await.unwrap().unwrap();
        assert_eq!(payload.job_id, "job-test");
        assert_eq!(payload.phase, crate::protocol::Phase::Plan);
        assert_eq!(
            client
                .get_artifact(
                    &payload.data.configuration_version_url,
                    ArtifactRedirects::Never
                )
                .await
                .unwrap(),
            b"archive"
        );
        client
            .put_text(
                &payload.data.json_plan_url,
                "{}".to_owned(),
                "application/json",
            )
            .await
            .unwrap();
        let completion = CompletionJob {
            status: "finished",
            error: None,
            data: serde_json::from_value(json!({
                "fencing_token": payload.data.fencing_token,
                "run_id": payload.data.run_id,
                "operation": payload.phase.as_str(),
                "has_changes": false, "generated_configuration": false,
                "action_failures": 0, "action_invocations": 0
            }))
            .unwrap(),
        };
        client.put_status("idle", Some(&completion)).await.unwrap();
    }

    #[test]
    fn private_host_policy_catches_literal_and_mapped_addresses() {
        for value in [
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[fc00::1]/",
        ] {
            let url = Url::parse(value).unwrap();
            assert!(
                literal_private_host_reason(&url).is_some(),
                "expected {value} to be classified as private"
            );
        }
    }

    #[test]
    fn metadata_ip_classification_covers_all_major_clouds() {
        // The forwarded-request path allows private addresses but never cloud
        // metadata endpoints, so is_metadata_ip must know every major cloud.
        for (value, expected) in [
            ("169.254.169.254", true),        // AWS/GCP/Azure/OpenStack
            ("100.100.100.200", true),        // Alibaba Cloud
            ("fd00:ec2::254", true),          // AWS IMDS over native IPv6
            ("::ffff:169.254.169.254", true), // IPv4-mapped link-local
            ("::ffff:100.100.100.200", true), // IPv4-mapped Alibaba
            ("fd00:ec2::25", false),          // adjacent AWS slot, NOT the endpoint
            ("8.8.8.8", false),
            ("192.168.1.10", false),
        ] {
            let ip: IpAddr = value.parse().unwrap();
            assert_eq!(is_metadata_ip(ip), expected, "mismatch for {value}");
        }
    }

    #[tokio::test]
    async fn artifact_policy_rejects_private_external_and_userinfo_urls() {
        let temp = tempdir().unwrap();
        let client = Client::new(test_config("https://terrence.example", temp.path())).unwrap();
        for value in [
            "https://127.0.0.1/artifact",
            "https://169.254.169.254/latest/meta-data/",
            "https://user:pass@terrence.example/artifact",
            "https://untrusted.example/artifact",
        ] {
            let artifact = client.resolve_url(value);
            if let Ok(artifact) = artifact {
                assert!(
                    client.validate_artifact_url(&artifact).await.is_err(),
                    "expected {value} to be rejected"
                );
            } else {
                assert!(value.contains("user:pass"));
            }
        }
    }

    #[test]
    fn artifact_labels_never_include_signed_query_strings() {
        let url = Url::parse("https://objects.example/a.bin?X-Amz-Signature=secret").unwrap();
        assert_eq!(url_label_url(&url), "/a.bin");
        assert_eq!(url_label("not a URL?secret=1"), "<invalid URL>");
        let artifact = ArtifactUrl(url);
        assert_eq!(format!("{artifact:?}"), "ArtifactUrl(\"/a.bin\")");

        assert_eq!(
            url_label("https://objects.example.test/snapshot.tgz?X-Amz-Signature=secret#fragment"),
            "/snapshot.tgz"
        );
    }

    #[tokio::test]
    async fn controller_ca_is_not_trusted_for_a_different_artifact_origin() {
        use std::process::Stdio;
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::process::Command;

        // Use an ephemeral certificate and port. Both origins present the
        // very same certificate so only the scope of trust changes.
        let dir = tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let openssl = |command: &str| {
            let mut process = Command::new("openssl");
            process
                .current_dir(dir.path())
                .args(command.split_whitespace())
                .kill_on_drop(true);
            process
        };
        let issue = openssl(
            "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1
             -subj /CN=localhost -addext basicConstraints=CA:FALSE
             -addext subjectAltName=IP:127.0.0.1,DNS:localhost -out cert.pem -keyout key.pem",
        )
        .output()
        .await
        .unwrap();
        assert!(
            issue.status.success(),
            "{}",
            String::from_utf8_lossy(&issue.stderr)
        );
        let mut server = openssl("s_server -accept 127.0.0.1:0 -www -cert cert.pem -key key.pem")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let port = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Some(address) = line.strip_prefix("ACCEPT ") {
                    return address.parse::<std::net::SocketAddr>().unwrap().port();
                }
            }
            panic!("TLS fixture did not start")
        })
        .await
        .unwrap();
        let root = std::fs::read(cert).unwrap();
        let mut mixed = root.clone();
        mixed.extend(std::fs::read(key).unwrap());
        assert!(crate::config::public_certificates(&mixed).is_err());
        let hosts = ["127.0.0.1", "localhost"];
        for host in hosts {
            let origin = format!("https://{host}:{port}");
            let mut config = test_config(&origin, dir.path());
            config.control_roots = crate::config::public_certificates(&root).unwrap();
            let client = Client::new(config).unwrap();
            let control = client
                .control_http
                .get(&origin)
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .unwrap();
            assert!(control.status().is_success());
            control.bytes().await.unwrap();
            for target in hosts {
                let url = format!("https://{target}:{port}");
                let artifact = client.resolve_url(&url).unwrap();
                let http = client
                    .artifact_http_for(&artifact, [127, 0, 0, 1].into())
                    .unwrap();
                let result = http.get(&url).timeout(Duration::from_secs(3)).send().await;
                if host == target {
                    result
                        .unwrap()
                        .error_for_status()
                        .unwrap()
                        .bytes()
                        .await
                        .unwrap();
                } else {
                    assert!(result.unwrap_err().is_connect());
                }
            }
        }
        server.kill().await.unwrap();
    }

    #[tokio::test]
    async fn opentofu_handoff_requires_a_single_public_github_asset_location() {
        let temp = tempdir().unwrap();
        let mut client = Client::new(test_config("https://terrence.example", temp.path())).unwrap();
        let location = "https://release-assets.githubusercontent.com/github-production-release-asset/679681371/0fedcba9-a5a4-4c76-9caf-52213d211f02?sig=secret";
        let mut headers = header::HeaderMap::new();
        headers.insert(header::LOCATION, location.parse().unwrap());
        let asset = client.opentofu_redirect(&headers).unwrap();
        assert_eq!(asset.as_url().as_str(), location);
        assert!(!format!("{asset:?}").contains("secret"));
        assert!(
            !client
                .artifact_hosts
                .contains(asset.as_url().host_str().unwrap())
        );
        headers.append(header::LOCATION, location.parse().unwrap());
        assert!(client.opentofu_redirect(&headers).is_err());

        for invalid in [
            location.replace("https://", "http://"),
            location.replace("https://", "https://user:pass@"),
            location.replace(".com/", ".com.example/"),
            location.replace(".com/", ".com:8443/"),
            location.replace("github-production-release-asset", "other"),
            format!("{location}#fragment"),
            "/relative?sig=secret".to_owned(),
        ] {
            headers.insert(header::LOCATION, invalid.parse().unwrap());
            let error = client.opentofu_redirect(&headers).unwrap_err();
            assert!(!format!("{error:?}").contains("secret"));
        }

        client.allow_private_artifacts = true;
        let private = client
            .resolve_url("https://127.0.0.1/asset?sig=secret")
            .unwrap();
        assert!(matches!(
            client.public_release_http(&private).await,
            Err(ClientError::UnsafeUrl { .. })
        ));
    }

    #[tokio::test]
    async fn control_origin_artifacts_never_follow_or_expose_redirects() {
        let server = MockServer::start().await;
        let temp = tempdir().unwrap();
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();
        Mock::given(method("GET"))
            .and(path("/tofu.zip"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "/target?sig=secret")
                    .set_body_string("Found: /target?sig=secret"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let error = client
            .get_artifact("/tofu.zip", ArtifactRedirects::OpenTofuRelease)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Http {
                status: StatusCode::FOUND,
                ..
            }
        ));
        assert!(!format!("{error:?}").contains("secret"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn forwards_private_request_without_pool_credentials_and_returns_the_response() {
        let server = MockServer::start().await;
        let temp = tempdir().unwrap();
        let client = Client::new(test_config(server.uri(), temp.path())).unwrap();

        Mock::given(method("POST"))
            .and(path("/api/agent/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "agent-forward",
                "agent_pool_id": "pool-test"
            })))
            .mount(&server)
            .await;
        client.register().await.unwrap();

        Mock::given(method("POST"))
            .and(path("/private"))
            .and(header("x-request-id", "req-1"))
            .and(|request: &wiremock::Request| {
                !request.headers.contains_key("authorization")
                    && !request.headers.contains_key("proxy-authorization")
            })
            .and(body_string("hello"))
            .respond_with(
                ResponseTemplate::new(207)
                    .insert_header("x-forwarded-result", "ok")
                    .set_body_string("world"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/agent/forwarded-requests"))
            .and(header("authorization", "Bearer agent-test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "afwd-test",
                "method": "POST",
                "url": format!("{}/private", server.uri()),
                "headers": {"X-Request-Id": ["req-1"], "Proxy-Authorization": ["proxy-only"]},
                "body": "aGVsbG8="
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/agent/forwarded-requests/afwd-test"))
            .and(body_partial_json(json!({
                "status": 207,
                "headers": {"x-forwarded-result": ["ok"]},
                "body": "d29ybGQ=",
                "error": null
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;

        assert!(client.forward_once().await.unwrap());
    }

    #[tokio::test]
    async fn job_status_rejects_path_injection() {
        let temp = tempdir().unwrap();
        let client = Client::new(test_config("https://terrence.example", temp.path())).unwrap();
        for candidate in ["", ".", "..", "job/../../status"] {
            assert!(matches!(
                client.job_status_fenced(candidate, Some(7)).await,
                Err(ClientError::InvalidPath { .. })
            ));
        }
    }

    #[test]
    fn stale_completion_requires_the_explicit_server_code() {
        for body in [
            "",
            "not JSON",
            "{}",
            "{\"errors\":[{\"detail\":\"stale-agent-lease\"}]}",
        ] {
            assert!(
                !ClientError::Http {
                    path: "/api/agent/status".to_owned(),
                    status: StatusCode::CONFLICT,
                    body: body.to_owned(),
                }
                .stale_completion_lease()
            );
        }
        assert!(!ClientError::Auth("expired token".to_owned()).stale_completion_lease());
    }
}
