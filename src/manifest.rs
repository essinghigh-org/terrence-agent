use std::io::Write;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::protocol::AgentJobPayload;

/// The local identity of one claimed execution.
///
/// The payload itself is intentionally not persisted.  `fingerprint` covers
/// the values the agent understands, while keeping run credentials and URLs
/// out of the journal metadata.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct ExecutionManifest {
    #[serde(skip)]
    pub legacy_fingerprint: Option<String>,
    #[serde(skip)]
    pub fenced_fingerprint: Option<String>,
    #[serde(default)]
    pub fencing_token: u64,
    #[serde(default)]
    pub native_policy: bool,
    pub job_id: String,
    pub run_id: String,
    pub phase: String,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<std::path::PathBuf>,
}

impl ExecutionManifest {
    pub fn from_payload(payload: &AgentJobPayload) -> Result<Self> {
        Ok(Self {
            legacy_fingerprint: None,
            fenced_fingerprint: None,
            fencing_token: payload.data.fencing_token,
            native_policy: payload.data.native_policy_url.is_some(),
            job_id: payload.job_id.clone(),
            run_id: payload.data.run_id.clone(),
            phase: payload.phase.as_str().to_owned(),
            fingerprint: payload_fingerprint(payload)?,
            work_dir: None,
        })
    }

    /// Match only hashes that the earlier clients could have produced. In
    /// particular, do not discard user variables that coincidentally have
    /// credential names. If the old hash omitted those values or signed
    /// fields have already rotated, their identity cannot be established.
    pub fn include_previous_fingerprints(&mut self, payload: &AgentJobPayload) -> Result<()> {
        if payload.phase.unsupported().is_some()
            || payload.data.native_policy_url.is_some() != payload.data.native_result_url.is_some()
        {
            return Ok(());
        }
        let mut previous = fingerprint_input(payload)?;
        self.fenced_fingerprint = Some(digest(&previous)?);
        if !self.native_policy {
            previous["data"]
                .as_object_mut()
                .context("missing job data")?
                .remove("fencing_token");
            self.legacy_fingerprint = Some(digest(&previous)?);
        }
        Ok(())
    }

    pub fn with_work_dir(mut self, work_dir: Option<std::path::PathBuf>) -> Self {
        self.work_dir = work_dir;
        self
    }
}

pub fn payload_fingerprint(payload: &AgentJobPayload) -> Result<String> {
    let mut value = fingerprint_input(payload)?;
    // The endpoints rotate, but adding/removing native execution changes
    // the contract and must not alias a non-native or incomplete payload.
    value["data"]["native_policy_url"] = Value::Bool(payload.data.native_policy_url.is_some());
    value["data"]["native_result_url"] = Value::Bool(payload.data.native_result_url.is_some());
    for phase in ["plan", "apply"] {
        if let Some(container) = value.get_mut(phase).and_then(Value::as_object_mut) {
            for field in [
                "access_token",
                "source_bundle_download_url",
                "raw_plan_url",
                "plan_file",
            ] {
                container.remove(field);
            }
        }
    }
    // Never let the compatibility matcher interpret a current hash as an
    // unversioned one, even if a payload happened to have no rotating fields.
    Ok(format!("v2:{}", digest(&value)?))
}

fn fingerprint_input(payload: &AgentJobPayload) -> Result<Value> {
    let mut value =
        serde_json::to_value(payload).context("serialize job payload for fingerprint")?;
    let data = value["data"].as_object_mut().context("missing job data")?;
    for field in [
        "token",
        "configuration_version_url",
        "filesystem_url",
        "terraform_url",
        "terraform_log_url",
        "json_plan_url",
        "state_artifact_url",
        "native_policy_url",
        "native_result_url",
    ] {
        data.remove(field);
    }
    for phase in ["plan", "apply"] {
        if let Some(container) = value.get_mut(phase).and_then(Value::as_object_mut) {
            container.remove("state_artifact_url");
        }
    }
    Ok(value)
}

fn digest(value: &Value) -> Result<String> {
    let mut canonical = Vec::new();
    write_canonical(value, &mut canonical).context("canonicalize job payload")?;
    Ok(format!("{:x}", Sha256::digest(canonical)))
}

fn write_canonical(value: &Value, output: &mut Vec<u8>) -> std::io::Result<()> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_writer(output, value).map_err(std::io::Error::other)
        }
        Value::Array(values) => {
            output.write_all(b"[")?;
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.write_all(b",")?;
                }
                write_canonical(value, output)?;
            }
            output.write_all(b"]")
        }
        Value::Object(values) => {
            // Missing and explicit `null` are equivalent for the optional
            // wire fields this client accepts; ignoring nulls keeps a payload
            // fingerprint stable when the server adds an optional field.
            let mut keys = values
                .iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, _)| key)
                .collect::<Vec<_>>();
            keys.sort_unstable();
            output.write_all(b"{")?;
            for (index, key) in keys.iter().enumerate() {
                if index != 0 {
                    output.write_all(b",")?;
                }
                serde_json::to_writer(&mut *output, key).map_err(std::io::Error::other)?;
                output.write_all(b":")?;
                write_canonical(&values[*key], output)?;
            }
            output.write_all(b"}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AgentJobPayload, JobContainer, JobData, Phase};
    use std::collections::HashMap;

    fn payload(environment: HashMap<String, String>) -> AgentJobPayload {
        AgentJobPayload {
            phase: Phase::Plan,
            job_id: "job-1".to_owned(),
            data: JobData {
                fencing_token: 0,
                native_policy_url: None,
                native_result_url: None,
                organization_name: "org".to_owned(),
                workspace_name: "workspace".to_owned(),
                operation: "plan".to_owned(),
                plan_job_id: None,
                plan_id: "plan-1".to_owned(),
                run_id: "run-1".to_owned(),
                iac_binary: Some("terraform".to_owned()),
                working_directory: String::new(),
                configuration_version_url: "/configuration".to_owned(),
                filesystem_url: "/filesystem".to_owned(),
                terraform_url: String::new(),
                terraform_checksum: String::new(),
                terraform_log_url: "/log".to_owned(),
                json_plan_url: "/plan".to_owned(),
                json_provider_schemas_url: None,
                state_artifact_url: None,
                token: "secret-is-hashed-not-stored".to_owned(),
                timeout: "1h".to_owned(),
                environment,
            },
            plan: Some(JobContainer::default()),
            apply: None,
        }
    }

    #[test]
    fn fingerprints_sort_map_keys_and_change_with_payload() {
        let first = HashMap::from([
            ("b".to_owned(), "2".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ]);
        let second = HashMap::from([
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "2".to_owned()),
        ]);
        assert_eq!(
            payload_fingerprint(&payload(first)).unwrap(),
            payload_fingerprint(&payload(second)).unwrap()
        );
        let changed = payload(HashMap::from([("a".to_owned(), "changed".to_owned())]));
        assert_ne!(
            payload_fingerprint(&payload(HashMap::from([("a".to_owned(), "1".to_owned())])))
                .unwrap(),
            payload_fingerprint(&changed).unwrap()
        );
    }

    #[test]
    fn canonical_fingerprint_ignores_optional_nulls() {
        let mut with_null = Vec::new();
        let mut without_null = Vec::new();
        write_canonical(&serde_json::json!({"a": null}), &mut with_null).unwrap();
        write_canonical(&serde_json::json!({}), &mut without_null).unwrap();
        assert_eq!(with_null, without_null);
    }

    #[test]
    fn fingerprint_ignores_rotating_credentials_and_urls() {
        let mut first = payload(HashMap::new());
        let mut second = first.clone();
        second.data.token = "rotated-token".to_owned();
        second.data.configuration_version_url = "/configuration?signature=rotated".to_owned();
        second.data.json_provider_schemas_url = Some("/schemas?signature=rotated".to_owned());
        assert_eq!(
            payload_fingerprint(&first).unwrap(),
            payload_fingerprint(&second).unwrap()
        );
        first.data.working_directory = "different".to_owned();
        assert_ne!(
            payload_fingerprint(&first).unwrap(),
            payload_fingerprint(&second).unwrap()
        );
    }

    #[test]
    fn only_wire_credentials_rotate_in_plan_and_apply() {
        for phase in [Phase::Plan, Phase::Apply] {
            let mut job = payload(HashMap::new());
            job.phase = phase.clone();
            job.data.operation = phase.as_str().to_owned();
            if phase == Phase::Apply {
                job.apply = job.plan.take();
            }
            let original = payload_fingerprint(&job).unwrap();
            let container = job.plan.as_mut().or(job.apply.as_mut()).unwrap();
            container.access_token = Some("rotated".to_owned());
            container.source_bundle_download_url = Some("/bundle?signature=rotated".to_owned());
            container.raw_plan_url = Some("/raw?signature=rotated".to_owned());
            container.plan_file = Some("/file?signature=rotated".to_owned());
            container.state_artifact_url = Some("/state?signature=rotated".to_owned());
            assert_eq!(original, payload_fingerprint(&job).unwrap());

            for field in [
                "token",
                "state_artifact_url",
                "native_policy_url",
                "plan_file",
            ] {
                let mut changed = job.clone();
                changed
                    .data
                    .environment
                    .insert(field.to_owned(), "new".to_owned());
                assert_ne!(original, payload_fingerprint(&changed).unwrap());
                let mut changed = job.clone();
                changed
                    .plan
                    .as_mut()
                    .or(changed.apply.as_mut())
                    .unwrap()
                    .variables
                    .insert(field.to_owned(), "new".to_owned());
                assert_ne!(original, payload_fingerprint(&changed).unwrap());
            }
        }
    }

    #[test]
    fn exact_old_claims_upgrade_once_and_keep_their_lease() {
        use crate::journal::{Journal, JournalState};
        use tempfile::tempdir;

        // Produced by 759958f (unfenced) and 898fb22 (fenced) respectively.
        for (phase, unfenced, fenced) in [
            (
                Phase::Plan,
                "89f04d77b99c21bc318c2617ce1ea7841aa6daac4259b69dab56157c745f8fcb",
                "d725dd0f79635fbaf071e7769d21e8471c5a5db2114645adbd21d9afccc64812",
            ),
            (
                Phase::Apply,
                "867fbc2d5141c5d7a5f9b9d8b8b55080f08bf94713a04ea2d8c3a3f34ce9c8d9",
                "ccec1a202528f90f80dd221f5e28b9928bfc173b9f474de940dfce561a2efafb",
            ),
        ] {
            for (fence, hash) in [(0, unfenced), (7, fenced)] {
                let dir = tempdir().unwrap();
                let journal = Journal::open(dir.path()).unwrap();
                let mut job = payload(HashMap::new());
                job.phase = phase.clone();
                job.data.operation = phase.as_str().to_owned();
                job.data.fencing_token = 7;
                if phase == Phase::Plan {
                    let plan = job.plan.as_mut().unwrap();
                    plan.access_token = Some("one".to_owned());
                    plan.source_bundle_download_url = Some("/bundle?s".to_owned());
                    plan.raw_plan_url = Some("/raw?s".to_owned());
                } else {
                    job.apply = job.plan.take();
                    job.apply.as_mut().unwrap().plan_file = Some("/file?s".to_owned());
                }
                let mut stored = ExecutionManifest::from_payload(&job).unwrap();
                stored.fencing_token = fence;
                stored.fingerprint = hash.to_owned();
                journal.start(stored).unwrap();

                // The old recursive scrub lost this input. Do not treat the
                // absence of evidence as proof that an added value matched.
                let mut changed = job.clone();
                changed
                    .data
                    .environment
                    .insert("token".to_owned(), "new".to_owned());
                assert!(journal.claim(&changed).is_err());
                let mut changed = job.clone();
                changed.data.native_policy_url = Some("/policy".to_owned());
                changed.data.native_result_url = Some("/result".to_owned());
                assert!(journal.claim(&changed).is_err());
                let mut changed = job.clone();
                changed
                    .plan
                    .as_mut()
                    .or(changed.apply.as_mut())
                    .unwrap()
                    .access_token = Some("rotated".to_owned());
                assert!(journal.claim(&changed).is_err());

                let adopted = journal.claim(&job).unwrap();
                assert_eq!(adopted.state, JournalState::Claimed);
                assert_eq!(adopted.manifest.fencing_token, 7);
                assert_eq!(
                    adopted.manifest.fingerprint,
                    payload_fingerprint(&job).unwrap()
                );
                journal.mark_executing(&adopted).unwrap();
                let reopened = Journal::open(dir.path()).unwrap();
                assert_eq!(
                    reopened.claim(&changed).unwrap().state,
                    JournalState::Executing
                );
                changed.data.fencing_token = 8;
                assert!(reopened.claim(&changed).is_err());
            }
        }
    }

    #[test]
    fn released_fingerprint_remains_matchable_without_weakening_new_lease_identity() {
        let mut current = payload(HashMap::new());
        current.data.fencing_token = 7;
        let mut manifest = ExecutionManifest::from_payload(&current).unwrap();
        manifest.include_previous_fingerprints(&current).unwrap();
        // Golden value produced by the released 759958f serializer and
        // fingerprint implementation, before fencing_token was deserialized.
        assert_eq!(
            manifest.legacy_fingerprint.as_deref(),
            Some("44fb8dbc257db581acf81db2540cb5b2e9022f7b7c2e64032a92d854c114b5cb")
        );
        current.data.fencing_token = 8;
        assert_ne!(manifest.fingerprint, payload_fingerprint(&current).unwrap());
        current.data.native_policy_url = Some("/native-policy".to_owned());
        current.data.native_result_url = Some("/native-result".to_owned());
        let mut native = ExecutionManifest::from_payload(&current).unwrap();
        native.include_previous_fingerprints(&current).unwrap();
        assert!(native.legacy_fingerprint.is_none());
        let encoded = serde_json::to_string(&manifest).unwrap();
        assert!(!encoded.contains("legacy_fingerprint"));
        assert!(!encoded.contains("fenced_fingerprint"));

        current.phase = Phase::Unsupported("policy".to_owned());
        let mut unsupported = ExecutionManifest::from_payload(&current).unwrap();
        unsupported.include_previous_fingerprints(&current).unwrap();
        assert!(unsupported.legacy_fingerprint.is_none());
        assert!(unsupported.fenced_fingerprint.is_none());
    }

    #[test]
    fn manifest_does_not_serialize_the_payload_or_token() {
        let manifest = ExecutionManifest::from_payload(&payload(HashMap::new())).unwrap();
        let encoded = serde_json::to_string(&manifest).unwrap();
        assert!(!encoded.contains("secret-is-hashed-not-stored"));
        assert!(encoded.contains("fingerprint"));
    }
}
