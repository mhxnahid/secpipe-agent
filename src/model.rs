use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Fatal,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Fatal => "fatal",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Check that produced it (filled in by the runner).
    pub check: String,
    /// Stable id within the check; part of the GlitchTip fingerprint.
    pub key: String,
    pub severity: Severity,
    pub title: String,
    pub details: String,
}

/// What a check returns.
#[derive(Debug, Default)]
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub data: serde_json::Map<String, serde_json::Value>,
    pub skipped: Option<String>,
}

impl Outcome {
    pub fn add(&mut self, key: impl Into<String>, severity: Severity, title: impl Into<String>, details: impl Into<String>) {
        self.findings.push(Finding {
            check: String::new(),
            key: key.into(),
            severity,
            title: title.into(),
            details: details.into(),
        });
    }

    pub fn set(&mut self, k: &str, v: impl Serialize) {
        self.data.insert(k.to_string(), serde_json::to_value(v).unwrap_or_default());
    }

    pub fn skip(reason: impl Into<String>) -> Self {
        Outcome { skipped: Some(reason.into()), ..Default::default() }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Findings,
    Skipped,
    Error,
}

#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub status: Status,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub data: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub agent_version: &'static str,
    pub host: String,
    pub environment: String,
    pub os: String,
    pub kernel: String,
    pub arch: &'static str,
    pub profile: String,
    pub schedule: String,
    pub started_at: String,
    pub duration_ms: u128,
    pub checks: Vec<CheckResult>,
}

impl Report {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.checks.iter().flat_map(|c| c.findings.iter())
    }
}
