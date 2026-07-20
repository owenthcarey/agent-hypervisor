//! Versioned, human-editable policy files.

use std::fs;
use std::path::Path;
use std::str::FromStr;

use aghv_core::Capability;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Policy, Rule, RuleAction};

#[derive(Debug, Error)]
pub enum PolicyLoadError {
    #[error("failed to read policy {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyDocument {
    version: u32,
    name: String,
    default_action: RuleAction,
    #[serde(default)]
    rules: Vec<RuleDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuleDocument {
    name: String,
    capability: String,
    action: RuleAction,
}

impl Policy {
    pub fn from_toml(input: &str) -> Result<Self, PolicyLoadError> {
        let document: PolicyDocument = toml::from_str(input)?;
        let rules = document
            .rules
            .into_iter()
            .map(|rule| {
                let capability = Capability::from_str(&rule.capability)
                    .map_err(|error| PolicyLoadError::Invalid(error.to_string()))?;
                Ok(Rule::new(rule.name, capability, rule.action))
            })
            .collect::<Result<Vec<_>, PolicyLoadError>>()?;
        let policy = Self {
            version: document.version,
            name: document.name,
            rules,
            default_action: document.default_action,
        };
        policy.validate().map_err(PolicyLoadError::Invalid)?;
        Ok(policy)
    }

    pub fn load(path: &Path) -> Result<Self, PolicyLoadError> {
        let contents = fs::read_to_string(path).map_err(|source| PolicyLoadError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml(&contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_versioned_policy() {
        let policy = Policy::from_toml(
            r#"
version = 1
name = "workspace"
default_action = "deny"

[[rules]]
name = "read-source"
capability = "fs.read:/workspace/**"
action = "allow"
"#,
        )
        .unwrap();
        assert_eq!(policy.rules.len(), 1);
    }

    #[test]
    fn rejects_unknown_versions() {
        let error = Policy::from_toml("version = 99\nname = \"x\"\ndefault_action = \"deny\"\n");
        assert!(error.is_err());
    }

    #[test]
    fn rejects_duplicate_rule_names() {
        let error = Policy::from_toml(
            r#"
version = 1
name = "duplicate"
default_action = "deny"
[[rules]]
name = "same"
capability = "fs.read:/workspace/**"
action = "allow"
[[rules]]
name = "same"
capability = "fs.write:/workspace/**"
action = "allow"
"#,
        );
        assert!(error.is_err());
    }
}
