//! Capability grants that mediate what a sandboxed task may do.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Stable capability category, useful for backend support negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    FsRead,
    FsWrite,
    NetConnect,
    ProcSpawn,
    CredentialRead,
    ServiceInvoke,
}

impl fmt::Display for CapabilityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FsRead => "fs.read",
            Self::FsWrite => "fs.write",
            Self::NetConnect => "net.connect",
            Self::ProcSpawn => "proc.spawn",
            Self::CredentialRead => "credential.read",
            Self::ServiceInvoke => "service.invoke",
        })
    }
}

/// A single permission requested by, or granted to, a task.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Capability {
    FsRead(String),
    FsWrite(String),
    NetConnect(String),
    ProcSpawn(String),
    CredentialRead(String),
    ServiceInvoke(String),
}

impl Capability {
    pub fn pattern(&self) -> &str {
        match self {
            Self::FsRead(p)
            | Self::FsWrite(p)
            | Self::NetConnect(p)
            | Self::ProcSpawn(p)
            | Self::CredentialRead(p)
            | Self::ServiceInvoke(p) => p,
        }
    }

    pub fn kind(&self) -> CapabilityKind {
        match self {
            Self::FsRead(_) => CapabilityKind::FsRead,
            Self::FsWrite(_) => CapabilityKind::FsWrite,
            Self::NetConnect(_) => CapabilityKind::NetConnect,
            Self::ProcSpawn(_) => CapabilityKind::ProcSpawn,
            Self::CredentialRead(_) => CapabilityKind::CredentialRead,
            Self::ServiceInvoke(_) => CapabilityKind::ServiceInvoke,
        }
    }

    /// Validate the capability before it crosses an admission boundary.
    pub fn validate(&self) -> Result<(), CoreError> {
        let value = self.pattern();
        if value.is_empty() || value.contains('\0') || value.chars().any(char::is_whitespace) {
            return Err(CoreError::InvalidCapability(self.to_string()));
        }

        match self {
            Self::FsRead(_) | Self::FsWrite(_) => validate_virtual_path(value),
            Self::NetConnect(_) => validate_host_pattern(value),
            _ => validate_simple_pattern(value),
        }
        .map_err(|detail| CoreError::InvalidCapability(format!("{self}: {detail}")))
    }

    /// Whether this policy capability covers a requested capability.
    pub fn covers(&self, other: &Capability) -> bool {
        self.kind() == other.kind() && pattern_matches(self.pattern(), other.pattern())
    }
}

impl FromStr for Capability {
    type Err = CoreError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (kind, value) = raw.split_once(':').ok_or_else(|| {
            CoreError::InvalidCapability(format!("{raw:?}: expected KIND:PATTERN"))
        })?;
        let capability = match kind {
            "fs.read" => Self::FsRead(value.to_owned()),
            "fs.write" => Self::FsWrite(value.to_owned()),
            "net.connect" => Self::NetConnect(value.to_owned()),
            "proc.spawn" => Self::ProcSpawn(value.to_owned()),
            "credential.read" => Self::CredentialRead(value.to_owned()),
            "service.invoke" => Self::ServiceInvoke(value.to_owned()),
            _ => {
                return Err(CoreError::InvalidCapability(format!(
                    "unknown capability kind {kind:?}"
                )))
            }
        };
        capability.validate()?;
        Ok(capability)
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind(), self.pattern())
    }
}

fn validate_virtual_path(value: &str) -> Result<(), &'static str> {
    let without_glob = value
        .strip_suffix("/**")
        .or_else(|| value.strip_suffix("/*"))
        .unwrap_or(value);
    if without_glob.contains('*') {
        return Err("filesystem wildcards are only allowed as a trailing /* or /**");
    }
    let path = Path::new(without_glob);
    if !path.is_absolute() {
        return Err("filesystem paths must be absolute sandbox paths");
    }
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err("filesystem paths may not contain . or .. components");
    }
    Ok(())
}

fn validate_host_pattern(value: &str) -> Result<(), &'static str> {
    if value == "*" {
        return Ok(());
    }
    let host = value.strip_prefix("*.").unwrap_or(value);
    if host.contains('*') {
        return Err("network wildcards are only allowed as a leading *.");
    }
    if host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return Err("network capabilities require a fully-qualified hostname");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("hostname contains invalid characters");
    }
    Ok(())
}

fn validate_simple_pattern(value: &str) -> Result<(), &'static str> {
    if value.matches('*').count() > 1
        || (value.contains('*') && !value.starts_with('*') && !value.ends_with('*'))
    {
        return Err("only one leading or trailing wildcard is supported");
    }
    Ok(())
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return value == prefix || value.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return value.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    pattern == value
}

/// The full set of capabilities requested by or granted to a task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    grants: BTreeSet<Capability>,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn grant(&mut self, capability: Capability) -> &mut Self {
        self.grants.insert(capability);
        self
    }

    pub fn allows(&self, requested: &Capability) -> bool {
        self.grants.iter().any(|granted| granted.covers(requested))
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        self.grants.iter().try_for_each(Capability::validate)
    }

    pub fn contains_kind(&self, kind: CapabilityKind) -> bool {
        self.grants
            .iter()
            .any(|capability| capability.kind() == kind)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.grants.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    pub fn len(&self) -> usize {
        self.grants.len()
    }
}

impl FromIterator<Capability> for CapabilitySet {
    fn from_iter<I: IntoIterator<Item = Capability>>(iter: I) -> Self {
        Self {
            grants: iter.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_glob_matching_are_segment_safe() {
        let cap: Capability = "fs.read:/workspace/**".parse().unwrap();
        assert!(cap.covers(&"fs.read:/workspace/src/main.rs".parse().unwrap()));
        assert!(!cap.covers(&"fs.read:/workspace-other/file".parse().unwrap()));
    }

    #[test]
    fn hostname_suffix_requires_a_dot_boundary() {
        let cap: Capability = "net.connect:*.github.com".parse().unwrap();
        assert!(cap.covers(&"net.connect:api.github.com".parse().unwrap()));
        assert!(!cap.covers(&"net.connect:evilgithub.com".parse().unwrap()));
    }

    #[test]
    fn path_traversal_and_ambiguous_globs_are_rejected() {
        assert!("fs.read:/workspace/../etc/**"
            .parse::<Capability>()
            .is_err());
        assert!("fs.write:/work/*/secret".parse::<Capability>().is_err());
    }

    #[test]
    fn set_is_deny_by_default() {
        assert!(!CapabilitySet::new().allows(&"net.connect:example.com".parse().unwrap()));
    }
}
