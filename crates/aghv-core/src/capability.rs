//! Capability grants that mediate what a sandboxed task may do.
//!
//! Capabilities are deny-by-default: a task may only perform an action if a
//! matching [`Capability`] is present in its [`CapabilitySet`].

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A single permission granted to a task.
///
/// Patterns accept a single `*` glob at the start or end, e.g.
/// `FsRead("/workspace/*")` or `NetConnect("*.github.com")`; a bare `*`
/// matches everything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Capability {
    /// Read files matching a path pattern.
    FsRead(String),
    /// Write files matching a path pattern.
    FsWrite(String),
    /// Open outbound connections to a host pattern.
    NetConnect(String),
    /// Spawn a process whose executable name matches a pattern.
    ProcSpawn(String),
    /// Read a named credential from the credential broker.
    CredentialRead(String),
    /// Invoke a named external service (e.g. an MCP tool or API).
    ServiceInvoke(String),
}

impl Capability {
    /// The pattern this capability was declared with.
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

    /// Whether this capability covers `other`.
    ///
    /// Two capabilities match when they are the same variant and the declared
    /// pattern covers the requested value, honoring a leading or trailing
    /// `*` glob.
    pub fn covers(&self, other: &Capability) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
            && pattern_matches(self.pattern(), other.pattern())
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, value) = match self {
            Self::FsRead(v) => ("fs.read", v),
            Self::FsWrite(v) => ("fs.write", v),
            Self::NetConnect(v) => ("net.connect", v),
            Self::ProcSpawn(v) => ("proc.spawn", v),
            Self::CredentialRead(v) => ("credential.read", v),
            Self::ServiceInvoke(v) => ("service.invoke", v),
        };
        write!(f, "{kind}:{value}")
    }
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    pattern == value
}

/// The full set of capabilities granted to a task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    grants: BTreeSet<Capability>,
}

impl CapabilitySet {
    /// An empty (fully locked-down) capability set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a grant to the set.
    pub fn grant(&mut self, capability: Capability) -> &mut Self {
        self.grants.insert(capability);
        self
    }

    /// Whether the set contains a grant covering `requested`.
    pub fn allows(&self, requested: &Capability) -> bool {
        self.grants.iter().any(|granted| granted.covers(requested))
    }

    /// Iterate over all grants.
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
    fn exact_match_covers() {
        let cap = Capability::FsRead("/etc/hosts".into());
        assert!(cap.covers(&Capability::FsRead("/etc/hosts".into())));
        assert!(!cap.covers(&Capability::FsRead("/etc/passwd".into())));
    }

    #[test]
    fn glob_prefix_covers() {
        let cap = Capability::FsWrite("/workspace/*".into());
        assert!(cap.covers(&Capability::FsWrite("/workspace/src/main.rs".into())));
        assert!(!cap.covers(&Capability::FsWrite("/etc/shadow".into())));
    }

    #[test]
    fn glob_suffix_covers() {
        let cap = Capability::NetConnect("*.github.com".into());
        assert!(cap.covers(&Capability::NetConnect("api.github.com".into())));
        assert!(!cap.covers(&Capability::NetConnect("github.io".into())));
    }

    #[test]
    fn bare_star_covers_everything() {
        let cap = Capability::NetConnect("*".into());
        assert!(cap.covers(&Capability::NetConnect("anything.example".into())));
    }

    #[test]
    fn different_variants_never_cover() {
        let read = Capability::FsRead("/workspace/*".into());
        assert!(!read.covers(&Capability::FsWrite("/workspace/a".into())));
    }

    #[test]
    fn set_is_deny_by_default() {
        let set = CapabilitySet::new();
        assert!(!set.allows(&Capability::NetConnect("example.com".into())));
    }

    #[test]
    fn set_allows_covered_request() {
        let set: CapabilitySet = [Capability::NetConnect("*.github.com".into())]
            .into_iter()
            .collect();
        assert!(set.allows(&Capability::NetConnect("api.github.com".into())));
        assert!(!set.allows(&Capability::NetConnect("example.com".into())));
    }
}
