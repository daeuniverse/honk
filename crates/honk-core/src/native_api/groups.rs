//! Source-owned restricted RFC 6902 group edits; selection remains runtime state.

use crate::observe::catalog::CatalogIdentity;
use axum::{
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use honk_config::{
    Config,
    group::Group,
    parser::source_edit::{GroupField, StaticGroupMember},
};
use honk_outbound::group::GroupMember;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use super::{
    ApiError, ErrorCode, NativeState, config, operations::OperationKind, parse_query,
    types::RequestId,
};

fn normalized_check_url(value: &str) -> Option<String> {
    honk_config::check::decode_http_check_target(value, false)
        .ok()
        .map(|target| crate::observe::catalog::probed_url(&target))
}

pub(super) const MAX_PATCH_OPERATIONS: usize = 32;

/// Patchable group settings, their wire names, JSON pointers and source edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum PatchField {
    Policy = 0,
    Default = 1,
    Final = 2,
    Tolerance = 3,
    IdleTimeout = 4,
    Interrupt = 5,
    CheckUrl = 6,
    Exit = 7,
    Name = 8,
    Members = 9,
    TcpUdpAffinity = 10,
}

impl PatchField {
    pub(super) const ALL: [Self; 11] = [
        Self::Policy,
        Self::Default,
        Self::Final,
        Self::Tolerance,
        Self::IdleTimeout,
        Self::Interrupt,
        Self::CheckUrl,
        Self::Exit,
        Self::Name,
        Self::Members,
        Self::TcpUdpAffinity,
    ];

    pub(super) const fn wire_name(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Default => "default_member_id",
            Self::Final => "final_outbound",
            Self::Tolerance => "tolerance",
            Self::IdleTimeout => "idle_timeout",
            Self::Interrupt => "interrupt_connections",
            Self::TcpUdpAffinity => "tcp_udp_affinity",
            Self::CheckUrl => "check_url",
            Self::Exit => "exit",
            Self::Name => "name",
            Self::Members => "member_ids",
        }
    }

    const fn pointer(self) -> &'static str {
        match self {
            Self::Policy => "/policy",
            Self::Default => "/config/default_member_id",
            Self::Final => "/config/final_outbound",
            Self::Tolerance => "/config/tolerance",
            Self::IdleTimeout => "/config/idle_timeout",
            Self::Interrupt => "/config/interrupt_connections",
            Self::TcpUdpAffinity => "/config/tcp_udp_affinity",
            Self::CheckUrl => "/config/check_url",
            Self::Exit => "/config/exit",
            Self::Name => "/name",
            Self::Members => "/config/member_ids",
        }
    }

    const fn source_field(self) -> Option<GroupField> {
        match self {
            Self::Policy => Some(GroupField::Policy),
            Self::Default => Some(GroupField::Default),
            Self::Final => Some(GroupField::Final),
            Self::Tolerance => Some(GroupField::Tolerance),
            Self::IdleTimeout => Some(GroupField::IdleTimeout),
            Self::Interrupt => Some(GroupField::InterruptConnections),
            Self::TcpUdpAffinity => Some(GroupField::TcpUdpAffinity),
            Self::CheckUrl => Some(GroupField::CheckUrl),
            Self::Exit => Some(GroupField::Exit),
            Self::Name | Self::Members => None,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }

    fn from_pointer(pointer: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|field| field.pointer() == pointer)
    }
}

const MAX_CHECK_URL_BYTES: usize = 2048;

pub(super) struct GroupPatch {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) revision: String,
    pub(super) expected: Result<config::IfMatch, ApiError>,
    group: Group,
    members: Vec<(String, String)>,
    active: Arc<Config>,
    identity: Arc<CatalogIdentity>,
    operations: Result<Vec<(PatchField, PatchOp)>, ApiError>,
}

#[derive(Debug)]
pub(super) struct GroupChanges<'a> {
    pub(super) fields: Vec<(GroupField, Option<String>)>,
    pub(super) rename: Option<String>,
    pub(super) members: Option<StaticMembers<'a>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum MemberKey {
    Node(uuid::Uuid),
    Group(String),
}

#[derive(Debug)]
pub(super) struct StaticMembers<'a> {
    pub(super) filters: Vec<StaticGroupMember<'a>>,
    pub(super) expected: MemberExpectation,
}

#[derive(Debug)]
pub(super) struct MemberExpectation {
    keys: HashSet<MemberKey>,
    default: Option<(MemberKey, String)>,
}

impl MemberExpectation {
    pub(super) fn check(&self, candidate: &Config, name: &str) -> Result<(), ApiError> {
        let groups = honk_outbound::group::GroupManager::effective_groups(&candidate.groups);
        let group = groups.get(name).ok_or_else(member_error)?;
        let actual = group
            .nodes
            .iter()
            .copied()
            .map(MemberKey::Node)
            .chain(group.groups.iter().cloned().map(MemberKey::Group))
            .collect::<HashSet<_>>();
        if actual != self.keys {
            return Err(member_error());
        }
        // GET resolves a named default against nodes first in group order, then child groups.
        let actual_default = group.default.as_ref().and_then(|name| {
            let matching: HashSet<_> = candidate
                .nodes
                .iter()
                .filter(|n| &n.name == name)
                .map(|n| n.id)
                .collect();
            group
                .nodes
                .iter()
                .find(|id| matching.contains(id))
                .copied()
                .map(MemberKey::Node)
                .or_else(|| {
                    group
                        .groups
                        .iter()
                        .find(|g| *g == name)
                        .cloned()
                        .map(MemberKey::Group)
                })
        });
        if actual_default.as_ref() != self.default.as_ref().map(|(key, _)| key) {
            return Err(unsupported_value(PatchField::Default));
        }
        Ok(())
    }
}

pub(super) fn member_error() -> ApiError {
    unsupported_value(PatchField::Members)
}
pub(super) fn rename_error() -> ApiError {
    unsupported_value(PatchField::Name)
}
pub(super) fn protected_reference() -> ApiError {
    unsupported(
        "A referenced configuration source or setting is not writable",
        json!({"field":"name"}),
    )
}

fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid or unsupported group patch",
        None,
    )
}

pub(super) fn read_only() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::CapabilityNotSupported,
        "Group source is not writable",
        None,
    )
}

/// Details name schema fields and paths only; submitted pointers and values
/// and configured member names can hold secrets and are never echoed.
fn unsupported(message: &'static str, details: Value) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::UnsupportedValue,
        message,
        None,
    )
    .with_details(details)
}

fn unsupported_value(field: PatchField) -> ApiError {
    unsupported(
        "Group patch value is unsupported",
        json!({"field": field.wire_name()}),
    )
}

fn tolerance_not_urltest() -> ApiError {
    unsupported(
        "Group tolerance applies only to URLTest groups",
        json!({"field": PatchField::Tolerance.wire_name()}),
    )
}

/// The supported field named by the operation's `key` pointer.
fn field(
    operation: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<PatchField, ApiError> {
    let pointer = operation
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    PatchField::from_pointer(pointer).ok_or_else(|| {
        unsupported(
            "Group patch path is unsupported",
            json!({"field": key, "allowed": PatchField::ALL.map(PatchField::pointer)}),
        )
    })
}

fn integer(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .filter(|value| *value <= super::MAX_SAFE_UINT)
        .or_else(|| {
            value
                .as_f64()
                .filter(|value| {
                    *value >= 0.0 && *value <= super::MAX_SAFE_UINT as f64 && value.fract() == 0.0
                })
                .map(|value| value as u64)
        })
}

/// The stored form of a supported value, as GET reports it.
fn normalized(field: PatchField, value: &Value) -> Option<Value> {
    let valid = match field {
        PatchField::Policy => value.as_object().is_some_and(|policy| {
            policy.len() == 2
                && policy
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| {
                        ["selector", "urltest", "loadbalance", "fallback", "score"].contains(&kind)
                            && policy.get("native").and_then(Value::as_str) == Some(kind)
                    })
        }),
        PatchField::Name => value
            .as_str()
            .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_control)),
        PatchField::Members => value.as_array().is_some_and(|ids| {
            let mut unique = HashSet::with_capacity(ids.len());
            !ids.is_empty()
                && ids.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|id| !id.is_empty() && unique.insert(id))
                })
        }),
        PatchField::Default | PatchField::Final => {
            value.is_null() || value.as_str().is_some_and(|value| !value.is_empty())
        }
        PatchField::Exit => {
            value.is_null()
                || value
                    .as_str()
                    .is_some_and(|name| !name.is_empty() && !name.chars().any(char::is_control))
        }
        PatchField::Tolerance | PatchField::IdleTimeout if !value.is_null() => {
            return integer(value).map(Value::from);
        }
        PatchField::Interrupt | PatchField::TcpUdpAffinity => value.is_null() || value.is_boolean(),
        PatchField::CheckUrl if !value.is_null() => {
            return value.as_str().and_then(check_url).map(Value::from);
        }
        PatchField::Tolerance | PatchField::IdleTimeout | PatchField::CheckUrl => true,
    };
    valid.then(|| value.clone())
}

/// The contract's SafeHttpUrl in the normalized form the probe sends: health
/// checks split on commas and the source edit needs a usable quote.
fn check_url(value: &str) -> Option<String> {
    let rest = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('@')
        || value
            .chars()
            .any(|char| char.is_whitespace() || char.is_control())
    {
        return None;
    }
    normalized_check_url(value).filter(|url| {
        url.len() <= MAX_CHECK_URL_BYTES
            && !url.contains(',')
            && !(url.contains('\'') && url.contains('"'))
    })
}

enum PatchOp {
    Add(Value),
    Replace(Value),
    Test(Value),
    Remove,
    Copy(PatchField),
    Move(PatchField),
}

/// The body checks that precede the `If-Match` comparison: a non-empty array
/// within the operation limit whose operations name a known `op`, their
/// required members and supported paths.
fn operation_list(value: Value) -> Result<Vec<(PatchField, PatchOp)>, ApiError> {
    let Value::Array(operations) = value else {
        return Err(invalid());
    };
    if operations.is_empty() {
        return Err(invalid());
    }
    if operations.len() > MAX_PATCH_OPERATIONS {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::RequestTooLarge,
            "Group patch operation limit exceeded",
            None,
        ));
    }
    operations
        .into_iter()
        .map(|operation| {
            let Value::Object(mut fields) = operation else {
                return Err(invalid());
            };
            let op = fields.remove("op").ok_or_else(invalid)?;
            let mut with_value = |make: fn(Value) -> PatchOp| {
                let value = fields.remove("value").ok_or_else(invalid)?;
                Ok((field(&fields, "path")?, make(value)))
            };
            match op.as_str() {
                Some("add") => with_value(PatchOp::Add),
                Some("replace") => with_value(PatchOp::Replace),
                Some("test") => with_value(PatchOp::Test),
                Some("remove") => Ok((field(&fields, "path")?, PatchOp::Remove)),
                Some("copy") => Ok((
                    field(&fields, "path")?,
                    PatchOp::Copy(field(&fields, "from")?),
                )),
                Some("move") => Ok((
                    field(&fields, "path")?,
                    PatchOp::Move(field(&fields, "from")?),
                )),
                _ => Err(invalid()),
            }
        })
        .collect()
}

impl GroupPatch {
    /// Surface a malformed operation before comparing the accepted revision.
    pub(super) fn validate_shape(&self) -> Result<(), ApiError> {
        self.operations.as_ref().map(|_| ()).map_err(Clone::clone)
    }
}

impl<'a> StaticMembers<'a> {
    fn resolve(
        active: &'a Config,
        identity: &'a CatalogIdentity,
        group_name: &str,
        ids: &[Value],
        default: Option<&str>,
    ) -> Result<Self, ApiError> {
        let nodes: HashMap<_, _> = active.nodes.iter().map(|n| (n.id, n)).collect();
        let mut counts = HashMap::new();
        for node in &active.nodes {
            *counts.entry(node.name.as_str()).or_insert(0usize) += 1;
        }
        let groups: HashMap<_, _> = identity
            .groups
            .iter()
            .map(|(name, id)| (id.as_str(), name))
            .collect();
        let tags: HashMap<_, _> = active
            .subscriptions
            .iter()
            .map(|s| (s.id, &s.name))
            .collect();
        let mut members = StaticMembers {
            filters: Vec::with_capacity(ids.len()),
            expected: MemberExpectation {
                keys: HashSet::with_capacity(ids.len()),
                default: None,
            },
        };
        for value in ids {
            let id = value.as_str().ok_or_else(member_error)?;
            let uuid = uuid::Uuid::parse_str(id).map_err(|_| member_error())?;
            let (key, name, filter) = match (nodes.get(&uuid), groups.get(id)) {
                (Some(&node), None) => {
                    let name = &node.name;
                    let filter = if counts[name.as_str()] == 1 {
                        StaticGroupMember::Node(name)
                    } else if let Some(owner) = node.subscription_id {
                        StaticGroupMember::Subscription {
                            tag: tags.get(&owner).copied().ok_or_else(member_error)?.as_str(),
                            name,
                        }
                    } else {
                        StaticGroupMember::Inline(name)
                    };
                    (MemberKey::Node(uuid), name, filter)
                }
                (None, Some(&name)) if name != group_name => (
                    MemberKey::Group(name.clone()),
                    name,
                    StaticGroupMember::Group(name),
                ),
                _ => return Err(member_error()),
            };
            if default == Some(id) {
                members.expected.default = Some((key.clone(), name.clone()));
            }
            if !members.expected.keys.insert(key) {
                return Err(member_error());
            }
            members.filters.push(filter);
        }
        if default.is_some() && members.expected.default.is_none() {
            return Err(unsupported_value(PatchField::Default));
        }
        Ok(members)
    }
}

fn value_contains_secret(value: &Value, secrets: &super::secrets::ListenerSecrets) -> bool {
    match value {
        Value::String(text) => secrets.contains(text),
        Value::Array(items) => items
            .iter()
            .any(|item| value_contains_secret(item, secrets)),
        Value::Object(map) => map
            .values()
            .any(|item| value_contains_secret(item, secrets)),
        _ => false,
    }
}

fn secret_refusal() -> ApiError {
    config::denied().with_reason(super::types::WriteRefusal::ListenerSecretInContent)
}

impl GroupPatch {
    fn resolve_default_member(&self, value: &Value) -> Result<String, ApiError> {
        let id = value.as_str().ok_or_else(invalid)?;
        let (_, name) = self
            .members
            .iter()
            .find(|(member, _)| member == id)
            .ok_or_else(|| {
                unsupported(
                    "Group default member is not a direct member",
                    json!({"field": PatchField::Default.wire_name()}),
                )
            })?;
        // Dae defaults are names: reject identities shadowed by an earlier same-name member.
        if self
            .members
            .iter()
            .find(|(_, member)| member == name)
            .map(|(member, _)| member.as_str())
            != Some(id)
        {
            return Err(unsupported(
                "Group default member shares its name with an earlier member",
                json!({"field": PatchField::Default.wire_name()}),
            ));
        }
        Ok(name.clone())
    }

    pub(super) fn changes(
        &self,
        secrets: &super::secrets::ListenerSecrets,
    ) -> Result<GroupChanges<'_>, ApiError> {
        let policy = serde_json::to_value(self.group.policy).map_err(|_| invalid())?;
        let default = self
            .group
            .default
            .as_ref()
            .and_then(|name| self.members.iter().find(|(_, member)| member == name))
            .map(|(id, _)| id);
        let initial = [
            json!({"kind":policy,"native":policy}),
            json!(default),
            json!(self.group.final_outbound),
            json!(crate::observe::catalog::tolerance(&self.group)),
            json!(self.group.idle_timeout),
            json!(crate::observe::catalog::interrupt_connections(&self.group)),
            json!(crate::observe::catalog::check_url(&self.group)),
            json!(self.group.exit),
            json!(self.name),
            Value::Array(
                self.members
                    .iter()
                    .map(|(id, _)| Value::String(id.clone()))
                    .collect(),
            ),
            json!(crate::observe::catalog::tcp_udp_affinity(&self.group)),
        ];
        let mut values = initial.clone().map(Some);
        let operations = self.operations.as_ref().map_err(Clone::clone)?;
        let mut materialize = false;
        let rejected = |op: &PatchOp, path: PatchField| {
            // Without a policy write the group cannot become URLTest, so any
            // tolerance write fails on the policy rule whatever its value.
            let never_urltest = || {
                initial[PatchField::Policy.index()]["kind"] != "urltest"
                    && !operations
                        .iter()
                        .any(|(path, _)| *path == PatchField::Policy)
            };
            if path == PatchField::Tolerance && !matches!(op, PatchOp::Test(_)) && never_urltest() {
                tolerance_not_urltest()
            } else {
                unsupported_value(path)
            }
        };
        for (path, op) in operations {
            let path = *path;
            materialize |= path == PatchField::Members && !matches!(op, PatchOp::Test(_));
            match op {
                PatchOp::Add(raw) | PatchOp::Replace(raw) | PatchOp::Test(raw) => {
                    let value = normalized(path, raw).ok_or_else(|| rejected(op, path))?;
                    if !matches!(op, PatchOp::Add(_)) && values[path.index()].is_none() {
                        return Err(invalid());
                    }
                    if matches!(op, PatchOp::Test(_)) {
                        if values[path.index()]
                            .as_ref()
                            .is_some_and(|current| value_contains_secret(current, secrets))
                            || value_contains_secret(raw, secrets)
                            || value_contains_secret(&value, secrets)
                        {
                            return Err(secret_refusal());
                        }
                        if values[path.index()].as_ref() != Some(&value) {
                            return Err(ApiError::new(
                                StatusCode::CONFLICT,
                                ErrorCode::StateConflict,
                                "Group patch test failed",
                                None,
                            ));
                        }
                    } else {
                        if path != PatchField::Name
                            && (value_contains_secret(raw, secrets)
                                || value_contains_secret(&value, secrets))
                        {
                            return Err(secret_refusal());
                        }
                        values[path.index()] = Some(value);
                    }
                }
                PatchOp::Remove => {
                    if matches!(path, PatchField::Name | PatchField::Members) {
                        return Err(unsupported_value(path));
                    }
                    if values[path.index()].take().is_none() {
                        return Err(invalid());
                    }
                }
                PatchOp::Copy(from) | PatchOp::Move(from) => {
                    let from = *from;
                    if matches!(op, PatchOp::Move(_))
                        && from != path
                        && matches!(from, PatchField::Name | PatchField::Members)
                    {
                        return Err(unsupported_value(from));
                    }
                    let value = values[from.index()].as_ref().ok_or_else(invalid)?;
                    if from != path && value_contains_secret(value, secrets) {
                        return Err(secret_refusal());
                    }
                    let value = normalized(path, value).ok_or_else(|| rejected(op, path))?;
                    if matches!(op, PatchOp::Move(_)) {
                        values[from.index()] = None;
                    }
                    values[path.index()] = Some(value);
                }
            }
        }
        let urltest = values[PatchField::Policy.index()]
            .as_ref()
            .and_then(|policy| policy["kind"].as_str())
            == Some("urltest");
        if !urltest
            && values[PatchField::Tolerance.index()]
                .as_ref()
                .is_some_and(|value| {
                    !value.is_null() && *value != initial[PatchField::Tolerance.index()]
                })
        {
            return Err(tolerance_not_urltest());
        }
        let final_name = values[PatchField::Name.index()]
            .as_ref()
            .and_then(Value::as_str)
            .ok_or_else(rename_error)?;
        let rename = if final_name == self.name {
            None
        } else {
            if self.identity.groups.contains_key(final_name)
                || self.active.nodes.iter().any(|n| n.name == final_name)
            {
                return Err(rename_error());
            }
            Some(final_name.to_owned())
        };
        let members = if materialize {
            Some(StaticMembers::resolve(
                &self.active,
                &self.identity,
                &self.name,
                values[PatchField::Members.index()]
                    .as_ref()
                    .and_then(Value::as_array)
                    .ok_or_else(member_error)?,
                values[PatchField::Default.index()]
                    .as_ref()
                    .and_then(Value::as_str),
            )?)
        } else {
            None
        };
        let fields = PatchField::ALL
            .into_iter()
            .filter_map(|patch_field| {
                let source_field = patch_field.source_field()?;
                let index = patch_field.index();
                let value = &values[index];
                if value.as_ref() == Some(&initial[index]) {
                    return None;
                }
                let mapped = match value.as_ref().filter(|value| !value.is_null()) {
                    None => Ok(None),
                    Some(value) if patch_field == PatchField::Policy => value["kind"]
                        .as_str()
                        .map(|kind| Some(kind.to_owned()))
                        .ok_or_else(invalid),
                    Some(value) if patch_field == PatchField::Default => match &members {
                        Some(members) => Ok(members
                            .expected
                            .default
                            .as_ref()
                            .map(|(_, name)| name.clone())),
                        None => self.resolve_default_member(value).map(Some),
                    },
                    Some(value) => Ok(Some(
                        value
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| value.to_string()),
                    )),
                };
                Some(mapped.map(|value| (source_field, value)))
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        if fields
            .iter()
            .any(|(_, value)| value.as_deref().is_some_and(|v| secrets.contains(v)))
            || members.as_ref().is_some_and(|members| {
                members.filters.iter().any(|member| match member {
                    StaticGroupMember::Node(name)
                    | StaticGroupMember::Inline(name)
                    | StaticGroupMember::Group(name) => secrets.contains(name),
                    StaticGroupMember::Subscription { tag, name } => {
                        secrets.contains(tag) || secrets.contains(name)
                    }
                })
            })
        {
            return Err(secret_refusal());
        }
        Ok(GroupChanges {
            fields,
            rename,
            members,
        })
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupCreate {
    pub(super) name: String,
    policy: Value,
    member_ids: Vec<String>,
    #[serde(default, deserialize_with = "super::body::present")]
    exit: Option<String>,
    default_member_id: Option<String>,
    final_outbound: Option<String>,
    tolerance: Option<Value>,
    idle_timeout: Option<Value>,
    interrupt_connections: Option<bool>,
    check_url: Option<String>,
}

impl GroupCreate {
    pub(super) fn contains_secret(&self, secrets: &super::secrets::ListenerSecrets) -> bool {
        [
            Some(self.name.as_str()),
            self.exit.as_deref(),
            self.final_outbound.as_deref(),
            self.check_url.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|value| secrets.contains(value))
            || value_contains_secret(&self.policy, secrets)
    }

    pub(super) fn append(
        self,
        main: &honk_config::parser::SourceSnapshot,
        active: &Config,
        identity: &CatalogIdentity,
    ) -> Result<(String, String, MemberExpectation), ApiError> {
        if self.name.trim().is_empty()
            || self.name.chars().any(char::is_control)
            || matches!(self.name.as_str(), "direct" | "block")
        {
            return Err(invalid());
        }
        if active.groups.iter().any(|group| group.name == self.name)
            || active.nodes.iter().any(|node| node.name == self.name)
        {
            return Err(super::management::conflict());
        }
        let ids = Value::from(self.member_ids);
        let ids = normalized(PatchField::Members, &ids).ok_or_else(invalid)?;
        let members = StaticMembers::resolve(
            active,
            identity,
            &self.name,
            ids.as_array().expect("normalized member list"),
            self.default_member_id.as_deref(),
        )?;
        let policy = normalized(PatchField::Policy, &self.policy)
            .ok_or_else(|| unsupported_value(PatchField::Policy))?;
        let policy = policy["kind"].as_str().expect("normalized policy");
        if self.tolerance.is_some() && policy != "urltest" {
            return Err(tolerance_not_urltest());
        }
        let mut fields = vec![(GroupField::Policy, policy.to_owned())];
        if let Some((_, name)) = &members.expected.default {
            fields.push((GroupField::Default, name.clone()));
        }
        for (field, value) in [
            (PatchField::Final, self.final_outbound.map(Value::String)),
            (PatchField::Exit, self.exit.map(Value::String)),
            (PatchField::Tolerance, self.tolerance),
            (PatchField::IdleTimeout, self.idle_timeout),
            (
                PatchField::Interrupt,
                self.interrupt_connections.map(Value::Bool),
            ),
            (PatchField::CheckUrl, self.check_url.map(Value::String)),
        ] {
            if let Some(value) = value {
                let value = normalized(field, &value).ok_or_else(|| unsupported_value(field))?;
                fields.push((
                    field.source_field().expect("group scalar"),
                    match value {
                        Value::String(s) => s,
                        other => other.to_string(),
                    },
                ));
            }
        }
        let content = main
            .append_group_source(&self.name, &fields, &members.filters)
            .map_err(|error| {
                if error.is_size_limit() {
                    config::too_large()
                } else {
                    super::management::unsupported_value(
                        "The main source cannot represent this group",
                        json!({"resource":"/groups"}),
                    )
                }
            })?;
        Ok((content, self.name, members.expected))
    }
}

pub(super) async fn patch(
    state: &NativeState,
    group_id: &str,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    let service = &state.observation.configuration;
    if let Some(reason) = service.write_refusal() {
        return Err(read_only().with_reason(reason));
    }
    if config::request_header(&request, "content-type")?
        .and_then(|value| value.split(';').next())
        .is_none_or(|value| {
            !value
                .trim()
                .eq_ignore_ascii_case("application/json-patch+json")
        })
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::UnsupportedMediaType,
            "Expected application/json-patch+json",
            None,
        ));
    }
    let expected = config::IfMatch::from_request(&request).and_then(|condition| {
        condition.ok_or_else(|| {
            ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                ErrorCode::PreconditionRequired,
                "A strong group revision is required",
                None,
            )
        })
    });
    let key = config::request_header(&request, "idempotency-key")?.map(str::to_owned);
    let path = request.uri().path().to_owned();
    let bytes = super::body::buffered(request.into_body()).await;
    let operations = super::body::value(&bytes, invalid)?;
    let reservation = state.observation.operations.reserve(
        state.principal(),
        "PATCH",
        &path,
        key.as_deref(),
        &bytes,
        OperationKind::GroupUpdate,
    )?;
    let admission = reservation.admission();
    if reservation.fresh {
        let captured = async {
            let _backend = state.backend.read().await;
            let current = state.published.load();
            let config = &current.config;
            let identity = current.catalog.clone().expect("attached observation");
            let name = identity.group_name(group_id).ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    ErrorCode::ResourceNotFound,
                    "Group was not found",
                    None,
                )
            })?;
            let manager = current.group_manager.clone();
            let group = manager.group(name).ok_or_else(invalid)?.clone();
            let members = manager
                .group_members(name)
                .filter_map(|member| match member {
                    GroupMember::Node(node) => Some((node.id.to_string(), node.name.clone())),
                    GroupMember::Group(group) => identity
                        .groups
                        .get(&group.name)
                        .map(|id| (id.clone(), group.name.clone())),
                })
                .collect();
            let name = name.to_owned();
            Ok::<_, ApiError>(GroupPatch {
                id: group_id.to_owned(),
                name,
                revision: service.sources.revision().ok_or_else(invalid)?,
                expected,
                group,
                members,
                active: Arc::clone(config),
                identity,
                operations: operation_list(operations),
            })
        }
        .await;
        match captured {
            Ok(patch) => service.enqueue_group_patch(
                patch,
                Arc::clone(&state.observation.core.catalog),
                reservation,
            )?,
            Err(error) => {
                state.observation.operations.reject(&reservation.id, error);
            }
        }
    }
    Ok(admission.await?.into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionBody {
    member_id: String,
    network: NetworkChoice,
}

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum NetworkChoice {
    Tcp,
    Udp,
    Both,
}

pub(super) async fn select(
    state: &NativeState,
    group_id: &str,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    state.require_running()?;
    config::json_type(&request)?;
    if config::request_header(&request, "idempotency-key")?.is_some_and(str::is_empty) {
        return Err(invalid());
    }
    let bytes = super::body::buffered(request.into_body()).await;
    let body: SelectionBody = super::body::decode(&bytes, invalid)?;
    if body.member_id.is_empty() || body.member_id.len() > 256 {
        return Err(invalid());
    }
    let networks = body.network.into();
    let (revision, interrupted, source, _) = apply_selection(
        state,
        crate::control::client::IdentitySelection {
            group_id: group_id.to_owned(),
            member_id: Some(body.member_id.clone()),
            networks,
        }
        .into(),
        id,
    )
    .await?;
    Ok(axum::Json(json!({"group_id":group_id,"member_id":body.member_id,"network":body.network,"source":source,"selection_revision":format!("{}:selection:{}",state.instance_id,revision),"connections_interrupted":interrupted})).into_response())
}

/// Unpin an automatic group; a Selector has no override to clear.
pub(super) async fn clear_override(
    state: &NativeState,
    group_id: &str,
    uri: &axum::http::Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["network"], id)?;
    let network = match query.get("network").map(String::as_str) {
        None | Some("both") => NetworkChoice::Both,
        Some("tcp") => NetworkChoice::Tcp,
        Some("udp") => NetworkChoice::Udp,
        Some(_) => return Err(super::invalid_query(id)),
    };
    state.require_running()?;
    let (revision, interrupted, _, selection) = apply_selection(
        state,
        crate::control::client::IdentitySelection {
            group_id: group_id.to_owned(),
            networks: network.into(),
            member_id: None,
        }
        .into(),
        id,
    )
    .await?;
    Ok(axum::Json(json!({"group_id":group_id,"network":network,"selection_revision":format!("{}:selection:{}",state.instance_id,revision),"connections_interrupted":interrupted,"selection":selection})).into_response())
}

async fn apply_selection(
    state: &NativeState,
    request: crate::control::client::SelectionRequest,
    id: &RequestId,
) -> Result<crate::control::client::SelectionResult, ApiError> {
    crate::control::ControlClient::new(state.control_tx.clone())
        .select(request)
        .await
        .map_err(|reason| {
            let (status, code) = match reason {
                crate::control::client::ControlError::NotFound => {
                    (StatusCode::NOT_FOUND, ErrorCode::ResourceNotFound)
                }
                crate::control::client::ControlError::Unsupported => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::UnsupportedValue,
                ),
                crate::control::client::ControlError::Conflict => {
                    (StatusCode::CONFLICT, ErrorCode::StateConflict)
                }
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::TemporarilyUnavailable,
                ),
            };
            super::error(
                status,
                code,
                "Selection transition could not be confirmed",
                id,
            )
        })
}

impl From<NetworkChoice> for honk_outbound::group::SelectorNetworks {
    fn from(network: NetworkChoice) -> Self {
        match network {
            NetworkChoice::Tcp => Self::Tcp,
            NetworkChoice::Udp => Self::Udp,
            NetworkChoice::Both => Self::Both,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::secrets::ListenerSecrets;
    use super::*;
    use crate::observe::catalog::Catalog;

    fn changes(patch: &GroupPatch) -> Result<GroupChanges<'_>, ApiError> {
        patch.changes(&ListenerSecrets::empty())
    }

    fn request(operations: Value) -> GroupPatch {
        let active = Arc::new(Config::default());
        let catalog = Catalog::from(active.as_ref());
        GroupPatch {
            id: "group".into(),
            name: "G".into(),
            revision: "r".into(),
            expected: Ok(config::IfMatch::Tags(vec!["r".into()])),
            group: Group {
                policy: honk_config::group::GroupPolicy::URLTest,
                own: honk_config::group::OwnOptions {
                    tolerance: true,
                    ..Default::default()
                },
                ..Group::default()
            },
            members: vec![("node".into(), "A".into())],
            active,
            identity: catalog.snapshot(),
            operations: operation_list(operations),
        }
    }

    #[test]
    fn sequential_patch_move_copy_test_and_failure_are_atomic() {
        let patch = request(json!([
            {"op":"test","path":"/config/tolerance","value":50.0},
            {"op":"copy","from":"/config/tolerance","path":"/config/idle_timeout"},
            {"op":"move","from":"/config/idle_timeout","path":"/config/tolerance"},
            {"op":"add","path":"/config/default_member_id","value":"node"}
        ]));
        assert_eq!(
            changes(&patch).unwrap().fields,
            vec![
                (GroupField::Default, Some("A".into())),
                (GroupField::IdleTimeout, None)
            ]
        );
        for operations in [
            json!([{"op":"replace","path":"/config/tolerance","value":9},{"op":"test","path":"/config/tolerance","value":50}]),
            json!([{"op":"remove","path":"/config/tolerance"},{"op":"replace","path":"/config/tolerance","value":1}]),
            json!([{"op":"copy","path":"/policy","from":"/config/tolerance"}]),
            json!([{"op":"replace","path":"/config/check_url","value":"localhost/"}]),
            json!([{"op":"replace","path":"/config/tolerance","value":0.5}]),
            json!(vec![
                json!({"op":"test","path":"/config/tolerance","value":50});
                33
            ]),
        ] {
            assert!(changes(&request(operations)).is_err());
        }
    }

    #[test]
    fn operation_members_outside_the_operation_are_ignored() {
        let patch = request(json!([
            {"op":"test","path":"/config/tolerance","value":50,"comment":"current"},
            {"op":"copy","from":"/config/tolerance","path":"/config/idle_timeout","value":1},
            {"op":"remove","path":"/config/final_outbound","from":"/policy"},
            {"op":"replace","path":"/config/tolerance","value":60,"x":null}
        ]));
        assert_eq!(
            changes(&patch).unwrap().fields,
            vec![
                (GroupField::Final, None),
                (GroupField::Tolerance, Some("60".into())),
                (GroupField::IdleTimeout, Some("50".into()))
            ]
        );
        for operations in [
            json!([{"op":"replace","path":"/config/tolerance","comment":"no value"}]),
            json!([{"op":"copy","path":"/config/idle_timeout","value":1}]),
        ] {
            assert_eq!(
                changes(&request(operations)).unwrap_err().status,
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[test]
    fn unsupported_errors_name_the_schema_field_but_not_submitted_or_configured_values() {
        let score = |operations: Value| {
            let mut patch = request(operations);
            patch.group.policy = honk_config::group::GroupPolicy::Score;
            patch
        };
        let mut shadowed =
            request(json!([{"op":"replace","path":"/config/default_member_id","value":"second"}]));
        shadowed.members = vec![
            ("first".into(), "PRIVATE".into()),
            ("second".into(), "PRIVATE".into()),
        ];
        let allowed =
            |field| json!({"field":field,"allowed":PatchField::ALL.map(PatchField::pointer)});
        for (patch, message, details) in [
            (
                request(json!([{"op":"replace","path":"/config/PRIVATE","value":1}])),
                "Group patch path is unsupported",
                allowed("path"),
            ),
            (
                request(json!([{"op":"copy","from":"/PRIVATE","path":"/config/tolerance"}])),
                "Group patch path is unsupported",
                allowed("from"),
            ),
            (
                request(
                    json!([{"op":"replace","path":"/config/check_url","value":"https://u:PRIVATE@example.test/"}]),
                ),
                "Group patch value is unsupported",
                json!({"field":"check_url"}),
            ),
            (
                request(json!([{"op":"copy","path":"/policy","from":"/config/tolerance"}])),
                "Group patch value is unsupported",
                json!({"field":"policy"}),
            ),
            (
                score(json!([{"op":"replace","path":"/config/tolerance","value":100}])),
                "Group tolerance applies only to URLTest groups",
                json!({"field":"tolerance"}),
            ),
            (
                score(json!([{"op":"replace","path":"/config/tolerance","value":"PRIVATE"}])),
                "Group tolerance applies only to URLTest groups",
                json!({"field":"tolerance"}),
            ),
            (
                score(json!([{"op":"test","path":"/config/tolerance","value":"PRIVATE"}])),
                "Group patch value is unsupported",
                json!({"field":"tolerance"}),
            ),
            (
                score(json!([
                    {"op":"replace","path":"/config/tolerance","value":"PRIVATE"},
                    {"op":"replace","path":"/policy","value":{"kind":"urltest","native":"urltest"}}
                ])),
                "Group patch value is unsupported",
                json!({"field":"tolerance"}),
            ),
            (
                request(
                    json!([{"op":"replace","path":"/config/default_member_id","value":"PRIVATE"}]),
                ),
                "Group default member is not a direct member",
                json!({"field":"default_member_id"}),
            ),
            (
                shadowed,
                "Group default member shares its name with an earlier member",
                json!({"field":"default_member_id"}),
            ),
        ] {
            let error = serde_json::to_value(changes(&patch).unwrap_err()).unwrap();
            assert_eq!(error["error"]["code"], "unsupported_value");
            assert_eq!(error["error"]["message"], message);
            assert_eq!(error["error"]["details"], details);
            assert!(!error.to_string().contains("PRIVATE"), "{error}");
        }
    }

    #[test]
    fn check_url_patch_accepts_safe_http_urls_and_null() {
        let change = |value: Value| {
            changes(&request(
                json!([{"op":"replace","path":"/config/check_url","value":value}]),
            ))
            .map(|c| c.fields)
        };
        for (url, written) in [
            ("https://www.gstatic.com/generate_204", None),
            ("http://127.0.0.1:8080/probe?x=1", None),
            ("https://[::1]/a@b", None),
            ("https://example.test/it's", None),
            ("http://example.test", Some("http://example.test/")),
            (
                "https://example.test/p#frag",
                Some("https://example.test/p"),
            ),
            ("http://Example.Test:80/x", Some("http://example.test/x")),
            ("http://example.test?x", Some("http://example.test/?x")),
        ] {
            assert_eq!(
                change(json!(url)).unwrap(),
                vec![(GroupField::CheckUrl, Some(written.unwrap_or(url).into()))]
            );
        }
        assert!(change(Value::Null).unwrap().is_empty());
        let long = format!("https://example.test/{}", "a".repeat(2048));
        for url in [
            "ftp://example.test/",
            "https://user:pass@example.test/",
            "https://user@example.test/",
            "example.test/generate_204",
            "HTTPS://example.test/",
            "https:///path",
            "https://a.test/,https://b.test/",
            " https://example.test/",
            "https://example.test/a\u{a0}b",
            "https://example.test/a\u{85}b",
            "https://example.test/'\"",
            long.as_str(),
        ] {
            assert!(change(json!(url)).is_err(), "{url}");
        }
        assert!(change(json!(204)).is_err());
    }

    #[test]
    fn check_url_test_compares_the_catalog_form() {
        let mut patch = request(json!([
            {"op":"test","path":"/config/check_url","value":"http://example.test/"},
            {"op":"remove","path":"/config/check_url"}
        ]));
        patch.group.check_url = Some("example.test".into());
        assert_eq!(
            changes(&patch).unwrap().fields,
            vec![(GroupField::CheckUrl, None)]
        );
        patch.operations = operation_list(
            json!([{"op":"replace","path":"/config/check_url","value":"http://example.test/"}]),
        );
        assert!(changes(&patch).unwrap().fields.is_empty());
    }

    #[test]
    fn tolerance_patch_applies_only_to_urltest() {
        let score = |operations: Value| {
            let mut patch = request(operations);
            patch.group.policy = honk_config::group::GroupPolicy::Score;
            changes(&patch).map(|c| c.fields)
        };
        let to_score =
            json!({"op":"replace","path":"/policy","value":{"kind":"score","native":"score"}});
        let to_urltest =
            json!({"op":"replace","path":"/policy","value":{"kind":"urltest","native":"urltest"}});
        assert!(
            score(json!([{"op":"test","path":"/config/tolerance","value":null}]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            score(json!([{"op":"remove","path":"/config/tolerance"}])).unwrap(),
            vec![(GroupField::Tolerance, None)]
        );
        assert_eq!(
            changes(&request(
                json!([to_score, {"op":"remove","path":"/config/tolerance"}])
            ))
            .unwrap()
            .fields,
            vec![
                (GroupField::Policy, Some("score".into())),
                (GroupField::Tolerance, None)
            ]
        );
        assert_eq!(
            score(json!([to_urltest, {"op":"replace","path":"/config/tolerance","value":100}]))
                .unwrap(),
            vec![
                (GroupField::Policy, Some("urltest".into())),
                (GroupField::Tolerance, Some("100".into()))
            ]
        );
        for patch in [
            score(json!([{"op":"replace","path":"/config/tolerance","value":100}])),
            score(json!([{"op":"add","path":"/config/tolerance","value":0}])),
            changes(&request(
                json!([to_score, {"op":"replace","path":"/config/tolerance","value":100}]),
            ))
            .map(|c| c.fields),
        ] {
            assert!(patch.is_err());
        }
    }
}
