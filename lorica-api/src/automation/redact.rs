// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! What the automation plane withholds from the management plane's
//! views before a row crosses to a token (fix pass of Story 11.4,
//! 2026-09-30).
//!
//! # Why a second pass over views that are otherwise answered unchanged
//!
//! [`super::read`] answers the management plane's own rows so the two
//! surfaces cannot drift on what a row carries. That property is also
//! how a secret crossed: the management route view carries
//! `proxy_headers` with their values, because the dashboard edits them,
//! and a static header map to the upstream is exactly where an operator
//! puts an upstream credential (`write.rs` refuses a token writing it
//! for that reason). A token reading routes read the credential, and on
//! a hosted model it left the node on the first `lorica_routes` call.
//!
//! So the plane keeps the rows and withholds the VALUES that can carry a
//! credential, replacing each with [`REDACTED`] and keeping every key:
//!
//! - a route's `proxy_headers`: each header's value, names kept;
//! - a route's `header_rules`: each rule's `value`, its header name,
//!   match type and backends kept, since the value a routing rule
//!   matches is where a shared secret between a client and its canary
//!   goes;
//! - a route's `forward_auth.address`: the URL's userinfo and every
//!   query value, since an authentication endpoint is addressed with
//!   whatever the verifier needs;
//! - a backend's probe path, the typed `health_check.path` and the
//!   deprecated `health_check_path` alike: every query value;
//! - a backend's custom health-check payload, `health_check.send` of a
//!   `tcp_send_expect` check (Story 12.7, D-8): the whole payload,
//!   answered as `{"text": "[redacted]"}` so the row still decodes. A
//!   payload is where an operator who did not read the docs puts a
//!   credential (`AUTH <password>`). Its `expect` and a template are
//!   not withheld: they are what the backend answers, or bytes the
//!   release ships. The management plane withholds it from a Viewer
//!   session with the same function ([`health_check_payload_withheld`]);
//! - an access-log row's `path`: every query value and the fragment;
//! - a route's or a backend's `managed_by.environment`, unless the
//!   reader may look that environment up
//!   ([`super::environments::environments_visible_to`]), and with it
//!   every field the environment resource derives from that name
//!   ([`ENVIRONMENT_NAMED_FIELDS`]).
//!
//! Two things are withheld whole, key and value. A certificate's
//! [`ADCS_INTERNAL_FIELDS`], the authority id, the template and the
//! authority's request identifier (Epic 13). They are internal PKI
//! detail no token caller needs: a token cannot issue or renew an AD
//! CS certificate, and `source` and `subject`, which stay, say what a
//! certificate is. A field that answers no caller's need is not
//! published (the Epic 10 and 11 rule). And a certificate's
//! [`DASHBOARD_ONLY_CERTIFICATE_FIELDS`], which only the dashboard
//! reads.
//!
//! The mask applies wherever the automation plane or the MCP server
//! answers such a row: the read listings, and every write answer and
//! preview. A preview's list of changed fields is computed on the
//! masked views, so it names no field whose only change is a withheld
//! value. The log sinks are unchanged: they are an operator's own
//! export, not a model's input.
//!
//! The management plane withholds the same values from a session below
//! Operator (since 1.12.1): a Viewer reads routes, backends, probes,
//! load test configurations and the notification history through
//! [`route_row`], [`query_values`], [`url_secrets`], [`urls_in`] and
//! [`health_check_payload_withheld`]. An Operator edits those values and
//! reads them whole. A management write that sends the mask back as a
//! route's value is refused ([`refuse_masked_route_values`]) rather than
//! restored: its caller may read the value, so the mask is a mistake.
//!
//! # A masked header-rule value may be sent back
//!
//! `header_rules` is a field the config tier writes, and a patch that
//! names it replaces the whole list, so a model that read the rules,
//! changed one backend and wrote the list back would have stored the
//! mask as the match value of every other rule. The write surface
//! therefore reads a rule whose `value` is exactly [`REDACTED`] as
//! "keep the value stored for this rule" ([`restore_header_rule_values`]),
//! and never stores the marker. The rule it keeps the value of is the
//! stored rule at the same position with the same header name (case
//! aside) and the same match type: position alone would hand one
//! rule's secret to a different header after a reorder, and a name
//! alone is ambiguous when two rules test one header. A marker with no
//! such stored rule, on a create, a rule added, moved or retyped, is
//! refused and names the rule by its position, so the caller sends the
//! value itself.
//!
//! # A masked health-check path may be sent back
//!
//! The probe path (`health_check.path`, or the deprecated
//! `health_check_path`) is a field the config tier writes too, and a
//! model that copies a listed backend into an update or a create sends
//! the mask back as the probe's query. Stored, the marker replaced the
//! probe's credential and the backend failed its health checks. So a
//! path carrying [`REDACTED`] is read as "keep the stored path" when it
//! is exactly the stored path as this plane answered it
//! ([`restore_health_check_path`]), and refused otherwise, a create
//! included, so the caller sends the path itself.
//!
//! # A masked health-check payload may be sent back
//!
//! The same holds for a custom check's `send`, on every plane: a
//! check whose `send` is the mask keeps the stored check when the whole
//! check is the stored one exactly as this module answers it, and is
//! refused otherwise ([`restore_health_check_payload`]). The management
//! write path runs it too, since a Viewer's masked view can reach an
//! Operator's form, so the mask is never stored whichever plane sent it.
//!
//! # What is not masked, and why
//!
//! A route's `response_headers` go to every visitor, and
//! `mtls.ca_cert_pem` is a public CA certificate. A WAF event carries no URI and no query
//! string, only the span a signature matched, which is the attacker's
//! payload the event exists to show. Basic-auth hashes and certificate
//! key material never enter these views at all.

use axum::Json;
use lorica_config::models::{Backend, HealthCheck, Payload};
use serde_json::Value;

/// What a withheld value reads as.
pub const REDACTED: &str = "[redacted]";

/// `target` with every query-parameter value replaced by [`REDACTED`],
/// names kept, and any fragment replaced whole.
///
/// Nothing is decoded, so a percent-encoded `&` or `=` inside a value
/// (`%26`, `%3D`) stays inside the value it belongs to and is withheld
/// with it, and malformed percent-encoding cannot fail the mask. A
/// parameter with no `=` (`?flag`) is a name and is kept; a repeated
/// name is masked each time; an empty value is masked too, so the
/// answer does not say which values were empty.
///
/// ```
/// use lorica_api::automation::redact::query_values;
/// assert_eq!(
///     query_values("/reset?token=abc&user=bob#top"),
///     "/reset?token=[redacted]&user=[redacted]#[redacted]"
/// );
/// assert_eq!(query_values("/plain/path"), "/plain/path");
/// ```
pub fn query_values(target: &str) -> String {
    let (before_fragment, fragment) = match target.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (target, None),
    };
    let mut masked = match before_fragment.split_once('?') {
        None => before_fragment.to_string(),
        Some((path, query)) => {
            let parameters: Vec<String> = query
                .split('&')
                .map(|parameter| match parameter.split_once('=') {
                    Some((name, _value)) => format!("{name}={REDACTED}"),
                    None => parameter.to_string(),
                })
                .collect();
            format!("{path}?{}", parameters.join("&"))
        }
    };
    if let Some(fragment) = fragment {
        masked.push('#');
        if !fragment.is_empty() {
            masked.push_str(REDACTED);
        }
    }
    masked
}

/// `url` with its userinfo and every query value withheld.
///
/// The authority is what sits between `://` and the first `/`, `?` or
/// `#`; a `@` inside it separates a userinfo, which is replaced whole.
pub fn url_secrets(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, url),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let authority = match authority.rsplit_once('@') {
        Some((_userinfo, host)) => format!("{REDACTED}@{host}"),
        None => authority.to_string(),
    };
    let rest = format!("{authority}{}", query_values(tail));
    match scheme {
        Some(scheme) => format!("{scheme}://{rest}"),
        None => rest,
    }
}

/// `text` with [`url_secrets`] applied to every URL in it: an HTTP
/// client's error quotes the URL it called, credentials included.
///
/// ```
/// use lorica_api::automation::redact::urls_in;
/// assert_eq!(
///     urls_in("timed out for url (http://10.0.0.10/health?key=abc)"),
///     "timed out for url (http://10.0.0.10/health?key=[redacted]"
/// );
/// assert_eq!(urls_in("expected status 200, got 503"), "expected status 200, got 503");
/// ```
pub fn urls_in(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            if word.contains("://") {
                url_secrets(word)
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<String>>()
        .join(" ")
}

/// Replace the string at `row[field]` with `mask` of it, when it is a
/// string.
fn mask_string(row: &mut Value, field: &str, mask: fn(&str) -> String) {
    if let Some(Value::String(text)) = row.get_mut(field) {
        *text = mask(text);
    }
}

/// A route row as the automation plane may answer it.
pub fn route_row(row: &mut Value) {
    if let Some(Value::Object(headers)) = row.get_mut("proxy_headers") {
        for value in headers.values_mut() {
            *value = Value::String(REDACTED.to_string());
        }
    }
    if let Some(Value::Array(rules)) = row.get_mut("header_rules") {
        for rule in rules {
            if let Some(value) = rule.get_mut("value") {
                *value = Value::String(REDACTED.to_string());
            }
        }
    }
    if let Some(forward_auth) = row.get_mut("forward_auth") {
        mask_string(forward_auth, "address", url_secrets);
    }
}

/// The refusal of a write that sends [`REDACTED`] as the value of
/// `field`, on the management plane.
pub(crate) fn mask_refused(field: &str) -> crate::error::ApiError {
    crate::error::ApiError::BadRequest(format!(
        "{field}: `{REDACTED}` stands for a value withheld from its reader and is never stored; \
         send the value itself, or leave the field out of an update to keep the stored one"
    ))
}

/// Refuse a route whose proxy header, header rule value or forward-auth
/// address is, or carries, the mask [`route_row`] answers with. A value
/// `before` already stores as is passes, so such a row still takes every
/// other edit.
///
/// # Errors
///
/// `BadRequest` naming the field; nothing the caller sent is echoed but
/// a header's name.
pub fn refuse_masked_route_values(
    before: Option<&lorica_config::models::Route>,
    after: &mut lorica_config::models::Route,
) -> Result<(), crate::error::ApiError> {
    for (name, value) in &after.proxy_headers {
        let stored = before.and_then(|route| route.proxy_headers.get(name));
        if value == REDACTED && stored != Some(value) {
            return Err(mask_refused(&format!("proxy_headers.{name}")));
        }
    }
    for (position, rule) in after.header_rules.iter().enumerate() {
        let stored = before.is_some_and(|route| {
            route
                .header_rules
                .iter()
                .any(|kept| kept.header_name == rule.header_name && kept.value == rule.value)
        });
        if rule.value == REDACTED && !stored {
            return Err(mask_refused(&format!("header_rules[{position}].value")));
        }
    }
    if let Some(forward_auth) = &after.forward_auth {
        let stored = before
            .and_then(|route| route.forward_auth.as_ref())
            .is_some_and(|kept| kept.address == forward_auth.address);
        if forward_auth.address.contains(REDACTED) && !stored {
            return Err(mask_refused("forward_auth.address"));
        }
    }
    Ok(())
}

/// `after`'s header rules with every [`REDACTED`] value replaced by the
/// value `before` stores for the same rule: the rule at the same
/// position, testing the same header (case aside) with the same match
/// type. `before` is `None` on a create.
///
/// Run by the route write guard under the store lock, on the row the
/// write replaces, so the value put back is the value stored. The match
/// type is part of the identity because the value is validated against
/// it: a stored exact value kept under a regex rule could be a pattern
/// that does not compile.
///
/// # Errors
///
/// `BadRequest` naming the rule by position for a marker no stored rule
/// answers to; nothing the caller sent is echoed.
pub fn restore_header_rule_values(
    before: Option<&lorica_config::models::Route>,
    after: &mut lorica_config::models::Route,
) -> Result<(), crate::error::ApiError> {
    let stored: &[lorica_config::models::HeaderRule] =
        before.map_or(&[], |route| route.header_rules.as_slice());
    for (position, rule) in after.header_rules.iter_mut().enumerate() {
        if rule.value != REDACTED {
            continue;
        }
        let kept = stored.get(position).filter(|kept| {
            kept.header_name.eq_ignore_ascii_case(&rule.header_name)
                && kept.match_type == rule.match_type
        });
        let Some(kept) = kept else {
            return Err(crate::error::ApiError::BadRequest(format!(
                "header_rules[{position}].value: `{REDACTED}` keeps the value stored for the rule \
                 at the same position with the same header_name and match_type, and this route \
                 stores no such rule there; send the value itself"
            )));
        };
        rule.value = kept.value.clone();
    }
    Ok(())
}

/// `after`'s probe path put back to the path `before` stores when it
/// carries [`REDACTED`] and is exactly the stored path as
/// [`backend_row`] answers it. `before` is `None` on a create.
///
/// The path is read from `after`'s typed check, which the management
/// handler has already set from whichever shape the caller sent, the
/// typed `health_check.path` or the deprecated `health_check_path`;
/// the stored path is put back into both
/// (`Backend::set_health_check`), so neither shape can store the mask.
///
/// Run by the backend write guard under the store lock, on the row the
/// write replaces, so the path put back is the path stored. A path that
/// differs from the masked stored one anywhere, the parameter names
/// included, is not a path read back, and nothing tells which value the
/// caller meant to keep.
///
/// # Errors
///
/// `BadRequest` for a marker that is not the stored path read back;
/// nothing the caller sent and nothing stored is echoed.
pub fn restore_health_check_path(
    before: Option<&lorica_config::models::Backend>,
    after: &mut lorica_config::models::Backend,
) -> Result<(), crate::error::ApiError> {
    let Some(sent) = after
        .health_check
        .legacy_path()
        .filter(|sent| sent.contains(REDACTED))
    else {
        return Ok(());
    };
    let stored = before
        .and_then(|backend| backend.health_check.legacy_path())
        .filter(|stored| query_values(stored) == sent);
    let Some(stored) = stored else {
        return Err(crate::error::ApiError::BadRequest(format!(
            "health_check_path and health_check.path: `{REDACTED}` keeps the stored path only \
             when the whole path is sent back exactly as it was read, and this one is not; send \
             the path itself"
        )));
    };
    after.set_health_check(lorica_config::models::HealthCheck::Http {
        path: stored.to_string(),
    });
    Ok(())
}

/// What a withheld health-check payload reads as: a `Payload` still, so
/// a row copied back decodes.
fn withheld_payload() -> Payload {
    Payload::Text(REDACTED.to_string())
}

/// `check` as a reader below Operator, a token included, is shown it
/// (Story 12.7, D-8): a custom check's `send` replaced whole by
/// `{"text": "[redacted]"}`, everything else as stored.
///
/// The one statement of the payload's mask: [`backend_row`] applies it
/// to the automation plane's and the MCP server's answers, and the
/// management plane to a Viewer session's reads.
pub fn health_check_payload_withheld(check: &HealthCheck) -> HealthCheck {
    match check {
        HealthCheck::TcpSendExpect {
            send: Some(_),
            expect,
            timeout_ms,
        } => HealthCheck::TcpSendExpect {
            send: Some(withheld_payload()),
            expect: expect.clone(),
            timeout_ms: *timeout_ms,
        },
        HealthCheck::UdpSendExpect {
            send: _,
            expect,
            timeout_ms,
        } => HealthCheck::UdpSendExpect {
            send: withheld_payload(),
            expect: expect.clone(),
            timeout_ms: *timeout_ms,
        },
        HealthCheck::TcpSendExpect { send: None, .. }
        | HealthCheck::Http { .. }
        | HealthCheck::TcpConnect
        | HealthCheck::TcpTemplate { .. }
        | HealthCheck::UdpTemplate { .. } => check.clone(),
    }
}

/// Whether `check` sends the mask [`health_check_payload_withheld`]
/// answers with.
fn sends_the_mask(check: &HealthCheck) -> bool {
    match check {
        HealthCheck::TcpSendExpect { send, .. } => send.as_ref() == Some(&withheld_payload()),
        HealthCheck::UdpSendExpect { send, .. } => *send == withheld_payload(),
        HealthCheck::Http { .. }
        | HealthCheck::TcpConnect
        | HealthCheck::TcpTemplate { .. }
        | HealthCheck::UdpTemplate { .. } => false,
    }
}

/// `after`'s check put back to the check `before` stores when its
/// `send` is the mask and the whole check is the stored one exactly as
/// [`health_check_payload_withheld`] answers it. `before` is `None` on
/// a create.
///
/// Run by the management write path on every plane, the automation one
/// and the MCP server's included, under the store lock on the row the
/// write replaces, so the check put back is the check stored and the
/// mask is never stored. A check that differs from the masked stored
/// one anywhere, an `expect` or a timeout included, is not a check read
/// back, and nothing tells which payload the caller meant to keep.
///
/// # Errors
///
/// `BadRequest` for a mask that is not the stored check read back;
/// nothing the caller sent and nothing stored is echoed.
pub fn restore_health_check_payload(
    before: Option<&Backend>,
    after: &mut Backend,
) -> Result<(), crate::error::ApiError> {
    if !sends_the_mask(&after.health_check) {
        return Ok(());
    }
    let stored = before
        .map(|backend| &backend.health_check)
        .filter(|stored| health_check_payload_withheld(stored) == after.health_check);
    let Some(stored) = stored else {
        return Err(crate::error::ApiError::BadRequest(format!(
            "health_check.send: `{{\"text\": \"{REDACTED}\"}}` keeps the stored payload only when \
             the whole check is sent back exactly as it was read, and this one is not; send the \
             payload itself"
        )));
    };
    after.set_health_check(stored.clone());
    Ok(())
}

/// The environment `row`'s `managed_by` mark names, when it names one.
pub fn managed_by_environment(row: &Value) -> Option<&str> {
    row.get("managed_by")?.get("environment")?.as_str()
}

/// The fields of a row an environment owns that the environment
/// resource derives from the environment's name: the route's and the
/// backends' `group_name` (`automation:<name>`) and each backend's
/// `name` (`<name>-<index>`). A row an environment owns is refused any
/// in-place edit, so these always carry the name.
pub const ENVIRONMENT_NAMED_FIELDS: &[&str] = &["group_name", "name"];

/// `row` with the environment its `managed_by` mark names withheld
/// unless it is one of `visible`, the mark itself kept: the row still
/// reads as owned by an environment, which is what tells a model that
/// the management plane refuses it in place, and names none the reader
/// could not look up. Every field of [`ENVIRONMENT_NAMED_FIELDS`] the
/// row carries is withheld with it, since each spells the same name.
pub fn environment_outside(row: &mut Value, visible: &std::collections::BTreeSet<String>) {
    let foreign = managed_by_environment(row).is_some_and(|name| !visible.contains(name));
    if !foreign {
        return;
    }
    if let Some(name) = row
        .get_mut("managed_by")
        .and_then(|mark| mark.get_mut("environment"))
    {
        *name = Value::String(REDACTED.to_string());
    }
    for field in ENVIRONMENT_NAMED_FIELDS {
        if let Some(Value::String(text)) = row.get_mut(*field) {
            *text = REDACTED.to_string();
        }
    }
}

/// The certificate view's fields the automation plane does not answer.
pub const ADCS_INTERNAL_FIELDS: &[&str] = &[
    "adcs_authority_id",
    "adcs_template",
    "adcs_template_oid",
    "adcs_request_id",
];

/// The certificate view's fields kept for the dashboard alone.
///
/// The leaf's IP address SANs (issue #53), which it checks a route whose
/// hostname is an IP against. A grant bounds which certificates a token
/// sees by DNS names, the `domain` and `san_domains` against
/// `allowed_hostnames`, and says nothing of addresses, so answering them
/// would show a token addresses no grant was checked against.
///
/// The ACME contact address: a person's mailbox, which the operator
/// edits on the dashboard and no token caller needs. A token may renew
/// an ACME certificate (`POST /automation/v1/certificates/{id}/renew`),
/// but the renewal orders with the contact stored on the row, and the
/// automation plane has no write that sets one.
///
/// The last renewal attempt the node recorded: what the dashboard's
/// Overview and certificate pages show an operator. No token caller was
/// designed around it, and a token's own renewal answers with its
/// outcome.
pub const DASHBOARD_ONLY_CERTIFICATE_FIELDS: &[&str] =
    &["san_ips", "acme_contact_email", "last_renewal"];

/// A certificate row as the automation plane may answer it: without
/// [`ADCS_INTERNAL_FIELDS`] and [`DASHBOARD_ONLY_CERTIFICATE_FIELDS`].
pub fn certificate_row(row: &mut Value) {
    if let Some(fields) = row.as_object_mut() {
        for field in ADCS_INTERNAL_FIELDS
            .iter()
            .chain(DASHBOARD_ONLY_CERTIFICATE_FIELDS)
        {
            fields.remove(*field);
        }
    }
}

/// A backend row as the automation plane may answer it: the query
/// values of its probe path withheld in both shapes, the typed
/// `health_check.path` and the deprecated `health_check_path`, which
/// carry the same string, and a custom check's payload withheld whole
/// ([`health_check_payload_withheld`]).
///
/// A check this release cannot decode (none it wrote) still loses any
/// `send` it carries: the payload rule fails closed.
pub fn backend_row(row: &mut Value) {
    mask_string(row, "health_check_path", query_values);
    if let Some(check) = row.get_mut("health_check") {
        let masked = serde_json::from_value::<HealthCheck>(check.clone())
            .ok()
            .and_then(|decoded| serde_json::to_value(health_check_payload_withheld(&decoded)).ok());
        match masked {
            Some(masked) => *check = masked,
            None => {
                if let Some(send) = check.get_mut("send") {
                    *send = serde_json::json!({ "text": REDACTED });
                }
            }
        }
        mask_string(check, "path", query_values);
    }
}

/// An access-log row as the automation plane may answer it.
///
/// The proxy records the request path without its query string (it
/// logs `uri.path()`), so on a row the proxy wrote this changes
/// nothing; it is what keeps that true of a row from any other
/// producer, and it is the one place the promise is made.
pub fn access_log_row(row: &mut Value) {
    mask_string(row, "path", query_values);
}

/// A write answer with `row` applied to every row it carries.
///
/// An apply answers the row under `data`. A preview
/// (`crate::preview::previewed`) answers `before` and `after` and the
/// fields that differ as `{ from, to }`; the two views are masked first
/// and the fields that differ are computed again from the masked views,
/// so a value withheld from `after` is not read back out of `changes`,
/// and a change confined to a withheld value reads as no change. Diffed
/// before the mask, the presence of a field in `changes` said whether a
/// guessed value equalled the stored one.
pub fn write_answer(mut answer: Json<Value>, row: fn(&mut Value)) -> Json<Value> {
    let Some(data) = answer.0.get_mut("data") else {
        return answer;
    };
    if data.get("dry_run") != Some(&Value::Bool(true)) {
        row(data);
        return answer;
    }
    for side in ["before", "after"] {
        if let Some(view) = data.get_mut(side).filter(|view| !view.is_null()) {
            row(view);
        }
    }
    let changes = match (data.get("before"), data.get("after")) {
        (Some(before), Some(after)) if !before.is_null() && !after.is_null() => {
            crate::preview::changes_between(before, after)
        }
        _ => Value::Null,
    };
    if let Some(slot) = data.get_mut("changes") {
        *slot = changes;
    }
    answer
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_certificate_row_loses_the_withheld_fields_and_keeps_the_rest() {
        let mut row = json!({
            "domain": "localhost",
            "san_domains": ["localhost"],
            "subject": "CN=localhost",
        });
        let withheld = ADCS_INTERNAL_FIELDS
            .iter()
            .chain(DASHBOARD_ONLY_CERTIFICATE_FIELDS);
        for field in withheld.clone() {
            row[*field] = json!(["192.0.2.10"]);
        }
        certificate_row(&mut row);
        for field in withheld {
            assert!(row.get(*field).is_none(), "{field} answered: {row}");
        }
        assert_eq!(
            row,
            json!({
                "domain": "localhost",
                "san_domains": ["localhost"],
                "subject": "CN=localhost",
            })
        );
    }

    /// Every key an automation certificate row carries, each one decided
    /// for the automation plane and the MCP server. [`certificate_row`]
    /// removes the withheld fields by name, so a field added to the
    /// certificate view would otherwise reach tokens unseen.
    const AUTOMATION_CERTIFICATE_KEYS: &[&str] = &[
        "acme_auto_renew",
        "acme_dns_provider_id",
        "acme_method",
        "created_at",
        "domain",
        "fingerprint",
        "id",
        "is_acme",
        "issuer",
        "not_after",
        "not_before",
        "san_domains",
        "source",
        "subject",
    ];

    #[test]
    fn an_automation_certificate_row_carries_exactly_the_fields_decided_for_it() {
        // Every field set, by a struct literal without `..`: a field added
        // to the view fails to compile here, and once given a value it is
        // serialised below and must be listed as answered or withheld.
        let full = crate::certificates::CertificateResponse {
            id: "cert-1".to_string(),
            domain: "app.example.com".to_string(),
            san_domains: vec!["app.example.com".to_string()],
            san_ips: vec!["192.0.2.10".to_string()],
            fingerprint: "00".to_string(),
            issuer: "CN=Example CA".to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
            is_acme: true,
            acme_auto_renew: true,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            acme_method: Some("http01".to_string()),
            acme_dns_provider_id: Some("dns-1".to_string()),
            acme_contact_email: Some("admin@example.com".to_string()),
            subject: "CN=app.example.com".to_string(),
            source: lorica_config::models::CertificateSource::Acme,
            adcs: crate::certificates::AdcsCertificateFields {
                adcs_authority_id: Some("adcs-1".to_string()),
                adcs_template: Some("LoricaWebServer".to_string()),
                adcs_template_oid: Some("1.3.6.1.4.1.311.21.7".to_string()),
                adcs_request_id: Some("4711".to_string()),
            },
            last_renewal: Some(crate::certificates::LastRenewal {
                attempted_at: "2026-12-01T00:00:00Z".to_string(),
                outcome: lorica_config::models::RenewalOutcome::Failed,
                error_class: Some("rate_limited".to_string()),
            }),
        };
        let mut row = serde_json::to_value(&full).expect("the view serialises");
        let serialised: std::collections::BTreeSet<String> = row
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        certificate_row(&mut row);
        let answered: std::collections::BTreeSet<&str> = row
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        let decided: std::collections::BTreeSet<&str> =
            AUTOMATION_CERTIFICATE_KEYS.iter().copied().collect();
        assert_eq!(
            answered, decided,
            "\nThe automation plane answers a certificate field nobody decided on, or no longer \
             answers one that was. Add a new field either to AUTOMATION_CERTIFICATE_KEYS (tokens \
             and the MCP server may read it) or to DASHBOARD_ONLY_CERTIFICATE_FIELDS / \
             ADCS_INTERNAL_FIELDS (they may not).\n"
        );
        for withheld in ADCS_INTERNAL_FIELDS
            .iter()
            .chain(DASHBOARD_ONLY_CERTIFICATE_FIELDS)
        {
            assert!(
                serialised.contains(*withheld),
                "{withheld} is withheld but the view has no such field"
            );
        }
    }

    #[test]
    fn a_query_value_is_withheld_and_its_name_kept_whatever_the_shape() {
        for (target, expected) in [
            ("/p", "/p"),
            ("/p?", "/p?"),
            ("/p?a=1", "/p?a=[redacted]"),
            ("/p?a=", "/p?a=[redacted]"),
            ("/p?=1", "/p?=[redacted]"),
            // A bare name carries no value.
            ("/p?flag", "/p?flag"),
            ("/p?flag&a=1", "/p?flag&a=[redacted]"),
            // Repeated names are each masked.
            ("/p?a=1&a=2", "/p?a=[redacted]&a=[redacted]"),
            // An encoded separator stays inside the value it is in.
            (
                "/p?next=%2Fa%3Fb%3D1%26c%3D2&x=y",
                "/p?next=[redacted]&x=[redacted]",
            ),
            // A second `=` is part of the value.
            ("/p?a=b=c", "/p?a=[redacted]"),
            // Malformed percent-encoding cannot fail a mask that never
            // decodes.
            ("/p?a=%zz%&b=%", "/p?a=[redacted]&b=[redacted]"),
            // An encoded `?` in the path is path, not a query.
            ("/a%3Fb=c", "/a%3Fb=c"),
            // The fragment is withheld whole, wherever the `?` is.
            ("/p?a=1#frag", "/p?a=[redacted]#[redacted]"),
            ("/p#access_token=abc", "/p#[redacted]"),
            ("/p#x?a=1", "/p#[redacted]"),
            ("/p#", "/p#"),
            // Empty segments are kept as they came.
            ("/p?a=1&&b=2", "/p?a=[redacted]&&b=[redacted]"),
        ] {
            assert_eq!(query_values(target), expected, "{target}");
        }
    }

    #[test]
    fn a_url_loses_its_userinfo_and_its_query_values_and_keeps_its_address() {
        for (url, expected) in [
            (
                "https://user:pass@auth.internal:9000/verify?key=abc",
                "https://[redacted]@auth.internal:9000/verify?key=[redacted]",
            ),
            ("http://auth.internal/verify", "http://auth.internal/verify"),
            // An `@` after the authority is path, not userinfo.
            (
                "http://auth.internal/a@b?x=1",
                "http://auth.internal/a@b?x=[redacted]",
            ),
            ("auth.internal:9000?k=v", "auth.internal:9000?k=[redacted]"),
        ] {
            assert_eq!(url_secrets(url), expected, "{url}");
        }
    }

    #[test]
    fn a_route_row_keeps_its_header_names_and_withholds_their_values() {
        let mut row = json!({
            "hostname": "api.example.com",
            "proxy_headers": { "authorization": "Bearer s3cr3t", "x-api-key": "k3y" },
            "response_headers": { "x-frame-options": "DENY" },
            "forward_auth": { "address": "https://u:p@auth.internal/v?t=1", "timeout_ms": 500 },
        });
        route_row(&mut row);
        assert_eq!(
            row["proxy_headers"],
            json!({ "authorization": REDACTED, "x-api-key": REDACTED })
        );
        assert_eq!(row["response_headers"]["x-frame-options"], "DENY");
        assert_eq!(
            row["forward_auth"]["address"],
            "https://[redacted]@auth.internal/v?t=[redacted]"
        );
        assert_eq!(row["forward_auth"]["timeout_ms"], 500);
        assert_eq!(row["hostname"], "api.example.com");

        // A route with none of them is untouched.
        let mut plain = json!({ "hostname": "a", "forward_auth": null, "proxy_headers": {} });
        let before = plain.clone();
        route_row(&mut plain);
        assert_eq!(plain, before);
    }

    #[test]
    fn the_tools_that_read_or_write_a_masked_field_spell_the_mask_this_module_answers_with() {
        // `lorica-mcp` cannot depend on this crate, so its prose restates
        // the marker; a model told to send back a different string would
        // have every write-back refused.
        for tool in [
            "lorica_routes",
            "lorica_route_update",
            "lorica_backends",
            "lorica_backend_update",
        ] {
            let spec = lorica_mcp::tools::find(tool).expect("the tool is in the catalogue");
            assert!(spec.summary.contains(&format!("`{REDACTED}`")), "{tool}");
        }
    }

    #[test]
    fn a_route_row_withholds_each_header_rule_value_and_keeps_the_rest_of_the_rule() {
        let mut row = json!({
            "header_rules": [
                { "header_name": "X-Canary-Key", "match_type": "exact", "value": "s3cr3t", "backend_ids": ["b-1"], "disabled": false },
                { "header_name": "X-Tenant", "match_type": "prefix", "value": "", "backend_ids": [], "disabled": false },
            ],
        });
        route_row(&mut row);
        assert_eq!(row["header_rules"][0]["value"], REDACTED);
        assert_eq!(row["header_rules"][1]["value"], REDACTED);
        assert_eq!(row["header_rules"][0]["header_name"], "X-Canary-Key");
        assert_eq!(row["header_rules"][0]["backend_ids"], json!(["b-1"]));
        assert_eq!(row["header_rules"][1]["match_type"], "prefix");
    }

    fn rule(name: &str, match_type: &str, value: &str) -> lorica_config::models::HeaderRule {
        lorica_config::models::HeaderRule {
            header_name: name.to_string(),
            match_type: match_type.parse().expect("test setup: a match type"),
            value: value.to_string(),
            backend_ids: Vec::new(),
        }
    }

    fn route_with(rules: Vec<lorica_config::models::HeaderRule>) -> lorica_config::models::Route {
        let mut route: lorica_config::models::Route = serde_json::from_value(json!({
            "id": "r-1",
            "hostname": "a.example.com",
            "path_prefix": "/",
            "certificate_id": null,
            "load_balancing": "round_robin",
            "waf_enabled": false,
            "waf_mode": "detection",
            "enabled": true,
            "created_at": "2026-09-30T00:00:00Z",
            "updated_at": "2026-09-30T00:00:00Z",
        }))
        .expect("test setup: a route");
        route.header_rules = rules;
        route
    }

    #[test]
    fn a_masked_header_rule_value_keeps_the_stored_value_of_the_same_rule_and_nothing_else() {
        let stored = route_with(vec![
            rule("X-Canary-Key", "exact", "s3cr3t"),
            rule("X-Tenant", "prefix", "acme-"),
        ]);

        // Sent back as read, a header name in another case included:
        // the stored values come back.
        let mut after = route_with(vec![
            rule("x-canary-key", "exact", REDACTED),
            rule("X-Tenant", "prefix", REDACTED),
        ]);
        restore_header_rule_values(Some(&stored), &mut after).expect("both rules are known");
        assert_eq!(after.header_rules[0].value, "s3cr3t");
        assert_eq!(after.header_rules[1].value, "acme-");

        // A real value is left as sent, beside a kept one.
        let mut after = route_with(vec![
            rule("X-Canary-Key", "exact", "rotated"),
            rule("X-Tenant", "prefix", REDACTED),
        ]);
        restore_header_rule_values(Some(&stored), &mut after).expect("a value and a kept one");
        assert_eq!(after.header_rules[0].value, "rotated");
        assert_eq!(after.header_rules[1].value, "acme-");

        // Every marker no stored rule answers to is refused, by position.
        for (what, rules, position) in [
            (
                "a rule past the stored ones",
                vec![
                    rule("X-Canary-Key", "exact", REDACTED),
                    rule("X-Tenant", "prefix", REDACTED),
                    rule("X-New", "exact", REDACTED),
                ],
                2,
            ),
            (
                "two rules swapped",
                vec![
                    rule("X-Tenant", "prefix", REDACTED),
                    rule("X-Canary-Key", "exact", REDACTED),
                ],
                0,
            ),
            (
                "a match type changed",
                vec![rule("X-Canary-Key", "regex", REDACTED)],
                0,
            ),
        ] {
            let mut after = route_with(rules);
            let refused = restore_header_rule_values(Some(&stored), &mut after).expect_err(what);
            let crate::error::ApiError::BadRequest(message) = refused else {
                panic!("{what}: the refusal is a 400")
            };
            assert!(
                message.contains(&format!("header_rules[{position}]")),
                "{what}: {message}"
            );
            assert!(!message.contains("s3cr3t"), "{what}: {message}");
        }

        // A create has no stored rule at all.
        let mut created = route_with(vec![rule("X-Canary-Key", "exact", REDACTED)]);
        restore_header_rule_values(None, &mut created).expect_err("nothing is stored on a create");
        let mut created = route_with(vec![rule("X-Canary-Key", "exact", "v")]);
        restore_header_rule_values(None, &mut created).expect("a create with values");
    }

    fn backend_probing(path: Option<&str>) -> lorica_config::models::Backend {
        lorica_config::models::Backend {
            id: "b-1".to_string(),
            address: "10.0.0.10:8080".to_string(),
            name: String::new(),
            group_name: String::new(),
            weight: 100,
            health_status: lorica_config::models::HealthStatus::Unknown,
            health_check_enabled: true,
            health_check_interval_s: 10,
            health_check_port: None,
            health_check_path: path.map(str::to_string),
            health_check: lorica_config::models::HealthCheck::reconcile(None, path),
            lifecycle_state: lorica_config::models::LifecycleState::Normal,
            active_connections: 0,
            tls_upstream: false,
            tls_skip_verify: false,
            tls_sni: None,
            h2_upstream: false,
            managed_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn a_masked_health_check_path_sent_back_as_read_keeps_the_stored_one_and_nothing_else() {
        let stored = backend_probing(Some("/health?token=s3cr3t&deep=1"));
        let as_read = query_values("/health?token=s3cr3t&deep=1");

        let mut sent_back = backend_probing(Some(&as_read));
        restore_health_check_path(Some(&stored), &mut sent_back).expect("read back as is");
        assert_eq!(
            sent_back.health_check_path.as_deref(),
            Some("/health?token=s3cr3t&deep=1")
        );
        assert_eq!(
            sent_back.health_check, stored.health_check,
            "the typed check is restored with the deprecated path"
        );

        // A path without the marker is the caller's own, set as sent.
        let mut replaced = backend_probing(Some("/ready?token=rotated"));
        restore_health_check_path(Some(&stored), &mut replaced).expect("a real path");
        assert_eq!(
            replaced.health_check_path.as_deref(),
            Some("/ready?token=rotated")
        );

        // A marker on anything but the stored path read back is refused.
        for (what, before, sent) in [
            (
                "another path",
                Some(&stored),
                "/ready?token=[redacted]&deep=[redacted]",
            ),
            (
                "a parameter dropped",
                Some(&stored),
                "/health?token=[redacted]",
            ),
            ("a create", None, "/health?token=[redacted]&deep=[redacted]"),
        ] {
            let mut after = backend_probing(Some(sent));
            let refused = restore_health_check_path(before, &mut after).expect_err(what);
            let crate::error::ApiError::BadRequest(message) = refused else {
                panic!("{what}: the refusal is a 400")
            };
            assert!(
                message.starts_with("health_check_path and health_check.path:"),
                "{what}: {message}"
            );
            assert!(!message.contains("s3cr3t"), "{what}: {message}");
        }
    }

    #[test]
    fn a_backend_row_withholds_the_query_values_of_the_typed_path_too() {
        let mut row = json!({
            "id": "b-1",
            "health_check": { "kind": "http", "path": "/health?token=s3cr3t" },
            "health_check_path": "/health?token=s3cr3t",
        });
        backend_row(&mut row);
        assert_eq!(
            row["health_check"],
            json!({ "kind": "http", "path": "/health?token=[redacted]" })
        );
        assert_eq!(row["health_check_path"], "/health?token=[redacted]");
        assert!(!row.to_string().contains("s3cr3t"));

        // A check without a path is answered as it is.
        let mut tcp =
            json!({ "health_check": { "kind": "tcp_connect" }, "health_check_path": null });
        let before = tcp.clone();
        backend_row(&mut tcp);
        assert_eq!(tcp, before);
    }

    fn custom_check(send: Option<&str>, expect: &str) -> HealthCheck {
        HealthCheck::TcpSendExpect {
            send: send.map(|text| Payload::Text(text.to_string())),
            expect: vec![lorica_config::models::Expectation {
                anchor: lorica_config::models::MatchAnchor::Prefix,
                bytes: Payload::Hex(expect.to_string()),
            }],
            timeout_ms: lorica_config::models::PROBE_TIMEOUT_MS_DEFAULT,
        }
    }

    fn redis_template() -> HealthCheck {
        HealthCheck::TcpTemplate {
            template: lorica_config::models::TcpCheckTemplateName::new("redis_ping")
                .expect("test setup: a catalogue name"),
            timeout_ms: lorica_config::models::PROBE_TIMEOUT_MS_DEFAULT,
        }
    }

    fn backend_checked_by(check: HealthCheck) -> Backend {
        let mut backend = backend_probing(None);
        backend.set_health_check(check);
        backend
    }

    #[test]
    fn a_backend_row_withholds_a_custom_payload_whole_and_keeps_its_answers_and_templates() {
        let stored = custom_check(Some("AUTH s3cr3t\r\nPING\r\n"), "2b504f4e47");
        let mut row = json!({ "id": "b-1", "health_check": stored, "health_check_path": null });
        backend_row(&mut row);
        assert_eq!(
            row["health_check"]["send"],
            json!({ "text": REDACTED }),
            "{row}"
        );
        assert_eq!(
            row["health_check"]["expect"][0]["bytes"]["hex"],
            "2b504f4e47"
        );
        assert!(!row.to_string().contains("s3cr3t"), "{row}");
        assert_eq!(
            serde_json::from_value::<HealthCheck>(row["health_check"].clone())
                .expect("the masked check still decodes"),
            health_check_payload_withheld(&stored),
            "the JSON row and the typed view mask alike"
        );

        // A check without a payload, and every kind that carries none,
        // is answered as stored.
        for unmasked in [
            custom_check(None, "323230"),
            redis_template(),
            HealthCheck::TcpConnect,
        ] {
            let as_stored = serde_json::to_value(&unmasked).expect("serialises");
            let mut row = json!({ "health_check": as_stored.clone() });
            backend_row(&mut row);
            assert_eq!(row["health_check"], as_stored);
            assert_eq!(health_check_payload_withheld(&unmasked), unmasked);
        }

        // A check this release cannot decode loses its `send` all the same.
        let mut later = json!({ "health_check": {
            "kind": "udp_send_expect", "send": { "text": "s3cr3t" }, "expect": []
        } });
        backend_row(&mut later);
        assert_eq!(later["health_check"]["send"], json!({ "text": REDACTED }));
    }

    /// Story 12.14: a custom UDP check's datagram is withheld as a TCP
    /// one's bytes are, and read back as is it keeps the stored check.
    #[test]
    fn a_custom_udp_datagram_is_withheld_and_restored_like_a_tcp_payload() {
        let stored_check = HealthCheck::UdpSendExpect {
            send: Payload::Text("s3cr3t".to_string()),
            expect: Vec::new(),
            timeout_ms: lorica_config::models::PROBE_TIMEOUT_MS_DEFAULT,
        };
        let as_read = health_check_payload_withheld(&stored_check);
        assert!(
            !serde_json::to_string(&as_read)
                .expect("serialises")
                .contains("s3cr3t"),
            "{as_read:?}"
        );
        let mut row = json!({ "health_check": stored_check });
        backend_row(&mut row);
        assert_eq!(
            serde_json::from_value::<HealthCheck>(row["health_check"].clone())
                .expect("the masked check still decodes"),
            as_read,
            "the JSON row and the typed view mask alike"
        );

        let stored = backend_checked_by(stored_check.clone());
        let mut sent_back = backend_checked_by(as_read);
        restore_health_check_payload(Some(&stored), &mut sent_back).expect("read back as is");
        assert_eq!(sent_back.health_check, stored_check);

        let dns = HealthCheck::UdpTemplate {
            template: lorica_config::models::UdpCheckTemplateName::new("dns")
                .expect("test setup: the DNS template"),
            timeout_ms: lorica_config::models::PROBE_TIMEOUT_MS_DEFAULT,
        };
        assert_eq!(health_check_payload_withheld(&dns), dns);
    }

    #[test]
    fn a_masked_payload_sent_back_as_read_keeps_the_stored_check_and_nothing_else() {
        let stored = backend_checked_by(custom_check(Some("AUTH s3cr3t\r\n"), "2b"));
        let as_read = health_check_payload_withheld(&stored.health_check);

        let mut sent_back = backend_checked_by(as_read.clone());
        restore_health_check_payload(Some(&stored), &mut sent_back).expect("read back as is");
        assert_eq!(sent_back.health_check, stored.health_check);
        assert_eq!(sent_back.health_check_path, None);

        // A real payload, a template and a check without the mask are
        // the caller's own, set as sent.
        for own in [
            custom_check(Some("PING\r\n"), "2b"),
            redis_template(),
            HealthCheck::TcpConnect,
        ] {
            let mut after = backend_checked_by(own.clone());
            restore_health_check_payload(Some(&stored), &mut after).expect("no mask");
            assert_eq!(after.health_check, own);
        }

        // The mask on anything but the stored check read back is refused.
        let changed_expect = custom_check(Some(REDACTED), "2d");
        let changed_timeout = match as_read.clone() {
            HealthCheck::TcpSendExpect { send, expect, .. } => HealthCheck::TcpSendExpect {
                send,
                expect,
                timeout_ms: lorica_config::models::PROBE_TIMEOUT_MS_MIN,
            },
            other => panic!("test setup: a custom check, got {other:?}"),
        };
        let no_payload_stored = backend_checked_by(custom_check(None, "2b"));
        for (what, before, sent) in [
            ("an expect changed", Some(&stored), changed_expect),
            ("a timeout changed", Some(&stored), changed_timeout),
            ("a create", None, as_read.clone()),
            (
                "a stored check sending nothing",
                Some(&no_payload_stored),
                as_read.clone(),
            ),
        ] {
            let mut after = backend_checked_by(sent);
            let refused = restore_health_check_payload(before, &mut after).expect_err(what);
            let crate::error::ApiError::BadRequest(message) = refused else {
                panic!("{what}: the refusal is a 400")
            };
            assert!(
                message.starts_with("health_check.send:"),
                "{what}: {message}"
            );
            assert!(!message.contains("s3cr3t"), "{what}: {message}");
        }
    }

    #[test]
    fn a_preview_withholds_the_value_on_both_sides_and_inside_its_changes() {
        let answer = crate::preview::previewed(
            "update",
            Some(json!({ "id": "b-1", "health_check_path": "/h?token=old" })),
            Some(json!({ "id": "b-1", "health_check_path": "/h?token=new" })),
        );
        let masked = write_answer(answer, backend_row).0;
        let text = masked.to_string();
        assert!(!text.contains("old") && !text.contains("new"), "{text}");
        assert_eq!(
            masked["data"]["before"]["health_check_path"],
            "/h?token=[redacted]"
        );
        assert_eq!(
            masked["data"]["after"]["health_check_path"],
            "/h?token=[redacted]"
        );
        // A change confined to a withheld value reads as no change:
        // listed, it answered whether a guessed value was the stored one.
        assert_eq!(masked["data"]["changes"], json!({}));

        // A change the reader may see is listed, masked on each side.
        let answer = crate::preview::previewed(
            "update",
            Some(json!({ "id": "b-1", "health_check_path": "/h?token=old" })),
            Some(json!({ "id": "b-1", "health_check_path": "/ready?token=new" })),
        );
        let masked = write_answer(answer, backend_row).0;
        assert_eq!(
            masked["data"]["changes"]["health_check_path"],
            json!({ "from": "/h?token=[redacted]", "to": "/ready?token=[redacted]" })
        );

        // A route's header rule guessed right and guessed wrong answer
        // the same preview.
        let stored = json!({ "id": "r-1", "header_rules": [
            { "header_name": "X-Canary", "match_type": "exact", "value": "s3cr3t", "backend_ids": [] }
        ] });
        let answers: Vec<Value> = ["s3cr3t", "guess"]
            .into_iter()
            .map(|guess| {
                let mut after = stored.clone();
                after["header_rules"][0]["value"] = json!(guess);
                write_answer(
                    crate::preview::previewed("update", Some(stored.clone()), Some(after)),
                    route_row,
                )
                .0
            })
            .collect();
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0]["data"]["changes"], json!({}));

        // A create and a delete have no changes to compute.
        let created = write_answer(
            crate::preview::previewed(
                "create",
                None,
                Some(json!({ "health_check_path": "/h?t=1" })),
            ),
            backend_row,
        )
        .0;
        assert_eq!(created["data"]["changes"], Value::Null);
        assert_eq!(
            created["data"]["after"]["health_check_path"],
            "/h?t=[redacted]"
        );

        // An apply answers the row under `data`.
        let applied = write_answer(
            crate::error::json_data(json!({ "id": "b-1", "health_check_path": "/h?t=1" })),
            backend_row,
        )
        .0;
        assert_eq!(applied["data"]["health_check_path"], "/h?t=[redacted]");
    }

    #[test]
    fn an_access_log_row_keeps_its_path_and_loses_its_query_values() {
        let mut row = json!({ "path": "/login?password=hunter2", "host": "a.example.com" });
        access_log_row(&mut row);
        assert_eq!(row["path"], "/login?password=[redacted]");
        assert_eq!(row["host"], "a.example.com");
    }
}
