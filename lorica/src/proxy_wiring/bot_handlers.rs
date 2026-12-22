// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Session-level handlers for the bot-protection endpoints and the
//! challenge-render path. Lives in `proxy_wiring` because the code
//! here owns the `Session` type from `lorica-proxy`; the decision
//! engine itself is in `lorica::bot` and has no session dep.
//!
//! Three response paths:
//! 1. `POST /lorica/bot/solve` → [`handle_solve`]: parse form body,
//!    take the stashed pending entry, verify mode-specific, mint
//!    verdict cookie, 302 to the return URL.
//! 2. `GET /lorica/bot/captcha/{nonce}` → [`handle_captcha_image`]:
//!    look up PNG by nonce, serve as `image/png`.
//! 3. Challenge render on a route with `bot_protection` and no
//!    valid cookie → [`serve_challenge`]: stash a pending entry,
//!    render HTML, write response.
//!
//! Each handler returns `Ok(true)` to tell the caller "response
//! written, stop the filter pipeline" (the `request_filter`
//! convention in `lorica_proxy::ProxyHttp`).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use lorica_challenge::{cookie, pow, render as chrender, IpPrefix, Mode};
use lorica_config::models::{BotProtectionConfig, BotProtectionMode};
use lorica_http::ResponseHeader;
use lorica_proxy::Session;
use tracing::{debug, info, warn};

use super::filters::ascii_location;
use crate::bot::{
    route_id_bytes, BotEngine, Pending, PendingEntry, BOT_CAPTCHA_PATH_PREFIX, BOT_SOLVE_PATH,
    VERDICT_COOKIE_NAME,
};

/// Upper bound on the POST body we read on `/lorica/bot/solve`.
/// A legitimate submission carries ~80 bytes (nonce + counter or
/// nonce + short answer); 2 KiB leaves generous headroom for a
/// future extension (multi-field solution, etc.) without letting a
/// malicious POST wedge the parser with a multi-megabyte body.
const MAX_SOLVE_BODY_BYTES: usize = 2048;

/// How long a pending challenge lives in the stash. Matches the
/// default PoW challenge TTL; captcha reuses the same window so
/// a user can read-type-submit well inside it.
const PENDING_TTL_S: u64 = 300;

/// Handle `POST /lorica/bot/solve`. Returns `Ok(true)` when the
/// handler has written a full response (regardless of verdict:
/// successful verify writes 302, failed verify writes 403). The
/// caller stops the filter pipeline.
pub async fn handle_solve(
    session: &mut Session,
    engine: &BotEngine,
    secret: Option<&[u8; 32]>,
    client_ip: std::net::IpAddr,
    now: i64,
) -> lorica_core::Result<bool> {
    let method = session.req_header().method.clone();
    if method != http::Method::POST {
        return write_plain(session, 405, "POST required").await;
    }

    let body = match read_bounded_body(session, MAX_SOLVE_BODY_BYTES).await {
        Ok(b) => b,
        Err(reason) => {
            warn!(reason, "bot-solve: body read rejected");
            return write_plain(session, 413, "request body too large").await;
        }
    };

    let form = parse_form_urlencoded(&body);
    let Some(nonce) = form.get("nonce") else {
        return write_plain(session, 400, "missing nonce").await;
    };

    let Some(entry) = engine.take(nonce).await else {
        // No stashed pending challenge. Either expired / already
        // consumed (replay attempt) or never existed. The response
        // does not distinguish the two so a scanner cannot probe
        // for valid nonces.
        debug!(nonce = %nonce, "bot-solve: no stashed entry for nonce");
        return write_plain(session, 403, "challenge expired or unknown").await;
    };

    // Expiry guard. The engine's `take` already pulled the entry,
    // so even an expired one is gone from the stash now.
    if now > entry.expires_at {
        debug!("bot-solve: pending entry was past its expires_at at verify time");
        return write_plain(session, 403, "challenge expired").await;
    }

    // Scope check: the submitting client's IP prefix must match the
    // prefix the challenge was minted for. Prevents a lifted cookie
    // across NAT gateways (cf. design doc § 4.2).
    let now_prefix = IpPrefix::from_ip(client_ip);
    if now_prefix != entry.ip_prefix {
        return write_plain(
            session,
            403,
            "client network changed since challenge was issued",
        )
        .await;
    }

    // Dispatch by mode.
    let verdict = match &entry.kind {
        Pending::Pow {
            nonce_hex,
            difficulty,
        } => {
            let Some(counter_str) = form.get("counter") else {
                return write_plain(session, 400, "missing counter").await;
            };
            let Ok(counter) = counter_str.parse::<u64>() else {
                return write_plain(session, 400, "counter is not a u64").await;
            };
            pow::verify_solution(
                nonce_hex,
                counter,
                now as u64,
                *difficulty,
                entry.expires_at as u64,
            )
        }
        Pending::Captcha { expected_text, .. } => {
            let Some(answer) = form.get("answer") else {
                return write_plain(session, 400, "missing answer").await;
            };
            lorica_challenge::captcha::verify(answer, expected_text)
        }
    };

    if let Err(e) = verdict {
        debug!(error = ?e, "bot-solve: verify failed");
        lorica_api::metrics::inc_bot_challenge(&entry.route_id, entry.mode.as_str(), "failed");
        return write_plain(session, 403, "wrong answer").await;
    }
    lorica_api::metrics::inc_bot_challenge(&entry.route_id, entry.mode.as_str(), "passed");

    // Success: mint verdict cookie bound to the stashed route_id
    // and IP prefix. Use the stashed cookie_ttl_s so a per-route
    // override propagates end-to-end. Secret MUST be present - if
    // it isn't, the process is in a weird state and we fail
    // closed rather than issue an unverifiable cookie.
    let Some(secret) = secret else {
        warn!("bot-solve: HMAC secret not installed; cannot mint verdict cookie");
        return write_plain(session, 503, "bot-protection not initialised").await;
    };

    let payload = cookie::Payload {
        route_id: entry.route_id_bytes_cached(),
        ip_prefix: entry.ip_prefix.clone(),
        expires_at: now + entry.cookie_ttl_s as i64,
        mode: entry.mode,
    };
    let cookie_value = match cookie::sign(&payload, secret) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "bot-solve: cookie sign failed");
            return write_plain(session, 500, "internal error").await;
        }
    };
    let set_cookie = build_set_cookie_header(&cookie_value, entry.cookie_ttl_s);
    lorica_api::metrics::inc_bot_challenge_solved(&entry.route_id, entry.mode.as_str());

    info!(
        route_id = %entry.route_id,
        mode = %entry.mode.as_str(),
        "bot-solve: verdict issued"
    );

    let mut header = ResponseHeader::build(302, None)?;
    header.insert_header("Location", &*ascii_location(&entry.return_url))?;
    header.insert_header("Set-Cookie", set_cookie)?;
    header.insert_header("Cache-Control", "no-store")?;
    header.insert_header("Content-Length", "0")?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::new()), true)
        .await?;
    Ok(true)
}

/// Handle `GET /lorica/bot/captcha/{nonce}`. Serves the stashed
/// PNG as `image/png` when found, 404 otherwise. Does NOT consume
/// the stashed entry so a user can reload the image while still
/// deciding on the answer.
pub async fn handle_captcha_image(
    session: &mut Session,
    engine: &BotEngine,
    nonce: &str,
) -> lorica_core::Result<bool> {
    let Some(png) = engine.captcha_image(nonce).await else {
        return write_plain(session, 404, "captcha not found").await;
    };

    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("Content-Type", "image/png")?;
    header.insert_header("Content-Length", png.len().to_string())?;
    // Disable any proxy / browser cache - the image is one-shot
    // and must not be served from a stale cache after the nonce
    // expires or is consumed.
    header.insert_header("Cache-Control", "no-store, private")?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::from(png)), true)
        .await?;
    Ok(true)
}

/// Where a solved challenge sends the client back to, as a path on the
/// host it came to.
///
/// `path_and_query` is the challenged request's target, which the
/// client chose. A target such as `//evil.example/login` or
/// `/\evil.example/login` is a path to the request parser, and so it
/// selects the route, but a browser reads the same text in a `Location`
/// or a meta refresh as a scheme-relative URL to `evil.example`: the
/// trusted host would have bounced its visitor to any site. The leading
/// run of `/` and `\` is therefore collapsed to one `/`, after which
/// nothing can be read as an authority. A target that does not start
/// with a path at all (`*`, or an absolute URI) returns to `/`.
pub(crate) fn same_origin_return_path(path_and_query: &str) -> Cow<'_, str> {
    if !path_and_query.starts_with(['/', '\\']) {
        return Cow::Borrowed("/");
    }
    let rest = path_and_query.trim_start_matches(['/', '\\']);
    if rest.len() + 1 == path_and_query.len() && path_and_query.starts_with('/') {
        return Cow::Borrowed(path_and_query);
    }
    Cow::Owned(format!("/{rest}"))
}

/// Render + stash the appropriate challenge page for `cfg.mode`,
/// then write the HTML response. The `return_url` is what the
/// client will end up at after a successful solve: the original
/// request URI including query string, made a same-origin path by
/// [`same_origin_return_path`] before it is stored or rendered.
///
/// `content_type_prefers_html` is true when the client advertised
/// `text/html` in `Accept`. When false, the response becomes a
/// plain-text 403 instead of the HTML page - useful for curl /
/// wget / scripts that would otherwise see a blob of HTML.
#[allow(clippy::too_many_arguments)]
pub async fn serve_challenge(
    session: &mut Session,
    engine: &Arc<BotEngine>,
    cfg: &BotProtectionConfig,
    route_id: &str,
    client_ip: std::net::IpAddr,
    return_url: &str,
    content_type_prefers_html: bool,
    now: i64,
    stash_caps: (u32, u32),
) -> lorica_core::Result<bool> {
    let return_url = &*same_origin_return_path(return_url);
    let (stash_max_entries, stash_per_prefix_max) = stash_caps;
    let mode = match cfg.mode {
        BotProtectionMode::Cookie => Mode::Cookie,
        BotProtectionMode::Javascript => Mode::Javascript,
        BotProtectionMode::Captcha => Mode::Captcha,
    };

    let mode_str = mode.as_str();
    if !content_type_prefers_html {
        // Non-HTML client → plain-text fallback. Still counts as
        // "shown" for metrics because the filter served a
        // challenge response - it just rendered as text.
        lorica_api::metrics::inc_bot_challenge(route_id, mode_str, "shown");
        let body = chrender::render_plaintext_fallback(mode, None);
        let mut header = ResponseHeader::build(403, None)?;
        header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
        header.insert_header("Content-Length", body.len().to_string())?;
        header.insert_header("Cache-Control", "no-store")?;
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(body)), true)
            .await?;
        return Ok(true);
    }

    // Opportunistic GC so the stash cannot grow unbounded under a
    // probing attacker. Cheap: O(n) scan of the stash, n bounded
    // by PENDING_TTL_S * request rate.
    engine.prune_expired(now).await;

    let ip_prefix = IpPrefix::from_ip(client_ip);

    let html = match cfg.mode {
        BotProtectionMode::Cookie => {
            // Passive Cookie mode: no server-side stash + no solve
            // round trip. The challenge page IS the verdict: the
            // browser that follows the meta-refresh AND carries
            // the cookie back is what we let through. Any HTTP
            // client that handles cookies + redirects will pass
            // (which is the whole point of "catch low-effort
            // scripts").
            //
            // We still need a verdict cookie so the NEXT request
            // to the same route skips straight through. Mint it
            // here inline.
            // HMAC secret must be installed at this point - if it
            // is not, bail with 503 rather than issue a
            // non-verifiable cookie.
            let Some(secret) = lorica_challenge::secret::handle() else {
                return write_plain(session, 503, "bot-protection not initialised").await;
            };
            let payload = cookie::Payload {
                route_id: route_id_bytes(route_id),
                ip_prefix,
                expires_at: now + cfg.cookie_ttl_s as i64,
                mode: Mode::Cookie,
            };
            let cookie_value = match cookie::sign(&payload, &secret) {
                Ok(v) => v,
                Err(e) => {
                    warn!(error = %e, "bot-cookie: cookie sign failed");
                    return write_plain(session, 500, "internal error").await;
                }
            };
            let set_cookie = build_set_cookie_header(&cookie_value, cfg.cookie_ttl_s);

            // Cookie mode's page IS the verdict issuance - the
            // browser that follows the meta-refresh AND carries
            // the cookie back is what we let through. Count it as
            // "passed" here rather than "shown" because the user
            // effectively completed the challenge in this one
            // response.
            lorica_api::metrics::inc_bot_challenge(route_id, mode_str, "passed");
            lorica_api::metrics::inc_bot_challenge_solved(route_id, mode_str);

            let body = chrender::render_cookie_refresh_page(return_url, None);
            let mut header = ResponseHeader::build(200, None)?;
            header.insert_header("Content-Type", "text/html; charset=utf-8")?;
            header.insert_header("Content-Length", body.len().to_string())?;
            header.insert_header("Set-Cookie", set_cookie)?;
            header.insert_header("Cache-Control", "no-store")?;
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(Bytes::from(body)), true)
                .await?;
            return Ok(true);
        }

        BotProtectionMode::Javascript => {
            let (raw, nonce_hex) = engine.fresh_nonce();
            let challenge = pow::Challenge {
                nonce: raw,
                difficulty: cfg.pow_difficulty,
                expires_at: (now as u64) + PENDING_TTL_S,
            };
            let html = chrender::render_pow_page(&challenge, BOT_SOLVE_PATH, None);

            let outcome = engine
                .insert(
                    nonce_hex.clone(),
                    PendingEntry {
                        kind: Pending::Pow {
                            nonce_hex: nonce_hex.clone(),
                            difficulty: cfg.pow_difficulty,
                        },
                        mode: Mode::Javascript,
                        route_id: route_id.to_string(),
                        ip_prefix,
                        return_url: return_url.to_string(),
                        cookie_ttl_s: cfg.cookie_ttl_s,
                        expires_at: now + PENDING_TTL_S as i64,
                    },
                    stash_max_entries,
                    stash_per_prefix_max,
                )
                .await;
            if outcome != lorica_config::BotStashInsertOutcome::Inserted {
                return refuse_over_capacity(session, route_id, mode_str).await;
            }
            html
        }

        BotProtectionMode::Captcha => {
            // Before the image is drawn, which is the expensive part: a
            // client at its cap would otherwise still have one drawn per
            // request. `insert` asks again, for the requests that were
            // drawing at the same time.
            let refused = engine
                .refusal(&ip_prefix, stash_max_entries, stash_per_prefix_max)
                .await;
            if refused.is_some() {
                return refuse_over_capacity(session, route_id, mode_str).await;
            }
            // Build the captcha image + expected text from the
            // configured alphabet. The alphabet was validated at
            // write time so `validate_alphabet` here only fails on
            // a regression we want to surface at 500.
            let chars = match lorica_challenge::captcha::validate_alphabet(&cfg.captcha_alphabet) {
                Ok(c) => c,
                Err(_) => {
                    warn!("captcha alphabet invalid at request time; failing closed");
                    return write_plain(session, 503, "bot-protection misconfigured").await;
                }
            };
            // Captcha PNG generation is CPU-bound (~5-15 ms per call,
            // image render with embedded font + filter). Off-load to
            // the blocking pool so the async reactor stays free for
            // other requests during a bot-flood (audit M-9).
            let captcha_outcome = tokio::task::spawn_blocking(move || {
                lorica_challenge::captcha::generate(
                    &chars,
                    lorica_challenge::captcha::DEFAULT_CODE_LEN,
                )
            })
            .await;
            let (text, png) = match captcha_outcome {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    warn!(error = ?e, "captcha generation failed");
                    return write_plain(session, 503, "captcha unavailable").await;
                }
                Err(e) => {
                    warn!(error = %e, "captcha generation task join failed");
                    return write_plain(session, 503, "captcha unavailable").await;
                }
            };

            // Captcha path uses the hex string for both the cookie
            // lookup key and the image URL; the raw 16 bytes are not
            // needed here (no PoW payload).
            let (_, nonce) = engine.fresh_nonce();
            let image_url = format!("{BOT_CAPTCHA_PATH_PREFIX}{nonce}");
            let html = chrender::render_captcha_page(&image_url, BOT_SOLVE_PATH, &nonce, None);

            let outcome = engine
                .insert(
                    nonce,
                    PendingEntry {
                        kind: Pending::Captcha {
                            expected_text: text,
                            png_bytes: png,
                        },
                        mode: Mode::Captcha,
                        route_id: route_id.to_string(),
                        ip_prefix,
                        return_url: return_url.to_string(),
                        cookie_ttl_s: cfg.cookie_ttl_s,
                        expires_at: now + PENDING_TTL_S as i64,
                    },
                    stash_max_entries,
                    stash_per_prefix_max,
                )
                .await;
            if outcome != lorica_config::BotStashInsertOutcome::Inserted {
                return refuse_over_capacity(session, route_id, mode_str).await;
            }
            html
        }
    };

    // Challenge HTML page served for PoW / Captcha modes. Cookie
    // mode took an early return above (its page IS the verdict
    // issuance; counted as "passed" there when the user follows
    // the refresh). Increment "shown" here so Prometheus sees
    // every challenge-served event.
    lorica_api::metrics::inc_bot_challenge(route_id, mode_str, "shown");

    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("Content-Type", "text/html; charset=utf-8")?;
    header.insert_header("Content-Length", html.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::from(html)), true)
        .await?;
    Ok(true)
}

/// Answer a request whose challenge has no room in the stash.
async fn refuse_over_capacity(
    session: &mut Session,
    route_id: &str,
    mode: &str,
) -> lorica_core::Result<bool> {
    lorica_api::metrics::inc_bot_challenge(route_id, mode, "stash_full");
    write_plain_retry_after(session, 503, "challenge capacity exhausted", 30).await
}

/// Read at most `max_bytes` of the request body, or fail with the
/// reason string when the bound is exceeded. Drains the remainder
/// on success so the HTTP/1.1 connection can be reused (pingora's
/// keepalive contract).
async fn read_bounded_body(
    session: &mut Session,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, &'static str> {
    // Fast path: Content-Length header greater than the cap means
    // we reject without pulling any chunk.
    if let Some(len_str) = session
        .req_header()
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(len) = len_str.parse::<usize>() {
            if len > max_bytes {
                return Err("content-length exceeds bound");
            }
        }
    }

    let mut out = Vec::with_capacity(256);
    loop {
        let chunk = match session.read_request_body().await {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(_) => return Err("body read error"),
        };
        if out.len() + chunk.len() > max_bytes {
            return Err("chunked body exceeds bound");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Minimal application/x-www-form-urlencoded parser. Accepts
/// percent-encoding and `+` for space. Skips malformed pairs.
/// Returns a `HashMap` keyed by the raw field name.
///
/// Kept local (not `serde_urlencoded`) to avoid adding a dep for
/// what is ~50 lines of parsing for the three fields we actually
/// consume (`nonce`, `counter`, `answer`).
pub(crate) fn parse_form_urlencoded(body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let s = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => return out, // non-UTF-8 form body → empty map
    };
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let k = match percent_decode(k) {
            Some(k) => k,
            None => continue,
        };
        let v = match percent_decode(v) {
            Some(v) => v,
            None => continue,
        };
        out.insert(k, v);
    }
    out
}

/// Percent-decode a form field. `+` → space, `%XX` → byte XX. Any
/// malformed percent sequence returns `None` (caller skips).
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_digit(bytes[i + 1])?;
                let lo = hex_digit(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Return true iff the `Accept` header on the request advertises
/// HTML. Case-insensitive substring match - covers `text/html`,
/// `application/xhtml+xml`, and the various `*/*` weighted forms
/// every browser sends. Missing header = treat as "not HTML"
/// (conservative: scripts get the plain-text fallback).
pub(crate) fn accept_prefers_html(accept_header: Option<&str>) -> bool {
    let Some(h) = accept_header else { return false };
    let lowered = h.to_ascii_lowercase();
    lowered.contains("text/html") || lowered.contains("application/xhtml")
}

/// Build a `Set-Cookie` header value for the verdict cookie.
/// `SameSite=Lax` so a cross-origin navigation that requires auth
/// (OAuth redirect, IdP hop) still carries the verdict. `HttpOnly`
/// so JavaScript cannot read or exfiltrate the cookie. `Secure`
/// `Secure` is set unconditionally: verdict cookies are security
/// tokens and must never transit over plaintext. Dev environments
/// running plain HTTP will not receive the cookie (correct
/// behaviour - the challenge re-fires on every request, which is
/// the safe degradation).
fn build_set_cookie_header(value: &str, max_age_s: u32) -> String {
    format!(
        "{VERDICT_COOKIE_NAME}={value}; Max-Age={max_age_s}; Path=/; Secure; HttpOnly; SameSite=Lax"
    )
}

/// Cheap shared path for small status responses (405 / 400 / 403 /
/// 404 / 413 / 503 / plaintext). Kept private because every caller
/// uses a literal status + message.
async fn write_plain(session: &mut Session, status: u16, msg: &str) -> lorica_core::Result<bool> {
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    header.insert_header("Content-Length", msg.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::copy_from_slice(msg.as_bytes())), true)
        .await?;
    Ok(true)
}

/// `write_plain` variant carrying a `Retry-After` header, used by the
/// stash-capacity refusal (Story 8.9 AC #6) so polite clients back
/// off instead of hammering the challenge endpoint.
async fn write_plain_retry_after(
    session: &mut Session,
    status: u16,
    msg: &str,
    retry_after_s: u32,
) -> lorica_core::Result<bool> {
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    header.insert_header("Content-Length", msg.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    header.insert_header("Retry-After", retry_after_s.to_string())?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::copy_from_slice(msg.as_bytes())), true)
        .await?;
    Ok(true)
}

impl PendingEntry {
    /// Compute the 16-byte route-id hash stored in the verdict
    /// cookie. Kept here (rather than on `BotEngine`) because the
    /// cookie wire format is a `bot_handlers` concern;
    /// `PendingEntry.route_id` is a plain String and does not
    /// otherwise need a derived-form lookup.
    pub(super) fn route_id_bytes_cached(&self) -> [u8; 16] {
        route_id_bytes(&self.route_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use lorica_core::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The wall clock in seconds: the stash expires entries on it,
    /// whatever `now` the handlers are given.
    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    /// An HTTP/1 session reading `request` over a loopback socket. The
    /// client half is returned so the answer can be read from it.
    async fn open_session(request: &str) -> (Session, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("test setup: connect");
        let (server, _peer) = listener.accept().await.expect("test setup: accept");
        client
            .write_all(request.as_bytes())
            .await
            .expect("test setup: write");
        let mut session = Session::new_h1(Box::new(L4Stream::from(server)));
        assert!(session
            .downstream_session
            .read_request()
            .await
            .expect("test setup: a request"));
        (session, client)
    }

    /// The status line of the answer the handler wrote.
    async fn status_line(client: &mut tokio::net::TcpStream) -> String {
        let mut answer = Vec::new();
        let mut chunk = [0u8; 512];
        while !answer.windows(2).any(|w| w == b"\r\n") {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut chunk))
                    .await
                    .expect("an answer within 5 s")
                    .expect("the answer reads");
            assert!(read > 0, "the connection closed before a status line");
            answer.extend_from_slice(&chunk[..read]);
        }
        let answer = String::from_utf8_lossy(&answer);
        answer.lines().next().unwrap_or_default().to_string()
    }

    /// This process's `lorica_bot_challenge_solved_total` for one route,
    /// over every mode. Each test uses its own route so parallel tests
    /// do not see each other's increments.
    fn solved_on(route_id: &str) -> u64 {
        lorica_api::metrics::snapshot_per_worker_counters()
            .into_iter()
            .filter(|(name, labels, _)| {
                name == "lorica_bot_challenge_solved_total"
                    && labels
                        .iter()
                        .any(|(label, value)| label == "route_id" && value == route_id)
            })
            .map(|(_, _, value)| value)
            .sum()
    }

    /// A verified answer the node cannot answer with a cookie (no secret
    /// installed, 503) used to count as solved, since the counter was
    /// bumped before the secret was read.
    #[tokio::test]
    async fn a_solve_counts_as_solved_only_once_its_verdict_cookie_is_signed() {
        let route_id = "bot-handlers-test-solve";
        let client_ip: std::net::IpAddr = "192.0.2.10".parse().expect("literal");
        let engine = BotEngine::new();
        let now = now();
        for (secret, status, solved) in [(None, " 503 ", 0), (Some([7u8; 32]), " 302 ", 1)] {
            let nonce = format!("nonce{}", status.trim());
            let stashed = engine
                .insert(
                    nonce.clone(),
                    PendingEntry {
                        kind: Pending::Captcha {
                            expected_text: "abcde".to_string(),
                            png_bytes: Vec::new(),
                        },
                        mode: Mode::Captcha,
                        route_id: route_id.to_string(),
                        ip_prefix: IpPrefix::from_ip(client_ip),
                        return_url: "/".to_string(),
                        cookie_ttl_s: 60,
                        expires_at: now + 60,
                    },
                    0,
                    0,
                )
                .await;
            assert_eq!(stashed, lorica_config::BotStashInsertOutcome::Inserted);
            let body = format!("nonce={nonce}&answer=abcde");
            let request = format!(
                "POST {BOT_SOLVE_PATH} HTTP/1.1\r\nHost: example.com\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let before = solved_on(route_id);
            let (mut session, mut client) = open_session(&request).await;

            handle_solve(&mut session, &engine, secret.as_ref(), client_ip, now)
                .await
                .expect("the solve is answered");

            let line = status_line(&mut client).await;
            assert!(line.contains(status), "expected {status}: {line}");
            assert_eq!(solved_on(route_id) - before, solved, "{line}");
        }
    }

    /// The cookie-mode page issues its verdict in the same answer, so
    /// serving it is the solve; the plain-text fallback issues none.
    #[tokio::test]
    async fn a_cookie_mode_page_counts_as_solved_when_it_issues_its_verdict() {
        if lorica_challenge::secret::handle().is_none() {
            lorica_challenge::secret::install(lorica_challenge::secret::generate());
        }
        let route_id = "bot-handlers-test-cookie";
        let client_ip: std::net::IpAddr = "192.0.2.10".parse().expect("literal");
        let cfg: BotProtectionConfig =
            serde_json::from_value(serde_json::json!({ "mode": "cookie" }))
                .expect("a cookie-mode config");
        let engine = Arc::new(BotEngine::new());
        for (prefers_html, status, solved) in [(false, " 403 ", 0), (true, " 200 ", 1)] {
            let before = solved_on(route_id);
            let (mut session, mut client) =
                open_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;

            serve_challenge(
                &mut session,
                &engine,
                &cfg,
                route_id,
                client_ip,
                "/",
                prefers_html,
                now(),
                (0, 0),
            )
            .await
            .expect("the challenge is answered");

            let line = status_line(&mut client).await;
            assert!(line.contains(status), "expected {status}: {line}");
            assert_eq!(solved_on(route_id) - before, solved, "{line}");
        }
    }

    /// A client at its cap still had an image drawn per request, since
    /// only the insert that follows the drawing looked at the caps. An
    /// alphabet no image can be drawn from tells the two apart.
    #[tokio::test]
    async fn a_client_at_its_cap_is_refused_before_a_captcha_is_drawn() {
        let cfg: BotProtectionConfig = serde_json::from_value(
            serde_json::json!({ "mode": "captcha", "captcha_alphabet": "" }),
        )
        .expect("a captcha-mode config");
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: store");
        let shared = Arc::new(tokio::sync::Mutex::new(store));
        for engine in [BotEngine::new(), BotEngine::with_sqlite(shared)] {
            let engine = Arc::new(engine);
            let pending = PendingEntry {
                kind: Pending::Pow {
                    nonce_hex: "00".to_string(),
                    difficulty: 14,
                },
                mode: Mode::Javascript,
                route_id: "r".to_string(),
                ip_prefix: IpPrefix::from_ip("2001:db8:1:2::1".parse().expect("literal")),
                return_url: "/".to_string(),
                cookie_ttl_s: 60,
                expires_at: now() + 60,
            };
            engine.insert("held".to_string(), pending, 0, 0).await;
            // The same /48, another /64; then another /48.
            for (client, caps, body) in [
                ("2001:db8:1:ff::1", (0, 1), "capacity exhausted"),
                ("2001:db8:2::1", (1, 0), "capacity exhausted"),
                ("2001:db8:2::1", (0, 1), "misconfigured"),
            ] {
                let (mut session, mut wire) =
                    open_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
                let client = client.parse().expect("literal");
                serve_challenge(
                    &mut session,
                    &engine,
                    &cfg,
                    "r",
                    client,
                    "/",
                    true,
                    now(),
                    caps,
                )
                .await
                .expect("the challenge is answered");
                drop(session);
                let mut answer = String::new();
                use tokio::io::AsyncReadExt;
                wire.read_to_string(&mut answer).await.expect("an answer");
                assert!(answer.contains(" 503 "), "{client}: {answer}");
                assert!(answer.contains(body), "{client}: {answer}");
            }
        }
    }

    #[test]
    fn form_parser_handles_basic_pairs() {
        let m = parse_form_urlencoded(b"a=1&b=2");
        assert_eq!(m.get("a"), Some(&"1".to_string()));
        assert_eq!(m.get("b"), Some(&"2".to_string()));
    }

    #[test]
    fn form_parser_decodes_percent_escaped() {
        let m = parse_form_urlencoded(b"answer=abc%20def%21");
        assert_eq!(m.get("answer"), Some(&"abc def!".to_string()));
    }

    #[test]
    fn form_parser_decodes_plus_as_space() {
        let m = parse_form_urlencoded(b"q=hello+world");
        assert_eq!(m.get("q"), Some(&"hello world".to_string()));
    }

    #[test]
    fn form_parser_tolerates_empty_and_missing_equals() {
        let m = parse_form_urlencoded(b"&&a=1&novalue&b=2");
        assert_eq!(m.get("a"), Some(&"1".to_string()));
        assert_eq!(m.get("b"), Some(&"2".to_string()));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn form_parser_skips_bad_percent_escape() {
        // `%XY` where X or Y is not a hex digit is dropped.
        let m = parse_form_urlencoded(b"good=ok&bad=%ZZ&other=v");
        assert_eq!(m.get("good"), Some(&"ok".to_string()));
        assert_eq!(m.get("other"), Some(&"v".to_string()));
        assert!(!m.contains_key("bad"));
    }

    #[test]
    fn form_parser_rejects_truncated_percent() {
        // `%` at end of string without two following chars: that
        // pair drops.
        let m = parse_form_urlencoded(b"a=b&trunc=%");
        assert_eq!(m.get("a"), Some(&"b".to_string()));
        assert!(!m.contains_key("trunc"));
    }

    #[test]
    fn accept_html_detection() {
        assert!(accept_prefers_html(Some("text/html")));
        assert!(accept_prefers_html(Some(
            "text/html,application/xhtml+xml,*/*;q=0.8"
        )));
        assert!(accept_prefers_html(Some("application/xhtml+xml")));
        assert!(!accept_prefers_html(Some("application/json")));
        assert!(!accept_prefers_html(Some("*/*")));
        assert!(!accept_prefers_html(None));
    }

    #[test]
    fn set_cookie_includes_the_right_flags() {
        let s = build_set_cookie_header("abc", 86400);
        assert!(s.starts_with("lorica_bot_verdict=abc"));
        assert!(s.contains("Max-Age=86400"));
        assert!(s.contains("HttpOnly"));
        assert!(s.contains("SameSite=Lax"));
        assert!(s.contains("Path=/"));
    }

    #[test]
    fn a_return_path_never_names_another_host() {
        for (target, expected) in [
            ("//evil.example/login", "/evil.example/login"),
            ("/\\evil.example/login", "/evil.example/login"),
            ("\\\\evil.example", "/evil.example"),
            ("/\\/\\//evil.example?next=1", "/evil.example?next=1"),
            ("//", "/"),
            ("*", "/"),
            ("https://evil.example/", "/"),
        ] {
            assert_eq!(same_origin_return_path(target), expected, "{target}");
        }
    }

    #[test]
    fn an_ordinary_return_path_is_kept_as_it_is() {
        for target in [
            "/",
            "/shop/cart?item=1&next=//x",
            "/%2F/evil.example",
            "/a//b",
        ] {
            assert!(
                matches!(same_origin_return_path(target), Cow::Borrowed(kept) if kept == target),
                "{target}"
            );
        }
    }
}
