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

//! OVH DNS-01 challenger using the OVH API.

use std::time::Duration;

use tracing::info;

use super::{error_body, DnsChallenger};

/// Per-request timeout for the OVH API client (v1.5.1 audit L-7).
/// Pre-fix, the client was built with `reqwest::Client::new()`
/// which has no timeout set ; a hung OVH endpoint could hold the
/// ACME flow open indefinitely. OVH's API is typically sub-
/// second on healthy paths, so 30 s is well above worst-case
/// healthy response while still bounding a stuck call. The
/// challenger's own DNS-propagation wait loop has its own
/// bigger timeout - this only bounds the per-call HTTP work.
const OVH_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// OVH DNS-01 challenger using the OVH API.
///
/// OVH authentication uses application_key, application_secret and consumer_key.
/// Each request is signed with a SHA1 hash of the concatenation:
/// `application_secret+consumer_key+METHOD+URL+BODY+timestamp`.
pub struct OvhDnsChallenger {
    /// Full URL prefix including scheme and API version suffix (e.g.
    /// `"https://eu.api.ovh.com/1.0"`). Tests swap this for a mock
    /// server origin like `"http://127.0.0.1:xxxx/1.0"`.
    base_url: String,
    application_key: String,
    application_secret: String,
    consumer_key: String,
    client: reqwest::Client,
    /// Created record ids for cleanup, keyed by domain. A name and its
    /// wildcard share one `_acme-challenge` name, hence several ids.
    created_records: parking_lot::Mutex<std::collections::HashMap<String, Vec<u64>>>,
}

impl OvhDnsChallenger {
    /// Construct a new OVH challenger from the four-part credential set.
    /// `endpoint` is the bare host (e.g. `"eu.api.ovh.com"`) ; the
    /// `https://{endpoint}/1.0` prefix is computed internally.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built: the platform trust store offers
    /// certificates and none is usable.
    pub fn new(
        endpoint: String,
        application_key: String,
        application_secret: String,
        consumer_key: String,
    ) -> Result<Self, String> {
        Self::with_base_url(
            format!("https://{endpoint}/1.0"),
            application_key,
            application_secret,
            consumer_key,
        )
    }

    /// Construct a challenger with a fully-qualified API base URL. `pub(crate)`
    /// so unit tests in `acme::tests` can point the challenger at a
    /// `wiremock::MockServer` instance (where the scheme is `http://` and the
    /// host carries a random port).
    pub(crate) fn with_base_url(
        base_url: String,
        application_key: String,
        application_secret: String,
        consumer_key: String,
    ) -> Result<Self, String> {
        let tls = lorica_tls::http_client::public()
            .map_err(|e| format!("OVH API client trust roots: {e}"))?;
        let client = lorica_tls::http_client::client_builder(tls)
            .timeout(OVH_HTTP_TIMEOUT)
            // A redirect would send the credential to a host the
            // configuration does not name.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("OVH API client: {e}"))?;
        Ok(Self {
            base_url,
            application_key,
            application_secret,
            consumer_key,
            client,
            created_records: parking_lot::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Extract zone and subdomain from a domain name.
    /// e.g. "bastion.rwx-g.fr" -> zone="rwx-g.fr", subdomain="_acme-challenge.bastion"
    /// e.g. "rwx-g.fr" -> zone="rwx-g.fr", subdomain="_acme-challenge"
    pub(crate) fn extract_zone_and_subdomain(domain: &str) -> (String, String) {
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() <= 2 {
            // domain is the zone itself (e.g. "rwx-g.fr")
            (domain.to_string(), "_acme-challenge".to_string())
        } else {
            // zone is the last 2 parts, subdomain is the rest prefixed with _acme-challenge
            let zone = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            let sub_parts = &parts[..parts.len() - 2];
            let subdomain = format!("_acme-challenge.{}", sub_parts.join("."));
            (zone, subdomain)
        }
    }

    /// Get the OVH server timestamp for request signing.
    async fn get_server_time(&self) -> Result<i64, String> {
        let url = format!("{}/auth/time", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("OVH get server time failed: {e}"))?;
        let time: i64 = resp
            .json()
            .await
            .map_err(|e| format!("OVH server time parse failed: {e}"))?;
        Ok(time)
    }

    /// Compute the OVH API signature.
    /// Format: "$1$" + SHA1(application_secret+"+"+consumer_key+"+"+method+"+"+url+"+"+body+"+"+timestamp)
    fn sign(&self, method: &str, url: &str, body: &str, timestamp: i64) -> String {
        let to_sign = format!(
            "{}+{}+{}+{}+{}+{}",
            self.application_secret, self.consumer_key, method, url, body, timestamp
        );
        let digest = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            to_sign.as_bytes(),
        );
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("$1${hex}")
    }

    /// Make a signed request to the OVH API.
    async fn ovh_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<reqwest::Response, String> {
        let url = format!("{}{}", self.base_url, path);
        let body_str = match body {
            Some(b) => serde_json::to_string(b)
                .map_err(|e| format!("OVH: failed to serialize request body: {e}"))?,
            None => String::new(),
        };
        let timestamp = self.get_server_time().await?;
        let signature = self.sign(method.as_str(), &url, &body_str, timestamp);

        let mut req = self
            .client
            .request(method, &url)
            .header("X-Ovh-Application", &self.application_key)
            .header("X-Ovh-Timestamp", timestamp.to_string())
            .header("X-Ovh-Consumer", &self.consumer_key)
            .header("X-Ovh-Signature", &signature)
            .header("Content-Type", "application/json");

        if !body_str.is_empty() {
            req = req.body(body_str);
        }

        req.send()
            .await
            .map_err(|e| format!("OVH API request failed: {e}"))
    }

    /// Delete one record. The zone still has to be refreshed.
    async fn delete_record(&self, zone: &str, record_id: u64) -> Result<(), String> {
        let path = format!("/domain/zone/{zone}/record/{record_id}");
        let resp = self
            .ovh_request(reqwest::Method::DELETE, &path, None)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = error_body(resp).await;
            return Err(format!("OVH delete TXT returned {status}: {body}"));
        }
        Ok(())
    }

    /// Refresh the DNS zone to apply changes.
    async fn refresh_zone(&self, zone: &str) -> Result<(), String> {
        let path = format!("/domain/zone/{zone}/refresh");
        let resp = self.ovh_request(reqwest::Method::POST, &path, None).await?;
        let status = resp.status();
        if !status.is_success() {
            let body = error_body(resp).await;
            return Err(format!("OVH zone refresh returned {status}: {body}"));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsChallenger for OvhDnsChallenger {
    async fn create_txt_record(&self, domain: &str, value: &str) -> Result<(), String> {
        let (zone, subdomain) = Self::extract_zone_and_subdomain(domain);

        let payload = serde_json::json!({
            "fieldType": "TXT",
            "subDomain": subdomain,
            "target": value,
            "ttl": 60
        });

        let path = format!("/domain/zone/{zone}/record");
        let resp = self
            .ovh_request(reqwest::Method::POST, &path, Some(&payload))
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = error_body(resp).await;
            return Err(format!("OVH create TXT returned {status}: {body}"));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("OVH create TXT response parse error: {e}"))?;

        // Store record ID for later deletion
        if let Some(id) = body.get("id").and_then(|v| v.as_u64()) {
            self.created_records
                .lock()
                .entry(domain.to_string())
                .or_default()
                .push(id);
        }

        // Refresh zone to apply changes
        if let Err(e) = self.refresh_zone(&zone).await {
            // The record exists but this call fails, and the driver only
            // deletes the records a create reported as done.
            let _ = self.delete_txt_record(domain).await;
            return Err(e);
        }

        info!(domain = %domain, zone = %zone, subdomain = %subdomain, "OVH DNS TXT record created");
        Ok(())
    }

    async fn delete_txt_record(&self, domain: &str) -> Result<(), String> {
        let (zone, _subdomain) = Self::extract_zone_and_subdomain(domain);

        let record_ids = self
            .created_records
            .lock()
            .remove(domain)
            .ok_or_else(|| format!("no tracked OVH record ID for domain '{domain}'"))?;

        // Attempt every id, and keep the ones that failed for a later call.
        let mut failed: Vec<u64> = Vec::new();
        let mut first_error: Option<String> = None;
        for record_id in record_ids {
            if let Err(e) = self.delete_record(&zone, record_id).await {
                failed.push(record_id);
                first_error.get_or_insert(e);
            }
        }
        if !failed.is_empty() {
            self.created_records
                .lock()
                .insert(domain.to_string(), failed);
        }

        // Refresh zone to apply changes
        self.refresh_zone(&zone).await?;
        if let Some(e) = first_error {
            return Err(e);
        }

        info!(domain = %domain, "OVH DNS TXT record deleted");
        Ok(())
    }
}
