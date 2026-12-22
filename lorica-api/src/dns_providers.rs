//! CRUD endpoints for stored DNS provider credentials used by ACME DNS-01
//! challenges (Cloudflare, Route53, OVH, Aliyun).

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::db::db_blocking;
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

/// Response for a DNS provider (credentials are never returned).
#[derive(Debug, Serialize)]
pub struct DnsProviderResponse {
    /// Provider row id.
    pub id: String,
    /// Human-readable label.
    pub name: String,
    /// Provider kind (`"ovh"` / `"cloudflare"` / `"route53"` / `"aliyun"`).
    pub provider_type: String,
    /// RFC 3339 insert timestamp.
    pub created_at: String,
}

fn provider_to_response(p: &lorica_config::models::DnsProvider) -> DnsProviderResponse {
    DnsProviderResponse {
        id: p.id.clone(),
        name: p.name.clone(),
        provider_type: p.provider_type.clone(),
        created_at: p.created_at.to_rfc3339(),
    }
}

/// GET /api/v1/dns-providers - list every stored DNS provider (without credentials).
pub async fn list_dns_providers(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let providers = db_blocking(&state.store, |store| store.list_dns_providers()).await?;
    let responses: Vec<DnsProviderResponse> = providers.iter().map(provider_to_response).collect();
    Ok(json_data(serde_json::json!({ "dns_providers": responses })))
}

/// Request body for creating/updating a DNS provider.
#[derive(Debug, Deserialize)]
pub struct CreateDnsProviderRequest {
    /// Human-readable label.
    pub name: String,
    /// Provider kind (`"ovh"` / `"cloudflare"` / `"route53"` / `"aliyun"`).
    pub provider_type: String,
    /// Provider-specific credentials.
    pub config: DnsProviderConfig,
}

/// Provider-specific credential fields (flattened).
///
/// Unknown fields are ignored rather than refused, so a client that
/// still sends the `aws_region` this type used to declare keeps
/// working: Route53 is a global service, signed in `us-east-1` whatever
/// the zone, and the field never reached the challenger.
#[derive(Debug, Deserialize, Serialize)]
pub struct DnsProviderConfig {
    // OVH
    /// OVH API endpoint host (`"eu.api.ovh.com"`, etc.).
    pub ovh_endpoint: Option<String>,
    /// OVH `application_key`.
    pub ovh_application_key: Option<String>,
    /// OVH `application_secret`.
    pub ovh_application_secret: Option<String>,
    /// OVH `consumer_key`.
    pub ovh_consumer_key: Option<String>,
    // Cloudflare
    /// Cloudflare API token (scoped to Zone:Edit).
    pub api_token: Option<String>,
    /// Cloudflare zone id.
    pub zone_id: Option<String>,
    // Route53
    /// AWS access key id for Route53.
    pub aws_access_key_id: Option<String>,
    /// AWS secret access key for Route53.
    pub aws_secret_access_key: Option<String>,
    /// Route53 hosted zone id.
    pub hosted_zone_id: Option<String>,
    // Aliyun
    /// Aliyun AccessKey ID of the RAM user that owns the zone.
    pub aliyun_access_key_id: Option<String>,
    /// Aliyun AccessKey secret of the same RAM user.
    pub aliyun_access_key_secret: Option<String>,
}

impl DnsProviderConfig {
    /// Convert to the DnsChallengeConfig format used by the ACME module.
    fn to_dns_challenge_json(&self, provider_type: &str) -> Result<String, ApiError> {
        let config = match provider_type {
            "ovh" => {
                let app_key = self.ovh_application_key.as_deref().unwrap_or("");
                let app_secret = self.ovh_application_secret.as_deref().unwrap_or("");
                let consumer_key = self.ovh_consumer_key.as_deref().unwrap_or("");
                if app_key.is_empty() || app_secret.is_empty() || consumer_key.is_empty() {
                    return Err(ApiError::BadRequest(
                        "OVH requires ovh_application_key, ovh_application_secret, and ovh_consumer_key".into(),
                    ));
                }
                serde_json::json!({
                    "provider": "ovh",
                    "api_token": app_key,
                    "api_secret": app_secret,
                    "ovh_endpoint": self.ovh_endpoint.as_deref().unwrap_or("eu.api.ovh.com"),
                    "ovh_consumer_key": consumer_key,
                    "zone_id": ""
                })
            }
            "cloudflare" => {
                let token = self.api_token.as_deref().unwrap_or("");
                let zone = self.zone_id.as_deref().unwrap_or("");
                if token.is_empty() || zone.is_empty() {
                    return Err(ApiError::BadRequest(
                        "Cloudflare requires api_token and zone_id".into(),
                    ));
                }
                serde_json::json!({
                    "provider": "cloudflare",
                    "api_token": token,
                    "zone_id": zone
                })
            }
            "route53" => {
                let key_id = self.aws_access_key_id.as_deref().unwrap_or("");
                let secret = self.aws_secret_access_key.as_deref().unwrap_or("");
                let zone = self.hosted_zone_id.as_deref().unwrap_or("");
                if key_id.is_empty() || secret.is_empty() || zone.is_empty() {
                    return Err(ApiError::BadRequest(
                        "Route53 requires aws_access_key_id, aws_secret_access_key, and hosted_zone_id".into(),
                    ));
                }
                serde_json::json!({
                    "provider": "route53",
                    "api_token": key_id,
                    "api_secret": secret,
                    "zone_id": zone
                })
            }
            "aliyun" => {
                let key_id = self.aliyun_access_key_id.as_deref().unwrap_or("");
                let secret = self.aliyun_access_key_secret.as_deref().unwrap_or("");
                if key_id.is_empty() || secret.is_empty() {
                    return Err(ApiError::BadRequest(
                        "Alibaba Cloud DNS requires aliyun_access_key_id and aliyun_access_key_secret".into(),
                    ));
                }
                serde_json::json!({
                    "provider": "aliyun",
                    "api_token": key_id,
                    "api_secret": secret,
                    "zone_id": ""
                })
            }
            other => {
                return Err(ApiError::BadRequest(format!(
                    "unsupported provider_type '{other}': expected 'ovh', 'cloudflare', 'route53', or 'aliyun'"
                )));
            }
        };
        serde_json::to_string(&config).map_err(|e| {
            ApiError::Internal(format!("failed to serialize DNS provider config: {e}"))
        })
    }
}

/// POST /api/v1/dns-providers - register a new DNS provider with provider-specific credentials.
pub async fn create_dns_provider(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<CreateDnsProviderRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name is required".into()));
    }

    let config_json = body.config.to_dns_challenge_json(&body.provider_type)?;

    let provider = lorica_config::models::DnsProvider {
        id: lorica_config::store::new_id(),
        name,
        provider_type: body.provider_type,
        config: config_json,
        created_at: chrono::Utc::now(),
    };

    let provider = db_blocking(&state.store, move |store| {
        store.create_dns_provider(&provider)?;
        Ok::<_, lorica_config::ConfigError>(provider)
    })
    .await?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // body carries credentials: not even a hash
    crate::audit::record(
        &state,
        &audit_ctx,
        "dns_provider.create",
        ("dns_provider", &provider.id),
        None,
        None,
    )
    .await;

    Ok(json_data_with_status(
        StatusCode::CREATED,
        provider_to_response(&provider),
    ))
}

/// PUT /api/v1/dns-providers/:id - replace the credentials and metadata of an existing DNS provider.
pub async fn update_dns_provider(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    JsonBody(body): JsonBody<CreateDnsProviderRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name is required".into()));
    }

    let config_json = body.config.to_dns_challenge_json(&body.provider_type)?;

    let provider_type = body.provider_type;
    let provider = db_blocking(&state.store, move |store| {
        replace_dns_provider(store, &id, name, provider_type, config_json)
    })
    .await?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // body carries credentials: not even a hash
    crate::audit::record(
        &state,
        &audit_ctx,
        "dns_provider.update",
        ("dns_provider", &provider.id),
        None,
        None,
    )
    .await;

    Ok(json_data(provider_to_response(&provider)))
}

/// Write the new name, type and configuration of provider `id`.
///
/// The type cannot change while a certificate names the provider: its
/// `acme_method` names the old type, and its renewal would be refused
/// for a provider that no longer matches the method, discovered only
/// when the renewal window opens. Rotating credentials or moving a zone
/// under the same type is what this endpoint is for and stays allowed.
///
/// # Errors
///
/// `NotFound` for an unknown id, `Conflict` for a type change on a
/// referenced provider, or the store's error.
fn replace_dns_provider(
    store: &lorica_config::ConfigStore,
    id: &str,
    name: String,
    provider_type: String,
    config_json: String,
) -> Result<lorica_config::models::DnsProvider, ApiError> {
    let existing = store
        .get_dns_provider(id)?
        .ok_or_else(|| ApiError::NotFound(format!("dns_provider {id}")))?;
    if existing.provider_type != provider_type && store.dns_provider_in_use(id)? {
        return Err(ApiError::Conflict(format!(
            "cannot change the type of DNS provider '{}' from '{}' to '{provider_type}': \
             certificates renew through it; create a new provider instead",
            existing.name, existing.provider_type
        )));
    }

    let provider = lorica_config::models::DnsProvider {
        id: existing.id,
        name,
        provider_type,
        config: config_json,
        created_at: existing.created_at,
    };
    store.update_dns_provider(&provider)?;
    Ok(provider)
}

/// DELETE /api/v1/dns-providers/:id - delete the provider, refusing if any certificate references it.
pub async fn delete_dns_provider(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider_id = id.clone();
    db_blocking(&state.store, move |store| {
        // Check if any certificates reference this provider
        if store.dns_provider_in_use(&id)? {
            return Err(ApiError::Conflict(
                "cannot delete DNS provider: referenced by one or more certificates".into(),
            ));
        }

        store.delete_dns_provider(&id)?;
        Ok(())
    })
    .await?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "dns_provider.delete",
        ("dns_provider", &provider_id),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "message": "DNS provider deleted"
    })))
}

/// POST /api/v1/dns-providers/:id/test - test DNS provider connectivity
pub async fn test_dns_provider(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider_id = id.clone();
    // Fetch the provider on the blocking pool, then run the async
    // challenger test with the store lock released.
    let provider = db_blocking(&state.store, move |store| {
        store
            .get_dns_provider(&id)?
            .ok_or_else(|| ApiError::NotFound(format!("dns_provider {id}")))
    })
    .await?;

    let dns_config: crate::acme::DnsChallengeConfig = serde_json::from_str(&provider.config)
        .map_err(|e| ApiError::Internal(format!("invalid DNS provider config: {e}")))?;

    if let Err(e) = dns_config.validate() {
        return Err(ApiError::BadRequest(format!("invalid DNS config: {e}")));
    }

    // Try to build the challenger (validates credentials are well-formed)
    let _challenger = crate::acme::build_dns_challenger(&dns_config)
        .await
        .map_err(|e| ApiError::Internal(format!("DNS provider test failed: {e}")))?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "dns_provider.test",
        ("dns_provider", &provider_id),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "message": "DNS provider configuration is valid",
        "provider_type": provider.provider_type,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cloudflare_config() -> DnsProviderConfig {
        serde_json::from_value(serde_json::json!({"api_token": "token", "zone_id": "zone"}))
            .expect("test setup: config")
    }

    fn ovh_config() -> DnsProviderConfig {
        serde_json::from_value(serde_json::json!({
            "ovh_application_key": "key",
            "ovh_application_secret": "secret",
            "ovh_consumer_key": "consumer",
        }))
        .expect("test setup: config")
    }

    /// A store holding one Cloudflare provider, named by a certificate
    /// when `referenced`.
    fn store_with_provider(referenced: bool) -> lorica_config::ConfigStore {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: store");
        let provider = lorica_config::models::DnsProvider {
            id: "dp-1".into(),
            name: "zone".into(),
            provider_type: "cloudflare".into(),
            config: cloudflare_config()
                .to_dns_challenge_json("cloudflare")
                .expect("test setup: json"),
            created_at: chrono::Utc::now(),
        };
        store
            .create_dns_provider(&provider)
            .expect("test setup: provider");
        if referenced {
            let cert = crate::acme::issued_certificate(
                "cert-1".into(),
                &["shop.example.com".to_string()],
                String::new(),
                String::new(),
                "dns01-cloudflare",
                Some(provider.id.clone()),
                true,
            );
            store.create_certificate(&cert).expect("test setup: cert");
        }
        store
    }

    fn replace(
        store: &lorica_config::ConfigStore,
        provider_type: &str,
        config: &DnsProviderConfig,
    ) -> Result<lorica_config::models::DnsProvider, ApiError> {
        let json = config
            .to_dns_challenge_json(provider_type)
            .expect("test setup: json");
        replace_dns_provider(store, "dp-1", "zone".into(), provider_type.into(), json)
    }

    #[test]
    fn a_referenced_provider_keeps_its_type() {
        let store = store_with_provider(true);
        let refused = replace(&store, "ovh", &ovh_config());
        assert!(matches!(refused, Err(ApiError::Conflict(_))), "{refused:?}");
        let stored = store.get_dns_provider("dp-1").expect("read").expect("row");
        assert_eq!(stored.provider_type, "cloudflare");
    }

    #[test]
    fn a_referenced_provider_takes_new_credentials_of_its_type() {
        let store = store_with_provider(true);
        let updated = replace(&store, "cloudflare", &cloudflare_config()).expect("same type");
        assert_eq!(updated.provider_type, "cloudflare");
    }

    /// A body carrying the retired `aws_region` is still accepted, and
    /// the stored configuration holds only what the challenger reads.
    #[test]
    fn a_route53_body_with_the_retired_region_is_accepted() {
        let config: DnsProviderConfig = serde_json::from_value(serde_json::json!({
            "aws_access_key_id": "key-id",
            "aws_secret_access_key": "secret",
            "hosted_zone_id": "zone",
            "aws_region": "eu-west-3",
        }))
        .expect("an old client's body still parses");
        let stored = config
            .to_dns_challenge_json("route53")
            .expect("route53 config");
        assert!(!stored.contains("eu-west-3"), "{stored}");
        let parsed: lorica_acme::DnsChallengeConfig =
            serde_json::from_str(&stored).expect("the challenger reads it");
        assert_eq!(parsed.provider, "route53");
    }

    #[test]
    fn an_unreferenced_provider_may_change_type() {
        let store = store_with_provider(false);
        let updated = replace(&store, "ovh", &ovh_config()).expect("unreferenced");
        assert_eq!(updated.provider_type, "ovh");
    }
}
