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

//! AWS Route53 DNS-01 challenger using the official AWS SDK.

use tracing::{debug, info};

use super::DnsChallenger;

/// AWS Route53 DNS-01 challenger using the official AWS SDK.
pub struct Route53DnsChallenger {
    hosted_zone_id: String,
    client: aws_sdk_route53::Client,
    /// Published TXT values, keyed by domain. Route53 holds one record set
    /// per name: a name and its wildcard share it, so each change carries
    /// every value, and DELETE has to match the set exactly.
    created_values: parking_lot::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

impl Route53DnsChallenger {
    /// Construct a new challenger using AWS credentials and a Route53 hosted zone id.
    pub async fn new(hosted_zone_id: String, access_key: String, secret_key: String) -> Self {
        Self::with_endpoint(hosted_zone_id, access_key, secret_key, None).await
    }

    /// [`Self::new`] against another API endpoint. `pub(crate)` so unit
    /// tests can point the challenger at a `wiremock::MockServer`.
    pub(crate) async fn with_endpoint(
        hosted_zone_id: String,
        access_key: String,
        secret_key: String,
        endpoint: Option<String>,
    ) -> Self {
        let creds = aws_sdk_route53::config::Credentials::new(
            access_key,
            secret_key,
            None,
            None,
            "lorica-acme",
        );
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_sdk_route53::config::Region::new("us-east-1"))
            .credentials_provider(creds);
        if let Some(endpoint) = endpoint {
            loader = loader.endpoint_url(endpoint);
        }
        let config = loader.load().await;
        let client = aws_sdk_route53::Client::new(&config);
        Self {
            hosted_zone_id,
            client,
            created_values: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    async fn change_record(
        &self,
        action: aws_sdk_route53::types::ChangeAction,
        domain: &str,
        values: &[String],
    ) -> Result<(), String> {
        use aws_sdk_route53::types::{
            Change, ChangeBatch, ResourceRecord, ResourceRecordSet, RrType,
        };

        let record_name = format!("_acme-challenge.{domain}.");
        let records = values
            .iter()
            .map(|value| {
                ResourceRecord::builder()
                    .value(format!("\"{value}\""))
                    .build()
                    .map_err(|e| format!("Route53 record build error: {e}"))
            })
            .collect::<Result<Vec<ResourceRecord>, String>>()?;

        let record_set = ResourceRecordSet::builder()
            .name(&record_name)
            .r#type(RrType::Txt)
            .ttl(120)
            .set_resource_records(Some(records))
            .build()
            .map_err(|e| format!("Route53 record set build error: {e}"))?;

        let change = Change::builder()
            .action(action)
            .resource_record_set(record_set)
            .build()
            .map_err(|e| format!("Route53 change build error: {e}"))?;

        let batch = ChangeBatch::builder()
            .changes(change)
            .build()
            .map_err(|e| format!("Route53 batch build error: {e}"))?;

        self.client
            .change_resource_record_sets()
            .hosted_zone_id(&self.hosted_zone_id)
            .change_batch(batch)
            .send()
            .await
            .map_err(|e| format!("Route53 API error: {e}"))?;

        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsChallenger for Route53DnsChallenger {
    async fn create_txt_record(&self, domain: &str, value: &str) -> Result<(), String> {
        let mut values = self
            .created_values
            .lock()
            .get(domain)
            .cloned()
            .unwrap_or_default();
        values.push(value.to_string());
        self.change_record(
            aws_sdk_route53::types::ChangeAction::Upsert,
            domain,
            &values,
        )
        .await?;
        self.created_values
            .lock()
            .insert(domain.to_string(), values);
        info!(domain = %domain, "Route53 DNS TXT record created");
        Ok(())
    }

    async fn delete_txt_record(&self, domain: &str) -> Result<(), String> {
        let Some(values) = self.created_values.lock().remove(domain) else {
            // Expected on the second call for a name and its wildcard: the
            // first one deleted the record set they share.
            debug!(domain = %domain, "Route53 delete: no tracked value, skipping");
            return Ok(());
        };
        self.change_record(
            aws_sdk_route53::types::ChangeAction::Delete,
            domain,
            &values,
        )
        .await?;
        info!(domain = %domain, "Route53 DNS TXT record deleted");
        Ok(())
    }
}
