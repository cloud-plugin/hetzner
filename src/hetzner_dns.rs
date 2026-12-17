use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::Arc,
};

use anyhow::ensure;
use hcloud::{
    apis::{configuration::Configuration, zones_api},
    models::{self, ResourceRecord, ResourceRecordSet},
};
use serde::Deserialize;
use tonic::{Code, Request, Response, Status};
use url::Url;
use wire::dns::{
    AddressRecord, AddressRef, AddressRemoval, AddressRequest, InspectRequest, InspectResponse,
    Record, RecordList, RecordRequest, Tunnel, TunnelRemoval, TunnelRequest, dns_server::Dns,
};

use crate::{Api, Features, Naming, Transport, correlation, dns_label, upstream};

/// Hetzner DNS has no proxy and no tunnels.
pub const FEATURES: &[&str] = &["address", "records"];

const TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "MX", "CAA", "SRV"];

fn address_only() -> Features {
    Features(["address".to_owned()].into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub transport: Transport,
    pub token_file: PathBuf,
    pub naming: Naming,
    /// Enabled features; omitted means `[address]`.
    #[serde(default = "address_only")]
    pub features: Features,
    /// Name of the primary zone in Hetzner DNS, for example `example.com`.
    pub zone: String,
    /// Base hostname inside the zone; addresses are `<label>.<suffix>`.
    pub suffix: String,
}

#[derive(Clone)]
pub struct HetznerDns {
    api: Api,
    naming: Arc<Naming>,
    features: Arc<Features>,
    zone: String,
    suffix: String,
    write: Arc<tokio::sync::Mutex<()>>,
}

fn domain(value: &str) -> bool {
    value.len() <= 253 && value.contains('.') && value.split('.').all(dns_label)
}

/// Labels below an address, for example `_acme-challenge` or `_sip._tcp`.
fn record_label(value: &str) -> bool {
    value.len() <= 120 && valid_rrset_name(value)
}

fn valid_rrset_name(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

fn public_ipv4(value: &str) -> Result<Ipv4Addr, Status> {
    let address: Ipv4Addr = value
        .parse()
        .map_err(|_| Status::invalid_argument("invalid IPv4 address"))?;
    if address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_private()
        || address.is_link_local()
    {
        return Err(Status::invalid_argument("expected a public IPv4 address"));
    }
    Ok(address)
}

fn public_ipv6(value: &str) -> Result<Ipv6Addr, Status> {
    let address: Ipv6Addr = value
        .parse()
        .map_err(|_| Status::invalid_argument("invalid IPv6 address"))?;
    let first = address.segments()[0];
    // Global unicast only: 2000::/3.
    if first & 0xe000 != 0x2000 {
        return Err(Status::invalid_argument("expected a public IPv6 address"));
    }
    Ok(address)
}

fn absolute(host: &str) -> Result<String, Status> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if !domain(host) {
        return Err(Status::invalid_argument("invalid target hostname"));
    }
    Ok(format!("{host}."))
}

/// Contract content to the Hetzner record value.
fn encode(kind: &str, content: &str, priority: u32) -> Result<String, Status> {
    let printable = !content.is_empty()
        && content.len() <= 255
        && content.bytes().all(|b| (0x20..0x7f).contains(&b));
    if !printable {
        return Err(Status::invalid_argument("invalid record content"));
    }
    if !matches!(kind, "MX" | "SRV") && priority != 0 {
        return Err(Status::invalid_argument(
            "priority applies to MX and SRV only",
        ));
    }
    let priority =
        u16::try_from(priority).map_err(|_| Status::invalid_argument("invalid record priority"))?;
    Ok(match kind {
        "A" => public_ipv4(content)?.to_string(),
        "AAAA" => public_ipv6(content)?.to_string(),
        "CNAME" => absolute(content)?,
        "MX" => format!("{priority} {}", absolute(content)?),
        "SRV" => {
            // "<weight> <port> <target>"
            let parts: Vec<_> = content.split(' ').collect();
            let [weight, port, target] = parts.as_slice() else {
                return Err(Status::invalid_argument(
                    "SRV content is <weight> <port> <target>",
                ));
            };
            if weight.parse::<u16>().is_err() || port.parse::<u16>().is_err() {
                return Err(Status::invalid_argument("invalid SRV weight or port"));
            }
            format!("{priority} {weight} {port} {}", absolute(target)?)
        }
        // ponytail: one TXT string of at most 255 bytes; split longer values when needed.
        "TXT" => format!("\"{}\"", content.replace('\\', "\\\\").replace('"', "\\\"")),
        _ => content.to_owned(),
    })
}

/// Hetzner record value back to contract content and priority.
fn decode(kind: &str, value: &str) -> (String, u32) {
    match kind {
        "MX" | "SRV" => match value.split_once(' ') {
            Some((priority, rest)) => (rest.to_owned(), priority.parse().unwrap_or_default()),
            None => (value.to_owned(), 0),
        },
        "TXT" => (
            value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .map(|value| value.replace("\\\"", "\"").replace("\\\\", "\\"))
                .unwrap_or_else(|| value.to_owned()),
            0,
        ),
        _ => (value.to_owned(), 0),
    }
}

fn kind_name(set: &ResourceRecordSet) -> String {
    serde_json::to_value(set.r#type)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl HetznerDns {
    pub async fn open(settings: Settings) -> anyhow::Result<Self> {
        settings.naming.validate()?;
        settings.features.validate(FEATURES)?;
        ensure!(
            domain(&settings.zone)
                && domain(&settings.suffix)
                && settings.suffix.len() <= 180
                && (settings.suffix == settings.zone
                    || settings.suffix.ends_with(&format!(".{}", settings.zone))),
            "invalid Hetzner DNS zone or suffix"
        );
        Ok(Self {
            api: Api::from_file(
                Url::parse("https://api.hetzner.cloud")?,
                &settings.token_file,
                None,
            )
            .await?,
            naming: Arc::new(settings.naming),
            features: Arc::new(settings.features),
            zone: settings.zone,
            suffix: settings.suffix,
            write: Default::default(),
        })
    }

    async fn config(&self) -> Result<Configuration, Status> {
        self.api.hcloud().await
    }

    async fn verify_zone(&self) -> Result<(), Status> {
        let params = zones_api::GetZoneParams {
            id_or_name: self.zone.clone(),
        };
        let reply = zones_api::get_zone(&self.config().await?, params)
            .await
            .map_err(upstream)?;
        match *reply.zone {
            models::Zone::PrimaryZone(zone) if zone.name == self.zone => Ok(()),
            _ => Err(Status::failed_precondition(
                "Hetzner DNS zone is not the configured primary zone",
            )),
        }
    }

    pub async fn reachable(&self) -> bool {
        self.verify_zone().await.is_ok()
    }

    /// Absolute address of the installation: <prefix><id> or a customer label.
    fn address(&self, installation: &str, label: &str) -> Result<String, Status> {
        self.address_name(installation, label)?
            .ok_or_else(|| Status::invalid_argument("invalid host label"))
    }

    /// Deletion can recover from a changed label policy, never from an invalid ID.
    fn address_name(&self, installation: &str, label: &str) -> Result<Option<String>, Status> {
        let default = self.naming.resource(installation)?;
        let host = if label.is_empty() {
            Some(default.as_str())
        } else {
            self.naming.host_label(label).ok()
        };
        Ok(host.map(|host| format!("{host}.{}", self.suffix)))
    }

    /// Zone-relative record name.
    fn relative<'a>(&self, name: &'a str) -> &'a str {
        name.strip_suffix(&format!(".{}", self.zone)).unwrap_or("@")
    }

    /// The owned RRset of one name and type, if any. A foreign RRset blocks.
    async fn rrset(
        &self,
        name: &str,
        kind: &str,
        installation: &str,
    ) -> Result<Option<ResourceRecordSet>, Status> {
        let params = zones_api::GetRrsetParams {
            id_or_name: self.zone.clone(),
            rr_name: self.relative(name).into(),
            rr_type: kind.into(),
        };
        match zones_api::get_rrset(&self.config().await?, params).await {
            Ok(reply) => {
                let set = *reply.rrset;
                if set.name != self.relative(name)
                    || kind_name(&set) != kind
                    || !self.naming.owns(&set.labels, installation)
                {
                    return Err(Status::failed_precondition(
                        "DNS name belongs to a different resource",
                    ));
                }
                Ok(Some(set))
            }
            Err(error) => match upstream(error) {
                error if error.code() == Code::NotFound => Ok(None),
                error => Err(error),
            },
        }
    }

    fn records(&self, values: &[String], installation: &str) -> Vec<ResourceRecord> {
        let comment = self.naming.dns_comment(installation);
        values
            .iter()
            .map(|value| ResourceRecord {
                value: value.clone(),
                comment: Some(comment.clone()),
            })
            .collect()
    }

    /// Creates an owned RRset, accepting a lost create that already landed.
    async fn create(
        &self,
        name: &str,
        kind: &str,
        installation: &str,
        values: &[String],
        ttl: Option<i32>,
    ) -> Result<ResourceRecordSet, Status> {
        let r#type = serde_json::from_value(kind.into())
            .map_err(|_| Status::invalid_argument("unsupported record type"))?;
        let params = zones_api::CreateRrsetParams {
            id_or_name: self.zone.clone(),
            resource_record_set_to_create: models::ResourceRecordSetToCreate {
                name: self.relative(name).into(),
                r#type,
                records: self.records(values, installation),
                ttl: Some(ttl),
                labels: Some(self.naming.label_map(installation)),
            },
        };
        match zones_api::create_rrset(&self.config().await?, params).await {
            Ok(reply) => Ok(*reply.rrset),
            Err(error) => {
                let error = upstream(error);
                if !matches!(error.code(), Code::Unavailable | Code::AlreadyExists) {
                    return Err(error);
                }
                self.rrset(name, kind, installation)
                    .await?
                    .filter(|set| set.records.iter().map(|r| &r.value).eq(values.iter()))
                    .ok_or(error)
            }
        }
    }

    /// Makes `values` the complete content of the owned RRset.
    async fn set(
        &self,
        name: &str,
        kind: &str,
        installation: &str,
        existing: Option<ResourceRecordSet>,
        values: &[String],
    ) -> Result<(), Status> {
        let Some(set) = existing else {
            self.create(name, kind, installation, values, Some(300))
                .await?;
            return Ok(());
        };
        if set.records.iter().map(|r| &r.value).eq(values.iter()) {
            return Ok(());
        }
        let params = zones_api::SetRecordsOfRrsetParams {
            id_or_name: self.zone.clone(),
            rr_name: set.name,
            rr_type: kind.into(),
            set_records_of_rrset_request: models::SetRecordsOfRrsetRequest {
                records: self.records(values, installation),
            },
        };
        zones_api::set_records_of_rrset(&self.config().await?, params)
            .await
            .map_err(upstream)?;
        Ok(())
    }

    async fn delete_rrset(&self, set: &ResourceRecordSet) -> Result<(), Status> {
        let params = zones_api::DeleteRrsetParams {
            id_or_name: self.zone.clone(),
            rr_name: set.name.clone(),
            rr_type: kind_name(set),
        };
        match zones_api::delete_rrset(&self.config().await?, params)
            .await
            .map_err(upstream)
        {
            Err(error) if error.code() != Code::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Finish selection before any writes. Check both ownership labels locally
    /// even when the API has applied the selector.
    async fn owned_sets(&self, installation: &str) -> Result<Vec<ResourceRecordSet>, Status> {
        let mut sets = Vec::new();
        const MAX_PAGES: i64 = 1000;
        for page in 1..=MAX_PAGES {
            let params = zones_api::ListRrsetsParams {
                id_or_name: self.zone.clone(),
                label_selector: Some(self.naming.selector(installation)),
                per_page: Some(100),
                page: Some(page),
                ..Default::default()
            };
            let reply = zones_api::list_rrsets(&self.config().await?, params)
                .await
                .map_err(upstream)?;
            sets.extend(
                reply
                    .rrsets
                    .into_iter()
                    .filter(|set| self.naming.owns(&set.labels, installation)),
            );
            let pagination = reply.meta.pagination;
            if pagination.page != page {
                return Err(Status::unavailable("unexpected Hetzner DNS page"));
            }
            match pagination.next_page {
                Some(next) if next == page + 1 => continue,
                None if pagination.last_page.is_none_or(|last| last <= page) => return Ok(sets),
                _ => return Err(Status::unavailable("invalid Hetzner DNS pagination")),
            }
        }
        Err(Status::unavailable("Hetzner DNS pagination limit exceeded"))
    }

    /// Hetzner deletes by name and type. Re-read each selected RRset before
    /// mutation and refuse to remove values with a conflicting comment.
    async fn checked_set(
        &self,
        set: &ResourceRecordSet,
        installation: &str,
    ) -> Result<Option<ResourceRecordSet>, Status> {
        if !valid_rrset_name(&set.name) {
            return Err(Status::failed_precondition("invalid owned RRset name"));
        }
        let name = format!("{}.{}", set.name, self.zone);
        let current = self.rrset(&name, &kind_name(set), installation).await?;
        let comment = self.naming.dns_comment(installation);
        if let Some(current) = &current
            && current
                .records
                .iter()
                .any(|r| r.comment.as_ref().is_some_and(|c| c != &comment))
        {
            return Err(Status::failed_precondition(
                "conflicting DNS record ownership",
            ));
        }
        Ok(current)
    }

    async fn list(&self, installation: &str, label: &str) -> Result<RecordList, Status> {
        let host = self.address_name(installation, label)?;
        let address = host.as_deref().map(|name| self.relative(name));
        let below = address.map(|name| format!(".{name}"));
        let mut records = Vec::new();
        for set in self.owned_sets(installation).await? {
            if let (Some(address), Some(below)) = (address, &below)
                && set.name != address
                && !set.name.ends_with(below)
            {
                continue;
            }
            let kind = kind_name(&set);
            let name = format!("{}.{}", set.name, self.zone);
            for record in &set.records {
                let (content, priority) = decode(&kind, &record.value);
                records.push(Record {
                    external_id: set.id.clone(),
                    name: name.clone(),
                    r#type: kind.clone(),
                    content,
                    ttl: set.ttl.unwrap_or_default() as u32,
                    priority,
                    proxied: false,
                });
            }
        }
        Ok(RecordList { records })
    }

    fn record_target(
        request: &RecordRequest,
        address: String,
    ) -> Result<(String, String, String), Status> {
        let kind = request.r#type.as_str();
        if !TYPES.contains(&kind) {
            return Err(Status::invalid_argument("unsupported record type"));
        }
        if !request.name.is_empty() && !record_label(&request.name) {
            return Err(Status::invalid_argument("invalid record name"));
        }
        let name = if request.name.is_empty() {
            address
        } else {
            format!("{}.{address}", request.name)
        };
        let value = if request.content.is_empty() {
            String::new()
        } else {
            encode(kind, &request.content, request.priority)?
        };
        Ok((name, kind.to_owned(), value))
    }
}

#[tonic::async_trait]
impl Dns for HetznerDns {
    async fn inspect(
        &self,
        _: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        Ok(Response::new(InspectResponse {
            provider: "hetzner-dns".into(),
            reachable: self.reachable().await,
            features: self.features.enabled(),
        }))
    }

    async fn ensure_address(
        &self,
        request: Request<AddressRequest>,
    ) -> Result<Response<AddressRecord>, Status> {
        self.features.require("address")?;
        let request = request.into_inner();
        if request.proxied {
            self.features.require("proxy")?;
        }
        let installation = &request.installation_id;
        let name = self.address(installation, &request.host_label)?;
        let ipv4 = public_ipv4(&request.public_ipv4)?.to_string();
        let ipv6 = match request.public_ipv6.as_str() {
            "" => None,
            value => Some(public_ipv6(value)?.to_string()),
        };
        let request_id = correlation(request.context)?;
        self.verify_zone().await?;
        let _write = self.write.lock().await;
        // Check both names before writing either.
        let a = self.rrset(&name, "A", installation).await?;
        let aaaa = self.rrset(&name, "AAAA", installation).await?;
        self.set(&name, "A", installation, a, std::slice::from_ref(&ipv4))
            .await?;
        match (aaaa, &ipv6) {
            (existing, Some(ipv6)) => {
                self.set(
                    &name,
                    "AAAA",
                    installation,
                    existing,
                    std::slice::from_ref(ipv6),
                )
                .await?
            }
            // The VM lost its IPv6 address; drop the stale record.
            (Some(stale), None) => self.delete_rrset(&stale).await?,
            (None, None) => {}
        }
        let set = self
            .rrset(&name, "A", installation)
            .await?
            .ok_or_else(|| Status::unavailable("Hetzner DNS record requires reconciliation"))?;
        tracing::info!(%request_id, %installation, "Hetzner DNS address records observed");
        Ok(Response::new(AddressRecord {
            external_id: set.id,
            hostname: name,
            public_ipv4: ipv4,
            public_ipv6: ipv6.unwrap_or_default(),
            proxied: false,
        }))
    }

    async fn delete_address(
        &self,
        request: Request<AddressRef>,
    ) -> Result<Response<AddressRemoval>, Status> {
        self.features.require("address")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        Naming::validate_id(installation)?;
        let request_id = correlation(request.context)?;
        self.verify_zone().await?;
        let _write = self.write.lock().await;
        let mut sets = Vec::new();
        for set in self.owned_sets(installation).await? {
            if matches!(kind_name(&set).as_str(), "A" | "AAAA") {
                sets.extend(self.checked_set(&set, installation).await?);
            }
        }
        let removed = !sets.is_empty();
        for set in &sets {
            self.delete_rrset(set).await?;
        }
        tracing::info!(%request_id, %installation, removed, "Hetzner DNS address deletion requested");
        Ok(Response::new(AddressRemoval { removed }))
    }

    async fn ensure_record(
        &self,
        request: Request<RecordRequest>,
    ) -> Result<Response<Record>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        if request.proxied {
            self.features.require("proxy")?;
        }
        let address = self.address(&request.installation_id, &request.host_label)?;
        let (name, kind, value) = Self::record_target(&request, address)?;
        if value.is_empty() {
            return Err(Status::invalid_argument("record content is required"));
        }
        let ttl = match request.ttl {
            0 => None,
            ttl @ 60..=86400 => Some(ttl as i32),
            _ => return Err(Status::invalid_argument("TTL must be 60 to 86400 seconds")),
        };
        let installation = &request.installation_id;
        let request_id = correlation(request.context.clone())?;
        self.verify_zone().await?;
        let _write = self.write.lock().await;
        let config = self.config().await?;
        match self.rrset(&name, &kind, installation).await? {
            None => {
                self.create(
                    &name,
                    &kind,
                    installation,
                    std::slice::from_ref(&value),
                    ttl,
                )
                .await?;
            }
            // CNAME holds exactly one target.
            Some(set) if kind == "CNAME" => {
                self.set(
                    &name,
                    &kind,
                    installation,
                    Some(set),
                    std::slice::from_ref(&value),
                )
                .await?;
            }
            Some(set) => {
                // Further values join the RRset, so several TXT challenges can coexist.
                if !set.records.iter().any(|record| record.value == value) {
                    let params = zones_api::AddRecordsToRrsetParams {
                        id_or_name: self.zone.clone(),
                        rr_name: set.name.clone(),
                        rr_type: kind.clone(),
                        add_records_to_rrset_request: models::AddRecordsToRrsetRequest {
                            records: self.records(std::slice::from_ref(&value), installation),
                            ttl: None,
                        },
                    };
                    zones_api::add_records_to_rrset(&config, params)
                        .await
                        .map_err(upstream)?;
                }
                if ttl.is_some() && set.ttl != ttl {
                    let params = zones_api::ChangeRrsetsTtlParams {
                        id_or_name: self.zone.clone(),
                        rr_name: set.name.clone(),
                        rr_type: kind.clone(),
                        change_rrsets_ttl_request: models::ChangeRrsetsTtlRequest { ttl },
                    };
                    zones_api::change_rrsets_ttl(&config, params)
                        .await
                        .map_err(upstream)?;
                }
            }
        }
        let set = self
            .rrset(&name, &kind, installation)
            .await?
            .ok_or_else(|| Status::unavailable("Hetzner DNS record requires reconciliation"))?;
        tracing::info!(%request_id, %installation, r#type = %kind, "Hetzner DNS record ensured");
        let (content, priority) = decode(&kind, &value);
        Ok(Response::new(Record {
            external_id: set.id,
            name,
            r#type: kind,
            content,
            ttl: set.ttl.unwrap_or_default() as u32,
            priority,
            proxied: false,
        }))
    }

    async fn list_records(
        &self,
        request: Request<AddressRef>,
    ) -> Result<Response<RecordList>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        correlation(request.context)?;
        Ok(Response::new(
            self.list(&request.installation_id, &request.host_label)
                .await?,
        ))
    }

    /// Without content the whole RRset goes; with content only that value.
    async fn delete_record(
        &self,
        request: Request<RecordRequest>,
    ) -> Result<Response<RecordList>, Status> {
        self.features.require("records")?;
        let request = request.into_inner();
        let installation = &request.installation_id;
        let address = self.address_name(installation, &request.host_label)?;
        let by_owner = address.is_none();
        let (name, kind, value) = Self::record_target(
            &request,
            address.unwrap_or_else(|| format!("{}.{}", request.host_label, self.suffix)),
        )?;
        let request_id = correlation(request.context.clone())?;
        self.verify_zone().await?;
        let _write = self.write.lock().await;
        let target = if by_owner {
            let sets = self.owned_sets(installation).await?;
            match sets
                .iter()
                .find(|set| set.name == self.relative(&name) && kind_name(set) == kind)
            {
                Some(set) => self.checked_set(set, installation).await?,
                None => None,
            }
        } else {
            self.rrset(&name, &kind, installation).await?
        };
        if let Some(set) = target {
            let others = set.records.iter().any(|record| record.value != value);
            if value.is_empty() || !others {
                self.delete_rrset(&set).await?;
            } else if set.records.iter().any(|record| record.value == value) {
                let params = zones_api::RemoveRecordsFromRrsetParams {
                    id_or_name: self.zone.clone(),
                    rr_name: set.name.clone(),
                    rr_type: kind.clone(),
                    remove_records_from_rrset_request: models::RemoveRecordsFromRrsetRequest {
                        records: vec![ResourceRecord {
                            value: value.clone(),
                            comment: None,
                        }],
                    },
                };
                zones_api::remove_records_from_rrset(&self.config().await?, params)
                    .await
                    .map_err(upstream)?;
            }
            tracing::info!(%request_id, %installation, r#type = %kind, "Hetzner DNS record deletion requested");
        }
        Ok(Response::new(
            self.list(installation, &request.host_label).await?,
        ))
    }

    async fn ensure_tunnel(&self, _: Request<TunnelRequest>) -> Result<Response<Tunnel>, Status> {
        Err(Status::unimplemented("Hetzner DNS has no tunnels"))
    }

    async fn delete_tunnel(
        &self,
        _: Request<TunnelRequest>,
    ) -> Result<Response<TunnelRemoval>, Status> {
        Err(Status::unimplemented("Hetzner DNS has no tunnels"))
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use axum::{
        Json, Router,
        body::Bytes,
        extract::State,
        http::{Method, StatusCode, Uri},
        response::{IntoResponse, Response as HttpResponse},
    };
    use serde_json::{Value, json};
    use wire::dns::{dns_client::DnsClient, dns_server::DnsServer};

    use super::*;
    use crate::tests::{self as test, ID};

    #[derive(Default)]
    struct Fake {
        rrsets: Vec<ResourceRecordSet>,
        writes: Vec<String>,
        lookup_failure: Option<(i64, Failure)>,
        recheck_failure: Option<StatusCode>,
        ignore_selector: bool,
    }

    #[derive(Clone, Copy)]
    enum Failure {
        Http(StatusCode),
        Transport,
        MissingMeta,
    }

    type Shared = Arc<Mutex<Fake>>;

    fn done() -> models::Action {
        models::Action {
            status: models::action::Status::Success,
            ..Default::default()
        }
    }

    fn rrset(
        name: &str,
        kind: &str,
        values: &[&str],
        labels: HashMap<String, String>,
    ) -> ResourceRecordSet {
        ResourceRecordSet {
            id: format!("{name}/{kind}"),
            name: name.into(),
            r#type: serde_json::from_value(kind.into()).unwrap(),
            records: values
                .iter()
                .map(|value| ResourceRecord {
                    value: (*value).into(),
                    comment: None,
                })
                .collect(),
            labels,
            ..Default::default()
        }
    }

    async fn vendor(
        State(fake): State<Shared>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> HttpResponse {
        let query: HashMap<String, String> =
            url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let path = uri.path().trim_start_matches("/v1/zones/").to_owned();
        let parts: Vec<&str> = path.split('/').collect();
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let mut fake = fake.lock().unwrap();
        if method != Method::GET {
            fake.writes.push(format!("{method} {path}"));
        }
        let find = |fake: &Fake, name: &str, kind: &str| {
            fake.rrsets
                .iter()
                .position(|set| set.name == name && kind_name(set) == kind)
        };
        let records = |body: &Value| -> Vec<ResourceRecord> {
            serde_json::from_value(body["records"].clone()).unwrap()
        };
        match (method.as_str(), parts.as_slice()) {
            ("GET", ["fixture.invalid"]) => Json(json!({"zone": models::Zone::PrimaryZone(Box::new(
                models::PrimaryZone { id: 5, name: "fixture.invalid".into(), ..Default::default() },
            ))}))
            .into_response(),
            ("GET", [_, "rrsets"]) => {
                let selector = query["label_selector"].clone();
                let page: i64 = query["page"].parse().unwrap();
                if let Some((_, failure)) = fake.lookup_failure.filter(|(failed, _)| page == *failed) {
                    return match failure {
                        Failure::Http(status) => status.into_response(),
                        Failure::Transport => {
                            let broken = futures_util::stream::once(async {
                                Err::<Bytes, _>(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
                            });
                            axum::body::Body::from_stream(broken).into_response()
                        }
                        Failure::MissingMeta => Json(json!({"rrsets": []})).into_response(),
                    };
                }
                let sets: Vec<_> = fake
                    .rrsets
                    .iter()
                    .filter(|set| {
                        fake.ignore_selector || selector.split(',').all(|pair| {
                            let (key, value) = pair.split_once('=').unwrap();
                            set.labels.get(key).is_some_and(|v| v == value)
                        })
                    })
                    .cloned()
                    .collect();
                let last = sets.len() as i64;
                let meta = models::Meta::new(models::Pagination {
                    page, per_page: 1, last_page: Some(last),
                    next_page: (page < last).then_some(page + 1),
                    ..Default::default()
                });
                let batch: Vec<_> = sets.into_iter().skip(page as usize - 1).take(1).collect();
                Json(json!({"rrsets": batch, "meta": meta})).into_response()
            }
            ("POST", [_, "rrsets"]) => {
                let create: models::ResourceRecordSetToCreate =
                    serde_json::from_value(body).unwrap();
                let kind = kind_name(&ResourceRecordSet {
                    r#type: create.r#type,
                    ..Default::default()
                });
                let mut set = rrset(&create.name, &kind, &[], create.labels.unwrap_or_default());
                set.records = create.records;
                set.ttl = create.ttl.flatten();
                fake.rrsets.push(set.clone());
                Json(json!({"rrset": set, "action": done()})).into_response()
            }
            ("GET", [_, "rrsets", name, kind]) => {
                if let Some(status) = fake.recheck_failure {
                    return status.into_response();
                }
                match find(&fake, name, kind) {
                    Some(index) => Json(json!({"rrset": fake.rrsets[index]})).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
            ("DELETE", [_, "rrsets", name, kind]) => {
                let index = find(&fake, name, kind).unwrap();
                fake.rrsets.remove(index);
                Json(json!({"action": done()})).into_response()
            }
            ("POST", [_, "rrsets", name, kind, "actions", command]) => {
                let index = find(&fake, name, kind).unwrap();
                let set = &mut fake.rrsets[index];
                match *command {
                    "set_records" => set.records = records(&body),
                    "add_records" => set.records.extend(records(&body)),
                    "remove_records" => {
                        let gone = records(&body);
                        set.records.retain(|r| gone.iter().all(|g| g.value != r.value));
                    }
                    "change_ttl" => set.ttl = body["ttl"].as_i64().map(|ttl| ttl as i32),
                    _ => return StatusCode::NOT_IMPLEMENTED.into_response(),
                }
                Json(json!({"action": done()})).into_response()
            }
            _ => StatusCode::NOT_IMPLEMENTED.into_response(),
        }
    }

    async fn provider(
        rrsets: Vec<ResourceRecordSet>,
        features: &[&str],
    ) -> (DnsClient<tonic::transport::Channel>, Shared) {
        let fake = Arc::new(Mutex::new(Fake {
            rrsets,
            ..Default::default()
        }));
        let rpc = connect(&fake, features, "spitzli-").await;
        (rpc, fake)
    }

    async fn connect(
        fake: &Shared,
        features: &[&str],
        prefix: &str,
    ) -> DnsClient<tonic::transport::Channel> {
        connect_with_suffix(fake, features, prefix, "fixture.invalid").await
    }

    async fn connect_with_suffix(
        fake: &Shared,
        features: &[&str],
        prefix: &str,
        suffix: &str,
    ) -> DnsClient<tonic::transport::Channel> {
        let (origin, _) =
            test::serve(Router::new().fallback(vendor).with_state(fake.clone())).await;
        let provider = HetznerDns {
            api: Api::new(origin, "vendor-token", None).unwrap(),
            naming: Arc::new(Naming {
                prefix: prefix.into(),
                ..test::naming()
            }),
            features: Arc::new(Features(features.iter().map(|f| f.to_string()).collect())),
            zone: "fixture.invalid".into(),
            suffix: suffix.into(),
            write: Default::default(),
        };
        let (channel, _, stop) =
            test::native(move |server| server.add_service(DnsServer::new(provider))).await;
        std::mem::forget(stop);
        DnsClient::new(channel)
    }

    fn writes(fake: &Shared) -> Vec<String> {
        fake.lock().unwrap().writes.clone()
    }

    #[tokio::test]
    async fn address_records_reject_foreign_rrsets_and_replay_their_own() {
        let name = format!("spitzli-{ID}");
        let (mut rpc, fake) = provider(
            vec![rrset(&name, "A", &["192.0.2.1"], HashMap::new())],
            FEATURES,
        )
        .await;
        let ensure = |ipv6: &str| {
            test::request(AddressRequest {
                installation_id: ID.into(),
                public_ipv4: "192.0.2.18".into(),
                public_ipv6: ipv6.into(),
                context: test::context(),
                ..Default::default()
            })
        };
        let remove = || {
            test::request(AddressRef {
                installation_id: ID.into(),
                context: test::context(),
                host_label: String::new(),
            })
        };
        assert_eq!(
            rpc.ensure_address(ensure("")).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert!(
            !rpc.delete_address(remove())
                .await
                .unwrap()
                .into_inner()
                .removed
        );
        let mut proxied = ensure("");
        proxied.get_mut().proxied = true;
        assert_eq!(
            rpc.ensure_address(proxied).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert!(writes(&fake).is_empty());

        fake.lock().unwrap().rrsets.clear();
        let mut another = rpc.clone();
        let (first, retry) = tokio::join!(
            rpc.ensure_address(ensure("2001:db8::1")),
            another.ensure_address(ensure("2001:db8::1"))
        );
        let first = first.unwrap().into_inner();
        assert_eq!(first, retry.unwrap().into_inner());
        assert_eq!(first.hostname, format!("{name}.fixture.invalid"));
        assert_eq!(first.public_ipv6, "2001:db8::1");
        assert_eq!(writes(&fake), ["POST fixture.invalid/rrsets"; 2]);
        let created = fake.lock().unwrap().rrsets.clone();
        assert!(
            created
                .iter()
                .all(|set| test::naming().owns(&set.labels, ID))
        );
        assert_eq!(
            created[0].records[0].comment,
            Some(test::naming().dns_comment(ID))
        );

        // Losing IPv6 drops the stale AAAA record; a new IPv4 replaces the old.
        let mut moved = ensure("");
        moved.get_mut().public_ipv4 = "192.0.2.19".into();
        rpc.ensure_address(moved).await.unwrap();
        assert_eq!(
            writes(&fake)[2..],
            [
                format!("POST fixture.invalid/rrsets/{name}/A/actions/set_records"),
                format!("DELETE fixture.invalid/rrsets/{name}/AAAA"),
            ]
        );
        assert!(
            rpc.delete_address(remove())
                .await
                .unwrap()
                .into_inner()
                .removed
        );
        assert!(
            !rpc.delete_address(remove())
                .await
                .unwrap()
                .into_inner()
                .removed
        );
        assert_eq!(writes(&fake).len(), 5);
    }

    #[tokio::test]
    async fn records_are_owned_and_unsupported_features_refused() {
        let address = format!("spitzli-{ID}");
        let record = |name: &str, kind: &str, content: &str| {
            test::request(RecordRequest {
                installation_id: ID.into(),
                context: test::context(),
                name: name.into(),
                r#type: kind.into(),
                content: content.into(),
                ..Default::default()
            })
        };
        let tunnel = || {
            test::request(TunnelRequest {
                installation_id: ID.into(),
                context: test::context(),
                ..Default::default()
            })
        };
        // Only address enabled: records are disabled, tunnels do not exist.
        let (mut rpc, fake) = provider(vec![], &["address"]).await;
        let error = rpc
            .ensure_record(record("_acme-challenge", "TXT", "a"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::FailedPrecondition);
        assert_eq!(error.message(), "feature records is disabled");
        assert_eq!(
            rpc.ensure_tunnel(tunnel()).await.unwrap_err().code(),
            Code::Unimplemented
        );
        assert_eq!(
            rpc.delete_tunnel(tunnel()).await.unwrap_err().code(),
            Code::Unimplemented
        );
        assert!(writes(&fake).is_empty());

        let foreign = rrset(
            &format!("mail.{address}"),
            "MX",
            &["10 mx.example.invalid."],
            test::naming().label_map("someone-else-0000000"),
        );
        let (mut rpc, fake) = provider(vec![foreign], FEATURES).await;
        assert_eq!(
            rpc.ensure_record(record("mail", "MX", "mx.example.invalid"))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            rpc.delete_record(record("mail", "MX", ""))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        for (name, kind, content) in [
            ("Bad", "TXT", "x"),
            ("x", "NS", "x"),
            ("x", "A", "10.0.0.1"),
        ] {
            assert_eq!(
                rpc.ensure_record(record(name, kind, content))
                    .await
                    .unwrap_err()
                    .code(),
                Code::InvalidArgument
            );
        }
        assert!(writes(&fake).is_empty());

        // Two challenge values coexist in one owned RRset; replays write nothing.
        for value in ["first \"token\"", "second", "second"] {
            let created = rpc
                .ensure_record(record("_acme-challenge", "TXT", value))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.content, value);
        }
        let mut mx = record("", "MX", "mx.example.invalid");
        mx.get_mut().priority = 10;
        assert_eq!(
            rpc.ensure_record(mx).await.unwrap().into_inner().priority,
            10
        );
        assert_eq!(writes(&fake).len(), 3);
        let listing = || {
            test::request(AddressRef {
                installation_id: ID.into(),
                context: test::context(),
                host_label: String::new(),
            })
        };
        let records = rpc
            .list_records(listing())
            .await
            .unwrap()
            .into_inner()
            .records;
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|r| !r.name.starts_with("mail.")));
        assert_eq!(
            fake.lock().unwrap().rrsets[1].records[0].value,
            "\"first \\\"token\\\"\""
        );

        let left = rpc
            .delete_record(record("_acme-challenge", "TXT", "second"))
            .await
            .unwrap()
            .into_inner()
            .records;
        assert_eq!(left.len(), 2);
        let left = rpc
            .delete_record(record("_acme-challenge", "TXT", ""))
            .await
            .unwrap()
            .into_inner()
            .records;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].r#type, "MX");
        // The foreign MX record is still there.
        assert_eq!(
            fake.lock().unwrap().rrsets[0].name,
            format!("mail.{address}")
        );
    }

    fn address_ref() -> Request<AddressRef> {
        test::request(AddressRef {
            installation_id: ID.into(),
            host_label: "shop-demo".into(),
            context: test::context(),
        })
    }

    #[tokio::test]
    async fn changed_prefix_deletes_owned_sets_across_pages() {
        let (mut original, fake) = provider(vec![], FEATURES).await;
        let address = || {
            test::request(AddressRequest {
                installation_id: ID.into(),
                host_label: "shop-demo".into(),
                context: test::context(),
                public_ipv4: "192.0.2.18".into(),
                public_ipv6: "2001:db8::1".into(),
                ..Default::default()
            })
        };
        let txt = || {
            test::request(RecordRequest {
                installation_id: ID.into(),
                host_label: "shop-demo".into(),
                context: test::context(),
                name: "mail".into(),
                r#type: "TXT".into(),
                content: "keep".into(),
                ..Default::default()
            })
        };
        original.ensure_address(address()).await.unwrap();
        original.ensure_record(txt()).await.unwrap();
        let foreign = rrset(
            "shop-demo",
            "MX",
            &["10 mx.example.invalid."],
            test::naming().label_map("another-instance"),
        );
        {
            let mut state = fake.lock().unwrap();
            state.ignore_selector = true;
            state.rrsets.insert(0, foreign.clone());
        }
        let mut rpc = connect(&fake, FEATURES, "shop-").await;
        assert_eq!(
            rpc.ensure_address(address()).await.unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(
            rpc.ensure_record(txt()).await.unwrap_err().code(),
            Code::InvalidArgument
        );
        for expected in [true, false] {
            assert_eq!(
                rpc.delete_address(address_ref())
                    .await
                    .unwrap()
                    .into_inner()
                    .removed,
                expected
            );
        }
        let records = rpc
            .list_records(address_ref())
            .await
            .unwrap()
            .into_inner()
            .records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].r#type, "TXT");
        assert!(
            rpc.delete_record(txt())
                .await
                .unwrap()
                .into_inner()
                .records
                .is_empty()
        );
        assert_eq!(fake.lock().unwrap().rrsets, [foreign]);
    }

    #[tokio::test]
    async fn rejected_label_never_authorizes_foreign_or_mixed_sets() {
        let foreign = rrset(
            "shop-demo",
            "A",
            &["192.0.2.1"],
            test::naming().label_map("another-instance"),
        );
        let (_, fake) = provider(vec![foreign], FEATURES).await;
        fake.lock().unwrap().ignore_selector = true;
        let mut rpc = connect(&fake, FEATURES, "shop-").await;
        assert!(
            !rpc.delete_address(address_ref())
                .await
                .unwrap()
                .into_inner()
                .removed
        );
        let mut mixed = rrset(
            "shop-demo",
            "AAAA",
            &["2001:db8::1"],
            test::naming().label_map(ID),
        );
        mixed.records[0].comment = Some("foreign".into());
        fake.lock().unwrap().rrsets.push(mixed);
        assert_eq!(
            rpc.delete_address(address_ref()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        let mut bad = address_ref();
        bad.get_mut().installation_id.clear();
        assert_eq!(
            rpc.delete_address(bad).await.unwrap_err().code(),
            Code::InvalidArgument
        );
        assert!(writes(&fake).is_empty());
    }

    #[tokio::test]
    async fn failed_owner_lookup_blocks_deletion_before_writes() {
        let sets = vec![
            rrset(
                "shop-demo",
                "A",
                &["192.0.2.1"],
                test::naming().label_map(ID),
            ),
            rrset(
                "shop-demo",
                "AAAA",
                &["2001:db8::1"],
                test::naming().label_map(ID),
            ),
        ];
        let (_, fake) = provider(sets, FEATURES).await;
        let mut rpc = connect(&fake, FEATURES, "shop-").await;
        for (failure, expected) in [
            (Failure::Http(StatusCode::FORBIDDEN), Code::PermissionDenied),
            (
                Failure::Http(StatusCode::TOO_MANY_REQUESTS),
                Code::Unavailable,
            ),
            (Failure::Http(StatusCode::BAD_GATEWAY), Code::Unavailable),
            (Failure::Transport, Code::Unavailable),
            (Failure::MissingMeta, Code::Unavailable),
        ] {
            fake.lock().unwrap().lookup_failure = Some((2, failure));
            assert_eq!(
                rpc.delete_address(address_ref()).await.unwrap_err().code(),
                expected
            );
        }
        assert!(writes(&fake).is_empty());
    }

    #[tokio::test]
    async fn valid_label_with_new_suffix_ignores_foreign_sets_at_both_names() {
        let (mut original, fake) = provider(vec![], FEATURES).await;
        original
            .ensure_address(test::request(AddressRequest {
                installation_id: ID.into(),
                host_label: "shop-demo".into(),
                context: test::context(),
                public_ipv4: "192.0.2.18".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        let foreign = rrset(
            "shop-demo",
            "AAAA",
            &["2001:db8::1"],
            test::naming().label_map("another-instance"),
        );
        let current = rrset("shop-demo.new", "A", &["192.0.2.2"], HashMap::new());
        {
            let mut state = fake.lock().unwrap();
            state.ignore_selector = true;
            state.rrsets.extend([foreign.clone(), current.clone()]);
        }
        let mut rpc = connect_with_suffix(&fake, FEATURES, "spitzli-", "new.fixture.invalid").await;
        assert!(
            rpc.delete_address(address_ref())
                .await
                .unwrap()
                .into_inner()
                .removed
        );
        assert_eq!(fake.lock().unwrap().rrsets, [foreign, current]);
    }

    #[tokio::test]
    async fn failed_recheck_blocks_deletion() {
        let set = rrset(
            "shop-demo",
            "A",
            &["192.0.2.18"],
            test::naming().label_map(ID),
        );
        let (mut rpc, fake) = provider(vec![set], FEATURES).await;
        fake.lock().unwrap().recheck_failure = Some(StatusCode::BAD_GATEWAY);
        assert_eq!(
            rpc.delete_address(address_ref()).await.unwrap_err().code(),
            Code::Unavailable
        );
        assert!(writes(&fake).is_empty());
    }

    #[tokio::test]
    async fn owner_lookup_removes_only_the_requested_value_then_the_last_set() {
        let set = rrset(
            "mail.shop-demo",
            "A",
            &["192.0.2.1", "192.0.2.2"],
            test::naming().label_map(ID),
        );
        let (_, fake) = provider(vec![set], FEATURES).await;
        let mut rpc = connect(&fake, FEATURES, "shop-").await;
        let request = |value: &str| {
            test::request(RecordRequest {
                installation_id: ID.into(),
                host_label: "shop-demo".into(),
                context: test::context(),
                name: "mail".into(),
                r#type: "A".into(),
                content: value.into(),
                ..Default::default()
            })
        };
        let left = rpc
            .delete_record(request("192.0.2.1"))
            .await
            .unwrap()
            .into_inner()
            .records;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].content, "192.0.2.2");
        assert!(
            rpc.delete_record(request("192.0.2.2"))
                .await
                .unwrap()
                .into_inner()
                .records
                .is_empty()
        );
        assert_eq!(
            writes(&fake),
            [
                "POST fixture.invalid/rrsets/mail.shop-demo/A/actions/remove_records",
                "DELETE fixture.invalid/rrsets/mail.shop-demo/A"
            ]
        );
    }
}
