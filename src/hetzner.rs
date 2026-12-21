use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, ensure};
use hcloud::{
    apis::{
        actions_api, configuration::Configuration, firewalls_api, images_api, server_types_api,
        servers_api, ssh_keys_api, volumes_api,
    },
    models::{self, action::Status as ActionStatus, image::Type as ImageType},
};
use serde::Deserialize;
use tonic::{Code, Request, Response, Status};
use url::Url;
use wire::vm::{
    BackupsRequest, Catalog, CatalogRequest, FirewallObservation, FirewallRequest, FirewallRule,
    InspectRequest, InspectResponse, MetricSeries, Metrics, MetricsRequest, PowerAction,
    PowerRequest, ProtectionRequest, ResizeRequest, Snapshot, SnapshotList, SnapshotRequest,
    VmObservation, VmRequest, VmState, Volume, VolumeList, VolumeRequest,
    virtual_machines_server::VirtualMachines,
};

use crate::{Api, Features, Naming, Transport, correlation, upstream};

mod live;
pub use live::LiveHetzner;

/// Optional RPC families. Inspect, Observe, Ensure and Delete are always on.
pub const FEATURES: &[&str] = &[
    "power",
    "resize",
    "protection",
    "backups",
    "snapshots",
    "volumes",
    "firewall",
    "metrics",
    "catalog",
];

/// Bounded wait for Hetzner actions whose result the RPC reports.
const ACTION_TIMEOUT: Duration = Duration::from_secs(60);
const ACTION_POLL: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub transport: Transport,
    pub token_file: PathBuf,
    pub naming: Naming,
    /// Enabled optional features; omitted means none.
    #[serde(default)]
    pub features: Features,
    /// Machine profiles by name. Without profiles the provider only observes
    /// and deletes owned servers.
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    /// Profile for requests without one; optional with a single profile.
    #[serde(default)]
    pub default_profile: Option<String>,
    /// cloud-init (`#cloud-config`) of new servers; required with profiles.
    #[serde(default)]
    pub bootstrap_file: Option<PathBuf>,
    /// Fleet-wide SSH key added to every new server, besides a per-VM key.
    #[serde(default)]
    pub ssh_key: Option<i64>,
    /// Shared baseline firewall applied to every new server. Each VM also
    /// gets its own firewall through `SetFirewall`.
    #[serde(default)]
    pub firewall: Option<i64>,
    /// Private network shared by the servers. Leave unset for customer
    /// instances: Hetzner firewalls do not filter private networks.
    #[serde(default)]
    pub network: Option<i64>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub server_type: String,
    pub image: String,
    pub location: String,
}

/// Deployment-owned VM layout, validated once at start.
#[derive(Default)]
struct Deployment {
    features: Features,
    profiles: BTreeMap<String, Profile>,
    default_profile: String,
    bootstrap: String,
    ssh_key: Option<i64>,
    firewall: Option<i64>,
    network: Option<i64>,
}

#[derive(Clone)]
pub struct Hetzner {
    api: Api,
    naming: Arc<Naming>,
    deployment: Arc<Deployment>,
}

type Server = models::Server;

fn image_name(image: &str) -> bool {
    (1..=64).contains(&image.len())
        && image.as_bytes()[0].is_ascii_alphanumeric()
        && image
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// At most one item may carry the name, and it must carry our markers.
fn single<T>(mut items: Vec<T>, owned: impl Fn(&T) -> bool) -> Result<Option<T>, Status> {
    if items.len() > 1 || !items.iter().all(owned) {
        return Err(Status::failed_precondition(
            "Hetzner name is occupied by a different installation",
        ));
    }
    Ok(items.pop())
}

/// A lost or rejected create may still have taken effect; look again.
fn retry_lookup(error: &Status) -> bool {
    matches!(
        error.code(),
        Code::ResourceExhausted | Code::Unavailable | Code::AlreadyExists
    )
}

fn status_after_create(error: Status) -> Status {
    if error.code() == Code::AlreadyExists {
        Status::failed_precondition("Hetzner rejected the requested resource or name")
    } else {
        Status::unavailable("Hetzner creation requires reconciliation")
    }
}

fn absent() -> VmObservation {
    VmObservation {
        state: VmState::Absent as i32,
        ..Default::default()
    }
}

/// Only the key type and material; Hetzner may drop the comment.
fn same_key(left: &str, right: &str) -> bool {
    left.split_whitespace()
        .take(2)
        .eq(right.split_whitespace().take(2))
}

fn authorized_key(key: &str) -> Result<(), Status> {
    let mut parts = key.split_whitespace();
    let valid = key.len() <= 8192
        && !key.contains(['\n', '\r'])
        && parts.next().is_some_and(|kind| {
            kind.starts_with("ssh-") || kind.starts_with("ecdsa-") || kind.starts_with("sk-")
        })
        && parts.next().is_some_and(|data| {
            data.len() >= 32
                && data
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        });
    valid
        .then_some(())
        .ok_or_else(|| Status::invalid_argument("invalid SSH authorized key"))
}

fn host_key(key: &str) -> Result<(), Status> {
    let key = key.trim();
    let valid = key.len() <= 4096
        && key.is_ascii()
        && key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        && key.ends_with("\n-----END OPENSSH PRIVATE KEY-----");
    valid
        .then_some(())
        .ok_or_else(|| Status::invalid_argument("invalid SSH host private key"))
}

fn snapshot(image: models::Image) -> Snapshot {
    Snapshot {
        snapshot_id: image.id.to_string(),
        description: image.description,
        created_at: image.created,
        size_gb: image.image_size.unwrap_or(image.disk_size),
        kind: if image.r#type == ImageType::Backup {
            "backup"
        } else {
            "snapshot"
        }
        .into(),
    }
}

/// Hetzner enum values serialise to the lowercase words the contract uses.
fn word<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn parse_word<T: serde::de::DeserializeOwned>(value: &str, what: &str) -> Result<T, Status> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| Status::invalid_argument(format!("invalid firewall {what}")))
}

fn cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    match (address.parse::<IpAddr>(), prefix.parse::<u8>()) {
        (Ok(IpAddr::V4(_)), Ok(prefix)) => prefix <= 32,
        (Ok(IpAddr::V6(_)), Ok(prefix)) => prefix <= 128,
        _ => false,
    }
}

fn port(value: &str) -> bool {
    let (low, high) = value.split_once('-').unwrap_or((value, value));
    matches!((low.parse::<u16>(), high.parse::<u16>()), (Ok(low), Ok(high)) if low > 0 && low <= high)
}

fn firewall_rule(rule: &FirewallRule) -> Result<models::Rule, Status> {
    let direction: models::rule::Direction = parse_word(&rule.direction, "direction")?;
    let protocol: models::rule::Protocol = parse_word(&rule.protocol, "protocol")?;
    let ported = matches!(
        protocol,
        models::rule::Protocol::Tcp | models::rule::Protocol::Udp
    );
    let valid_port = if ported {
        port(&rule.port)
    } else {
        rule.port.is_empty()
    };
    if !valid_port {
        return Err(Status::invalid_argument("invalid firewall port"));
    }
    if !(1..=100).contains(&rule.addresses.len()) || !rule.addresses.iter().all(|a| cidr(a)) {
        return Err(Status::invalid_argument("invalid firewall addresses"));
    }
    let addresses = Some(rule.addresses.clone());
    let inbound = direction == models::rule::Direction::In;
    Ok(models::Rule {
        direction,
        protocol,
        port: ported.then(|| Some(rule.port.clone())),
        source_ips: if inbound { addresses.clone() } else { None },
        destination_ips: if inbound { None } else { addresses },
        description: None,
    })
}

fn firewall_observation(firewall: models::Firewall) -> FirewallObservation {
    FirewallObservation {
        external_id: firewall.id.to_string(),
        rules: firewall
            .rules
            .into_iter()
            .map(|rule| FirewallRule {
                direction: word(&rule.direction),
                protocol: word(&rule.protocol),
                port: rule.port.unwrap_or_default(),
                addresses: if rule.direction == models::rule_response::Direction::In {
                    rule.source_ips
                } else {
                    rule.destination_ips
                },
            })
            .collect(),
    }
}

fn metric(value: &models::MetricsTimeSeriesValue) -> Option<f64> {
    match value {
        models::MetricsTimeSeriesValue::Number(number) => Some(*number),
        models::MetricsTimeSeriesValue::String(text) => text.parse().ok(),
    }
}

fn valid_profiles(
    profiles: &BTreeMap<String, Profile>,
    default_profile: &str,
    bootstrap: &str,
) -> bool {
    profiles.iter().all(|(name, profile)| {
        crate::dns_label(name)
                    // EU locations only.
                    && matches!(profile.location.as_str(), "fsn1" | "nbg1" | "hel1")
                    && crate::dns_label(&profile.server_type)
                    && image_name(&profile.image)
    }) && (profiles.is_empty()
        || (profiles.contains_key(default_profile)
            && bootstrap.len() <= 32768
            && bootstrap.starts_with("#cloud-config\n")))
}

impl Hetzner {
    pub async fn open(settings: Settings) -> anyhow::Result<Self> {
        settings.naming.validate()?;
        settings.features.validate(FEATURES)?;
        let default_profile = match (&settings.default_profile, settings.profiles.len()) {
            (Some(name), _) => name.clone(),
            (None, 1) => settings.profiles.keys().next().cloned().unwrap_or_default(),
            (None, 0) => String::new(),
            (None, _) => anyhow::bail!("default_profile is required with several profiles"),
        };
        let bootstrap = match &settings.bootstrap_file {
            Some(path) => std::fs::read_to_string(path).context("read the bootstrap file")?,
            None => String::new(),
        };
        ensure!(
            valid_profiles(&settings.profiles, &default_profile, &bootstrap)
                && [settings.network, settings.firewall, settings.ssh_key]
                    .into_iter()
                    .flatten()
                    .all(|id| id > 0),
            "invalid deployment-owned Hetzner VM profiles"
        );
        Ok(Self {
            api: Api::from_file(
                Url::parse("https://api.hetzner.cloud")?,
                &settings.token_file,
                None,
            )
            .await?,
            naming: Arc::new(settings.naming),
            deployment: Arc::new(Deployment {
                features: settings.features,
                profiles: settings.profiles,
                default_profile,
                bootstrap,
                ssh_key: settings.ssh_key,
                firewall: settings.firewall,
                network: settings.network,
            }),
        })
    }

    async fn config(&self) -> Result<Configuration, Status> {
        self.api.hcloud().await
    }

    pub async fn reachable(&self) -> bool {
        let Ok(config) = self.config().await else {
            return false;
        };
        servers_api::list_servers(
            &config,
            servers_api::ListServersParams {
                per_page: Some(1),
                ..Default::default()
            },
        )
        .await
        .is_ok()
    }

    /// Named profile, the default for an empty name.
    fn profile(&self, name: &str) -> Result<(&str, &Profile), Status> {
        let deployment = &self.deployment;
        if deployment.profiles.is_empty() {
            return Err(Status::failed_precondition(
                "no Hetzner VM profile is configured",
            ));
        }
        let name = if name.is_empty() {
            deployment.default_profile.as_str()
        } else {
            name
        };
        deployment
            .profiles
            .get_key_value(name)
            .map(|(name, profile)| (name.as_str(), profile))
            .ok_or_else(|| Status::invalid_argument("unknown machine profile"))
    }

    /// Profile matching the server's type and location, preferring its image.
    fn profile_of(&self, server: &Server) -> String {
        let image = server
            .image
            .as_ref()
            .and_then(|image| image.name.as_deref());
        let mut matching = self.deployment.profiles.iter().filter(|(_, profile)| {
            profile.server_type == server.server_type.name
                && profile.location == server.location.name
        });
        let first = matching.clone().next();
        matching
            .find(|(_, profile)| Some(profile.image.as_str()) == image)
            .or(first)
            .map(|(name, _)| name.clone())
            .unwrap_or_default()
    }

    fn observation(&self, server: Server) -> VmObservation {
        let public = &server.public_net;
        // Hetzner reports the /64; the server's own address is ::1 in it.
        let public_ipv6 = public
            .ipv6
            .as_ref()
            .and_then(|net| net.ip.split('/').next()?.parse::<Ipv6Addr>().ok())
            .map(|net| {
                let mut segments = net.segments();
                segments[7] = 1;
                Ipv6Addr::from(segments).to_string()
            })
            .unwrap_or_default();
        VmObservation {
            external_id: server.id.to_string(),
            state: match server.status {
                models::server::Status::Running => VmState::Running,
                models::server::Status::Off => VmState::Stopped,
                _ => VmState::Provisioning,
            } as i32,
            public_ipv4: public
                .ipv4
                .as_ref()
                .and_then(|ipv4| ipv4.ip.parse::<Ipv4Addr>().ok())
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            public_ipv6,
            profile: self.profile_of(&server),
            location: server.location.name.clone(),
            delete_protected: server.protection.delete,
            backups_enabled: server.backup_window.is_some(),
        }
    }

    async fn lookup(&self, name: &str, id: &str) -> Result<Option<Server>, Status> {
        let reply = servers_api::list_servers(
            &self.config().await?,
            servers_api::ListServersParams {
                name: Some(name.into()),
                per_page: Some(2),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?;
        single(reply.servers, |server| {
            server.id > 0 && server.name == name && self.naming.owns(&server.labels, id)
        })
    }

    /// The installation's server, for RPCs that act on an existing VM.
    async fn server(&self, id: &str) -> Result<Server, Status> {
        let name = self.naming.resource(id)?;
        self.lookup(&name, id)
            .await?
            .ok_or_else(|| Status::not_found("no Hetzner VM exists for this installation"))
    }

    /// Waits for a Hetzner action. `false` means it was still running at the
    /// deadline; the caller observes the intermediate state.
    async fn settle(&self, mut action: models::Action) -> Result<bool, Status> {
        let deadline = tokio::time::Instant::now() + ACTION_TIMEOUT;
        loop {
            match action.status {
                ActionStatus::Success => return Ok(true),
                ActionStatus::Error => {
                    let reason = action.error.map(|error| error.message).unwrap_or_default();
                    return Err(Status::failed_precondition(format!(
                        "Hetzner action {} failed: {reason}",
                        action.command
                    )));
                }
                ActionStatus::Running if tokio::time::Instant::now() >= deadline => {
                    return Ok(false);
                }
                ActionStatus::Running => {
                    tokio::time::sleep(ACTION_POLL).await;
                    let params = actions_api::GetActionParams { id: action.id };
                    action = *actions_api::get_action(&self.config().await?, params)
                        .await
                        .map_err(upstream)?
                        .action;
                }
            }
        }
    }

    /// Settles a server action and reports the VM afterwards.
    async fn finish(
        &self,
        action: models::Action,
        id: &str,
        request_id: &str,
    ) -> Result<Response<VmObservation>, Status> {
        let command = action.command.clone();
        let settled = self.settle(action).await?;
        let observation = self.observation(self.server(id).await?);
        tracing::info!(%request_id, installation = %id, vm = %observation.external_id, %command, settled, "Hetzner VM action applied");
        Ok(Response::new(observation))
    }

    fn user_data(&self, name: &str, label: &str, host_private_key: &str) -> Result<String, Status> {
        // The bootstrap names its own server and, if it uses one, the customer address.
        let bootstrap = self.deployment.bootstrap.replace("__SERVER_NAME__", name);
        let bootstrap = if bootstrap.contains("__HOST_LABEL__") {
            bootstrap.replace("__HOST_LABEL__", self.naming.host_label(label)?)
        } else {
            bootstrap
        };
        if host_private_key.is_empty() {
            return Ok(bootstrap);
        }
        // cloud-init installs the pinned host key and derives its public half.
        let invalid = || Status::failed_precondition("bootstrap is not a cloud-config mapping");
        let mut document: yaml_serde::Value =
            yaml_serde::from_str(&bootstrap).map_err(|_| invalid())?;
        let root = document.as_mapping_mut().ok_or_else(invalid)?;
        let keys = root
            .entry("ssh_keys".into())
            .or_insert_with(|| yaml_serde::Mapping::new().into())
            .as_mapping_mut()
            .ok_or_else(invalid)?;
        keys.insert(
            "ed25519_private".into(),
            format!("{}\n", host_private_key.trim()).into(),
        );
        let rendered = yaml_serde::to_string(&document).map_err(|_| invalid())?;
        Ok(format!("#cloud-config\n{rendered}"))
    }

    async fn ensure_ssh_key(&self, name: &str, id: &str, public_key: &str) -> Result<i64, Status> {
        let lookup = || async {
            let reply = ssh_keys_api::list_ssh_keys(
                &self.config().await?,
                ssh_keys_api::ListSshKeysParams {
                    name: Some(name.into()),
                    per_page: Some(2),
                    ..Default::default()
                },
            )
            .await
            .map_err(upstream)?;
            single(reply.ssh_keys, |key| {
                key.name == name && self.naming.owns(&key.labels, id)
            })
        };
        if let Some(key) = lookup().await? {
            if same_key(&key.public_key, public_key) {
                return Ok(key.id);
            }
            // A replaced per-VM key: the old one belongs to this instance only.
            let params = ssh_keys_api::DeleteSshKeyParams { id: key.id };
            ssh_keys_api::delete_ssh_key(&self.config().await?, params)
                .await
                .map_err(upstream)?;
        }
        let create = models::CreateSshKeyRequest {
            name: name.into(),
            public_key: public_key.into(),
            labels: Some(self.naming.label_map(id)),
        };
        let params = ssh_keys_api::CreateSshKeyParams {
            create_ssh_key_request: create,
        };
        match ssh_keys_api::create_ssh_key(&self.config().await?, params).await {
            Ok(reply) => Ok(reply.ssh_key.id),
            Err(error) => {
                let error = upstream(error);
                if !retry_lookup(&error) {
                    return Err(error);
                }
                lookup()
                    .await?
                    .filter(|key| same_key(&key.public_key, public_key))
                    .map(|key| key.id)
                    .ok_or(status_after_create(error))
            }
        }
    }

    async fn ensure_vm(&self, name: &str, id: &str, request: &VmRequest) -> Result<Server, Status> {
        // Unknown profiles fail at once; a missing configuration still observes.
        let profile = self.profile(&request.profile);
        if let Err(error) = &profile
            && error.code() == Code::InvalidArgument
        {
            return Err(error.clone());
        }
        if !request.ssh_authorized_key.is_empty() {
            authorized_key(&request.ssh_authorized_key)?;
        }
        if !request.ssh_host_private_key.is_empty() {
            host_key(&request.ssh_host_private_key)?;
        }
        let user_data = self.user_data(name, &request.host_label, &request.ssh_host_private_key)?;
        if user_data.len() > 32768 {
            return Err(Status::invalid_argument("cloud-init exceeds 32 KiB"));
        }
        if let Some(server) = self.lookup(name, id).await? {
            return Ok(server);
        }
        let (_, profile) = profile?;
        let deployment = &self.deployment;
        let mut ssh_keys: Vec<String> = deployment.ssh_key.iter().map(i64::to_string).collect();
        if !request.ssh_authorized_key.is_empty() {
            let key = self
                .ensure_ssh_key(name, id, &request.ssh_authorized_key)
                .await?;
            ssh_keys.push(key.to_string());
        }
        let create = models::CreateServerRequest {
            name: name.into(),
            labels: Some(self.naming.label_map(id)),
            server_type: profile.server_type.clone(),
            image: profile.image.clone(),
            location: Some(profile.location.clone()),
            networks: deployment.network.map(|network| vec![network]),
            firewalls: deployment
                .firewall
                .map(|firewall| vec![models::CreateServerRequestFirewalls { firewall }]),
            ssh_keys: Some(ssh_keys),
            user_data: Some(user_data),
            public_net: Some(Box::new(models::CreateServerRequestPublicNet {
                enable_ipv4: Some(true),
                enable_ipv6: Some(true),
                ..Default::default()
            })),
            ..Default::default()
        };
        let params = servers_api::CreateServerParams {
            create_server_request: create,
        };
        match servers_api::create_server(&self.config().await?, params).await {
            Ok(reply)
                if reply.server.name == name && self.naming.owns(&reply.server.labels, id) =>
            {
                Ok(*reply.server)
            }
            Ok(_) => Err(Status::failed_precondition(
                "Hetzner server receipt does not match the installation",
            )),
            Err(error) => {
                let error = upstream(error);
                if !retry_lookup(&error) {
                    return Err(error);
                }
                self.lookup(name, id)
                    .await?
                    .ok_or(status_after_create(error))
            }
        }
    }
}

impl Hetzner {
    async fn owned_volumes(&self, id: &str) -> Result<Vec<models::Volume>, Status> {
        let prefix = format!("{}-", self.naming.resource(id)?);
        let reply = volumes_api::list_volumes(
            &self.config().await?,
            volumes_api::ListVolumesParams {
                label_selector: Some(self.naming.selector(id)),
                // ponytail: one page of 50 volumes per instance.
                per_page: Some(50),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?;
        Ok(reply
            .volumes
            .into_iter()
            .filter(|volume| {
                volume.name.starts_with(&prefix) && self.naming.owns(&volume.labels, id)
            })
            .collect())
    }

    async fn owned_firewalls(&self, id: &str) -> Result<Vec<models::Firewall>, Status> {
        let name = self.naming.resource(id)?;
        let reply = firewalls_api::list_firewalls(
            &self.config().await?,
            firewalls_api::ListFirewallsParams {
                label_selector: Some(self.naming.selector(id)),
                per_page: Some(50),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?;
        Ok(reply
            .firewalls
            .into_iter()
            .filter(|firewall| {
                firewall.name == name
                    && firewall
                        .labels
                        .as_ref()
                        .is_some_and(|labels| self.naming.owns(labels, id))
            })
            .collect())
    }

    async fn owned_ssh_keys(&self, id: &str) -> Result<Vec<models::SshKey>, Status> {
        let name = self.naming.resource(id)?;
        let reply = ssh_keys_api::list_ssh_keys(
            &self.config().await?,
            ssh_keys_api::ListSshKeysParams {
                label_selector: Some(self.naming.selector(id)),
                per_page: Some(50),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?;
        Ok(reply
            .ssh_keys
            .into_iter()
            .filter(|key| key.name == name && self.naming.owns(&key.labels, id))
            .collect())
    }

    async fn delete_vm(&self, name: &str, id: &str) -> Result<Option<Server>, Status> {
        let volumes = self.owned_volumes(id).await?;
        if volumes.iter().any(|volume| volume.protection.delete) {
            return Err(Status::failed_precondition(
                "a volume of this installation is delete-protected",
            ));
        }
        if let Some(server) = self.lookup(name, id).await? {
            // Hetzner delete protection is the hard stop for servers this provider
            // must never remove (control plane, foreign projects).
            if server.protection.delete {
                tracing::error!(
                    server = server.id,
                    "refusing to delete a delete-protected Hetzner server"
                );
                return Err(Status::failed_precondition(
                    "Hetzner server is delete-protected",
                ));
            }
            let params = servers_api::DeleteServerParams { id: server.id };
            // Other failures (lost response, delete already running) leave the VM
            // listed; the caller repeats Delete until it reports ABSENT.
            if let Err(error) = servers_api::delete_server(&self.config().await?, params).await {
                let error = upstream(error);
                if error.code() == Code::PermissionDenied {
                    return Err(error);
                }
                tracing::warn!(server = server.id, code = ?error.code(), "Hetzner VM deletion not confirmed");
            }
            if let Some(server) = self.lookup(name, id).await? {
                return Ok(Some(server));
            }
        }
        // The server is gone; Hetzner detached its volumes and firewalls.
        let config = self.config().await?;
        for volume in volumes {
            let params = volumes_api::DeleteVolumeParams { id: volume.id };
            gone(volumes_api::delete_volume(&config, params).await)?;
        }
        for firewall in self.owned_firewalls(id).await? {
            let params = firewalls_api::DeleteFirewallParams { id: firewall.id };
            gone(firewalls_api::delete_firewall(&config, params).await)?;
        }
        for key in self.owned_ssh_keys(id).await? {
            let params = ssh_keys_api::DeleteSshKeyParams { id: key.id };
            gone(ssh_keys_api::delete_ssh_key(&config, params).await)?;
        }
        Ok(None)
    }
}

/// A delete that finds nothing has already happened.
fn gone<T>(result: Result<(), hcloud::apis::Error<T>>) -> Result<(), Status> {
    match result.map_err(upstream) {
        Err(error) if error.code() != Code::NotFound => Err(error),
        _ => Ok(()),
    }
}

impl Hetzner {
    fn volume_name(&self, id: &str, name: &str) -> Result<String, Status> {
        let full = format!("{}-{name}", self.naming.resource(id)?);
        if !crate::dns_label(name) || full.len() > 64 {
            return Err(Status::invalid_argument("invalid volume name"));
        }
        Ok(full)
    }

    fn volume(&self, id: &str, volume: models::Volume) -> Volume {
        let prefix = self.naming.resource(id).unwrap_or_default();
        Volume {
            external_id: volume.id.to_string(),
            name: volume
                .name
                .strip_prefix(&format!("{prefix}-"))
                .unwrap_or_default()
                .into(),
            size_gb: volume.size as u32,
            device: volume.linux_device,
        }
    }

    async fn lookup_volume(&self, full: &str, id: &str) -> Result<Option<models::Volume>, Status> {
        let reply = volumes_api::list_volumes(
            &self.config().await?,
            volumes_api::ListVolumesParams {
                name: Some(full.into()),
                per_page: Some(2),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?;
        single(reply.volumes, |volume| {
            volume.name == full && self.naming.owns(&volume.labels, id)
        })
    }

    async fn volume_list(&self, id: &str) -> Result<VolumeList, Status> {
        Ok(VolumeList {
            volumes: self
                .owned_volumes(id)
                .await?
                .into_iter()
                .map(|volume| self.volume(id, volume))
                .collect(),
        })
    }

    async fn create_volume(
        &self,
        full: &str,
        id: &str,
        server: &Server,
        size: u32,
    ) -> Result<models::Volume, Status> {
        let create = models::CreateVolumeRequest {
            name: full.into(),
            size: size as i32,
            server: Some(server.id),
            format: Some("ext4".into()),
            automount: Some(false),
            labels: Some(self.naming.label_map(id)),
            ..Default::default()
        };
        let params = volumes_api::CreateVolumeParams {
            create_volume_request: create,
        };
        match volumes_api::create_volume(&self.config().await?, params).await {
            Ok(reply)
                if reply.volume.name == full && self.naming.owns(&reply.volume.labels, id) =>
            {
                self.settle(*reply.action).await?;
                for action in reply.next_actions {
                    self.settle(action).await?;
                }
                Ok(*reply.volume)
            }
            Ok(_) => Err(Status::failed_precondition(
                "Hetzner volume receipt does not match the installation",
            )),
            Err(error) => {
                let error = upstream(error);
                if !retry_lookup(&error) {
                    return Err(error);
                }
                self.lookup_volume(full, id)
                    .await?
                    .ok_or(status_after_create(error))
            }
        }
    }

    async fn snapshots(&self, id: &str, server: Option<&Server>) -> Result<SnapshotList, Status> {
        let config = self.config().await?;
        let mut images = images_api::list_images(
            &config,
            images_api::ListImagesParams {
                r#type: Some(vec!["snapshot".into()]),
                label_selector: Some(self.naming.selector(id)),
                // ponytail: one page of 50 snapshots per instance.
                per_page: Some(50),
                ..Default::default()
            },
        )
        .await
        .map_err(upstream)?
        .images;
        if let Some(server) = server {
            let backups = images_api::list_images(
                &config,
                images_api::ListImagesParams {
                    r#type: Some(vec!["backup".into()]),
                    bound_to: Some(vec![server.id.to_string()]),
                    per_page: Some(50),
                    ..Default::default()
                },
            )
            .await
            .map_err(upstream)?;
            images.extend(backups.images);
        }
        Ok(SnapshotList {
            snapshots: images
                .into_iter()
                .filter(|image| self.image_owned(image, id, server))
                .map(snapshot)
                .collect(),
        })
    }

    /// Snapshots carry our markers; backups are bound to the owned server.
    fn image_owned(&self, image: &models::Image, id: &str, server: Option<&Server>) -> bool {
        match image.r#type {
            ImageType::Snapshot => self.naming.owns(&image.labels, id),
            ImageType::Backup => server.is_some_and(|server| image.bound_to == Some(server.id)),
            _ => false,
        }
    }

    /// An image of this installation; foreign images are refused.
    async fn owned_image(
        &self,
        snapshot_id: &str,
        id: &str,
        server: Option<&Server>,
    ) -> Result<Option<models::Image>, Status> {
        let image_id = snapshot_id
            .parse::<i64>()
            .ok()
            .filter(|image| *image > 0)
            .ok_or_else(|| Status::invalid_argument("invalid snapshot ID"))?;
        let params = images_api::GetImageParams { id: image_id };
        let image = match images_api::get_image(&self.config().await?, params).await {
            Ok(reply) => match reply.image {
                Some(image) => *image,
                None => return Ok(None),
            },
            Err(error) => {
                let error = upstream(error);
                return if error.code() == Code::NotFound {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
        };
        if image.id != image_id || !self.image_owned(&image, id, server) {
            return Err(Status::permission_denied(
                "snapshot belongs to a different installation",
            ));
        }
        Ok(Some(image))
    }
}

#[tonic::async_trait]
impl VirtualMachines for Hetzner {
    async fn inspect(
        &self,
        _: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        Ok(Response::new(InspectResponse {
            provider: "hetzner".into(),
            reachable: self.reachable().await,
            features: self.deployment.features.enabled(),
        }))
    }

    async fn observe(
        &self,
        request: Request<VmRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        let request = request.into_inner();
        let name = self.naming.resource(&request.installation_id)?;
        correlation(request.context)?;
        let result = self.lookup(&name, &request.installation_id).await?;
        Ok(Response::new(
            result.map_or_else(absent, |server| self.observation(server)),
        ))
    }

    async fn ensure(&self, request: Request<VmRequest>) -> Result<Response<VmObservation>, Status> {
        let request = request.into_inner();
        let name = self.naming.resource(&request.installation_id)?;
        let request_id = correlation(request.context.clone())?;
        let server = self
            .ensure_vm(&name, &request.installation_id, &request)
            .await?;
        let observation = self.observation(server);
        tracing::info!(%request_id, installation = %request.installation_id, vm = %observation.external_id, "Hetzner VM observed");
        Ok(Response::new(observation))
    }

    async fn delete(&self, request: Request<VmRequest>) -> Result<Response<VmObservation>, Status> {
        let request = request.into_inner();
        let name = self.naming.resource(&request.installation_id)?;
        let request_id = correlation(request.context)?;
        let remaining = self.delete_vm(&name, &request.installation_id).await?;
        tracing::info!(%request_id, installation = %request.installation_id, absent = remaining.is_none(), "Hetzner VM deletion requested");
        Ok(Response::new(
            remaining.map_or_else(absent, |server| self.observation(server)),
        ))
    }

    async fn power(
        &self,
        request: Request<PowerRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        self.deployment.features.require("power")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let action = PowerAction::try_from(request.action)
            .ok()
            .filter(|action| *action != PowerAction::Unspecified)
            .ok_or_else(|| Status::invalid_argument("invalid power action"))?;
        let id = self.server(&request.installation_id).await?.id;
        let config = self.config().await?;
        let action = match action {
            PowerAction::Start => {
                servers_api::power_on_server(&config, servers_api::PowerOnServerParams { id })
                    .await
                    .map_err(upstream)?
                    .action
            }
            PowerAction::Shutdown => {
                servers_api::shutdown_server(&config, servers_api::ShutdownServerParams { id })
                    .await
                    .map_err(upstream)?
                    .action
            }
            PowerAction::Stop => {
                servers_api::power_off_server(&config, servers_api::PowerOffServerParams { id })
                    .await
                    .map_err(upstream)?
                    .action
            }
            PowerAction::Reboot => {
                servers_api::soft_reboot_server(&config, servers_api::SoftRebootServerParams { id })
                    .await
                    .map_err(upstream)?
                    .action
            }
            PowerAction::Reset | PowerAction::Unspecified => {
                servers_api::reset_server(&config, servers_api::ResetServerParams { id })
                    .await
                    .map_err(upstream)?
                    .action
            }
        };
        self.finish(*action, &request.installation_id, &request_id)
            .await
    }

    async fn resize(
        &self,
        request: Request<ResizeRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        self.deployment.features.require("resize")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let (_, profile) = self.profile(&request.profile)?;
        let server = self.server(&request.installation_id).await?;
        if profile.location != server.location.name {
            return Err(Status::failed_precondition(
                "profile is in a different location than the VM",
            ));
        }
        if profile.server_type == server.server_type.name {
            return Ok(Response::new(self.observation(server)));
        }
        if server.status != models::server::Status::Off {
            return Err(Status::failed_precondition("stop the VM before resizing"));
        }
        let params = servers_api::ChangeTypeOfServerParams {
            id: server.id,
            change_type_of_server_request: models::ChangeTypeOfServerRequest {
                server_type: profile.server_type.clone(),
                upgrade_disk: request.upgrade_disk,
            },
        };
        let reply = servers_api::change_type_of_server(&self.config().await?, params)
            .await
            .map_err(upstream)?;
        self.finish(*reply.action, &request.installation_id, &request_id)
            .await
    }

    async fn set_protection(
        &self,
        request: Request<ProtectionRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        self.deployment.features.require("protection")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        if request.delete != request.rebuild {
            return Err(Status::invalid_argument(
                "Hetzner requires equal delete and rebuild protection",
            ));
        }
        let server = self.server(&request.installation_id).await?;
        if server.protection.delete == request.delete
            && server.protection.rebuild == request.rebuild
        {
            return Ok(Response::new(self.observation(server)));
        }
        let params = servers_api::ChangeServerProtectionParams {
            id: server.id,
            change_server_protection_request: models::ChangeServerProtectionRequest {
                delete: Some(request.delete),
                rebuild: Some(request.rebuild),
            },
        };
        let reply = servers_api::change_server_protection(&self.config().await?, params)
            .await
            .map_err(upstream)?;
        self.finish(*reply.action, &request.installation_id, &request_id)
            .await
    }

    async fn set_backups(
        &self,
        request: Request<BackupsRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        self.deployment.features.require("backups")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let server = self.server(&request.installation_id).await?;
        if server.backup_window.is_some() == request.enabled {
            return Ok(Response::new(self.observation(server)));
        }
        let config = self.config().await?;
        let id = server.id;
        // Disabling backups makes Hetzner delete the existing backup images.
        let action = if request.enabled {
            let params = servers_api::EnableAndConfigureBackupsForServerParams { id };
            servers_api::enable_and_configure_backups_for_server(&config, params)
                .await
                .map_err(upstream)?
                .action
        } else {
            let params = servers_api::DisableBackupsForServerParams { id };
            servers_api::disable_backups_for_server(&config, params)
                .await
                .map_err(upstream)?
                .action
        };
        self.finish(*action, &request.installation_id, &request_id)
            .await
    }

    async fn create_snapshot(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<Snapshot>, Status> {
        self.deployment.features.require("snapshots")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let description = &request.description;
        if description.chars().count() > 64 || description.chars().any(char::is_control) {
            return Err(Status::invalid_argument("invalid snapshot description"));
        }
        let server = self.server(&request.installation_id).await?;
        let params = servers_api::CreateImageFromServerParams {
            id: server.id,
            create_image_from_server_request: models::CreateImageFromServerRequest {
                description: (!description.is_empty()).then(|| description.clone()),
                labels: Some(self.naming.label_map(&request.installation_id)),
                r#type: Some(models::create_image_from_server_request::Type::Snapshot),
            },
        };
        // The snapshot keeps building after the reply; ListSnapshots shows it.
        let image = servers_api::create_image_from_server(&self.config().await?, params)
            .await
            .map_err(upstream)?
            .image
            .ok_or_else(|| Status::unavailable("Hetzner snapshot receipt is missing"))?;
        tracing::info!(%request_id, installation = %request.installation_id, snapshot = image.id, "Hetzner snapshot requested");
        Ok(Response::new(snapshot(*image)))
    }

    async fn list_snapshots(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotList>, Status> {
        self.deployment.features.require("snapshots")?;
        let request = request.into_inner();
        correlation(request.context)?;
        let id = &request.installation_id;
        let server = self.lookup(&self.naming.resource(id)?, id).await?;
        Ok(Response::new(self.snapshots(id, server.as_ref()).await?))
    }

    async fn delete_snapshot(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotList>, Status> {
        self.deployment.features.require("snapshots")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let id = &request.installation_id;
        let server = self.lookup(&self.naming.resource(id)?, id).await?;
        if let Some(image) = self
            .owned_image(&request.snapshot_id, id, server.as_ref())
            .await?
        {
            if image.protection.delete {
                return Err(Status::failed_precondition("snapshot is delete-protected"));
            }
            let params = images_api::DeleteImageParams { id: image.id };
            gone(images_api::delete_image(&self.config().await?, params).await)?;
            tracing::info!(%request_id, installation = %id, snapshot = image.id, "Hetzner snapshot deleted");
        }
        Ok(Response::new(self.snapshots(id, server.as_ref()).await?))
    }

    async fn restore_snapshot(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        self.deployment.features.require("snapshots")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let id = &request.installation_id;
        let server = self.server(id).await?;
        let image = self
            .owned_image(&request.snapshot_id, id, Some(&server))
            .await?
            .ok_or_else(|| Status::not_found("snapshot is missing"))?;
        if image.status != models::image::Status::Available {
            return Err(Status::failed_precondition("snapshot is not available yet"));
        }
        if server.protection.rebuild {
            return Err(Status::failed_precondition(
                "Hetzner server is rebuild-protected",
            ));
        }
        let params = servers_api::RebuildServerFromImageParams {
            id: server.id,
            rebuild_server_from_image_request: models::RebuildServerFromImageRequest {
                image: image.id.to_string(),
                user_data: None,
            },
        };
        let action = servers_api::rebuild_server_from_image(&self.config().await?, params)
            .await
            .map_err(upstream)?
            .action
            .ok_or_else(|| Status::unavailable("Hetzner rebuild receipt is missing"))?;
        self.finish(*action, id, &request_id).await
    }

    async fn ensure_volume(
        &self,
        request: Request<VolumeRequest>,
    ) -> Result<Response<Volume>, Status> {
        self.deployment.features.require("volumes")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let id = &request.installation_id;
        let full = self.volume_name(id, &request.name)?;
        if !(10..=10240).contains(&request.size_gb) {
            return Err(Status::invalid_argument(
                "volume size must be 10 to 10240 GB",
            ));
        }
        let server = self.server(id).await?;
        let volume = match self.lookup_volume(&full, id).await? {
            Some(volume) => volume,
            None => {
                self.create_volume(&full, id, &server, request.size_gb)
                    .await?
            }
        };
        let config = self.config().await?;
        // An existing volume only grows.
        if (volume.size as u32) < request.size_gb {
            let params = volumes_api::ResizeVolumeParams {
                id: volume.id,
                resize_volume_request: models::ResizeVolumeRequest {
                    size: request.size_gb.into(),
                },
            };
            let reply = volumes_api::resize_volume(&config, params)
                .await
                .map_err(upstream)?;
            self.settle(*reply.action).await?;
        }
        match volume.server {
            Some(attached) if attached == server.id => {}
            Some(_) => {
                return Err(Status::failed_precondition(
                    "volume is attached to a different server",
                ));
            }
            None => {
                let params = volumes_api::AttachVolumeToResourceParams {
                    id: volume.id,
                    attach_volume_to_resource_request: models::AttachVolumeToResourceRequest {
                        assignee: Box::new(models::Resource {
                            id: server.id,
                            r#type: "server".into(),
                        }),
                        server: Some(server.id),
                        automount: Some(false),
                    },
                };
                let reply = volumes_api::attach_volume_to_resource(&config, params)
                    .await
                    .map_err(upstream)?;
                self.settle(*reply.action).await?;
            }
        }
        let volume = self
            .lookup_volume(&full, id)
            .await?
            .ok_or_else(|| Status::unavailable("Hetzner volume disappeared"))?;
        tracing::info!(%request_id, installation = %id, volume = volume.id, "Hetzner volume ensured");
        Ok(Response::new(self.volume(id, volume)))
    }

    async fn list_volumes(
        &self,
        request: Request<VolumeRequest>,
    ) -> Result<Response<VolumeList>, Status> {
        self.deployment.features.require("volumes")?;
        let request = request.into_inner();
        correlation(request.context)?;
        Ok(Response::new(
            self.volume_list(&request.installation_id).await?,
        ))
    }

    async fn delete_volume(
        &self,
        request: Request<VolumeRequest>,
    ) -> Result<Response<VolumeList>, Status> {
        self.deployment.features.require("volumes")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let id = &request.installation_id;
        let full = self.volume_name(id, &request.name)?;
        if let Some(volume) = self.lookup_volume(&full, id).await? {
            if volume.protection.delete {
                return Err(Status::failed_precondition("volume is delete-protected"));
            }
            let config = self.config().await?;
            if volume.server.is_some() {
                let params = volumes_api::DetachVolumeParams { id: volume.id };
                let reply = volumes_api::detach_volume(&config, params)
                    .await
                    .map_err(upstream)?;
                if !self.settle(*reply.action).await? {
                    return Err(Status::unavailable(
                        "Hetzner volume is still detaching; repeat the request",
                    ));
                }
            }
            let params = volumes_api::DeleteVolumeParams { id: volume.id };
            gone(volumes_api::delete_volume(&config, params).await)?;
            tracing::info!(%request_id, installation = %id, volume = volume.id, "Hetzner volume deleted");
        }
        Ok(Response::new(self.volume_list(id).await?))
    }

    async fn set_firewall(
        &self,
        request: Request<FirewallRequest>,
    ) -> Result<Response<FirewallObservation>, Status> {
        self.deployment.features.require("firewall")?;
        let request = request.into_inner();
        let request_id = correlation(request.context)?;
        let id = &request.installation_id;
        if request.rules.len() > 50 {
            return Err(Status::invalid_argument("at most 50 firewall rules"));
        }
        let rules = request
            .rules
            .iter()
            .map(firewall_rule)
            .collect::<Result<Vec<_>, _>>()?;
        let server = self.server(id).await?;
        let name = self.naming.resource(id)?;
        let config = self.config().await?;
        let lookup = || async {
            let reply = firewalls_api::list_firewalls(
                &self.config().await?,
                firewalls_api::ListFirewallsParams {
                    name: Some(name.clone()),
                    per_page: Some(2),
                    ..Default::default()
                },
            )
            .await
            .map_err(upstream)?;
            single(reply.firewalls, |firewall| {
                firewall.name == name
                    && firewall
                        .labels
                        .as_ref()
                        .is_some_and(|labels| self.naming.owns(labels, id))
            })
        };
        let firewall = match lookup().await? {
            Some(firewall) => firewall,
            None => {
                let params = firewalls_api::CreateFirewallParams {
                    create_firewall_request: models::CreateFirewallRequest {
                        name: name.clone(),
                        labels: Some(self.naming.label_map(id)),
                        ..Default::default()
                    },
                };
                match firewalls_api::create_firewall(&config, params).await {
                    Ok(reply) => *reply
                        .firewall
                        .filter(|firewall| {
                            firewall.name == name
                                && firewall
                                    .labels
                                    .as_ref()
                                    .is_some_and(|labels| self.naming.owns(labels, id))
                        })
                        .ok_or_else(|| {
                            Status::failed_precondition("Hetzner firewall receipt does not match")
                        })?,
                    Err(error) => {
                        let error = upstream(error);
                        if !retry_lookup(&error) {
                            return Err(error);
                        }
                        lookup().await?.ok_or(status_after_create(error))?
                    }
                }
            }
        };
        let params = firewalls_api::SetRulesParams {
            id: firewall.id,
            set_rules_request: models::SetRulesRequest { rules },
        };
        for action in firewalls_api::set_rules(&config, params)
            .await
            .map_err(upstream)?
            .actions
        {
            self.settle(action).await?;
        }
        let applied = firewall.applied_to.iter().any(|resource| {
            resource
                .server
                .as_ref()
                .is_some_and(|applied| applied.id == server.id)
        });
        if !applied {
            let params = firewalls_api::ApplyToResourcesParams {
                id: firewall.id,
                apply_to_resources_request: models::ApplyToResourcesRequest {
                    apply_to: vec![models::FirewallResource {
                        r#type: models::firewall_resource::Type::Server,
                        server: Some(Box::new(models::ResourceId { id: server.id })),
                        label_selector: None,
                    }],
                },
            };
            for action in firewalls_api::apply_to_resources(&config, params)
                .await
                .map_err(upstream)?
                .actions
            {
                self.settle(action).await?;
            }
        }
        let firewall = lookup()
            .await?
            .ok_or_else(|| Status::unavailable("Hetzner firewall disappeared"))?;
        tracing::info!(%request_id, installation = %id, firewall = firewall.id, rules = firewall.rules.len(), "Hetzner firewall rules set");
        Ok(Response::new(firewall_observation(firewall)))
    }

    async fn read_metrics(
        &self,
        request: Request<MetricsRequest>,
    ) -> Result<Response<Metrics>, Status> {
        self.deployment.features.require("metrics")?;
        let request = request.into_inner();
        correlation(request.context)?;
        if !matches!(request.kind.as_str(), "cpu" | "disk" | "network")
            || !(60..=30 * 86400).contains(&request.window_seconds)
        {
            return Err(Status::invalid_argument("invalid metrics kind or window"));
        }
        let server = self.server(&request.installation_id).await?;
        let end = chrono::Utc::now();
        let start = end - chrono::Duration::seconds(request.window_seconds.into());
        let format = |time: chrono::DateTime<chrono::Utc>| {
            time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        };
        let params = servers_api::GetMetricsForServerParams {
            id: server.id,
            r#type: vec![request.kind],
            start: format(start),
            end: format(end),
            step: None,
        };
        let metrics = servers_api::get_metrics_for_server(&self.config().await?, params)
            .await
            .map_err(upstream)?
            .metrics;
        let mut series: Vec<_> = metrics
            .time_series
            .into_iter()
            .map(|(name, values)| {
                let (timestamps, values) = values
                    .values
                    .iter()
                    .filter_map(|pair| Some((metric(pair.first()?)?, metric(pair.get(1)?)?)))
                    .unzip();
                MetricSeries {
                    name,
                    timestamps,
                    values,
                }
            })
            .collect();
        series.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(Response::new(Metrics { series }))
    }

    async fn list_profiles(&self, _: Request<CatalogRequest>) -> Result<Response<Catalog>, Status> {
        self.deployment.features.require("catalog")?;
        let config = self.config().await?;
        let mut types = HashMap::new();
        let mut profiles = Vec::new();
        for (name, profile) in &self.deployment.profiles {
            if !types.contains_key(&profile.server_type) {
                let params = server_types_api::ListServerTypesParams {
                    name: Some(profile.server_type.clone()),
                    ..Default::default()
                };
                let reply = server_types_api::list_server_types(&config, params)
                    .await
                    .map_err(upstream)?;
                let found = reply
                    .server_types
                    .into_iter()
                    .find(|kind| kind.name == profile.server_type);
                types.insert(profile.server_type.clone(), found);
            }
            let kind = types[&profile.server_type].as_ref();
            let price = kind
                .and_then(|kind| {
                    kind.prices
                        .iter()
                        .find(|price| price.location == profile.location)
                })
                .map(|price| {
                    let gross = &price.price_monthly.gross;
                    if gross.contains('.') {
                        gross.trim_end_matches('0').trim_end_matches('.').to_owned()
                    } else {
                        gross.clone()
                    }
                })
                .unwrap_or_default();
            profiles.push(wire::vm::Profile {
                name: name.clone(),
                server_type: profile.server_type.clone(),
                location: profile.location.clone(),
                image: profile.image.clone(),
                cores: kind.map_or(0, |kind| kind.cores as u32),
                memory_gb: kind.map_or(0.0, |kind| kind.memory),
                disk_gb: kind.map_or(0, |kind| kind.disk as u32),
                monthly_price_eur: price,
            });
        }
        Ok(Response::new(Catalog {
            profiles,
            default_profile: self.deployment.default_profile.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::{
        Json, Router,
        body::Bytes,
        extract::State,
        http::{Method, StatusCode, Uri},
        response::{IntoResponse, Response as HttpResponse},
        routing::get,
    };
    use serde_json::{Value, json};
    use wire::vm::{
        virtual_machines_client::VirtualMachinesClient,
        virtual_machines_server::VirtualMachinesServer,
    };

    use super::*;
    use crate::tests::{self as test, ID, OPERATOR_TOKEN, RPC_TOKEN};

    const HOST_KEY: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nZml4dHVyZQ==\n-----END OPENSSH PRIVATE KEY-----\n";
    const AUTHORIZED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureFixtureFixtureFixture vm";

    /// In-memory Hetzner project. `writes` records every mutating call.
    #[derive(Default)]
    struct Fake {
        servers: Vec<models::Server>,
        volumes: Vec<models::Volume>,
        images: Vec<models::Image>,
        firewalls: Vec<models::Firewall>,
        keys: Vec<models::SshKey>,
        writes: Vec<String>,
        requests: usize,
        lose_server_create: bool,
        created: Option<models::CreateServerRequest>,
        next: i64,
    }

    type Shared = Arc<Mutex<Fake>>;

    fn done() -> models::Action {
        models::Action {
            id: 1,
            command: "fixture".into(),
            status: ActionStatus::Success,
            ..Default::default()
        }
    }

    fn server(id: i64, labels: HashMap<String, String>) -> models::Server {
        models::Server {
            id,
            name: format!("spitzli-{ID}"),
            labels,
            status: models::server::Status::Running,
            server_type: Box::new(models::ServerType {
                name: "cpx22".into(),
                ..Default::default()
            }),
            location: Box::new(models::Location {
                name: "nbg1".into(),
                ..Default::default()
            }),
            public_net: Box::new(models::ServerPublicNet {
                ipv4: Some(Box::new(models::Ipv4 {
                    ip: "192.0.2.18".into(),
                    ..Default::default()
                })),
                ipv6: Some(Box::new(models::Ipv6 {
                    ip: "2001:db8:1:2::/64".into(),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn ours() -> HashMap<String, String> {
        test::naming().label_map(ID)
    }

    fn foreign() -> HashMap<String, String> {
        test::naming().label_map("someone-else-0000000")
    }

    fn selected(labels: &HashMap<String, String>, query: &HashMap<String, String>) -> bool {
        query.get("label_selector").is_none_or(|selector| {
            selector.split(',').all(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, value)| labels.get(key).is_some_and(|v| v == value))
            })
        })
    }

    fn named(name: &str, query: &HashMap<String, String>) -> bool {
        query.get("name").is_none_or(|wanted| wanted == name)
    }

    fn list<T: serde::Serialize>(key: &str, items: Vec<T>) -> HttpResponse {
        let mut body = json!({ "meta": models::Meta::default() });
        body[key] = json!(items);
        Json(body).into_response()
    }

    fn action() -> HttpResponse {
        Json(json!({ "action": done() })).into_response()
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
        let path = uri.path().trim_start_matches("/v1/").to_owned();
        let parts: Vec<&str> = path.split('/').collect();
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let mut fake = fake.lock().unwrap();
        fake.requests += 1;
        if method != Method::GET {
            fake.writes.push(format!("{method} {path}"));
        }
        fake.next += 1;
        let next = 100 + fake.next;
        let id = parts.get(1).and_then(|id| id.parse::<i64>().ok());
        match (method.as_str(), parts.as_slice()) {
            ("GET", ["servers"]) => {
                let items = fake
                    .servers
                    .iter()
                    .filter(|s| named(&s.name, &query) && selected(&s.labels, &query))
                    .cloned()
                    .collect();
                list::<models::Server>("servers", items)
            }
            ("POST", ["servers"]) => {
                let create: models::CreateServerRequest = serde_json::from_value(body).unwrap();
                let mut created = server(19, create.labels.clone().unwrap_or_default());
                created.name = create.name.clone();
                fake.servers.push(created.clone());
                fake.created = Some(create);
                if fake.lose_server_create {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                Json(json!({"server": created, "action": done(), "next_actions": [], "root_password": null}))
                    .into_response()
            }
            ("DELETE", ["servers", _]) => {
                fake.servers.retain(|s| Some(s.id) != id);
                Json(json!({"action": done()})).into_response()
            }
            ("GET", ["servers", _, "metrics"]) => Json(json!({"metrics": {
                "start": "", "end": "", "step": 60,
                "time_series": {"cpu": {"values": [[1700000000.0, "12.5"], [1700000060.0, "13"]]}},
            }}))
            .into_response(),
            ("POST", ["servers", _, "actions", command]) => {
                let index = fake.servers.iter().position(|s| Some(s.id) == id).unwrap();
                let server = &mut fake.servers[index];
                match *command {
                    "poweroff" | "shutdown" => server.status = models::server::Status::Off,
                    "poweron" => server.status = models::server::Status::Running,
                    "change_type" => {
                        server.server_type.name = body["server_type"].as_str().unwrap().into()
                    }
                    "change_protection" => {
                        server.protection.delete = body["delete"].as_bool().unwrap();
                        server.protection.rebuild = body["rebuild"].as_bool().unwrap();
                    }
                    "enable_backup" => server.backup_window = Some("22-02".into()),
                    "disable_backup" => server.backup_window = None,
                    "create_image" => {
                        let image = models::Image {
                            id: next,
                            r#type: ImageType::Snapshot,
                            description: body["description"].as_str().unwrap_or_default().into(),
                            labels: serde_json::from_value(body["labels"].clone()).unwrap(),
                            disk_size: 40.0,
                            ..Default::default()
                        };
                        fake.images.push(image.clone());
                        return Json(json!({"image": image, "action": done()})).into_response();
                    }
                    _ => {}
                }
                action()
            }
            ("GET", ["images"]) => {
                let kinds = query.get("type").cloned().unwrap_or_default();
                let bound = query.get("bound_to").and_then(|b| b.parse::<i64>().ok());
                let items = fake
                    .images
                    .iter()
                    .filter(|i| word(&i.r#type) == kinds && selected(&i.labels, &query))
                    .filter(|i| bound.is_none_or(|b| i.bound_to == Some(b)))
                    .cloned()
                    .collect();
                list::<models::Image>("images", items)
            }
            ("GET", ["images", _]) => match fake.images.iter().find(|i| Some(i.id) == id) {
                Some(image) => Json(json!({"image": image})).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            },
            ("DELETE", ["images", _]) => {
                fake.images.retain(|i| Some(i.id) != id);
                StatusCode::NO_CONTENT.into_response()
            }
            ("GET", ["volumes"]) => {
                let items = fake
                    .volumes
                    .iter()
                    .filter(|v| named(&v.name, &query) && selected(&v.labels, &query))
                    .cloned()
                    .collect();
                list::<models::Volume>("volumes", items)
            }
            ("POST", ["volumes"]) => {
                let volume = models::Volume {
                    id: next,
                    name: body["name"].as_str().unwrap().into(),
                    size: body["size"].as_f64().unwrap(),
                    server: body["server"].as_i64(),
                    labels: serde_json::from_value(body["labels"].clone()).unwrap(),
                    linux_device: format!("/dev/disk/by-id/scsi-0HC_Volume_{next}"),
                    ..Default::default()
                };
                fake.volumes.push(volume.clone());
                Json(json!({"volume": volume, "action": done(), "next_actions": [done()]}))
                    .into_response()
            }
            ("POST", ["volumes", _, "actions", command]) => {
                let volume = fake.volumes.iter_mut().find(|v| Some(v.id) == id).unwrap();
                match *command {
                    "resize" => volume.size = body["size"].as_f64().unwrap(),
                    "attach" => volume.server = body["server"].as_i64(),
                    "detach" => volume.server = None,
                    _ => {}
                }
                action()
            }
            ("DELETE", ["volumes", _]) => {
                fake.volumes.retain(|v| Some(v.id) != id);
                StatusCode::NO_CONTENT.into_response()
            }
            ("GET", ["firewalls"]) => {
                let items = fake
                    .firewalls
                    .iter()
                    .filter(|f| {
                        named(&f.name, &query) && selected(f.labels.as_ref().unwrap(), &query)
                    })
                    .cloned()
                    .collect();
                list::<models::Firewall>("firewalls", items)
            }
            ("POST", ["firewalls"]) => {
                let firewall = models::Firewall {
                    id: next,
                    name: body["name"].as_str().unwrap().into(),
                    labels: serde_json::from_value(body["labels"].clone()).unwrap(),
                    ..Default::default()
                };
                fake.firewalls.push(firewall.clone());
                Json(json!({"firewall": firewall, "actions": []})).into_response()
            }
            ("POST", ["firewalls", _, "actions", command]) => {
                let firewall = fake
                    .firewalls
                    .iter_mut()
                    .find(|f| Some(f.id) == id)
                    .unwrap();
                if *command == "set_rules" {
                    let rules: Vec<models::Rule> =
                        serde_json::from_value(body["rules"].clone()).unwrap();
                    firewall.rules = rules
                        .into_iter()
                        .map(|rule| models::RuleResponse {
                            direction: parse_word(&word(&rule.direction), "").unwrap(),
                            protocol: parse_word(&word(&rule.protocol), "").unwrap(),
                            port: rule.port.flatten(),
                            source_ips: rule.source_ips.unwrap_or_default(),
                            destination_ips: rule.destination_ips.unwrap_or_default(),
                            description: None,
                        })
                        .collect();
                } else {
                    let applied: Vec<models::FirewallResourceId> =
                        serde_json::from_value(body["apply_to"].clone()).unwrap();
                    firewall.applied_to.extend(applied);
                }
                Json(json!({"actions": [done()]})).into_response()
            }
            ("DELETE", ["firewalls", _]) => {
                fake.firewalls.retain(|f| Some(f.id) != id);
                StatusCode::NO_CONTENT.into_response()
            }
            ("GET", ["ssh_keys"]) => {
                let items = fake
                    .keys
                    .iter()
                    .filter(|k| named(&k.name, &query) && selected(&k.labels, &query))
                    .cloned()
                    .collect();
                list::<models::SshKey>("ssh_keys", items)
            }
            ("POST", ["ssh_keys"]) => {
                let key = models::SshKey {
                    id: next,
                    name: body["name"].as_str().unwrap().into(),
                    public_key: body["public_key"].as_str().unwrap().into(),
                    labels: serde_json::from_value(body["labels"].clone()).unwrap(),
                    ..Default::default()
                };
                fake.keys.push(key.clone());
                Json(json!({"ssh_key": key})).into_response()
            }
            ("DELETE", ["ssh_keys", _]) => {
                fake.keys.retain(|k| Some(k.id) != id);
                StatusCode::NO_CONTENT.into_response()
            }
            ("GET", ["server_types"]) => list(
                "server_types",
                vec![models::ServerType {
                    name: query["name"].clone(),
                    cores: 3,
                    memory: 4.0,
                    disk: 80.0,
                    prices: vec![models::PricePerTime {
                        location: "nbg1".into(),
                        price_monthly: Box::new(models::Price {
                            gross: "7.5900000000".into(),
                            net: "6.3800000000".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            ),
            _ => StatusCode::NOT_IMPLEMENTED.into_response(),
        }
    }

    fn profiles() -> BTreeMap<String, Profile> {
        let profile = |server_type: &str| Profile {
            server_type: server_type.into(),
            image: "ubuntu-24.04".into(),
            location: "nbg1".into(),
        };
        [("small", profile("cpx22")), ("medium", profile("cpx32"))]
            .into_iter()
            .map(|(name, profile)| (name.to_owned(), profile))
            .collect()
    }

    async fn provider(
        fake: Fake,
        features: &[&str],
    ) -> (
        VirtualMachinesClient<tonic::transport::Channel>,
        Shared,
        String,
    ) {
        let fake = Arc::new(Mutex::new(fake));
        let (origin, _) =
            test::serve(Router::new().fallback(vendor).with_state(fake.clone())).await;
        let provider = Hetzner {
            api: Api::new(origin, "vendor-token", None).unwrap(),
            naming: Arc::new(test::naming()),
            deployment: Arc::new(Deployment {
                features: Features(features.iter().map(|f| f.to_string()).collect()),
                profiles: profiles(),
                default_profile: "small".into(),
                bootstrap: "#cloud-config\n# __HOST_LABEL__ __SERVER_NAME__\nruncmd: [true]\n"
                    .into(),
                ssh_key: Some(3),
                firewall: Some(2),
                network: None,
            }),
        };
        let (channel, origin, stop) = test::native(move |server| {
            server
                .add_service(VirtualMachinesServer::new(provider))
                .with_operator_routes(
                    OPERATOR_TOKEN,
                    Router::new().route("/status", get(|| async { "operator" })),
                )
                .unwrap()
        })
        .await;
        std::mem::forget(stop);
        (VirtualMachinesClient::new(channel), fake, origin)
    }

    fn vm(profile: &str) -> Request<VmRequest> {
        test::request(VmRequest {
            installation_id: ID.into(),
            context: test::context(),
            host_label: "lch-cloud".into(),
            profile: profile.into(),
            ..Default::default()
        })
    }

    fn writes(fake: &Shared) -> Vec<String> {
        fake.lock().unwrap().writes.clone()
    }

    #[tokio::test]
    async fn native_rpc_reconciles_lost_create_and_separates_operator_auth() {
        let (mut rpc, fake, origin) = provider(
            Fake {
                lose_server_create: true,
                ..Default::default()
            },
            &[],
        )
        .await;
        assert_eq!(
            rpc.inspect(InspectRequest {}).await.unwrap_err().code(),
            Code::Unauthenticated
        );
        let mut wrong = Request::new(InspectRequest {});
        wrong.metadata_mut().insert(
            "authorization",
            format!("Bearer {OPERATOR_TOKEN}").parse().unwrap(),
        );
        assert_eq!(
            rpc.inspect(wrong).await.unwrap_err().code(),
            Code::Unauthenticated
        );
        let inspect = rpc
            .inspect(test::request(InspectRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(inspect.reachable && inspect.features.is_empty());

        // Invalid labels, profiles and keys never reach Hetzner.
        let mut bad_label = vm("");
        bad_label.get_mut().host_label = "spitzli-other".into();
        let mut bad_key = vm("");
        bad_key.get_mut().ssh_host_private_key = "not a key".into();
        for request in [bad_label, vm("huge"), bad_key] {
            assert_eq!(
                rpc.ensure(request).await.unwrap_err().code(),
                Code::InvalidArgument
            );
        }
        assert!(writes(&fake).is_empty());

        for _ in 0..2 {
            let mut request = vm("medium");
            request.get_mut().ssh_authorized_key = AUTHORIZED.into();
            request.get_mut().ssh_host_private_key = HOST_KEY.into();
            let response = rpc.ensure(request).await.unwrap().into_inner();
            assert_eq!(response.external_id, "19");
            assert_eq!(response.state, VmState::Running as i32);
            assert_eq!(response.public_ipv6, "2001:db8:1:2::1");
            assert_eq!(response.location, "nbg1");
            // The fake server reports cpx22, so it observes as the small profile.
            assert_eq!(response.profile, "small");
        }
        assert_eq!(writes(&fake), ["POST ssh_keys", "POST servers"]);
        let created = fake.lock().unwrap().created.clone().unwrap();
        assert_eq!(created.labels.unwrap(), ours());
        assert_eq!(created.server_type, "cpx32");
        let key = fake.lock().unwrap().keys[0].id.to_string();
        assert_eq!(created.ssh_keys.unwrap(), ["3".to_owned(), key]);
        assert_eq!(created.firewalls.unwrap()[0].firewall, 2);
        let user_data: yaml_serde::Value =
            yaml_serde::from_str(&created.user_data.unwrap()).unwrap();
        assert_eq!(
            user_data["ssh_keys"]["ed25519_private"].as_str().unwrap(),
            HOST_KEY
        );
        assert_eq!(user_data["runcmd"][0].as_bool(), Some(true));

        fake.lock().unwrap().servers[0].labels.clear();
        assert_eq!(
            rpc.ensure(vm("")).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert_eq!(writes(&fake).len(), 2);

        let url = format!("{origin}/v1/operator/status");
        let client = reqwest::Client::new();
        assert_eq!(
            client.get(&url).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(RPC_TOKEN)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(OPERATOR_TOKEN)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "operator"
        );
    }

    #[tokio::test]
    async fn native_rpc_deletes_only_the_owned_vm_and_its_resources() {
        let name = format!("spitzli-{ID}");
        let volume = |id, labels| models::Volume {
            id,
            name: format!("{name}-data"),
            labels,
            ..Default::default()
        };
        let firewall = |id, labels| models::Firewall {
            id,
            name: name.clone(),
            labels: Some(labels),
            ..Default::default()
        };
        let key = |id, labels| models::SshKey {
            id,
            name: name.clone(),
            labels,
            ..Default::default()
        };
        let (mut rpc, fake, _) = provider(
            Fake {
                servers: vec![server(19, foreign())],
                volumes: vec![volume(31, ours()), volume(32, foreign())],
                firewalls: vec![firewall(41, ours()), firewall(42, foreign())],
                keys: vec![key(51, ours()), key(52, foreign())],
                ..Default::default()
            },
            &[],
        )
        .await;
        let remove = || {
            test::request(VmRequest {
                installation_id: ID.into(),
                context: test::context(),
                ..Default::default()
            })
        };
        assert_eq!(
            rpc.delete(remove()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        fake.lock().unwrap().servers[0].labels = ours();
        fake.lock().unwrap().servers[0].protection.delete = true;
        assert_eq!(
            rpc.delete(remove()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        fake.lock().unwrap().servers[0].protection.delete = false;
        fake.lock().unwrap().volumes[0].protection.delete = true;
        assert_eq!(
            rpc.delete(remove()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert!(writes(&fake).is_empty());
        fake.lock().unwrap().volumes[0].protection.delete = false;
        for _ in 0..2 {
            assert_eq!(
                rpc.delete(remove()).await.unwrap().into_inner().state,
                VmState::Absent as i32
            );
        }
        assert_eq!(
            writes(&fake),
            [
                "DELETE servers/19",
                "DELETE volumes/31",
                "DELETE firewalls/41",
                "DELETE ssh_keys/51"
            ]
        );
        let fake = fake.lock().unwrap();
        assert_eq!(
            (fake.volumes[0].id, fake.firewalls[0].id, fake.keys[0].id),
            (32, 42, 52)
        );
    }

    #[tokio::test]
    async fn optional_features_are_refused_while_disabled() {
        let (mut rpc, fake, _) = provider(
            Fake {
                servers: vec![server(19, ours())],
                ..Default::default()
            },
            &[],
        )
        .await;
        let id = || ID.to_owned();
        let snapshot = || {
            test::request(SnapshotRequest {
                installation_id: id(),
                context: test::context(),
                ..Default::default()
            })
        };
        let volume = || {
            test::request(VolumeRequest {
                installation_id: id(),
                context: test::context(),
                name: "data".into(),
                size_gb: 10,
            })
        };
        let errors = [
            rpc.power(test::request(PowerRequest {
                installation_id: id(),
                context: test::context(),
                action: PowerAction::Stop as i32,
            }))
            .await
            .unwrap_err(),
            rpc.resize(test::request(ResizeRequest {
                installation_id: id(),
                context: test::context(),
                ..Default::default()
            }))
            .await
            .unwrap_err(),
            rpc.set_protection(test::request(ProtectionRequest {
                installation_id: id(),
                context: test::context(),
                ..Default::default()
            }))
            .await
            .unwrap_err(),
            rpc.set_backups(test::request(BackupsRequest {
                installation_id: id(),
                context: test::context(),
                enabled: true,
            }))
            .await
            .unwrap_err(),
            rpc.create_snapshot(snapshot()).await.unwrap_err(),
            rpc.list_snapshots(snapshot()).await.unwrap_err(),
            rpc.delete_snapshot(snapshot()).await.unwrap_err(),
            rpc.restore_snapshot(snapshot()).await.unwrap_err(),
            rpc.ensure_volume(volume()).await.unwrap_err(),
            rpc.list_volumes(volume()).await.unwrap_err(),
            rpc.delete_volume(volume()).await.unwrap_err(),
            rpc.set_firewall(test::request(FirewallRequest {
                installation_id: id(),
                context: test::context(),
                rules: vec![],
            }))
            .await
            .unwrap_err(),
            rpc.read_metrics(test::request(MetricsRequest {
                installation_id: id(),
                context: test::context(),
                kind: "cpu".into(),
                window_seconds: 3600,
            }))
            .await
            .unwrap_err(),
            rpc.list_profiles(test::request(CatalogRequest {}))
                .await
                .unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error.code(), Code::FailedPrecondition);
            assert!(error.message().ends_with("is disabled"), "{error:?}");
        }
        assert_eq!(fake.lock().unwrap().requests, 0);
    }

    #[tokio::test]
    async fn mutating_rpcs_never_touch_foreign_resources() {
        let mut snapshot = models::Image {
            id: 61,
            r#type: ImageType::Snapshot,
            labels: foreign(),
            ..Default::default()
        };
        let foreign_backup = models::Image {
            id: 62,
            r#type: ImageType::Backup,
            bound_to: Some(7),
            ..Default::default()
        };
        let (mut rpc, fake, _) = provider(
            Fake {
                servers: vec![server(19, foreign())],
                images: vec![snapshot.clone(), foreign_backup],
                volumes: vec![models::Volume {
                    id: 31,
                    name: format!("spitzli-{ID}-data"),
                    labels: foreign(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FEATURES,
        )
        .await;
        let id = || ID.to_owned();
        let snapshot_request = |snapshot_id: &str| {
            test::request(SnapshotRequest {
                installation_id: id(),
                context: test::context(),
                snapshot_id: snapshot_id.into(),
                ..Default::default()
            })
        };
        let volume = || {
            test::request(VolumeRequest {
                installation_id: id(),
                context: test::context(),
                name: "data".into(),
                size_gb: 10,
            })
        };
        let firewall = || {
            test::request(FirewallRequest {
                installation_id: id(),
                context: test::context(),
                rules: vec![],
            })
        };
        // A foreign server under the instance name blocks every family.
        let errors = [
            rpc.power(test::request(PowerRequest {
                installation_id: id(),
                context: test::context(),
                action: PowerAction::Stop as i32,
            }))
            .await
            .unwrap_err(),
            rpc.resize(test::request(ResizeRequest {
                installation_id: id(),
                context: test::context(),
                profile: "medium".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err(),
            rpc.set_protection(test::request(ProtectionRequest {
                installation_id: id(),
                context: test::context(),
                delete: true,
                rebuild: true,
            }))
            .await
            .unwrap_err(),
            rpc.set_backups(test::request(BackupsRequest {
                installation_id: id(),
                context: test::context(),
                enabled: true,
            }))
            .await
            .unwrap_err(),
            rpc.create_snapshot(snapshot_request("")).await.unwrap_err(),
            rpc.restore_snapshot(snapshot_request("61"))
                .await
                .unwrap_err(),
            rpc.ensure_volume(volume()).await.unwrap_err(),
            rpc.set_firewall(firewall()).await.unwrap_err(),
            rpc.read_metrics(test::request(MetricsRequest {
                installation_id: id(),
                context: test::context(),
                kind: "cpu".into(),
                window_seconds: 3600,
            }))
            .await
            .unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error.code(), Code::FailedPrecondition, "{error:?}");
        }
        // Our server, but foreign snapshots, backups and volumes.
        fake.lock().unwrap().servers[0].labels = ours();
        for snapshot_id in ["61", "62"] {
            assert_eq!(
                rpc.delete_snapshot(snapshot_request(snapshot_id))
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
            assert_eq!(
                rpc.restore_snapshot(snapshot_request(snapshot_id))
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
        }
        assert_eq!(
            rpc.ensure_volume(volume()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            rpc.delete_volume(volume()).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert!(
            rpc.list_volumes(volume())
                .await
                .unwrap()
                .into_inner()
                .volumes
                .is_empty()
        );
        assert!(writes(&fake).is_empty());
        // Owned but delete-protected snapshots stay.
        snapshot.labels = ours();
        snapshot.protection.delete = true;
        fake.lock().unwrap().images[0] = snapshot;
        assert_eq!(
            rpc.delete_snapshot(snapshot_request("61"))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        assert!(writes(&fake).is_empty());
    }

    #[tokio::test]
    async fn owned_vm_lifecycle_snapshots_volumes_and_firewall() {
        let backup = models::Image {
            id: 70,
            r#type: ImageType::Backup,
            bound_to: Some(19),
            disk_size: 40.0,
            ..Default::default()
        };
        let (mut rpc, fake, _) = provider(
            Fake {
                servers: vec![server(19, ours())],
                images: vec![backup],
                ..Default::default()
            },
            FEATURES,
        )
        .await;
        let id = || ID.to_owned();
        let features = rpc
            .inspect(test::request(InspectRequest {}))
            .await
            .unwrap()
            .into_inner()
            .features;
        assert_eq!(features.len(), FEATURES.len());

        // Profiles: unknown names are refused, a running VM is not resized.
        let resize = |profile: &str| {
            test::request(ResizeRequest {
                installation_id: id(),
                context: test::context(),
                profile: profile.into(),
                upgrade_disk: false,
            })
        };
        assert_eq!(
            rpc.resize(resize("huge")).await.unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(
            rpc.resize(resize("medium")).await.unwrap_err().code(),
            Code::FailedPrecondition
        );
        let stopped = rpc
            .power(test::request(PowerRequest {
                installation_id: id(),
                context: test::context(),
                action: PowerAction::Shutdown as i32,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(stopped.state, VmState::Stopped as i32);
        let resized = rpc.resize(resize("medium")).await.unwrap().into_inner();
        assert_eq!(resized.profile, "medium");
        let protected = rpc
            .set_protection(test::request(ProtectionRequest {
                installation_id: id(),
                context: test::context(),
                delete: true,
                rebuild: true,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(protected.delete_protected);
        let backups = rpc
            .set_backups(test::request(BackupsRequest {
                installation_id: id(),
                context: test::context(),
                enabled: true,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(backups.backups_enabled);

        // Snapshots and backups.
        let snapshot_request = |snapshot_id: &str| {
            test::request(SnapshotRequest {
                installation_id: id(),
                context: test::context(),
                snapshot_id: snapshot_id.into(),
                description: "before upgrade".into(),
            })
        };
        let created = rpc
            .create_snapshot(snapshot_request(""))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (created.kind.as_str(), created.description.as_str()),
            ("snapshot", "before upgrade")
        );
        let listed = rpc
            .list_snapshots(snapshot_request(""))
            .await
            .unwrap()
            .into_inner()
            .snapshots;
        assert_eq!(listed.len(), 2);
        // Restoring needs rebuild protection off.
        assert_eq!(
            rpc.restore_snapshot(snapshot_request("70"))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        *fake.lock().unwrap().servers[0].protection = Default::default();
        rpc.restore_snapshot(snapshot_request("70")).await.unwrap();
        let remaining = rpc
            .delete_snapshot(snapshot_request(&created.snapshot_id))
            .await
            .unwrap()
            .into_inner()
            .snapshots;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].kind, "backup");

        // Volumes: create, grow, replay, delete.
        let volume = |size_gb| {
            test::request(VolumeRequest {
                installation_id: id(),
                context: test::context(),
                name: "data".into(),
                size_gb,
            })
        };
        let first = rpc.ensure_volume(volume(10)).await.unwrap().into_inner();
        assert_eq!((first.name.as_str(), first.size_gb), ("data", 10));
        assert!(first.device.starts_with("/dev/disk/by-id/"));
        let grown = rpc.ensure_volume(volume(20)).await.unwrap().into_inner();
        assert_eq!(grown.size_gb, 20);
        let before = writes(&fake).len();
        assert_eq!(
            rpc.ensure_volume(volume(10)).await.unwrap().into_inner(),
            grown
        );
        assert_eq!(writes(&fake).len(), before);
        assert_eq!(
            rpc.list_volumes(volume(0))
                .await
                .unwrap()
                .into_inner()
                .volumes,
            [grown]
        );
        assert!(
            rpc.delete_volume(volume(0))
                .await
                .unwrap()
                .into_inner()
                .volumes
                .is_empty()
        );

        // Firewall: the instance's own, created once.
        let rules = vec![FirewallRule {
            direction: "in".into(),
            protocol: "tcp".into(),
            port: "443".into(),
            addresses: vec!["0.0.0.0/0".into(), "::/0".into()],
        }];
        for _ in 0..2 {
            let observed = rpc
                .set_firewall(test::request(FirewallRequest {
                    installation_id: id(),
                    context: test::context(),
                    rules: rules.clone(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(observed.rules, rules);
        }
        let bad = FirewallRule {
            port: "".into(),
            ..rules[0].clone()
        };
        assert_eq!(
            rpc.set_firewall(test::request(FirewallRequest {
                installation_id: id(),
                context: test::context(),
                rules: vec![bad],
            }))
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let metrics = rpc
            .read_metrics(test::request(MetricsRequest {
                installation_id: id(),
                context: test::context(),
                kind: "cpu".into(),
                window_seconds: 3600,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(metrics.series[0].values, [12.5, 13.0]);
        let catalog = rpc
            .list_profiles(test::request(CatalogRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(catalog.default_profile, "small");
        assert_eq!(catalog.profiles.len(), 2);
        assert_eq!(catalog.profiles[1].monthly_price_eur, "7.59");
        assert_eq!(catalog.profiles[1].cores, 3);

        let writes = writes(&fake);
        let firewalls = writes.iter().filter(|w| *w == "POST firewalls").count();
        assert_eq!(firewalls, 1);
        assert!(
            writes
                .iter()
                .any(|w| w == "POST servers/19/actions/rebuild")
        );
        assert!(writes.iter().any(|w| w.ends_with("/actions/detach")));
    }
}
