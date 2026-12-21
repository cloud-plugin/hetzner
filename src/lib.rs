use std::{
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, ensure};
use axum::{Json, Router, http::HeaderValue, response::IntoResponse, routing::get};
use plugin_server::{PluginServer, secrets::InstallationSecrets};
use reqwest::{Client, header};
use serde::{Deserialize, de::DeserializeOwned};
use tonic::Status;
use url::{Host, Url};
use wire::provider_common::RequestContext;

pub mod hetzner;
pub mod hetzner_dns;

#[cfg(test)]
mod tests;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub listen: SocketAddr,
    pub rpc_token_file: PathBuf,
    pub operator_token_file: PathBuf,
}

impl Transport {
    pub async fn bind<F, Fut>(
        &self,
        id: &'static str,
        title: &'static str,
        probe: F,
    ) -> anyhow::Result<PluginServer>
    where
        F: Fn() -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        let rpc = secret(&self.rpc_token_file).await?;
        let operator = secret(&self.operator_token_file).await?;
        ensure!(
            operator.len() == 64
                && operator
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "operator token requires 64 lowercase hexadecimal characters"
        );
        let routes = Router::new().route(
            "/status",
            get(move || {
                let probe = probe.clone();
                async move {
                    let available = probe().await;
                    let response = Json(serde_json::json!({
                        "contract": "spitzli.operator-status.v1",
                        "id": id, "title": title,
                        "status": if available { "available" } else { "unavailable" },
                    }));
                    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
                }
            }),
        );
        PluginServer::bind(self.listen, &rpc)
            .await?
            .with_operator_routes(&operator, routes)
    }
}

pub async fn shutdown() {
    if plugin_server::shutdown_signal().await.is_err() {
        tracing::error!("could not install plugin shutdown handler");
    }
}

pub fn config_path(usage: &'static str) -> anyhow::Result<PathBuf> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [flag, file] = args.as_slice() else {
        anyhow::bail!("{usage}")
    };
    ensure!(flag == "--config", "{usage}");
    Ok(PathBuf::from(file))
}

pub fn read_settings<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text = std::fs::read(path).context("open provider settings")?;
    ensure!(text.len() <= 65536, "provider settings exceed 64 KiB");
    yaml_serde::from_slice(&text).map_err(|_| anyhow::anyhow!("invalid provider settings"))
}

#[derive(Clone)]
struct TokenFile {
    store: InstallationSecrets,
    name: String,
}

impl TokenFile {
    fn open(path: &Path) -> anyhow::Result<Self> {
        let parent = path.parent().context("missing secret directory")?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid secret file")?;
        let root = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let store = InstallationSecrets::mount(root, [name])?;
        Ok(Self {
            store,
            name: name.to_owned(),
        })
    }

    async fn read(&self, max_bytes: usize) -> anyhow::Result<String> {
        let value = self.store.read(&self.name).await?;
        let value = std::str::from_utf8(value.expose())?.trim_end_matches(['\r', '\n']);
        ensure!(
            (1..=max_bytes).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()),
            "invalid provider token"
        );
        Ok(value.to_owned())
    }
}

pub async fn secret(path: &Path) -> anyhow::Result<String> {
    TokenFile::open(path)?.read(1024).await
}

fn dns_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Names and ownership markers of the resources one Core installation manages.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Naming {
    /// Prefix of resource names, for example `spitzli-`. Customer host labels never use it.
    pub prefix: String,
    /// Identifies this Core installation in every ownership marker, so two
    /// installations in one provider project never touch each other's resources.
    pub owner: String,
}

/// Features an operator enabled for one provider installation, for example
/// `features: [power, snapshots]`. RPCs of other features fail with
/// FAILED_PRECONDITION; `Inspect` lists the enabled ones.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct Features(std::collections::BTreeSet<String>);

impl Features {
    /// Rejects names the provider does not implement.
    pub fn validate(&self, known: &[&str]) -> anyhow::Result<()> {
        for name in &self.0 {
            ensure!(known.contains(&name.as_str()), "unknown feature {name}");
        }
        Ok(())
    }

    pub fn require(&self, name: &str) -> Result<(), Status> {
        if self.0.contains(name) {
            Ok(())
        } else {
            Err(Status::failed_precondition(format!(
                "feature {name} is disabled"
            )))
        }
    }

    pub fn enabled(&self) -> Vec<String> {
        self.0.iter().cloned().collect()
    }
}

pub const OWNER_LABEL: &str = "spitzli.cloud/owner";
pub const INSTANCE_LABEL: &str = "spitzli.cloud/instance";

impl Naming {
    pub fn validate(&self) -> anyhow::Result<()> {
        let stem = self.prefix.strip_suffix('-').unwrap_or_default();
        ensure!(
            (1..=15).contains(&stem.len())
                && dns_label(stem)
                && (1..=40).contains(&self.owner.len())
                && dns_label(&self.owner),
            "naming requires a prefix like `spitzli-` and an owner DNS label"
        );
        Ok(())
    }

    pub(crate) fn validate_id(id: &str) -> Result<(), Status> {
        if !(16..=44).contains(&id.len()) || !dns_label(id) {
            return Err(Status::invalid_argument("invalid installation ID"));
        }
        Ok(())
    }

    /// Provider-side name of an instance's resources.
    pub(crate) fn resource(&self, id: &str) -> Result<String, Status> {
        Self::validate_id(id)?;
        Ok(format!("{}{id}", self.prefix))
    }

    /// Customer address label; the resource prefix stays reserved.
    pub(crate) fn host_label<'a>(&self, label: &'a str) -> Result<&'a str, Status> {
        if !(3..=48).contains(&label.len()) || !dns_label(label) || label.starts_with(&self.prefix)
        {
            return Err(Status::invalid_argument("invalid host label"));
        }
        Ok(label)
    }

    /// Hetzner SDK form of [`Naming::labels`].
    pub(crate) fn label_map(&self, id: &str) -> std::collections::HashMap<String, String> {
        [(OWNER_LABEL, self.owner.as_str()), (INSTANCE_LABEL, id)]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }

    /// Both markers match. Accepts the label maps of every SDK.
    pub(crate) fn owns<'a>(
        &self,
        labels: impl IntoIterator<Item = (&'a String, &'a String)>,
        id: &str,
    ) -> bool {
        let (mut owner, mut instance) = (false, false);
        for (key, value) in labels {
            owner |= key == OWNER_LABEL && *value == self.owner;
            instance |= key == INSTANCE_LABEL && value == id;
        }
        owner && instance
    }

    pub(crate) fn selector(&self, id: &str) -> String {
        format!("{OWNER_LABEL}={},{INSTANCE_LABEL}={id}", self.owner)
    }

    pub(crate) fn dns_comment(&self, id: &str) -> String {
        format!("spitzli:{}:{id}", self.owner)
    }
}

fn correlation(context: Option<RequestContext>) -> Result<String, Status> {
    let id = context
        .ok_or_else(|| Status::invalid_argument("missing request context"))?
        .request_id;
    if !(8..=128).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Status::invalid_argument("invalid request ID"));
    }
    Ok(id)
}

#[derive(Clone)]
struct Api {
    base: Url,
    client: Client,
    authorization: ApiAuthorization,
}

#[derive(Clone)]
enum ApiAuthorization {
    File(TokenFile),
    Fixed(zeroize::Zeroizing<String>),
}

fn bearer(token: &str) -> anyhow::Result<HeaderValue> {
    let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

impl Api {
    #[cfg(test)]
    fn new(base: Url, token: &str, ca: Option<&Path>) -> anyhow::Result<Self> {
        Self::with_authorization(
            base,
            ApiAuthorization::Fixed(zeroize::Zeroizing::new(token.into())),
            ca,
        )
    }

    async fn from_file(base: Url, path: &Path, ca: Option<&Path>) -> anyhow::Result<Self> {
        let token = TokenFile::open(path)?;
        bearer(&token.read(4096).await?)?;
        Self::with_authorization(base, ApiAuthorization::File(token), ca)
    }

    fn with_authorization(
        base: Url,
        authorization: ApiAuthorization,
        ca: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let local = matches!(base.host(), Some(Host::Ipv4(ip)) if ip.is_loopback());
        ensure!(
            (base.scheme() == "https" || (cfg!(test) && local && base.scheme() == "http"))
                && base.host().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.path() == "/"
                && base.query().is_none()
                && base.fragment().is_none(),
            "upstream requires a trusted HTTPS origin"
        );
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(4))
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ca) = ca {
            builder =
                builder.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca)?)?);
        }
        Ok(Self {
            base,
            client: builder.build()?,
            authorization,
        })
    }

    async fn token(&self) -> Result<String, Status> {
        match &self.authorization {
            ApiAuthorization::File(token) => token
                .read(4096)
                .await
                .map_err(|_| Status::unavailable("provider credential unavailable")),
            ApiAuthorization::Fixed(token) => Ok(token.to_string()),
        }
    }

    /// Hetzner SDK configuration on this client (timeouts, no redirects, no
    /// proxy) with the current token, so token rotation keeps working.
    async fn hcloud(&self) -> Result<hcloud::apis::configuration::Configuration, Status> {
        let mut config = hcloud::apis::configuration::Configuration {
            client: self.client.clone(),
            bearer_access_token: Some(self.token().await?),
            ..Default::default()
        };
        let base = format!("{}v1", self.base);
        for path in config.base_path_mapping.values_mut() {
            path.clone_from(&base);
        }
        Ok(config)
    }
}

fn rejected(status: u16) -> Status {
    match status {
        404 => Status::not_found("upstream resource missing"),
        409 | 422 => Status::already_exists("upstream rejected a conflicting resource"),
        401 | 403 => Status::permission_denied("provider access denied"),
        _ => Status::unavailable("upstream operation unavailable"),
    }
}

/// Maps Hetzner SDK failures like [`Api::call`] maps raw responses.
fn upstream<T>(error: hcloud::apis::Error<T>) -> Status {
    match error {
        hcloud::apis::Error::ResponseError(response) => rejected(response.status.as_u16()),
        hcloud::apis::Error::Serde(_) => Status::unavailable("invalid upstream response"),
        _ => Status::unavailable("upstream request failed"),
    }
}
