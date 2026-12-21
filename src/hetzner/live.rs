//! An operator publishes a complete settings document by atomic rename on a
//! private in-memory mount. Reads take one coherent snapshot per RPC. The
//! provider never accepts endpoint, identity, transport or path overrides.

use super::*;
use rustix::fs::{Mode, OFlags, open, openat};
use std::path::Path;
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use zeroize::Zeroizing;

struct LiveFile {
    dir: std::os::fd::OwnedFd,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: u64,
    profiles: BTreeMap<String, Profile>,
    default_profile: String,
    features: Vec<String>,
    // Missing is an error. Only an explicit null selects the deployment key.
    #[serde(deserialize_with = "Option::deserialize")]
    token: Option<String>,
}

impl LiveFile {
    fn open(path: &Path) -> anyhow::Result<Self> {
        ensure!(
            path.is_absolute(),
            "live settings need an absolute file path"
        );
        let parent = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing settings directory"))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid settings filename"))?;
        let dir = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            dir,
            name: name.to_owned(),
        })
    }

    fn read(&self) -> Option<Document> {
        const LIMIT: u64 = 64 * 1024;
        let fd = openat(
            &self.dir,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .ok()?;
        let file = File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.len() > LIMIT
        {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
        file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > LIMIT {
            return None;
        }
        // Never propagate JSON parser errors which might contain sensitive input.
        serde_json::from_slice(&bytes).ok()
    }
}

/// The deployment fixes the project markers, bootstrap, firewall, network,
/// transport and image allowlist. Only an explicit live file activates overrides.
#[derive(Clone)]
pub struct LiveHetzner {
    base: Hetzner,
    file: Option<Arc<LiveFile>>,
    writers: Arc<tokio::sync::Mutex<()>>,
}

impl LiveHetzner {
    pub fn new(base: Hetzner, path: Option<&Path>) -> anyhow::Result<Self> {
        Ok(Self {
            base,
            file: path.map(LiveFile::open).transpose()?.map(Arc::new),
            writers: Default::default(),
        })
    }

    async fn snapshot(&self) -> Result<Hetzner, Status> {
        let Some(file) = self.file.clone() else {
            return Ok(self.base.clone());
        };
        let invalid = || Status::unavailable("Hetzner live settings unavailable");
        let state = tokio::task::spawn_blocking(move || file.read())
            .await
            .ok()
            .flatten()
            .ok_or_else(invalid)?;
        let base = &self.base.deployment;
        let features = Features(state.features.iter().cloned().collect());
        if state.revision > 9_007_199_254_740_991
            || features.0.len() != state.features.len()
            || features.validate(FEATURES).is_err()
            || !(1..=32).contains(&state.profiles.len())
            || !base
                .profiles
                .keys()
                .all(|key| state.profiles.contains_key(key))
            || state
                .profiles
                .keys()
                .any(|key| matches!(key.as_str(), "constructor" | "prototype"))
            || !state.profiles.values().all(|p| {
                base.profiles
                    .values()
                    .any(|allowed| allowed.image == p.image)
            })
            || !valid_profiles(&state.profiles, &state.default_profile, &base.bootstrap)
        {
            return Err(invalid());
        }
        let mut provider = self.base.clone();
        let token = Zeroizing::new(match state.token {
            Some(token) => token,
            None => self.base.api.token().await?,
        });
        if !(1..=4096).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid());
        }
        // Pin a single credential for all SDK calls in this operation.
        provider.api.authorization = crate::ApiAuthorization::Fixed(token);
        provider.deployment = Arc::new(Deployment {
            profiles: state.profiles,
            default_profile: state.default_profile,
            features,
            bootstrap: base.bootstrap.clone(),
            firewall: base.firewall,
            ssh_key: base.ssh_key,
            network: base.network,
        });
        Ok(provider)
    }

    pub async fn reachable(&self) -> bool {
        match self.snapshot().await {
            Ok(provider) => provider.reachable().await,
            Err(_) => false,
        }
    }
}

macro_rules! live_vm {
    (reads: { $($read:ident($input:ty) -> $output:ty),* $(,)? }
     writes: { $($write:ident($mut_input:ty) -> $mut_output:ty),* $(,)? }) => {
        #[tonic::async_trait]
        impl VirtualMachines for LiveHetzner {
            $(
                async fn $read(&self,request:Request<$input>)->Result<Response<$output>,Status>{
                    self.snapshot().await?.$read(request).await
                }
            )*
            $(
                async fn $write(&self,request:Request<$mut_input>)->Result<Response<$mut_output>,Status>{
                    // A queued mutation must see the latest configuration when
                    // it starts. Keep legacy non-live operation unchanged.
                    let _guard = if self.file.is_some(){Some(self.writers.lock().await)}else{None};
                    self.snapshot().await?.$write(request).await
                }
            )*
        }
    }
}

live_vm! {
    reads: {
        inspect(InspectRequest) -> InspectResponse,
        observe(VmRequest) -> VmObservation,
        list_snapshots(SnapshotRequest) -> SnapshotList,
        list_volumes(VolumeRequest) -> VolumeList,
        read_metrics(MetricsRequest) -> Metrics,
        list_profiles(CatalogRequest) -> Catalog,
    }
    writes: {
        ensure(VmRequest) -> VmObservation,
        delete(VmRequest) -> VmObservation,
        power(PowerRequest) -> VmObservation,
        resize(ResizeRequest) -> VmObservation,
        set_protection(ProtectionRequest) -> VmObservation,
        set_backups(BackupsRequest) -> VmObservation,
        create_snapshot(SnapshotRequest) -> Snapshot,
        delete_snapshot(SnapshotRequest) -> SnapshotList,
        restore_snapshot(SnapshotRequest) -> VmObservation,
        ensure_volume(VolumeRequest) -> Volume,
        delete_volume(VolumeRequest) -> VolumeList,
        set_firewall(FirewallRequest) -> FirewallObservation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{self as test, ID};
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode, Uri},
        response::IntoResponse,
    };
    use serde_json::{Value, json};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicUsize, Ordering},
    };
    use wire::vm::{
        virtual_machines_client::VirtualMachinesClient,
        virtual_machines_server::VirtualMachinesServer,
    };

    fn base(origin: Url) -> Hetzner {
        Hetzner {
            api: Api::new(origin, "base-token", None).unwrap(),
            naming: Arc::new(test::naming()),
            deployment: Arc::new(Deployment {
                profiles: BTreeMap::from([(
                    "small".into(),
                    Profile {
                        location: "fsn1".into(),
                        image: "ubuntu-24.04".into(),
                        server_type: "cx23".into(),
                    },
                )]),
                default_profile: "small".into(),
                bootstrap: "#cloud-config\n".into(),
                firewall: Some(10),
                network: Some(11),
                ssh_key: Some(12),
                ..Default::default()
            }),
        }
    }

    fn document() -> Value {
        json!({"revision":0,"token":null,"features":["catalog","power"],"default_profile":"small",
        "profiles":{"small":{"server_type":"cx23","location":"fsn1","image":"ubuntu-24.04"}}})
    }

    fn publish(path: &Path, doc: &Value) {
        let mut next = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
        next.write_all(&serde_json::to_vec(doc).unwrap()).unwrap();
        next.persist(path).unwrap();
    }

    #[tokio::test]
    async fn status_and_rpc_use_fresh_snapshots_without_restarting() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("live.json");
        let mut doc = document();
        publish(&path, &doc);
        let mode = Arc::new(AtomicUsize::new(0));
        let expected = mode.clone();
        let vendor = Router::new().fallback(move |headers: HeaderMap, uri: Uri| {
            let bearer =
                ["Bearer base-token", "Bearer rotated-token"][expected.load(Ordering::SeqCst)];
            async move {
                if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(bearer) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                match uri.path() {
                    "/v1/servers" => {
                        Json(json!({"servers":[],"meta":models::Meta::default()})).into_response()
                    }
                    "/v1/server_types" => {
                        Json(json!({"server_types":[],"meta":models::Meta::default()}))
                            .into_response()
                    }
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        let (origin, _task) = test::serve(vendor).await;
        let live = LiveHetzner::new(base(origin), Some(&path)).unwrap();
        let rpc = live.clone();
        let (channel, _, _stop) =
            test::native(move |server| server.add_service(VirtualMachinesServer::new(rpc))).await;
        let mut client = VirtualMachinesClient::new(channel);
        assert!(live.reachable().await);
        assert_eq!(
            client
                .list_profiles(CatalogRequest {})
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
        let catalog = client
            .list_profiles(test::request(CatalogRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(catalog.default_profile, "small");
        let prior = live.snapshot().await.unwrap();
        mode.store(1, Ordering::SeqCst);
        assert!(!live.reachable().await);
        doc["revision"] = json!(1);
        doc["token"] = json!("rotated-token");
        doc["profiles"]["arm"] =
            json!({"server_type":"cax11","location":"hel1","image":"ubuntu-24.04"});
        doc["default_profile"] = json!("arm");
        doc["features"] = json!(["catalog"]);
        publish(&path, &doc);
        assert!(live.reachable().await);
        let catalog = client
            .list_profiles(test::request(CatalogRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(catalog.default_profile, "arm");
        assert!(
            catalog
                .profiles
                .iter()
                .any(|p| p.name == "arm" && p.server_type == "cax11" && p.location == "hel1")
        );
        assert_eq!(prior.deployment.default_profile, "small");
        assert!(!prior.reachable().await);
        let active = live.snapshot().await.unwrap();
        assert_eq!(active.deployment.firewall, Some(10));
        assert_eq!(active.deployment.network, Some(11));
        assert_eq!(active.deployment.ssh_key, Some(12));
        assert_eq!(active.naming.owner, test::naming().owner);
        let inspect = client
            .inspect(test::request(InspectRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(inspect.features, ["catalog"]);
        assert!(inspect.reachable);
        mode.store(0, Ordering::SeqCst);
        doc["revision"] = json!(2);
        doc["token"] = Value::Null;
        publish(&path, &doc);
        assert!(live.reachable().await);
        fs::remove_file(&path).unwrap();
        assert!(!live.reachable().await);
        assert_eq!(
            client
                .inspect(test::request(InspectRequest {}))
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
    }

    #[tokio::test]
    async fn invalid_settings_fail_closed_without_echoing_credentials() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("live.json");
        let provider = base(Url::parse("http://127.0.0.1:1").unwrap());
        assert!(LiveHetzner::new(provider.clone(), Some(Path::new("relative.json"))).is_err());
        assert!(
            LiveHetzner::new(provider.clone(), None)
                .unwrap()
                .snapshot()
                .await
                .is_ok()
        );
        let live = LiveHetzner::new(provider, Some(&path)).unwrap();
        for patch in [
            json!({"token":"secret-fixture\nnext"}),
            json!({"token":""}),
            json!({"revision":9007199254740992_u64}),
            json!({"features":["catalog","catalog"]}),
            json!({"features":["unknown"]}),
            json!({"default_profile":"missing"}),
            json!({"profiles":{}}),
            json!({"profiles":{"small":{"server_type":"cx23","location":"ash","image":"ubuntu-24.04"}}}),
            json!({"profiles":{"small":{"server_type":"cx23","location":"hel1","image":"unapproved"}}}),
            json!({"profiles":{"other":{"server_type":"cx23","location":"hel1","image":"ubuntu-24.04"}},"default_profile":"other"}),
            json!({"owner":"other"}),
            json!({"token_file":"/tmp/secret-fixture"}),
            json!({"firewall":111}),
            json!({"network":112}),
        ] {
            let mut doc = document();
            doc.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            publish(&path, &doc);
            let error = live
                .inspect(Request::new(InspectRequest {}))
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::Unavailable);
            assert!(!error.message().contains("secret-fixture"));
        }
        let mut missing = document();
        missing.as_object_mut().unwrap().remove("token");
        publish(&path, &missing);
        assert!(live.snapshot().await.is_err());
        publish(&path, &document());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(live.snapshot().await.is_err());
        let target = root.path().join("target");
        publish(&target, &document());
        fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(live.snapshot().await.is_err());
        publish(&path, &document());
        assert!(live.snapshot().await.is_ok());
    }

    #[tokio::test]
    async fn queued_mutation_observes_feature_revocation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("live.json");
        let mut doc = document();
        publish(&path, &doc);
        let live =
            LiveHetzner::new(base(Url::parse("http://127.0.0.1:1").unwrap()), Some(&path)).unwrap();
        let guard = live.writers.lock().await;
        let mut queued = live.power(test::request(PowerRequest {
            installation_id: ID.into(),
            context: test::context(),
            ..Default::default()
        }));
        assert!(
            queued
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        doc["revision"] = json!(1);
        doc["features"] = json!([]);
        publish(&path, &doc);
        drop(guard);
        assert_eq!(queued.await.unwrap_err().code(), Code::FailedPrecondition);
    }
}
