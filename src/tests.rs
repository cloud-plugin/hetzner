use axum::Router;
use tonic::{Request, transport::Channel};
use url::Url;
use wire::provider_common::RequestContext;

/// Ownership markers of the test installation.
pub(crate) fn naming() -> crate::Naming {
    crate::Naming {
        prefix: "spitzli-".into(),
        owner: "core-test".into(),
    }
}

pub(crate) const ID: &str = "97bddc7b-12aa-447e-9fd8-682ee6374b59";
pub(crate) const RPC_TOKEN: &str = "fixture-rpc-abcdef0123456789-abcdefgh";
pub(crate) const OPERATOR_TOKEN: &str = "fixture-op-abcdef0123456789-abcdefgh";

pub(crate) async fn serve(router: Router) -> (Url, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let running = tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, running)
}

pub(crate) fn request<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {RPC_TOKEN}").parse().unwrap(),
    );
    request
}

pub(crate) fn context() -> Option<RequestContext> {
    Some(RequestContext {
        request_id: "fixture-request-0001".into(),
    })
}

pub(crate) async fn native<P>(register: P) -> (Channel, String, tokio::sync::oneshot::Sender<()>)
where
    P: FnOnce(plugin_server::PluginServer) -> plugin_server::PluginServer,
{
    let server = plugin_server::PluginServer::bind("127.0.0.1:0".parse().unwrap(), RPC_TOKEN)
        .await
        .unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let server = register(server);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        server
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .unwrap()
    });
    let channel = Channel::from_shared(origin.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    (channel, origin, stop)
}

#[tokio::test]
async fn hcloud_requests_pick_up_an_atomic_token_replacement() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("provider-rotation-{}-{epoch}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let file = directory.join("token");
    fs::write(&file, "first-fixture-token").unwrap();
    let origin = Url::parse("https://api.hetzner.cloud/").unwrap();
    let api = crate::Api::from_file(origin, &file, None).await.unwrap();
    let bearer = |config: hcloud::apis::configuration::Configuration| config.bearer_access_token;
    assert_eq!(
        bearer(api.hcloud().await.unwrap()).as_deref(),
        Some("first-fixture-token")
    );
    let staged = directory.join("replacement");
    fs::write(&staged, "second-fixture-token").unwrap();
    fs::rename(staged, &file).unwrap();
    assert_eq!(
        bearer(api.hcloud().await.unwrap()).as_deref(),
        Some("second-fixture-token")
    );
    fs::remove_file(file).unwrap();
    assert_eq!(
        api.hcloud().await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    fs::remove_dir(directory).unwrap();
}

#[test]
fn ownership_requires_this_installation_and_instance() {
    let naming = naming();
    let ours = |owner: &str, instance: &str| -> std::collections::BTreeMap<String, String> {
        serde_json::from_value(
            serde_json::json!({ crate::OWNER_LABEL: owner, crate::INSTANCE_LABEL: instance }),
        )
        .unwrap()
    };
    assert!(naming.owns(&ours("core-test", ID), ID));
    // Another Core installation in the same provider project, or another instance.
    assert!(!naming.owns(&ours("core-staging", ID), ID));
    assert!(!naming.owns(&ours("core-test", "other-instance-0000"), ID));
    assert_eq!(naming.resource(ID).unwrap(), format!("spitzli-{ID}"));
    assert!(naming.host_label("spitzli-shop").is_err());
    assert!(naming.validate().is_ok());
    assert!(
        crate::Naming {
            prefix: "acme".into(),
            owner: "x".into()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn example_settings_parse() {
    let vm: crate::hetzner::Settings =
        crate::read_settings("manifests/hetzner/config.example.yml".as_ref()).unwrap();
    assert!(vm.features.validate(crate::hetzner::FEATURES).is_ok());
    assert_eq!(vm.default_profile.as_deref(), Some("small"));
    let dns: crate::hetzner_dns::Settings =
        crate::read_settings("manifests/hetzner-dns/config.example.yml".as_ref()).unwrap();
    assert!(dns.features.validate(crate::hetzner_dns::FEATURES).is_ok());
}
