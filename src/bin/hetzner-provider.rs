use cloud_plugin_hetzner::{
    config_path,
    hetzner::{Hetzner, Settings},
    read_settings, shutdown,
};
use wire::vm::virtual_machines_server::VirtualMachinesServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let path = config_path("usage: hetzner-provider --config PATH")?;
    let settings: Settings = read_settings(&path)?;
    let transport = settings.transport.clone();
    let provider = Hetzner::open(settings).await?;
    let probe = provider.clone();
    transport
        .bind("hetzner", "Hetzner Cloud", move || {
            let probe = probe.clone();
            async move { probe.reachable().await }
        })
        .await?
        .add_service(VirtualMachinesServer::new(provider).max_decoding_message_size(8192))
        .serve(shutdown())
        .await
}
