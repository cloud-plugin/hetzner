use cloud_plugin_hetzner::{
    config_path,
    hetzner_dns::{HetznerDns, Settings},
    read_settings, shutdown,
};
use wire::dns::dns_server::DnsServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let path = config_path("usage: hetzner-dns-provider --config PATH")?;
    let settings: Settings = read_settings(&path)?;
    let transport = settings.transport.clone();
    let provider = HetznerDns::open(settings).await?;
    let probe = provider.clone();
    transport
        .bind("hetzner-dns", "Hetzner DNS", move || {
            let probe = probe.clone();
            async move { probe.reachable().await }
        })
        .await?
        .add_service(DnsServer::new(provider).max_decoding_message_size(8192))
        .serve(shutdown())
        .await
}
