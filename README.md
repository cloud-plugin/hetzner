# Hetzner providers for Spitzli Cloud

Hetzner Cloud VM provider and Hetzner DNS provider for
[Spitzli Cloud Core](https://github.com/spitzli/cloud). Each provider is an
independent binary with its own manifest, listener and credentials, served by
Core's shared Tonic and Axum `plugin-server`. Only Core's trusted provisioning
worker (or a runner such as
[dedicated-vm](https://github.com/cloud-plugin/dedicated-vm)) calls the typed
gRPC services; the operator status route uses a separate credential.

| Provider | Binary | Manifest and settings | gRPC service |
| --- | --- | --- | --- |
| Hetzner Cloud | `hetzner-provider` | [plugin](manifests/hetzner/plugin.yml) · [settings](manifests/hetzner/config.example.yml) | `spitzli.provider.vm.v1.VirtualMachines` |
| Hetzner DNS | `hetzner-dns-provider` | [plugin](manifests/hetzner-dns/plugin.yml) · [settings](manifests/hetzner-dns/config.example.yml) | `spitzli.provider.dns.v1.Dns` |

## Build and run

The crate pins Core's `wire` and `plugin-server` crates to a Git revision.

```sh
cargo build --locked --release
target/release/hetzner-provider --config /etc/spitzli/hetzner.yml
target/release/hetzner-dns-provider --config /etc/spitzli/hetzner-dns.yml
```

Keep the listeners on loopback or behind a private, TLS-verified proxy, and
run one write-owning provider per Core installation. Give the worker and the
operator gateway distinct credentials; the operator credential is 32 random
bytes as lowercase hex. The Hetzner API token lives in its own file, which the
provider rereads on every request: replace it atomically to rotate it.

```yaml
transport:
  listen: 127.0.0.1:8791
  rpc_token_file: /run/hetzner/rpc
  operator_token_file: /run/hetzner/operator
naming:
  prefix: spitzli-   # resource names are <prefix><instance>
  owner: core-eu1    # identifies this Core installation
token_file: /run/spitzli/vendor/hetzner-api
features: [power, protection, snapshots, volumes, firewall, catalog]
profiles:
  small: { server_type: cpx22, image: ubuntu-24.04, location: nbg1 }
default_profile: small
bootstrap_file: /etc/spitzli/bootstrap.yml
```

## Live VM settings

Set `SPITZLI_HETZNER_LIVE` on `hetzner-provider` to an absolute file path
to opt in. Mount a private memory-backed directory read-only in the provider.
The operator writes a mode 0600 file owned by the provider UID, then renames
it into that directory. Mount the directory itself so replacements are visible.
Keep the document out of logs, backup exports and source control.

```json
{
  "revision": 0,
  "token": null,
  "profiles": {
    "small": {"server_type":"cpx22","image":"ubuntu-24.04","location":"nbg1"}
  },
  "default_profile": "small",
  "features": ["catalog"]
}
```

All five fields are required. The revision is a nonnegative, JavaScript-safe
integer controlled by the operator. Publish the entire desired feature list
with unique, recognized names. Include 1–32 profiles, retaining the names
defined by the deployment. Images must come from the deployment's profile
list. Locations are fsn1, nbg1 or hel1. The server type can be ARM or x86.
The runner and boot image must support the selected architecture.

Use `token: null` for the deployment credential or provide a replacement
of 1–4096 printable ASCII characters without spaces. Keep the deployment
token file available for startup and fallback. Rotate within the same
Hetzner project to preserve access to existing instances.

Each VM RPC and status probe loads the current snapshot. A running operation
keeps one credential and profile set. Mutations queue before taking their
snapshot. A missing, malformed or insecure live file makes the provider
unavailable until repaired. Leave the environment variable unset for the
original file-based configuration. Naming, ownership markers, network, SSH
key, firewall, transport and bootstrap stay under deployment control.

## Ownership

Resources carry the labels `spitzli.cloud/owner=<owner>` and
`spitzli.cloud/instance=<instance>`; DNS records also carry the comment
`spitzli:<owner>:<instance>`. A provider only reuses, updates or deletes
resources whose name **and** both markers match. Give every Core installation
its own `owner`, so staging and production in one Hetzner project never touch
each other's resources.

## Hetzner Cloud

Uses the official `hcloud` SDK. Named machine `profiles` (server type, image,
EU location) come from the settings; a request selects its instance and
optionally a profile, a per-VM SSH public key and an ed25519 host private key.
The host key goes into cloud-init, so the caller can pin it before the first
connection. After an ambiguous create the provider looks up the server by name
and markers before accepting a receipt. Ensure never resizes.

`Delete` removes only a matching server, then the instance's volumes, firewall
and SSH key, and reports `ABSENT` once everything is gone. It refuses servers
and volumes with Hetzner delete protection, so keep customer servers in a
dedicated project. Without `profiles` the provider only observes and deletes.

Inspect, Observe, Ensure and Delete are always on. Everything else is an
opt-in `feature`; `Inspect` reports the enabled ones.

| Feature | RPCs | Notes |
| --- | --- | --- |
| `power` | Power | Start, shutdown, stop, reboot, reset |
| `resize` | Resize | Stopped VM, profile in the same location |
| `protection` | SetProtection | Hetzner needs equal delete and rebuild values |
| `backups` | SetBackups | Disabling deletes Hetzner's backup images |
| `snapshots` | Create/List/Delete/RestoreSnapshot | Restore rebuilds the VM |
| `volumes` | Ensure/List/DeleteVolume | ext4, grows only, detached before deletion |
| `firewall` | SetFirewall | The instance's own firewall, besides the shared baseline |
| `metrics` | ReadMetrics | cpu, disk, network; up to 30 days |
| `catalog` | ListProfiles | Live cores, memory, disk and gross monthly price |

Leave the optional private `network` unset for customer instances: Hetzner
firewalls do not filter private networks. The bootstrap file is cloud-init;
the provider fills in `__SERVER_NAME__` and `__HOST_LABEL__`.

## Hetzner DNS

Manages RRsets in one primary zone of the Hetzner Console through the same
SDK. Use a token of a project that holds only the managed zone. Creation
validates the current label and refuses foreign or unlabelled target RRsets.

`DeleteAddress` searches the configured zone by owner and instance labels
and removes all matching A and AAAA RRsets, even after a prefix or suffix
change. Foreign RRsets at the same name are ignored. Hetzner identifies an
RRset by name and type, so the provider reads each selected RRset again and
checks both labels and any record comments before deleting. `DeleteRecord`
still targets the requested name, type and optional value.

**Keep `owner` stable.** Changing it makes existing RRsets undiscoverable.
Clean up with the original owner and zone before switching them. Conflicting
comments, failed lookups or searches requiring more than 1,000 pages block
cleanup.

| Feature | RPCs | Notes |
| --- | --- | --- |
| `address` | Ensure/DeleteAddress | A and AAAA; the default when `features` is omitted |
| `records` | Ensure/List/DeleteRecord | A, AAAA, CNAME, TXT, MX, CAA, SRV below the address |
| `proxy`, `tunnel` | — | Not available with Hetzner DNS |

`EnsureRecord` adds its value to the RRset, so several TXT challenges can
coexist; CNAME keeps a single target. `DeleteRecord` with content removes that
value, without content the whole RRset.

## Operator status

`GET /v1/operator/status` (operator credential) returns
`{"contract": "spitzli.operator-status.v1", "id", "title", "status"}`.

## Licence

Apache-2.0
