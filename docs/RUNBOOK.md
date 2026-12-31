# Viaduct operator runbook

Deploy and operate the three-node lab. Architecture and rationale live in the
[README](../README.md); this is the executable sequence. Every step says where it runs and
mints the token it needs before using it. Follow it top to bottom.

## Apply order (read first)

**First deploy:** GCP control plane → bootstrap Vault → Hetzner → AWS → federation. GCP must
be up and its readiness gate returned before the spokes, which authenticate into it.

**Rebuild one node.** A boot-script edit never rebuilds on a plain apply (GCP's startup
script is in instance metadata; Hetzner and AWS keep `user_data` under `ignore_changes`).
Nor does a new Ubuntu release on AWS: `ami` is under `ignore_changes` too, and a `-replace`
picks up the newest AMI (`terraform output latest_ami_id` vs `ami_id` shows whether one is
waiting). Rebuild explicitly:

| Node | Command                                                                   |
|---|---------------------------------------------------------------------------|
| GCP control plane | `cd gcp && terraform apply -replace=google_compute_instance.controlplane` |
| Hetzner data plane | (repo root) `terraform apply -replace=hcloud_server.conduit`              |
| AWS node | `cd aws && terraform apply -replace=aws_instance.spire`                   |

A Hetzner `-replace` deletes the old server before it creates the new one, so the plan
checks Hetzner's stock first: if `var.location` is sold out of the server type, the plan
fails ("Hetzner has no … capacity") and nothing changes. Wait for stock, or move location
(Route B below: new IP, new client links) or server type. Hetzner's flag can lag, so a create
can still fail after a passing plan; the primary IP survives either way, and a plain
`terraform apply` creates the server once stock returns. To apply a change that keeps the
running server while the location is sold out, add `-var hetzner_capacity_check=false`.

A spoke rebuild needs nothing up front. `provision.sh` (Hetzner) and `wg-mesh-join.sh`
(AWS) recognise a genuine rebuild from the cloud instance id and self-heal the two things a
rebuild changes: they clear the stale SSH host-key pin, and rotate the spoke's WireGuard
registry key over IAP (`wg-deregister-peer.sh` on the hub, scoped to the `wireguard-hub`
role, then a fresh register). A re-key *not* backed by a new instance id is left alone and
fails closed, so a routine re-provision (same key) never disturbs the mesh.

Two escape hatches remain for the case auto-detection deliberately won't act on — an
out-of-band re-key that kept the same instance id (e.g. an OS reinstall): `VIADUCT_HOST_KEY_RESET=1`
forces the pin clear (and, on Hetzner, the WG rotation), and `vault kv delete kv/wireguard/peers/<name>`
clears the registry entry by hand (also the fallback if the hub predates `wg-deregister-peer.sh`).

A GCP rebuild needs no follow-up on the spokes: each fetches GCP Vault's (rotated) cert
fresh over the mesh when it next needs it (Hetzner at boot, AWS at Alloy pod start), so a
cert rotation self-heals. GCP's SPIRE CA is stable across a rebuild (restored from the Vault
snapshot), so federation needs no re-import either.

In-place changes apply normally: add/remove VLESS users or rotate Grafana creds with a
repo-root `terraform apply` (re-runs `scripts/provision.sh`, a few-second service blip, no
rebuild); a GCP change needing an instance stop (`machine_type`, shielded config) adds
`-var 'allow_stopping_for_update=true'`.

`provision.sh` talks to Hetzner over one SSH connection for the whole run, so a router's
intrusion prevention sees a single session, not a burst. While the box boots it backs off
(15s, 30s, then every 60s, up to 10 min); if the connection drops mid-run it reconnects and
retries, so a blip no longer fails the apply. After a rebuild it also reboots the box once
if a kernel update is installed but not running; routine applies leave that to the 03:30
window. For your own SSH sessions, the same sharing in `~/.ssh/config` keeps them quiet too:

```
Host <hetzner-ip>
  ControlMaster auto
  ControlPath ~/.ssh/cm-%C
  ControlPersist 10m
```

## If an apply or boot stops

Everything below is deliberate fail-closed behaviour. Match the message, run the fix.

| Message mentions | Fix |
|---|---|
| host key mismatch / `StrictHostKeyChecking` | The key changed with no new hcloud server id (a real rebuild would auto-clear the pin). If you caused it out-of-band and intended it, re-apply with `export VIADUCT_HOST_KEY_RESET=1`; otherwise investigate — the pin is doing its job |
| `already registered with a different public key` | A real rebuild auto-clears this; you see it only if the hub predates `wg-deregister-peer.sh` or the key changed with no new instance id. Clear it by hand: `vault kv delete kv/wireguard/peers/<name>`, re-apply |
| `already registered to peer` | That mesh IP belongs to another peer. Free it, or pick another address |
| `does not contain a UUID` | Delete the named file under `backups/clients/`; a fresh UUID is minted (the old client credential is revoked) |
| `refusing to render`, `prometheus_url`/`api_key`/`cf_api_token` | A Vault value is malformed — usually a trailing newline. Re-enter it: `vault kv put kv/hetzner/grafana …` |
| `could not determine a public IPv4` | Every public-IP lookup endpoint failed and the host has no public address to fall back to. Retry; if it persists, check the node's outbound/DNS |
| digest mismatch on k3s / aws-cli / geoip / geosite | Upstream moved. Refresh the pins — see [Routine maintenance](#routine-maintenance) |
| Vault denies a `policy write` / `auth enable` | The standing `admin` login cannot provision. `vault operator generate-root` with your recovery keys |

## Prerequisites

- Terraform ≥ 1.4; `gcloud` (authed, with `iap.tunnelResourceAccessor`); the `aws` CLI;
  `wg`/`wg-quick`; `uuidgen` and `jq`.
- Accounts: Hetzner, AWS, GCP; a Cloudflare-managed domain; a Grafana Cloud stack.
- Two SSH keypairs (a `deploy` and an `ops` key for Hetzner).

### Account setup

- **Cloudflare:** register a domain, add it to Cloudflare, set its nameservers at your
  registrar. Add an A record `@` → your Hetzner IP, **DNS-only** (grey cloud, not proxied).
  Create an API token (**My Profile → API Tokens**) with `Zone:DNS:Edit` on your zone;
  certbot uses it for DNS-01 issuance.
- **Grafana Cloud:** create a stack; from **Prometheus → Details** note the Remote Write
  endpoint + Username, and from **Loki → Details** note the push URL + Username; under
  **Access Policies** create one scoped to `metrics:write` **and** `logs:write` and generate
  a token (the same token is reused for both); import the dashboards. All three nodes ship
  journald to Loki (Vault audit + SPIRE + wg hub + sshd on GCP; spire-server + k3s + sshd on
  AWS; sshd + xray + conduit + nginx + certbot on Hetzner), queryable by `{node="…"}`.

## First deploy

### 1. GCP control plane

```sh
cd gcp
cp terraform.tfvars.example terraform.tfvars
# Fill it in. Generate the three AppRole role_ids with:  uuidgen
terraform init && terraform apply
```

Vault comes up sealed and uninitialised; step 2 initialises it. The readiness gate holds the
apply until Vault and SPIRE are up (SPIRE stays down until step 2 configures its Vault role).

### 2. Bootstrap Vault (one-time)

Reach the box over IAP (no public SSH):

```sh
gcloud compute ssh viaduct-controlplane --zone <zone>  --tunnel-through-iap
```

On the box:

```sh
# Skip-verify is correct here: this is loopback to the co-located Vault (no MITM), and the
# self-signed cert is root-owned so a non-root operator cannot read it. Remote clients verify.
unset VAULT_CACERT   # vault loads it even with skip-verify; clear any lingering value
export VAULT_ADDR=https://127.0.0.1:8200 VAULT_SKIP_VERIFY=true
vault operator init          # STORE the recovery keys AND the root token OFFLINE (e.g. a password manager)
export VAULT_TOKEN=<root-token-from-init>
sudo -E /usr/local/bin/bootstrap-vault.sh
```

`bootstrap-vault.sh` configures KV, the PKI root, the SPIRE/snapshot/cert-refresh AppRoles
(with the role_ids from your tfvars) and their out-of-band secret-ids, cert auth, the
gcp-auth admin/restore/wireguard roles, brings SPIRE and the WireGuard hub up, and revokes
the root token. It is idempotent and safe to re-run.

Then take your standing login and seed the workload secrets. Each node fetches its own set
from Vault via its SPIRE SVID (AWS Alloy, and Hetzner's Grafana + Cloudflare):

```sh
vault login -method=gcp role=admin type=gce      # your login from here on; there is no standing root token
# Scope of this login, and the risks deliberately accepted around it:
# see docs/ACCEPTED-RISKS.md
# This login can seed kv/aws/* and kv/hetzner/*, clear a stale peer registration,
# and read policies — it deliberately cannot create policies, auth roles or mounts.
# Re-provisioning Vault needs a fresh root token: `vault operator generate-root`
# with the recovery keys, which is an explicit and auditable act.
# api_key must be scoped metrics:write + logs:write (loki_* are the Loki push URL + user).
vault kv put kv/aws/grafana        prometheus_url=<url> prometheus_user=<user> loki_url=<loki-push-url> loki_user=<loki-user> api_key=<token>
vault kv put kv/hetzner/grafana    prometheus_url=<url> prometheus_user=<user> loki_url=<loki-push-url> loki_user=<loki-user> api_key=<token>
vault kv put kv/gcp/grafana        loki_url=<loki-push-url> loki_user=<loki-user> api_key=<logs:write-token>   # control-plane logs only
vault kv put kv/hetzner/cloudflare  api_token=<cloudflare-zone-dns-edit-token>
```
The control-plane node also needs `alloy_amd64_sha256` set in `gcp/terraform.tfvars` (same
value as the root module's `alloy_zip_sha256`; leave empty to disable the GCP log shipper).

### 3. Hetzner data plane

```sh
cd ..            # repo root
cp terraform.tfvars.example terraform.tfvars
# Fill it in: admin_cidr (your IP /32) and VLESS users. Grafana + Cloudflare secrets are
# NOT here: they come from Vault (step 2), fetched via the node's SVID into tmpfs.
./scripts/get-checksums.sh     # paste its output into terraform.tfvars
terraform init && terraform apply
```

The provisioner attests the SPIRE agent to GCP, then joins the node to the WireGuard mesh
(both over IAP), then starts the data-plane services.

### 4. AWS node

```sh
cd aws
cp terraform.tfvars.example terraform.tfvars    # set gcp_control_plane_ip (+ gcp_project)
terraform init && terraform apply
```

The provisioners join AWS to the mesh (SSM + IAP) and push the AWS trust bundle to GCP
(`federation-sync`, over IAP). The node then self-bootstraps the federation import and Alloy
over the mesh; Alloy fetches GCP Vault's cert over the mesh at pod start (trust-on-first-use,
no fingerprint to maintain). The `aws-vault-agent` cert role on GCP Vault is created
automatically by `federation-sync`.

> **Deployment-identity IAM.** The AWS mesh-join provisioner (`aws/wireguard.tf`) runs SSM
> Run Command on the box and relays the peer PSK through an SSM SecureString. So the identity
> running `aws/` apply needs, beyond resource CRUD: `ssm:SendCommand` +
> `ssm:GetCommandInvocation`; and for the PSK only, `ssm:PutParameter`/`DeleteParameter`
> (scoped to `wg_psk_parameter`, default `/viaduct/wg/aws-psk`) plus `kms:Encrypt`/
> `GenerateDataKey` conditioned on `kms:ViaService = ssm.<region>.amazonaws.com`. The
> instance's own PSK read-back is Terraform-managed; only this deploy-identity half is a
> manual one-time attach.

### 5. Complete federation

Set `aws_spire_ip = "10.99.0.3"` (the AWS node's mesh address) in `gcp/terraform.tfvars`,
then:

```sh
cd gcp && terraform apply
```

Both directions import automatically over the mesh (`:8443`): AWS imports GCP's bundle via
`crosscloud-bootstrap`, and `federation-sync` re-pushes the AWS bundle to GCP on every AWS
(re)build.

### 6. (Optional) Join the mesh from your operator computer

Gives you Vault, SPIRE, and Hetzner admin over `wg0` instead of public paths.

1. Generate a keypair and register the public key with the hub over IAP. The register
   command prints the hub public key and a PSK:

   ```sh
   umask 077; wg genkey | tee operator.key | wg pubkey > operator.pub
   gcloud compute ssh viaduct-controlplane --zone <zone>  --tunnel-through-iap \
     --command "sudo /usr/local/bin/wg-register-peer.sh operator $(cat operator.pub) 10.99.0.4"
   # prints:  hub_public_key <HUB_PUB>
   #          psk            <PSK>
   ```

2. Create `/etc/wireguard/wg0.conf` locally, filling in your private key (the contents of
   `operator.key`) and the `<HUB_PUB>` / `<PSK>` from that output:

   ```ini
   [Interface]
   Address = 10.99.0.4/32
   PrivateKey = <contents of operator.key>

   [Peer]
   PublicKey = <HUB_PUB>
   PresharedKey = <PSK>
   Endpoint = <GCP public IP>:51820
   AllowedIPs = 10.99.0.0/24
   PersistentKeepalive = 25
   ```

3. Bring it up: `sudo wg-quick up wg0` (tear down with `sudo wg-quick down wg0`). The peer
   registration persists in Vault, so it survives a hub rebuild.

### 7. Verify

- SVIDs issuing: on GCP, `sudo spire-server entry show`.
- Federation: `sudo spire-server bundle list | grep viaduct.aws`.
- AWS Alloy healthy: over SSM, `sudo k3s kubectl -n viaduct-obs get pods` (Alloy `Running`).
  Alloy lives in `viaduct-obs`, not `viaduct`: its hostPath mounts are forbidden by the Pod
  Security **baseline** profile `viaduct` enforces. If the pod is missing rather than
  unhealthy, check `kubectl -n viaduct-obs describe rs -l app=alloy` for `FailedCreate`.
- Metrics arriving in Grafana Cloud under all three `node` labels.
- Logs arriving in Loki: `{node="hetzner"}`, `{node="aws"}`, `{node="gcp"}` each return
  lines, and the **Viaduct — Fleet Logs** dashboard populates. A node whose Alloy is up but
  whose logs are absent is usually one of two silent failures: the `alloy` user not being in
  the `systemd-journal` group (the journal source reads nothing and still reports healthy),
  or a Grafana Cloud token missing the `logs:write` scope (401s in `journalctl -u alloy`).
- Vault reachable + verified over the mesh. The listener cert is self-signed and
  **regenerated on every GCP rebuild**, so pull the current one first, then verify (no
  `-k`):
  ```sh
  gcloud compute ssh viaduct@viaduct-controlplane --zone <zone>  \
    --tunnel-through-iap --ssh-key-file=~/.ssh/viaduct_lab \
    --command 'sudo cat /opt/vault/tls/vault.crt' > ~/vault.crt
  curl --cacert ~/vault.crt https://10.99.0.1:8200/v1/sys/health   # sealed:false, initialized:true
  ```

## Routine maintenance

**Pins.** Every version and digest the nodes download or boot (the Ubuntu release, release
binaries, container images, the Vault apt version) lives in one committed file, `pins.json`,
read by all three Terraform roots and the AWS manifests. A boot fails closed on a digest
mismatch.

The weekly **Pins** workflow (it lives on `main`, because GitHub runs scheduled workflows only
from the default branch) moves each version to the newest release that has been public for 4
days, records the digests, runs the tests and opens two PRs against this branch: `routine`, and
`control-plane` for SPIRE and Vault. Merging deploys nothing. Versions are installed when a
server is built; only Alloy on GCP moves on a running node, at the first boot after an apply. For
Vault and SPIRE see [Upgrading Vault and SPIRE](#upgrading-vault-and-spire-on-the-running-control-plane).

To do the same by hand, or for a version you edit yourself (skip the first line):

```sh
./scripts/update-pins.sh             # moves versions; --group routine or control-plane for one set
./scripts/get-checksums.sh --write   # re-derives every digest for the pinned versions and records changes
git diff pins.json                   # read it before committing
```

Without `--write` the script only verifies, and exits non-zero if any pin differs from
upstream. It reads the GitHub API, which allows 60 unauthenticated requests an hour; export
`GITHUB_TOKEN` if it reports the limit. The **k3s installer pin moves on upstream's editing
schedule, not on k3s releases**, so expect it to need refreshing more often than the version;
read upstream's `install.sh` diff before recording a new one. `update-pins.sh` records one only
if it matches a commit of `k3s-io/k3s` that is at least 4 days old, and links the commits to read.

**OS baseline.** What every node's boot does to Ubuntu before anything else (GNU coreutils,
security and kernel updates, the 03:30 reboot policy, the WireGuard AppArmor rule) is defined
once, in `scripts/lib/os-baseline.sh`, and shipped to each node (GCP metadata, AWS user_data,
Hetzner cloud-init). Moving to a new Ubuntu release is a change to `ubuntu` in `pins.json`
and, if the release breaks the boot, to that one file.

**Vault audit log.** `/var/log/vault/audit.log` on the control plane, rotated daily/64 MB,
14 kept. It shares the 30 GB boot disk.

## Upgrading Vault and SPIRE on the running control plane

GCP's boot script installs Vault and SPIRE only when they are missing, so neither an apply nor
a reboot upgrades them. Vault is also held back from unattended upgrades. Do it by hand, Vault
first, one at a time, and well away from the 03:30 UTC reboot window.

**Know before you start**

- **Read the release notes.** SPIRE supports moving up one minor version at a time (1.16 to 1.17,
  not 1.16 to 1.18), server before agents. An agent may be one minor version behind the server
  and never ahead, so the Hetzner agent must reach 1.17 before the server goes to 1.18.
- **Keep SPIRE downtime under 30 minutes.** The Hetzner agent's identity lasts an hour and is
  renewed halfway through. It joined with a one-time token, so if it expires the agent cannot
  rejoin by itself. To recover, re-run the provisioner, which issues a new token:
  `terraform apply -replace=terraform_data.provision` in the repo root.
- **A Vault restart takes seconds** and it unseals itself through KMS. Nodes that are already
  running keep the secrets they have fetched; one that boots meanwhile retries until Vault is back.

### 1. Publish the new versions to the node

Merge the `control-plane` pins PR, then, in `gcp/`, run `terraform plan`. Expect
`google_compute_instance.controlplane` to be **updated in place** (metadata only) and
`terraform_data.controlplane_ready` to be replaced, which happens on every apply. Stop if the
instance itself would be replaced. Then `terraform apply`.

This changes nothing that is running. The steps below read the versions and the SPIRE checksum
from that metadata, and a later rebuild installs the same ones.

### 2. Back up and check

```sh
gcloud compute ssh viaduct-controlplane --zone <zone>  --tunnel-through-iap
```

On the node, in one shell session for all the steps that follow:

```sh
md() { curl -sf -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
vstatus() { sudo env VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/opt/vault/tls/vault.crt vault status; }

echo "Vault -> $(md vault-version), SPIRE -> $(md spire-version)"   # the versions you expect?
vstatus                                       # Initialized true, Sealed false
sudo spire-server healthcheck                 # Server is healthy.
sudo systemctl start vault-snapshot.service && echo "backup ok"     # Vault and SPIRE, to the bucket
```

Do not go on without `backup ok`. Do not run the snapshot again until both upgrades are
verified: a restore picks the newest backup, and that should be the one from before the upgrade.

### 3. Vault

```sh
V="$(md vault-version)"
sudo apt-get update
sudo NEEDRESTART_MODE=l apt-get install -y --allow-change-held-packages \
  -o Dpkg::Options::=--force-confold "vault=$V"    # confold keeps our vault.hcl
sudo apt-mark hold vault
sudo systemctl restart vault
sleep 10; vstatus                                  # new Version, Sealed false
sudo systemctl restart gcp-alloy-fetch.service && echo "gcp login ok"
sudo systemctl restart spire-server; sleep 5
sudo spire-server healthcheck                      # SPIRE still works against the new Vault
```

If Vault stays sealed, read `sudo journalctl -u vault -n 50`; the usual cause is KMS access.

### 4. SPIRE server

```sh
V="$(md spire-version)"; T="spire-$V-linux-amd64-musl.tar.gz"
D="$(mktemp -d /var/tmp/spire.XXXXXXXX)"           # disk: /tmp is a small tmpfs here
curl -fsSL -o "$D/$T" "https://github.com/spiffe/spire/releases/download/v$V/$T"
echo "$(md spire-sha256)  $D/$T" | sha256sum -c - && tar -xzf "$D/$T" -C "$D"
```

Go on only if that printed `OK`:

```sh
sudo cp -p /usr/local/bin/spire-server /usr/local/bin/spire-server.prev
sudo install -m 0755 "$D/spire-$V/bin/spire-server" /usr/local/bin/spire-server
sudo systemctl restart spire-server; sleep 5
spire-server --version; sudo spire-server healthcheck
sudo journalctl -u spire-server -n 30 --no-pager   # no new errors
rm -rf "$D"
```

### 5. Verify from Hetzner, then back up again

As `ops` on the Hetzner node, fetch the secrets again. This exercises the whole chain: the
SPIRE identity, the mesh, and Vault's certificate login. It also restarts Alloy and nginx, so
clients on port 8443 reconnect.

```sh
sudo systemctl restart hetzner-secrets.service && echo "secrets ok"
```

An hour later, on the control plane, check that the agent has renewed: the newest entry's
expiration time must be in the future. Then take a backup from the new versions.

```sh
sudo spire-server agent list | tail -8
sudo systemctl start vault-snapshot.service && echo "backup ok"
```

### Rolling back

- **SPIRE:** going back one minor version is supported, agents before the server.
  `sudo install -m 0755 /usr/local/bin/spire-server.prev /usr/local/bin/spire-server`, then
  restart `spire-server`.
- **Vault:** in-place downgrades are not supported, because a newer version may have changed the
  stored data. Rebuild from the backup instead: revert the pins commit, stop Vault
  (`sudo systemctl stop vault`), then `terraform apply -replace=google_compute_instance.controlplane`
  in `gcp/`. Stopping Vault makes the automatic pre-replace backup fail with a warning, so the
  rebuild restores the backup from step 2. SPIRE then no longer recognises the certificate the
  Hetzner agent has renewed since, so expect to re-run the provisioner there (see the top of
  this section).
- **Either way,** revert the pins and apply, or the next rebuild installs the new version again.

### Upgrading the Hetzner agent

Provisioning does not upgrade the agent either. Do this only after the server, as `deploy`,
with the version and the `linux-amd64-musl` checksum from `spire` in `pins.json`:

```sh
V=<version>; S=<sha256>; T="spire-$V-linux-amd64-musl.tar.gz"
D="$(mktemp -d /var/tmp/spire.XXXXXXXX)"
curl -fsSL -o "$D/$T" "https://github.com/spiffe/spire/releases/download/v$V/$T"
echo "$S  $D/$T" | sha256sum -c - && tar -xzf "$D/$T" -C "$D"
```

Go on only if that printed `OK`:

```sh
sudo cp -p /usr/local/bin/spire-agent /usr/local/bin/spire-agent.prev
sudo install -m 0755 "$D/spire-$V/bin/spire-agent" /usr/local/bin/spire-agent
sudo systemctl restart spire-agent; sleep 5
sudo spire-agent healthcheck -socketPath /run/spire-agent/public/api.sock
rm -rf "$D"
```

It keeps its identity across the restart, because its keys are on disk.

## Rotating the Hetzner public IP

Do this when censors block the address: users see the client connect then drop
immediately, while `xray_user_*` traffic collapses to a few KB/day (handshake only)
rather than to zero. Zero would mean the IP is null-routed; a trickle means DPI is
tearing the flow down after fingerprinting it.

**Preserved by either route** — the Reality keypair and `SHORT_ID` (`backups/keypair.env`),
every client UUID, and the Psiphon identity (`backups/conduit_key.json`, so broker
reputation survives). Only the address changes, so a user can edit the IP in their
existing `-reality` URI rather than re-importing. Confirm `backups/` is intact first:
it is the only copy, and both routes destroy something.

The `-xhttp` URI uses the domain, not the IP, so it is unaffected.

### Route A — same location, rotate the IP only

~2 min downtime. The new address comes from the same location's pool, so it may sit
near the blocked one — prefer Route B if the block might be subnet-wide.

Hetzner rejects assigning a Primary IP to a running server (`422 server_not_stopped`)
or to one that already has an IPv4 (`422 server_has_ipv4`), so the swap must happen
with the server off. Terraform cannot sequence that, hence the CLI steps.

```sh
terraform apply -replace=hcloud_primary_ip.conduit   # allocate the new address
hcloud primary-ip list                               # note new ID; OLD_ID is the unassigned one

hcloud server poweroff conduit-station
hcloud primary-ip unassign <OLD_ID>
hcloud primary-ip assign <NEW_ID> --server conduit-station
hcloud primary-ip delete <OLD_ID>                    # in this window: delete also needs the server off
hcloud server poweron conduit-station

terraform apply                                      # reconciles state, regenerates client URIs
```

### Route B — change location (also gives a new IP)

~10 min downtime, full rebuild. Preferred when escaping a block: the address comes
from a different location's range. Mechanically simpler — the server is *replaced*, so
it is created with the new Primary IP already attached and neither 422 applies.

Primary IPs are location-bound and cannot move, so `hcloud_primary_ip.conduit` and
`hcloud_server.conduit` both read `var.location` and are replaced together.

```sh
hcloud server-type describe cx23 | grep -A2 Pricing   # confirm cx23 exists in the target location
```
Set `location` in `terraform.tfvars` (`nbg1 fsn1 hel1 ash sin`; EU only for latency to
Iran), then:
```sh
terraform apply
```

The old server's Primary IP is auto-deleted with it — no orphan to clean up.

### After either route

```sh
terraform output          # new IP
hcloud primary-ip list    # confirm exactly one, assigned, no orphan billing hourly
```

1. Update the Cloudflare **A** record for `vless_domain` to the new IP, DNS-only (grey cloud).
2. Send each user their regenerated `backups/clients/<name>.txt`. The provisioner rewrites
   these automatically — `terraform_data.provision` triggers on `server_ip`, and
   `xray-setup.sh --regen` reads the address from the box's own interface.
3. Verify: `curl -s https://<domain>` (nginx decoy), and that the user reconnects.

If the new address is blocked within days, the censor is matching on protocol
behaviour rather than the address; rotating again will not help. Change `vless_sni`
(currently spoofing `google.com`) instead — that invalidates existing client configs,
so change one variable at a time or you will not know which fixed it.

## Alerts

Alert rules are code, in the `grafana/` root. Several conditions keep the system running
rather than failing, so these rules are the only notice:

| Rule (group) | Fires on | Meaning |
|---|---|---|
| AWS node silent (`Viaduct AWS egress`) | no `aws_mtd_egress_reading_valid` for ~30 min | Stopped, crashed, or Alloy not shipping. Never the cap: the guardrail pauses Conduit and leaves the node up |
| AWS egress near cap | MTD egress > 90% of `aws_egress_cap_bytes` | The guardrail pauses Conduit on two consecutive readings over the cap |
| Conduit paused at egress cap | `aws_conduit_paused == 1` | Conduit is paused for the rest of the month; the guardrail resumes it on its own |
| AWS egress throttled | `aws_egress_throttled == 1` for 1h | Something is spending the egress budget; the node is shaped and still serving |
| AWS egress reading unavailable | `aws_mtd_egress_reading_valid == 0` for 1h | CloudWatch cannot be read, so **the egress cap is not being enforced** |
| AWS egress state not persisted | `aws_egress_state_persisted == 0` for 30m | The guardrail cannot write state, so **the egress cap is not being enforced** |
| AWS egress reading implausible | `aws_mtd_egress_reading_plausible == 0` | A >20 GB jump in one window; the stop is withheld on it |
| User traffic collapsed (`Viaduct users`) | a user's 24h downlink < 5% of their own 7-day daily average, for 6h | Their route is blocked, or they left — either way you need to ask |

Every rule notifies the `Viaduct` contact point. The `grafana/` root also owns the dead man's
switch (`Viaduct evaluation group`), the notification policy tree, the `Alerting rules` and
`viaduct` folders, and every Viaduct dashboard (the JSON in `grafana/dashboards/`). The contact point
stays UI-managed and is referenced by name, so its integration URL never enters code or state.
A rule group is written whole, so keep group names unique: two definitions of one name would
overwrite each other.

A rule whose query cannot run (a Grafana Cloud datasource timeout) keeps its previous
state, so a flaky datasource neither pages once per rule nor re-fires a standing alert. The
dead man's switch is the exception: it alerts after 5 min of failed evaluation, which is the
one signal that alerting itself is blind. Firing alerts repeat every 12h.

Apply (needs a service account token with the Editor role):

```sh
cd grafana && cp terraform.tfvars.example terraform.tfvars   # fill in grafana_url + grafana_auth
terraform init && terraform apply
```

Everything this root manages is code-first. Rules and the policy tree are read-only in the UI;
change them in `grafana/`. Dashboards stay editable in the UI, but the next apply reverts any
edit not copied back to `grafana/dashboards/` (see `grafana/dashboards.tf`), so a plan that wants to
change a dashboard means a UI edit was never exported. To bring a new UI rule group under code,
export it (Alerting → the group → Export → Terraform), add it to `grafana/`, and adopt it with
an `import` block, id `<folder_uid>:<group name>`.

Still UI-only: **Vault file audit device erroring** — Vault keeps serving via syslog, but the
forensic log is being lost. There is no metric for it yet.

**User drop-off.** Detection otherwise depends on the user reporting it, and they may not. The alert does not diagnose, it prompts you to ask. The baseline is
offset by 24h so the window being tested is excluded from what it is compared against —
otherwise a long outage decays its own baseline and the alert silently resolves while still
broken. The `count by (user)` wrapper makes a total collapse (ratio exactly 0, a null-routed
address) fire like a partial one. The 50 MB/day floor keeps light users from firing on an
idle day; with `for: 6h` that is roughly 30h of silence before it pages. Both are worth
tuning once you have a week of steady data.

Expect noise for a week after any rebuild: counters reset, and `increase()` over a window
spanning the reset is not comparable to one that does not.

This says nothing about *why*. Bytes are the only per-user metric xray exposes — there is no
connection count — so a blocked user (connects, authenticates, torn down, a few KB/day) and a
departed user (nothing at all) look similar. Distinguishing them takes one look at the
dashboard: a trickle rather than a flat zero means their client is still trying.


## Day-to-day on the Hetzner node

The `ops` account is inspect-only. It has exactly two privileged commands:

```sh
sudo ops-journal <unit> [follow]   # conduit xray xray-probe-client xray-exporter
                                   # xray-user-stats probe alloy hetzner-secrets nginx ssh wg-quick@wg0
sudo ops-wg-status                 # mesh status; never exposes the private key
```

Anything else needs the `deploy` account. Adding a unit means extending the wrapper in
`cloud-init.yaml.tpl`.

Alloy's UI on AWS is bound to the pod's loopback. Reach it with:

```sh
sudo k3s kubectl -n viaduct-obs port-forward deploy/alloy 12345:12345   # then http://127.0.0.1:12345
```

## Recovery

**Automatic.** A GCP `-replace` restores Vault and SPIRE from the latest GCS snapshot on
first boot; a fresh backup is taken just before the old instance is destroyed, and the
readiness gate holds the apply until Vault is unsealed and SPIRE is active. No manual steps.

**If the control plane will not boot,** read the GCE serial console
(`gcloud compute instances get-serial-port-output viaduct-controlplane --zone <zone>`). It
carries kernel output plus `daemon,kern.err` and above — `startup.sh` narrows Google's stock
`daemon,kern.*` rule to err+, because a 115200-baud line cannot absorb the full daemon rate
and rsyslog flaps suspending/resuming the action (once ~44% of everything this node shipped
to Loki). A panic or boot failure is crit/emerg and still appears. Routine daemon chatter
does not — read that in Loki (`{node="gcp"}`) or `journalctl` instead.

A rebuild regenerates the Vault listener cert (new key, same SANs), so any locally cached
`~/vault.crt` goes stale: re-pull it (see step 7) for local verification. The spokes need no
action: each re-fetches the rotated cert over the mesh when it next needs it (Hetzner at
boot, AWS at Alloy pod start), and GCP's SPIRE CA is stable across a rebuild (restored from
the snapshot), so federation needs no re-import either.

`vault-snapshot.service` writes a **uniquely-named, timestamped** pair each run —
`vault-<UTC>.snap` (Vault Raft) and `spire-data-<UTC>.tar.gz.enc` (SPIRE datastore +
`keys.json`, KMS-encrypted) — to the bucket, weekly on a timer and once more just before
every replace. Unique keys mean the instance only ever *creates* objects (it holds
`objectCreator`, never `objects.delete`), so a fixed key is not overwritten and the writer
can't erase history — append-only backups. GCS prunes objects older than 90 days by
lifecycle rule (the service does the delete, not the box). Restore picks the newest object
of each kind (lexical = chronological), falling back to the legacy fixed names
(`vault.snap`, `spire-data.tar.gz[.enc]`) for a bucket written before this change.

**Break-glass (only if the automatic restore fails).** Reach the box over IAP and run the
same sequence as the [restore block in `startup.sh`](../gcp/scripts/startup.sh#L136)
(the `6a. Restore` section), authenticating after the restore with your **offline** recovery
keys (the temporary init token is invalidated by the restore). Do not run
`vault operator init` and stop there: that forks a new empty Vault instead of restoring.

**Conduit paused by the egress guardrail.** After two consecutive readings over the 90 GB/month
cap the guardrail scales Conduit to zero and marks the deployment `viaduct-paused-by=egress-guardrail`.
The node, SPIRE, the mesh and monitoring stay up, and "Conduit paused at egress cap" fires. Nothing
needs doing: the first valid reading under the cap (on the 1st, when CloudWatch's month-to-date sum
resets) scales Conduit back up and removes the mark. Confirm in Loki with
`{node="aws", unit="egress-guardrail.service"} |~ "Conduit (paused|resumed)"`.

The guardrail only resumes a pause it marked, so a scale-down made by hand stays put. If Conduit is
still paused after the 1st, the guardrail is not getting a valid reading (see "AWS egress reading
unavailable"). Resuming by hand mid-month spends past the cap, at ~$0.11/GB. On the node:

```sh
sudo k3s kubectl -n viaduct scale deploy conduit --replicas=1
sudo k3s kubectl -n viaduct annotate deploy conduit viaduct-paused-by-
```

**AWS node stopped.** The guardrail never stops the instance, so a stopped node was stopped by hand or
by AWS. "AWS node silent" fires. Start it:

```sh
cd aws
aws ec2 start-instances --region ap-south-1 --instance-ids "$(terraform output -raw instance_id)"
aws ec2 wait instance-running --region ap-south-1 --instance-ids "$(terraform output -raw instance_id)"
```

A stop/start keeps the disk and the Elastic IP, so nothing else is needed: no mesh re-join,
no federation push. "AWS node silent" resolves within a few minutes. To check the node, open
`aws ssm start-session --region ap-south-1 --target "$(terraform output -raw instance_id)"`
and run `sudo wg show wg0 latest-handshakes; systemctl is-active spire-server spire-agent k3s`.
Do not `terraform apply` to bring it back: Terraform does not start a stopped instance.

## Teardown

Tear the data-plane nodes down first, control plane last:

```sh
(cd grafana && terraform apply -var aws_node_present=false)   # drop the AWS rules first, or 'AWS node silent' pages forever
cd aws && terraform destroy      # then delete the SPIRE CA in AWS KMS (see note)
terraform destroy                # Hetzner (repo root)
cd gcp && terraform destroy      # stops short of the prevent_destroy unseal key + bucket (see note)
```

- **AWS only, keeping GCP:** also remove `aws_spire_ip` from `gcp/terraform.tfvars`, apply `gcp/`
  and reboot the control plane, which drops the federation and stops the daily cert-role refresh.
  Then delete the leftover trust bundle there: `sudo spire-server bundle delete -id spiffe://viaduct.aws`.
- **AWS KMS (SPIRE CA):** not Terraform-managed. After `aws destroy`, run
  `aws kms schedule-key-deletion` or it lingers (~$1/mo).
- **GCP KMS unseal key + snapshot bucket:** `prevent_destroy`, so `terraform destroy` leaves
  them by design (the destroy will not complete until they are gone). Removing them makes any
  Vault snapshot **permanently unrecoverable**: drop the `lifecycle` blocks or delete via
  `gcloud`.
- Tear the GCP + AWS roots down **before 2026-12-31** to fall back to ~$4.3/mo (Hetzner only; main branch).
