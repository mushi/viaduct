[![Regression Tests](https://github.com/mushi/viaduct/actions/workflows/main.yml/badge.svg)](https://github.com/mushi/viaduct/actions/workflows/main.yml)
# Viaduct - Conduit + VLESS Station on Hetzner Cloud (Terraform)

## What
A complete Terraform project deploying a VLESS+Reality proxy ([Xray-core](https://github.com/XTLS/Xray-core)) and a [Psiphon Conduit](https://github.com/Psiphon-Inc/conduit) relay (donating bandwidth to Psiphon users) on a single low-cost host, with metrics sent to Grafana Cloud. The total cost is limited to the monthly cost of the Hetzner host (includes 20 TB traffic monthly).

### VLESS
End users connect using a client app - e.g. V2RayNG (Android), v2rayN (Windows), or Nekoray - that routes their device's traffic through the server. It works like a VPN for the user, though the underlying protocol is a proxy. This project generates connection URIs per user.

### Conduit
Conduit serves bandwidth to users through Psiphon's broker even when the server's IP is blocked; the direct VLESS paths require the IP to be reachable.

_Older tags (v0.1.0–v0.3.0) provide alternative deployable configurations._

### Deployment
Deploys a Hetzner CX23 server (~€4/month) running:

| Service | Purpose                                                                                                          |
|---|------------------------------------------------------------------------------------------------------------------|
| **Conduit** | Psiphon inproxy relay — bandwidth donation for Psiphon clients                                                   |
| **Xray** | VLESS proxy — Reality (direct, port 443) + XHTTP+TLS via Let's Encrypt (port 8443)                               |
| **nginx** | Port 80: static website (active probing defence). Port 8443: terminates Let's Encrypt TLS, proxies XHTTP to Xray |
| **xray-exporter** | Prometheus exporter for Xray inbound/system traffic stats                                                        |
| **xray-user-stats** | Sidecar exporter for per-user traffic bytes (from Xray Stats API)                                                |
| **Grafana Alloy** | Metrics agent — scrapes all exporters, remote-writes to Grafana Cloud                                            |
| **availability probe** | Black-box probe of the VLESS/Reality path (via a local SOCKS→Reality client) — exposes SLIs on `:9110` |

All services run as unprivileged users under systemd. SSH is key-only with **no root login** — admin is via a `deploy` (automation) and `ops` (scoped, interactive) user, restricted to your IP via `admin_cidr`. Ports 22, 80, 443, and 8443 are open inbound; metrics are pushed outbound to Grafana Cloud — no inbound scrape port needed.

## Architecture

```
┌──────────────────────────────── Clients ─────────────────────────────────┐
│                                                                          │
│  Direct (anywhere)                       Iran / blocked regions          │
│  VLESS+XHTTP+TLS                         VLESS+Reality+TCP               │
│  → example.com:8443                        → server-ip:443               │
└────────────────────────────────────┬──────────────────┬──────────────────┘
                                     │                  │
                                     ▼                  ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CX23 server (203.0.113.10)                                             │
│                                                                         │
│  nginx :80  (static site — active probing defence)                      │
│                                                                         │
│  nginx :8443 (Let's Encrypt TLS for example.com, HTTP/2)                │
│    └── /api ──► xray XHTTP inbound :10000 (lo)                          │
│                                                                         │
│  xray Reality inbound :443 ◄────────────────────────────────────────    │
│    (TLS impersonation of google.com — direct connections)               │
│                                                                         │
│  conduit        ── :9090/metrics ──┐                                    │
│  xray-exporter  ── :9091/scrape  ──┤                                    │
│  xray-user-stats── :9092/metrics ──┤                                    │
│  probe          ── :9110/metrics ──┤                                    │
│  alloy (node exporter built-in)    │                                    │
│       └── remote-write (HTTPS) ────┴───────────────────────────────►    │
│                                                                         │
└──────────────────────────── Grafana Cloud ──────────────────────────────┘
                              (hosted Prometheus + Grafana)
```

Each user gets **two client URIs** (saved to `backups/clients/<name>.txt`):
- **XHTTP URI** (`*-xhttp`) — connects to `example.com:8443` via Let's Encrypt TLS + HTTP/2. Use where the server IP is blocked but TLS to the domain on port 8443 is reachable.
- **Reality URI** (`*-reality`) — connects directly to `server-ip:443`. Lower latency; use from anywhere the server IP is reachable.

> **DNS note:** for this version, `example.com` must be DNS-only (grey cloud) in Cloudflare, never proxied. XHTTP connects directly to the server's own TLS, so Cloudflare must stay out of the path. \
> For regions where Cloudflare is reachable and you want to use Cloudflare proxying, see tag v0.2.0 (VLESS over Cloudflare + WebSocket).
 
## Prerequisites

- [Terraform](https://developer.hashicorp.com/terraform/install) ≥ 1.3
- A [Hetzner Cloud](https://www.hetzner.com/cloud/) account
- A domain name with [Cloudflare](https://cloudflare.com) as the DNS provider (free tier sufficient — used only for DNS-01 certificate issuance, not CDN proxying)
- A [Grafana Cloud](https://grafana.com/auth/sign-up) account (free tier)
- Two SSH keypairs on your local machine — one for the automation `deploy` user, one for the interactive `ops` user

## First-time setup

### 1. Cloudflare

1. Register a domain (Namecheap, Porkbun, or Cloudflare Registrar — all include free WHOIS privacy)
2. Add the domain to Cloudflare → note the two nameservers → set them in your registrar
3. In Cloudflare DNS, add an **A record**: name `@`, value = your Hetzner server IP, **DNS-only** (grey cloud — do not proxy)
4. Create a Cloudflare API token: **My Profile → API Tokens → Create Token**
   - Permission: `Zone:DNS:Edit` scoped to your domain zone
   - This token is used only by certbot for DNS-01 certificate issuance

### 2. Grafana Cloud

1. Sign up at grafana.com → create a stack
2. Navigate to your stack → **Prometheus** → **Details**
3. Note the **Remote Write Endpoint** URL and **Username**
4. Go to your org → **Access Policies** → create an access policy scoped to **`metrics:write`**, then generate a token under it
5. Import the Grafana dashboards (see [Dashboards](#dashboards) below)

### 3. Terraform

```sh
cp terraform.tfvars.example terraform.tfvars
# Fill in: hcloud_token, ssh keys (deploy + ops_ssh_public_key), vless_domain, vless_users,
# cloudflare_api_token, grafana_cloud_* values.
# Binary versions and checksums are committed in pins.json; nothing to fill in.

terraform init
terraform plan
terraform apply
```

After `apply`, the provisioner:
1. Waits for cloud-init to finish
2. Uploads any backup files (preserving Conduit identity, Reality keypair, UUIDs)
3. Uploads `users.txt` and `alloy-config.alloy` (with Grafana credentials)
4. Runs `xray-setup.sh --regen`
5. Starts all eight services
6. Downloads fresh backups to `backups/`

## Observability

Grafana Alloy runs on the host, scrapes the local exporters, and **remote-writes** (HTTPS, push) to Grafana Cloud — so there's no inbound scrape port to expose. Collected signals:

- **Conduit** relay metrics (`:9090`) — throughput and connection stats
- **Xray** inbound and system stats via `xray-exporter` (`:9091`)
- **Per-user** uplink/downlink bytes via `xray-user-stats` (`:9092`)
- **Host / system** metrics via Alloy's built-in node exporter
- **Availability** — a black-box probe exercises the VLESS/Reality path each minute and exposes SLIs (success, latency histogram) on `:9110`

Visualise them with the dashboards below.

## Dashboards

| Dashboard | Source |
|---|---|
| **VLESS+Reality** | `dashboards/vless-xray-dashboard.json` (this repo) |
| **Conduit** | https://github.com/shayanb/MoaV/blob/main/configs/monitoring/grafana/provisioning/dashboards/conduit.json |
| **Node (system)** | Grafana dashboard ID **1860** (Node Exporter Full) — import by ID |

To import the VLESS dashboard: Grafana → Dashboards → New → Import → upload the JSON file, then select your Grafana Cloud Prometheus datasource.

The dashboard shows:
- Service status and uptime
- Bandwidth by inbound (`vless_xhttp_in` = XHTTP/TLS, `vless_in` = Reality/direct)
- Per-user uplink/downlink rates and totals (from `xray-user-stats`)
- Active users in the selected time range (from `xray-user-stats`)

## Adding or revoking users

Edit `vless_users` in `terraform.tfvars`, then:

```sh
terraform apply
```

The provisioner detects the change (via `users_hash` trigger), uploads the new `users.txt`, calls `xray-setup.sh --regen`, and restarts Xray. No server rebuild. Existing users keep their UUIDs.

## What happens on terraform apply

### First apply (new server)
cloud-init installs binaries, nginx, certbot, and registers systemd units. Let's Encrypt issues a certificate via DNS-01 challenge. The provisioner then uploads backups, generates credentials, starts services, and downloads backups.

### Subsequent applies (users changed)
Server is not rebuilt. Provisioner re-runs due to `users_hash` trigger.

### Destroy + re-apply (full rebuild)
A rebuild deletes the old server before it creates the new one, so the plan checks
Hetzner's stock first: if `location` is sold out of the server type, the plan fails ("Hetzner
has no … capacity") and nothing changes. Wait for stock, or choose another location or
server type. Hetzner's flag can lag, so a create can still fail after a passing plan; a plain
`terraform apply` creates the server once stock returns. To apply a change that keeps the
running server while the location is sold out, add `-var hetzner_capacity_check=false`.

cloud-init runs fresh. The provisioner uploads:
- `backups/conduit_key.json` — preserves Conduit broker reputation
- `backups/keypair.env` — preserves Reality keypair (users keep their client configs)
- `backups/clients/*.uuid` — preserves UUIDs

> **Important:** `backups/keypair.env` must have all three fields populated (`PRIVATE_KEY`, `PUBLIC_KEY`, `SHORT_ID`) before a rebuild. If any are blank, xray-setup.sh will abort with an error. Verify with `cat backups/keypair.env` before running `terraform apply`. Restored `.uuid` files must each hold a UUID; anything else stops the provisioner (and on the node, xray-setup.sh) rather than being rendered into client configs.

The provisioner talks to the server over one SSH connection for the whole run, so a router's intrusion prevention sees a single session, not a burst. While the box boots it backs off (15s, 30s, then every 60s, up to 10 min); if the connection drops mid-run it reconnects and retries. On a new server it also reboots once if a kernel update is installed but not yet running; routine applies leave that to the 03:30 window.

The SSH host-key pin in `backups/known_hosts` is cleared only when the hcloud server id differs from the one recorded in `backups/known_hosts.serverid` at the last successful provision, which a rebuild always does. A host-key change without a new server id fails closed. If you caused it (an OS reinstall, or the first apply before any id is recorded), re-apply with `VIADUCT_HOST_KEY_RESET=1 terraform apply`.

## Metrics architecture

```
┌─────────────────────────────────────────────────────┐
│  CX23 server                                        │
│                                                     │
│  conduit        ──── :9090/metrics ──┐              │
│  xray-exporter  ──── :9091/scrape  ──┤              │
│  xray-user-stats──── :9092/metrics ──┤              │
│  probe          ──── :9110/metrics ──┤              │
│  alloy (node exporter built-in)      │              │
│       └── remote-write (HTTPS out) ──┴───────────►  │
│                                                     │
└──────────────────────── Grafana Cloud ──────────────┘
                          (hosted Prometheus + Grafana)
```

**xray-exporter** (compassvpn fork) reads Xray's gRPC Stats API:
- `xray_up`, `xray_uptime_seconds` — service health
- `xray_traffic_uplink/downlink_bytes_total{dimension="inbound"}` — per-inbound bandwidth

> The exporter can also derive access-log metrics (`xray_unique_users`, `xray_countries_total`, `xray_cities_total`, `xray_asns_total`). They are **unavailable in this configuration**: the Xray access log is set to `none` so the server does not record client destinations (see [Security notes](#security-notes)). The two metrics above come from the Stats API and are unaffected.

**xray-user-stats** (custom sidecar) queries the Xray Stats API directly:
- `xray_user_uplink_bytes_total{user="..."}` — cumulative uplink per user
- `xray_user_downlink_bytes_total{user="..."}` — cumulative downlink per user

These are true Prometheus counters, so Grafana `rate()` and `increase()` queries work correctly across any time range.

## File layout

### Local (backups/ — secure these)

```
backups/
  conduit_key.json      # Conduit broker identity — loss means reputation reset
  keypair.env           # Reality private key + public key + short ID
  users.txt             # Generated from vless_users; uploaded each apply
  alloy-config.alloy    # Rendered Alloy config with Grafana credentials
  clients/
    alice.uuid           # Per-user UUID — preserved across rebuilds
    alice.txt            # Per-user URIs (Reality + XHTTP)
```

### Server

| Path | Purpose |
|---|---|
| `/usr/local/bin/conduit` | Conduit binary |
| `/var/lib/conduit/data/conduit_key.json` | Conduit identity |
| `/usr/local/bin/xray` | Xray-core binary |
| `/usr/local/bin/geoip.dat` | IP geolocation data (v2fly) — used for `geoip:ir` routing rules |
| `/usr/local/bin/geosite.dat` | Domain category data (v2fly) — used for `geosite:category-ir` routing rules |
| `/etc/xray/config.json` | Xray config (root:xray 640) |
| `/etc/xray/keypair.env` | Reality keypair (root 600) |
| `/etc/xray/users.txt` | Current user list |
| `/etc/xray/clients/<name>.uuid` | Per-user UUID |
| `/etc/xray/clients/<name>.txt` | Per-user URIs (Reality + XHTTP) |
| `/usr/local/sbin/xray-setup.sh` | Generates xray config + per-user UUIDs and URIs from `/etc/xray/users.txt`. Run with `--regen` to regenerate after editing users. Restart xray after. |
| `/usr/local/bin/xray-exporter` | Xray inbound stats → Prometheus |
| `/usr/local/bin/xray-user-stats.py` | Xray per-user stats → Prometheus (port 9092) |
| `/etc/nginx/conf.d/site.conf` | nginx config: port 80 static site + port 8443 XHTTP proxy |
| `/etc/letsencrypt/live/<vless_domain>/fullchain.pem` | Let's Encrypt TLS certificate (auto-renews via systemd timer) |
| `/etc/letsencrypt/live/<vless_domain>/privkey.pem` | Let's Encrypt private key |
| `/usr/local/bin/alloy` | Grafana Alloy binary |
| `/etc/alloy/config.alloy` | Alloy scrape + remote-write config |

## Useful commands

Interactive admin is the `ops` account (scoped sudo: service lifecycle + logs); anything broader runs as `deploy`. Use each identity's key — e.g. `ssh -i ~/.ssh/viaduct_ops ops@<ip>`, or configure `~/.ssh/config`.

```sh
# Service status
ssh ops@<ip> 'sudo systemctl status conduit xray xray-exporter xray-user-stats alloy nginx probe xray-probe-client'

# Logs
ssh ops@<ip> 'sudo ops-journal conduit follow'
ssh ops@<ip> 'sudo ops-journal xray follow'
ssh ops@<ip> 'sudo ops-journal alloy follow'

# Check metrics endpoints (from the server)
ssh ops@<ip> 'curl -s http://127.0.0.1:9090/metrics | head -20'   # Conduit
ssh ops@<ip> 'curl -s http://127.0.0.1:9091/scrape  | head -20'   # xray-exporter
ssh ops@<ip> 'curl -s http://127.0.0.1:9092/metrics'              # xray-user-stats
ssh ops@<ip> 'curl -s http://127.0.0.1:9110/metrics'              # probe          

# Query xray Stats API directly
ssh ops@<ip> '/usr/local/bin/xray api statsquery --server=127.0.0.1:8080 --pattern=user'

# Check Let's Encrypt certificate expiry (reads root-only /etc/letsencrypt → deploy)
ssh deploy@<ip> 'sudo certbot certificates'

# Manually re-run provisioner without a full apply
terraform apply -replace=null_resource.provision
```

## Updating binaries

Every version and SHA-256 the server downloads at boot is in `pins.json`, which Terraform reads directly.

- **Automatically:** the weekly **Pins** workflow (`.github/workflows/pins.yml`) first re-checks every committed digest against upstream and fails if a project has replaced a file it already published. It then moves each version to the newest release that has been public for at least 4 days, majors included, records the new digests, runs the tests and opens (or refreshes) one PR from `automation/pins`. Dependabot does the same for the GitHub Actions, the probe's Go modules and the Terraform providers, with the same 4-day wait. One-time setup: in the repo's Settings → Actions → General, allow GitHub Actions to create pull requests. The same workflow keeps the `lab-multicloud-spire` branch's `pins.json` current, in two PRs of its own.
- **By hand:** `scripts/update-pins.sh` (or edit a `version` in `pins.json`), then `scripts/get-checksums.sh --write`, then review `git diff pins.json`. `scripts/get-checksums.sh` alone verifies the committed pins.

Each PR's tests run inside the Pins workflow, because GitHub doesn't start other workflows on a PR it opened itself. Close and reopen the PR if you also want the usual Tests check.

A merged pin change alters user_data, so the next `terraform apply` rebuilds the server; backups restore everything automatically.

## Security notes

- SSH is key-only with **no root login** (`PermitRootLogin no`). Two identities: `deploy` (automation/provisioner — broad sudo, honestly root-equivalent) and `ops` (interactive — sudo scoped to service lifecycle + logs, no file writes), on **separate keypairs**. `admin_cidr` restricts the source IP — one layer, not the only one.
- `backups/` is gitignored. Store it in a password manager vault or encrypted drive.
- The Alloy config contains your Grafana Cloud access-policy token — treat it like a password.
- The Reality keypair is equivalent to a TLS private key — back it up and keep it private.
- The Cloudflare API token only needs `Zone:DNS:Edit` permission. It is used solely by certbot for DNS-01 certificate issuance and renewal and is never exposed to client traffic. It is not in user_data: Terraform renders it to `backups/cloudflare-certbot.ini` and the provisioner installs it on the server as `/etc/cloudflare-certbot.ini` (root, 0600). To rotate it, change `cloudflare_api_token` and apply; the provisioner re-runs and replaces the file.
- Port 80 serves a static website intentionally — this defeats active probing (DPI systems that send HTTP GET requests to suspected proxy IPs will receive a legitimate-looking response).
- Iranian IP ranges and domains are routed to a `block` outbound in Xray (`geoip:ir`, `geosite:category-ir`), preventing the server from proxying traffic back to Iranian infrastructure. This removes a potential fingerprinting signal.
- The Xray access log is disabled (`"access": "none"`), so the server does not record which destinations users connect to. Per-user byte totals are unaffected — they come from the Stats API, not the access log.

## Teardown

```sh
terraform destroy
```

## License

Released under the [MIT License](LICENSE).

## Acknowledgements

Built on these open-source projects:

- [Xray-core](https://github.com/XTLS/Xray-core) — VLESS / Reality / XHTTP proxy core
- [Psiphon Conduit](https://github.com/Psiphon-Inc/conduit) — in-proxy relay for Psiphon clients
- [Grafana Alloy](https://github.com/grafana/alloy) — metrics collection agent
- [v2fly/geoip](https://github.com/v2fly/geoip) and [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — geo-routing data

Configuration, scripts and documentation co-authored with [Claude](https://claude.ai) (Anthropic).

## Disclaimer

This repository contains personal infrastructure-as-code for deploying a
node that could be used to circumvent censorship. It is published for
educational and transparency purposes. It is not an operated service —
this repository provides no infrastructure, access, or credentials.
Anyone who deploys their own instance is solely responsible for complying
with all applicable laws and regulations.
