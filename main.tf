terraform {
  required_version = ">= 1.4" # terraform_data (built-in) replaces the null provider

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.49"
    }
    cloudinit = {
      source  = "hashicorp/cloudinit"
      version = "~> 2.3"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

provider "hcloud" {
  token = var.hcloud_token
}

# ── SSH key ───────────────────────────────────────────────────────────────────

resource "hcloud_ssh_key" "conduit" {
  name       = "conduit-key"
  public_key = var.ssh_public_key
}

# ── Firewall ──────────────────────────────────────────────────────────────────

resource "hcloud_firewall" "conduit" {
  name = "conduit-station-firewall"

  # SSH: restrict to your own IP via admin_cidr
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = var.admin_cidr
  }

  # Port 80: nginx static website. Defeats active probing (DPI sends HTTP GET
  # to suspected proxy IPs; a real page here looks like a legitimate server).
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "80"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # Port 443: xray Reality inbound (direct connections). xray handles TLS
  # impersonation of vless_sni; no nginx involved on this port. Use from Iran.
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # Port 8443: nginx terminates TLS (Let's Encrypt cert) and proxies XHTTP
  # traffic to xray XHTTP inbound on localhost:10000.
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "8443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # All outbound: Conduit connects out to Psiphon brokers; Xray connects out
  # on behalf of VLESS clients; Grafana Alloy remote-writes to Grafana Cloud.
  rule {
    direction       = "out"
    protocol        = "tcp"
    port            = "any"
    destination_ips = ["0.0.0.0/0", "::/0"]
  }

  rule {
    direction       = "out"
    protocol        = "udp"
    port            = "any"
    destination_ips = ["0.0.0.0/0", "::/0"]
  }

  rule {
    direction       = "out"
    protocol        = "icmp"
    destination_ips = ["0.0.0.0/0", "::/0"]
  }
}

# ── GCP control-plane coordinates (multi-cloud lab) ───────────────────────────
# When SPIRE is enabled, the agent's server address and the provisioner's IAP
# target (instance + zone) are read straight from the gcp/ root's state, so they
# are never hand-copied into tfvars and cannot drift. Apply gcp/ first; if its
# state is absent this read fails loudly rather than silently disabling SPIRE.
data "terraform_remote_state" "gcp" {
  count   = var.enable_spire ? 1 : 0
  backend = "local"
  config  = { path = "${path.module}/gcp/terraform.tfstate" }
}

locals {
  spire_server_ip = var.enable_spire ? data.terraform_remote_state.gcp[0].outputs.instance_external_ip : ""
  spire_instance  = var.enable_spire ? data.terraform_remote_state.gcp[0].outputs.instance_name : ""
  spire_zone      = var.enable_spire ? data.terraform_remote_state.gcp[0].outputs.zone : ""

  # Scripts embedded (base64) in cloud-init are stripped of full-line comments at render
  # time (the shebang is kept) so the gzip+base64 user_data stays under Hetzner's 32 KiB
  # cap. The repo copies keep their full comments; only the deployed copy is lean.
  strip_comments = "/(?m)^[[:blank:]]*#([^!].*)?$/"
}

# ── cloud-init (gzip-compressed) ──────────────────────────────────────────────
# The rendered cloud-config exceeds Hetzner's 32 KiB user_data limit, so we
# gzip it. Hetzner only accepts UTF-8 user_data, so gzip must be base64-wrapped
# (the cloudinit provider forces base64_encode=true whenever gzip=true). The box
# base64-decodes and gunzips it automatically at first boot.

data "cloudinit_config" "conduit" {
  gzip          = true
  base64_encode = true

  part {
    content_type = "text/cloud-config"
    content = templatefile("${path.module}/cloud-init.yaml.tpl", {
      os_baseline_lib       = replace(file("${path.module}/scripts/lib/os-baseline.sh"), local.strip_comments, "")
      conduit_version       = local.pins.conduit.version
      conduit_bandwidth     = var.conduit_bandwidth
      conduit_max_clients   = var.conduit_max_clients
      conduit_cpu_quota     = var.conduit_cpu_quota
      conduit_sha256        = local.pins.conduit.sha256["linux-amd64"]
      xray_version          = local.pins.xray.version
      xray_zip_sha256       = local.pins.xray.sha256["Xray-linux-64.zip"]
      geoip_version         = local.pins.geoip.version
      geoip_sha256          = local.pins.geoip.sha256
      geosite_version       = local.pins.geosite.version
      geosite_sha256        = local.pins.geosite.sha256
      vless_sni             = var.vless_sni
      vless_domain          = var.vless_domain
      fetch_secrets_script  = replace(file("${path.module}/scripts/fetch-hetzner-secrets.sh"), local.strip_comments, "")
      mesh_trust_lib        = replace(file("${path.module}/scripts/lib/mesh-trust.sh"), local.strip_comments, "")
      xray_exporter_version = local.pins.xray_exporter.version
      xray_exporter_sha256  = local.pins.xray_exporter.sha256["linux-amd64"]
      alloy_version         = local.pins.alloy.version
      alloy_zip_sha256      = local.pins.alloy.sha256["alloy-linux-amd64.zip"]
      spire_agent_version   = local.pins.spire.version
      spire_agent_sha256    = local.pins.spire.sha256["linux-amd64-musl"]
      spire_server_address  = var.wg_hub_ip
      trust_domain          = var.trust_domain
      ssh_public_key        = var.ssh_public_key
      ops_ssh_public_key    = var.ops_ssh_public_key
    })
  }
}

# ── Public IPv4 ───────────────────────────────────────────────────────────────
# Owned separately from the server so the address has its own lifecycle. Hetzner
# otherwise auto-creates one per server with auto_delete=true, tying the address to
# an instance you may rebuild for unrelated reasons.
#
# auto_delete = false: a server replace keeps this address. Rotating it is a
# deliberate, separate act — which is the operation that matters here, because the
# address is what gets censored, and re-issuing it must not require rebuilding the
# node (nor rebuilding the node accidentally re-issue it).
#
#   terraform apply -replace=hcloud_primary_ip.conduit    # new address
#
# `location` must match the server's, or the assignment fails. (`datacenter` also works
# but is deprecated — Hetzner is phasing datacenters out of the API.)
resource "hcloud_primary_ip" "conduit" {
  name        = "conduit-station-ipv4"
  type        = "ipv4"
  location    = var.location
  auto_delete = false

  labels = { role = "conduit-station" }
}

# ── Server ────────────────────────────────────────────────────────────────────

locals {
  hetzner_server_type = "cx23"
}

# Hetzner's live stock of this server type, per location. Read at plan time, so the
# precondition below can stop a plan before anything is destroyed.
data "hcloud_server_type" "conduit" {
  name = local.hetzner_server_type
}

resource "hcloud_server" "conduit" {
  name         = "conduit-station"
  server_type  = local.hetzner_server_type
  image        = "ubuntu-${local.pins.ubuntu.release}"
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.conduit.id]
  firewall_ids = [hcloud_firewall.conduit.id]

  # Bind the server to the primary IP above rather than letting Hetzner allocate a
  # throwaway one. ipv6 is left to Hetzner's default; nothing here uses it.
  public_net {
    ipv4_enabled = true
    ipv4         = hcloud_primary_ip.conduit.id
  }

  # vless_users is intentionally NOT in user_data.
  # It is managed via users.txt uploaded by the provisioner, so that adding
  # or removing users never forces a server rebuild.
  #
  # cloud-init is gzip+base64-compressed (see data.cloudinit_config.conduit
  # above) because the rendered YAML exceeds Hetzner's 32 KiB user_data limit.
  user_data = data.cloudinit_config.conduit.rendered

  labels = { role = "conduit-station" }

  # user_data (cloud-init) runs only at first boot; ongoing config is delivered by
  # the provisioner, so user_data drift must NOT rebuild the live station
  # Apply a cloud-init change deliberately with `-replace` when you truly intend a rebuild.
  lifecycle {
    ignore_changes = [user_data]

    # A replace deletes the old server before creating the new one, so if the location
    # is sold out of this type the node is simply gone until stock returns. Fail the
    # plan instead, while the old server is still running. Hetzner's flag can lag
    # reality in both directions: a create can still fail, and a sold-out location can
    # take an order. Skip with -var hetzner_capacity_check=false for an apply that keeps
    # the existing server (users, credentials) while the location is sold out.
    precondition {
      condition = !var.hetzner_capacity_check || anytrue([
        for l in data.hcloud_server_type.conduit.locations : l.name == var.location && l.available
      ])
      error_message = "Hetzner has no ${local.hetzner_server_type} capacity in ${var.location} right now. Nothing has been changed. Wait for stock, or choose another location (a new primary IP, so new client links) or server type. For an apply that does not rebuild the server, add -var hetzner_capacity_check=false."
    }
  }
}

# ── users.txt (local file, uploaded by provisioner) ───────────────────────────
# Generated from vless_users. Changing vless_users updates this file, which
# changes the users_hash trigger, causing the provisioner to re-run.

resource "local_file" "users_txt" {
  filename        = "${path.module}/backups/users.txt"
  content         = "${join("\n", var.vless_users)}\n"
  file_permission = "0600"
}

# ── alloy-config.yaml (local file, uploaded by provisioner) ──────────────────
# Grafana Alloy scrape + remote-write config. Generated here so the
# Grafana Cloud credentials stay in terraform.tfvars and are never
# baked into cloud-init / user_data.

resource "local_file" "alloy_config" {
  filename        = "${path.module}/backups/alloy-config.alloy"
  file_permission = "0600"
  # No secrets in here any more: Grafana creds are read at runtime via sys.env() from
  # the vault-rendered EnvironmentFile (/run/hetzner-secrets/grafana.env).
  content = file("${path.module}/alloy-config.alloy")
}

# ── Provisioner ───────────────────────────────────────────────────────────────
# Runs on every apply where a trigger value changes:
#   server_id    — always re-runs after a server rebuild
#   users_hash   — re-runs when vless_users changes
#   alloy_hash   — re-runs when Grafana Cloud credentials change
#
# The script (scripts/provision.sh):
#   1. Waits for cloud-init to signal completion
#   2. Uploads backup files (conduit_key.json, keypair.env, *.uuid)
#   3. Uploads users.txt and alloy-config.alloy
#   4. Runs xray-setup.sh --regen
#   5. Installs the Alloy config and restarts Alloy
#   6. Starts / restarts conduit and xray
#   7. Downloads fresh backups locally

resource "terraform_data" "provision" {
  triggers_replace = {
    server_id = hcloud_server.conduit.id
    # The Reality URIs embed the public address, and xray-setup.sh derives it from the
    # box's own interface — so a changed IP needs a provisioner run to regenerate
    # backups/clients/*.txt. Rotating hcloud_primary_ip.conduit does not touch the
    # server, so without this trigger the apply succeeds and leaves every client URI
    # pointing at the address you just moved off.
    server_ip  = hcloud_server.conduit.ipv4_address
    users_hash = sha256(local_file.users_txt.content)
    alloy_hash = sha256(local_file.alloy_config.content)
    # Re-provision (rebuild + redeploy the probe) when any file under probe/
    # changes. Covers *.go, go.mod, go.sum; also README, so a docs-only edit
    # triggers a (harmless) re-provision. Narrow the glob to "**/*.go" plus
    # go.mod/go.sum if you want to avoid that.
    probe_hash = sha256(join("", [for f in fileset("${path.module}/probe", "**") : filesha256("${path.module}/probe/${f}")]))
    # The provisioner now also converges files that otherwise ship only in cloud-init
    # user_data (fetch-hetzner-secrets.sh, the mesh-trust lib) — and user_data is pinned by
    # ignore_changes below, so nothing else would notice an edit to them. Without this
    # trigger, editing the fetch script changes no hash and the apply is a no-op on a
    # running node.
    scripts_hash = sha256(join("", [for f in fileset("${path.module}/scripts", "**") : filesha256("${path.module}/scripts/${f}")]))
  }

  provisioner "local-exec" {
    command     = "${path.module}/scripts/provision.sh"
    interpreter = ["/usr/bin/env", "bash"]
    environment = {
      # SERVER_ID changes only on a recreate; provision.sh uses it to auto-clear
      # the stale SSH host-key pin after a rebuild (no manual flag needed).
      SERVER_IP    = hcloud_server.conduit.ipv4_address
      SERVER_ID    = hcloud_server.conduit.id
      SSH_KEY_PATH = var.ssh_private_key_path
      BACKUPS_DIR  = "${path.module}/backups"
      USERS_FILE   = local_file.users_txt.filename
      ALLOY_CONFIG = local_file.alloy_config.filename
      PROBE_SRC    = "${path.module}/probe"
      VLESS_DOMAIN = var.vless_domain # for the initial certbot run (secrets now come from Vault)

      # SPIRE agent: provisioner fetches the trust bundle + a join token from
      # the GCP SPIRE server. GCP must be deployed (SPIRE server running) first.
      GCP_SERVER_IP    = local.spire_server_ip
      GCP_SSH_KEY_PATH = var.gcp_ssh_key_path
      GCP_SSH_USER     = var.gcp_ssh_user
      GCP_INSTANCE     = local.spire_instance
      GCP_ZONE         = local.spire_zone
      GCP_PROJECT      = var.gcp_project
      TRUST_DOMAIN     = var.trust_domain

      # WireGuard mesh: this node registers with the GCP hub over IAP and dials
      # it at GCP_SERVER_IP:WG_PORT. WG_MESH_IP is this spoke's fixed mesh address.
      WG_PORT    = tostring(var.wg_port)
      WG_MESH_IP = var.wg_mesh_ip
    }
  }

  depends_on = [hcloud_server.conduit]

  lifecycle {
    precondition {
      condition     = !var.enable_spire || local.spire_server_ip != ""
      error_message = "enable_spire is true but no GCP SPIRE server IP was found. Apply the gcp/ root first; its state supplies the IP, instance name, and zone."
    }
  }
}
