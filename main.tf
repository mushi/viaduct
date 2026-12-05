terraform {
  required_version = ">= 1.3"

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
    null = {
      source  = "hashicorp/null"
      version = "~> 3.2"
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
  # impersonation of vless_sni; no nginx involved on this port.
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # Port 8443: nginx terminates TLS (Let's Encrypt cert) and proxies XHTTP
  # traffic to xray XHTTP inbound on localhost:10000. Use from Iran.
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

# ── cloud-init (gzip-compressed) ──────────────────────────────────────────────
# The rendered cloud-config exceeds Hetzner's 32 KiB user_data limit, so it is
# gzipped. Hetzner only accepts UTF-8 user_data, so gzip must be base64-wrapped
# (the cloudinit provider forces base64_encode=true whenever gzip=true). The box
# base64-decodes and gunzips it automatically at first boot.
#
# vless_users is intentionally NOT in user_data. It is managed via users.txt
# uploaded by the provisioner, so that adding or removing users never forces a
# server rebuild.
#
# No secret is in user_data either: anything on the box can read it back from the
# metadata service, and the hcloud API returns it to any holder of a project token.
# Secrets are rendered into backups/ below and uploaded by the provisioner.

data "cloudinit_config" "conduit" {
  gzip          = true
  base64_encode = true

  part {
    content_type = "text/cloud-config"
    content = templatefile("${path.module}/cloud-init.yaml.tpl", {
      conduit_version       = local.pins.conduit.version
      conduit_bandwidth     = var.conduit_bandwidth
      conduit_max_clients   = var.conduit_max_clients
      conduit_cpu_quota     = var.conduit_cpu_quota
      conduit_sha256        = local.pins.conduit.sha256["conduit-linux-amd64"]
      xray_version          = local.pins.xray.version
      xray_zip_sha256       = local.pins.xray.sha256["Xray-linux-64.zip"]
      vless_sni             = var.vless_sni
      vless_domain          = var.vless_domain
      xray_exporter_version = local.pins.xray_exporter.version
      xray_exporter_sha256  = local.pins.xray_exporter.sha256["xray-exporter-linux-amd64"]
      alloy_version         = local.pins.alloy.version
      alloy_zip_sha256      = local.pins.alloy.sha256["alloy-linux-amd64.zip"]
      geoip_version         = local.pins.geoip.version
      geoip_sha256          = local.pins.geoip.sha256["geoip.dat"]
      geosite_version       = local.pins.geosite.version
      geosite_sha256        = local.pins.geosite.sha256["dlc.dat"]
      ssh_public_key        = var.ssh_public_key
      ops_ssh_public_key    = var.ops_ssh_public_key
    })
  }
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
  image        = "ubuntu-26.04"
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.conduit.id]
  firewall_ids = [hcloud_firewall.conduit.id]

  user_data = data.cloudinit_config.conduit.rendered

  labels = { role = "conduit-station" }

  lifecycle {
    # A rebuild deletes the old server before creating the new one, so if the location
    # is sold out of this type the node is simply gone until stock returns. Fail the
    # plan instead, while the old server is still running. Hetzner's flag can lag
    # reality in both directions: a create can still fail, and a sold-out location can
    # take an order. Skip with -var hetzner_capacity_check=false for an apply that keeps
    # the existing server (users, credentials) while the location is sold out.
    precondition {
      condition = !var.hetzner_capacity_check || anytrue([
        for l in data.hcloud_server_type.conduit.locations : l.name == var.location && l.available
      ])
      error_message = "Hetzner has no ${local.hetzner_server_type} capacity in ${var.location} right now. Nothing has been changed. Wait for stock, or choose another location or server type. For an apply that does not rebuild the server, add -var hetzner_capacity_check=false."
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
  content = templatefile("${path.module}/alloy-config.alloy.tpl", {
    grafana_cloud_url      = var.grafana_cloud_prometheus_url
    grafana_cloud_user     = var.grafana_cloud_prometheus_user
    grafana_cloud_password = var.grafana_cloud_api_key
  })
}

# ── cloudflare-certbot.ini (local file, uploaded by provisioner) ──────────────
# certbot's DNS-01 credentials: the first certificate (provision.sh) and every
# renewal (certbot timer on the box) read the uploaded copy.

resource "local_sensitive_file" "cloudflare_ini" {
  filename        = "${path.module}/backups/cloudflare-certbot.ini"
  file_permission = "0600"
  content         = "dns_cloudflare_api_token = ${var.cloudflare_api_token}\n"
}

# ── Provisioner ───────────────────────────────────────────────────────────────
# Runs on every apply where a trigger value changes:
#   server_id    — always re-runs after a server rebuild
#   users_hash   — re-runs when vless_users changes
#   alloy_hash   — re-runs when Grafana Cloud credentials change
#   cloudflare_hash — re-runs when the Cloudflare API token changes
#
# The script (scripts/provision.sh):
#   1. Waits for cloud-init to signal completion
#   2. Uploads backup files (conduit_key.json, keypair.env, *.uuid)
#   3. Uploads users.txt, alloy-config.alloy and cloudflare-certbot.ini, and
#      obtains the TLS certificate if the box has none
#   4. Runs xray-setup.sh --regen
#   5. Installs the Alloy config and restarts Alloy
#   6. Starts / restarts conduit and xray
#   7. Downloads fresh backups locally

resource "null_resource" "provision" {
  triggers = {
    server_id  = hcloud_server.conduit.id
    users_hash = sha256(local_file.users_txt.content)
    alloy_hash = sha256(local_file.alloy_config.content)
    # The resource's digest attribute: sha256(content) would be sensitive and hide
    # which trigger changed in the plan.
    cloudflare_hash = local_sensitive_file.cloudflare_ini.content_sha256
    # Re-provision (rebuild + redeploy the probe) when any file under probe/
    # changes. Covers *.go, go.mod, go.sum; also README, so a docs-only edit
    # triggers a (harmless) re-provision. Narrow the glob to "**/*.go" plus
    # go.mod/go.sum if you want to avoid that.
    probe_hash = sha256(join("", [for f in fileset("${path.module}/probe", "**") : filesha256("${path.module}/probe/${f}")]))
  }

  provisioner "local-exec" {
    command     = "${path.module}/scripts/provision.sh"
    interpreter = ["/usr/bin/env", "bash"]
    environment = {
      SERVER_IP    = hcloud_server.conduit.ipv4_address
      SERVER_ID    = hcloud_server.conduit.id
      SSH_KEY_PATH = var.ssh_private_key_path
      BACKUPS_DIR  = "${path.module}/backups"
      USERS_FILE   = local_file.users_txt.filename
      ALLOY_CONFIG = local_file.alloy_config.filename
      CF_INI       = local_sensitive_file.cloudflare_ini.filename
      VLESS_DOMAIN = var.vless_domain
      PROBE_SRC    = "${path.module}/probe"
    }
  }

  depends_on = [hcloud_server.conduit]
}
