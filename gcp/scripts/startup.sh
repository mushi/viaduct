#!/usr/bin/env bash
# Viaduct GCP control-plane startup script — Phase 2a: swap + Vault.
#
# Runs on every boot (GCE startup-script). Idempotent. Reads its config from
# instance metadata so this file stays plain bash (no Terraform templating).
#
# It installs and configures Vault (Raft storage, GCP KMS auto-unseal) and
# starts it SEALED + UNINITIALISED. The operator then runs `vault operator init`
# once over SSH and stores the recovery keys + root token in a safe place offline
# (e.g. a password manager). Vault auto-unseals via KMS thereafter.
set -euo pipefail

# The Google Cloud CLI ships as a snap at /snap/bin/gcloud, which is NOT on the
# non-interactive startup-script PATH (systemd default: /usr/sbin:/usr/bin:...).
# Without this, every `gcloud` call here (snapshot restore below, backup job)
# fails with "command not found" and is silently swallowed inside `if` guards.
export PATH="/snap/bin:$PATH"

md() { curl -sf -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/$1"; }

REGION="$(md instance/attributes/region)"
KEYRING="$(md instance/attributes/kms-keyring)"
CRYPTOKEY="$(md instance/attributes/kms-cryptokey)"
VAULT_VERSION="$(md instance/attributes/vault-version)"
VAULT_IP="$(md instance/attributes/vault-addr-ip)"
PROJECT="$(md project/project-id)"

# Hub address on the private WireGuard mesh (10.99.0.0/24). A fixed architectural
# constant — spokes dial the hub here once public control-plane ingress is dropped,
# so it must be in the Vault listener cert SANs (§3) and is the hub's wg0 address (§8).
WG_HUB_MESH_IP="10.99.0.1"

# Install the operator's one-time Vault bootstrap helper (run once after
# `vault operator init`; see the runbook). Shipped via metadata so it stays a
# standalone, reviewable file in gcp/scripts/. Absent on standalone deploys.
BVS="$(md instance/attributes/bootstrap-vault-script || true)"
if [ -n "$BVS" ]; then
  printf '%s' "$BVS" > /usr/local/bin/bootstrap-vault.sh
  chmod 0755 /usr/local/bin/bootstrap-vault.sh
fi
unset BVS

# ── 0. OS baseline: GNU coreutils, security updates, reboot policy ───────────
# Shared by all three nodes (scripts/lib/os-baseline.sh), shipped here as metadata. The
# upgrade brings in kernel and ca-certificates fixes; Vault is apt-held, so it never moves.
install -d -m 0755 /usr/local/lib/viaduct
md instance/attributes/os-baseline-lib > /usr/local/lib/viaduct/os-baseline.sh
. /usr/local/lib/viaduct/os-baseline.sh
osb_baseline

# ── 1. No swap (deliberate) ──────────────────────────────────────────────────
# With mlock disabled (see vault.hcl), swap would be a path for in-memory
# secrets to reach the disk in plaintext. zram (RAM-backed swap) is unavailable
# — the GCE kernel does not ship the zram module — and an encrypted disk swap
# adds fragility, so we run swapless. Vault (~190 MB) + SPIRE (~150 MB) + OS
# (~250 MB) fit within the 955 MB of RAM.

# ── 2. Install Vault (HashiCorp apt repo, GPG-signed, pinned + held) ─────────
if ! command -v vault >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://apt.releases.hashicorp.com/gpg | gpg --dearmor -o /etc/apt/keyrings/hashicorp.gpg
  . /etc/os-release
  echo "deb [signed-by=/etc/apt/keyrings/hashicorp.gpg] https://apt.releases.hashicorp.com ${VERSION_CODENAME} main" \
    > /etc/apt/sources.list.d/hashicorp.list
  apt-get update -y
  apt-get install -y "vault=${VAULT_VERSION}"
  apt-mark hold vault
fi

# ── 3. TLS for the Vault listener (self-signed; SAN = static IP + mesh IP) ────
# Agents trust this cert as their VAULT_CACERT. The static IP keeps the SAN
# stable across instance rebuilds; the mesh IP (10.99.0.1) lets cross-node
# clients verify Vault over the WireGuard overlay once public :8200 is dropped.
mkdir -p /opt/vault/tls
if [ ! -f /opt/vault/tls/vault.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /opt/vault/tls/vault.key -out /opt/vault/tls/vault.crt -days 3650 \
    -subj "/CN=viaduct-vault" \
    -addext "subjectAltName=IP:${VAULT_IP},IP:${WG_HUB_MESH_IP},IP:127.0.0.1"
fi

# ── 4. Vault config: Raft storage + GCP KMS auto-unseal ──────────────────────
# The gcpckms seal authenticates with the instance's own service account
# (ADC via the metadata server) — no static key on disk.
mkdir -p /opt/vault/data
cat > /etc/vault.d/vault.hcl <<EOF
ui = false

# Break-glass root generation. Vault 2.0 made sys/generate-root "conditionally
# unauthenticated": it is only reachable without a token when the endpoint family
# is listed here; otherwise it falls through to the ACL path and needs sudo on
# sys/generate-root/*. The standing admin policy deliberately holds no such sudo
# (the CWE-863 remediation removed the blanket sys/* grant), so without this line
# there is NO way to regenerate a root token — the documented recovery for
# re-provisioning Vault — short of a full rebuild. Listing it here restores the
# intended break-glass while keeping it strictly stronger than the old sudo grant:
# generate-root stays gated by a 3-of-5 recovery-key threshold held OFFLINE, not by
# a token any local uid could mint from the metadata server.
enable_unauthenticated_access = ["generate-root"]

# mlock is DISABLED: on this
# 1 GB host mlock inflated Vault's RSS to ~530 MB (Go heap arenas locked
# resident); disabling it drops RSS to ~190 MB, which fits the box. Safe because
# this host has NO swap (see startup.sh).
disable_mlock = true

storage "raft" {
  path    = "/opt/vault/data"
  node_id = "viaduct-controlplane"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/opt/vault/tls/vault.crt"
  tls_key_file  = "/opt/vault/tls/vault.key"
}

seal "gcpckms" {
  project    = "${PROJECT}"
  region     = "${REGION}"
  key_ring   = "${KEYRING}"
  crypto_key = "${CRYPTOKEY}"
}

api_addr     = "https://${VAULT_IP}:8200"
cluster_addr = "https://${VAULT_IP}:8201"
EOF

chown -R vault:vault /opt/vault /etc/vault.d
chmod 600 /opt/vault/tls/vault.key
chmod 640 /etc/vault.d/vault.hcl

# ── 4b. Audit log destination ────────────────────────────────────────────────
# Vault refuses a request when EVERY enabled audit device fails to write, so an
# audit device is also an availability dependency. bootstrap-vault.sh enables two
# (file + syslog) precisely so a full disk here cannot wedge Vault: syslog still
# succeeds and the request proceeds. This directory is the file device's target.
install -d -o vault -g vault -m 0700 /var/log/vault

# Rotate before the disk fills. Vault reopens the file on SIGHUP; copytruncate is
# deliberately NOT used, because truncating out from under an audit writer loses
# records — which is the one thing an audit log may not do.
cat > /etc/logrotate.d/vault-audit <<'ROTATE'
/var/log/vault/audit.log {
  daily
  rotate 14
  size 64M
  missingok
  notifempty
  compress
  delaycompress
  su vault vault
  create 0600 vault vault
  postrotate
    systemctl kill -s SIGHUP --kill-who=main vault.service 2>/dev/null || true
  endscript
}
ROTATE

# ── 5. Start Vault (comes up sealed + uninitialised on first boot) ───────────
systemctl enable vault
systemctl restart vault

# ── 6. SPIRE server ──────────────────────────────────────────────────────────
SPIRE_VERSION="$(md instance/attributes/spire-version)"
SPIRE_SHA256="$(md instance/attributes/spire-sha256)"
SPIRE_ROLE_ID="$(md instance/attributes/spire-approle-role-id)"
TRUST_DOMAIN="$(md instance/attributes/trust-domain)"

if ! command -v spire-server >/dev/null 2>&1; then
  TARBALL="spire-${SPIRE_VERSION}-linux-amd64-musl.tar.gz"
  curl -fsSL -o "/tmp/${TARBALL}" \
    "https://github.com/spiffe/spire/releases/download/v${SPIRE_VERSION}/${TARBALL}"
  echo "${SPIRE_SHA256}  /tmp/${TARBALL}" | sha256sum -c -
  tar -xzf "/tmp/${TARBALL}" -C /tmp
  install -m 0755 "/tmp/spire-${SPIRE_VERSION}/bin/spire-server" /usr/local/bin/spire-server
  rm -rf "/tmp/spire-${SPIRE_VERSION}" "/tmp/${TARBALL}"
fi

id spire >/dev/null 2>&1 || useradd --system --home-dir /opt/spire --shell /usr/sbin/nologin spire
mkdir -p /opt/spire/conf/server /opt/spire/data/server

# ── 6a. Restore from backup on a rebuilt instance ─────────────────────────────
# A rebuilt node starts with an empty Vault Raft store and empty SPIRE data. If a
# backup exists in GCS, restore both so the control plane comes back whole with no
# manual runbook. Guard: only when Vault is uninitialised (a fresh instance) AND a
# backup is present, so a normal reboot (data intact on the persistent boot disk)
# and the first-ever deploy (no backup yet) are both left untouched.
command -v jq >/dev/null || apt-get install -y jq
# Loopback to the co-located Vault. The self-signed listener cert lists 127.0.0.1
# in its SANs, so CACERT verification succeeds (same cert the agents trust).
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
BUCKET="$(md instance/attributes/snapshot-bucket)"

# Wait for Vault's listener to actually answer. `vault status` exits non-zero
# while sealed/uninitialised, so we cannot gate on its exit code; instead break
# as soon as -format=json returns non-empty output (listener up), up to ~120s.
# Without this the gate can read an empty status on a slow boot and skip the
# restore, leaving the node fresh and uninitialised.
VS_JSON=""
for _ in $(seq 1 60); do
  VS_JSON="$(vault status -format=json 2>/dev/null || true)"
  [ -n "$VS_JSON" ] && break
  sleep 2
done
# NB: use has()/tostring, not `.initialized // "unknown"` — jq's `//` treats a
# boolean false as "no value", so `false // "unknown"` yields "unknown", and a
# freshly rebuilt Vault is always initialized=false. That bug skipped the restore
# on every boot.
VAULT_INITIALISED="$(printf '%s' "$VS_JSON" | jq -r 'if has("initialized") then (.initialized | tostring) else "unknown" end' 2>/dev/null || echo unknown)"
echo "restore-gate: vault initialised=${VAULT_INITIALISED}, bucket=${BUCKET}"

# Snapshots are written under unique, timestamped keys (vault-<UTC>.snap); the newest
# is the last one lexically (ISO basic sorts by time). Fall back to the legacy fixed
# key so a bucket written before the unique-name change still restores.
pick_latest_snapshot() {  # $1=glob $2=legacy-exact -> newest gs:// URL, or empty
  local newest
  newest="$(gcloud storage ls "gs://$BUCKET/$1" 2>/dev/null | sort | tail -n1)"
  if [ -n "$newest" ]; then printf '%s' "$newest"; return 0; fi
  gcloud storage ls "gs://$BUCKET/$2" >/dev/null 2>&1 && printf 'gs://%s/%s' "$BUCKET" "$2"
}
LATEST_VAULT="$(pick_latest_snapshot 'vault-*.snap' 'vault.snap')"

if [ "$VAULT_INITIALISED" = "false" ] && [ -n "$LATEST_VAULT" ]; then
  echo "Rebuilt instance with a backup present ($LATEST_VAULT) — restoring Vault + SPIRE."

  # Vault: init a fresh cluster for a temporary root token, then restore the
  # snapshot (which invalidates that token). KMS auto-unseal re-applies to the
  # restored data. This is the automatic recovery path (see docs/RUNBOOK.md).
  TMP_ROOT="$(vault operator init -format=json | jq -r '.root_token')"
  # Fixed /tmp names for restore material are predictable to a local account and, for a
  # root-run script, invite a pre-created symlink redirecting the write. mktemp under a
  # restrictive umask removes both.
  VSNAP="$(umask 077; mktemp /tmp/vault.snap.XXXXXXXX)"
  gcloud storage cp "$LATEST_VAULT" "$VSNAP"
  VAULT_TOKEN="$TMP_ROOT" vault operator raft snapshot restore -force "$VSNAP"
  rm -f "$VSNAP"

  # Regenerate the AppRole secret-ids (they lived on the ephemeral disk) with the
  # scoped restore-agent gcp-auth role, which came back in the snapshot. Login is
  # by the box's own GCE identity, no bootstrap secret.
  mkdir -p /opt/vault-snapshot /opt/vault-certrole
  chmod 0700 /opt/vault-snapshot /opt/vault-certrole
  # vault CLI requires flags (-method, -token-only) BEFORE positional key=value
  # args (role=, type=); -token-only after them is rejected as a bad key/value pair.
  VAULT_TOKEN="$(vault login -method=gcp -token-only role=restore-agent type=gce)"
  export VAULT_TOKEN
  SID="$(vault write -f -field=secret_id auth/approle/role/spire-server/secret-id)"
  install -o spire -g spire -m 0600 /dev/null /opt/spire/conf/server/spire.env
  echo "VAULT_APPROLE_SECRET_ID=$SID" > /opt/spire/conf/server/spire.env
  vault write -f -field=secret_id auth/approle/role/snapshot-saver/secret-id > /opt/vault-snapshot/secret-id
  vault write -f -field=secret_id auth/approle/role/aws-certrole-refresh/secret-id > /opt/vault-certrole/secret-id
  chmod 0600 /opt/vault-snapshot/secret-id /opt/vault-certrole/secret-id
  unset VAULT_TOKEN SID

  # SPIRE: restore the datastore + keys so the CA and registration/federation
  # state are unchanged (no re-attestation). Ownership is fixed by §6's chown.
  # Current backups are KMS-encrypted (the archive carries the viaduct.gcp CA private
  # keys) and use unique, timestamped keys (spire-data-<UTC>.tar.gz.enc). Pick the
  # newest, falling back to the legacy fixed encrypted name, then to a legacy plaintext
  # object — so a bucket written before either change still restores; without those
  # fallbacks a rebuild against an older backup would silently come up with no SPIRE state.
  LATEST_SPIRE_ENC="$(pick_latest_snapshot 'spire-data-*.tar.gz.enc' 'spire-data.tar.gz.enc')"
  if [ -n "$LATEST_SPIRE_ENC" ]; then
    SPD="$(umask 077; mktemp -d /tmp/spire-restore.XXXXXXXX)"
    gcloud storage cp "$LATEST_SPIRE_ENC" "$SPD/spire-data.tar.gz.enc"
    gcloud kms decrypt \
      --location "$REGION" --keyring "$KEYRING" --key "$CRYPTOKEY" \
      --ciphertext-file "$SPD/spire-data.tar.gz.enc" \
      --plaintext-file "$SPD/spire-data.tar.gz"
    rm -f "$SPD/spire-data.tar.gz.enc"
    tar -C /opt/spire/data/server -xzf "$SPD/spire-data.tar.gz"
    rm -rf "$SPD"
  elif gcloud storage ls "gs://$BUCKET/spire-data.tar.gz" >/dev/null 2>&1; then
    echo "restore: legacy unencrypted spire-data.tar.gz found; restoring, next snapshot will be encrypted"
    SPD="$(umask 077; mktemp -d /tmp/spire-restore.XXXXXXXX)"
    gcloud storage cp "gs://$BUCKET/spire-data.tar.gz" "$SPD/spire-data.tar.gz"
    tar -C /opt/spire/data/server -xzf "$SPD/spire-data.tar.gz"
    rm -rf "$SPD"
  fi
fi

# Public Vault CA cert, readable by spire (UpstreamAuthority TLS verification).
install -m 0644 /opt/vault/tls/vault.crt /opt/spire/conf/server/vault-ca.crt

# Cross-cloud SPIRE federation with viaduct.aws. Built here (not just live) because
# GCP regenerates server.conf on every boot — without this a reboot drops federation.
# Only emitted when the AWS SPIRE server IP is provided (standalone deploys stay clean).
AWS_SPIRE_IP="$(md instance/attributes/aws-spire-ip || true)"
FEDERATION_BLOCK=""
if [ -n "$AWS_SPIRE_IP" ]; then
  FEDERATION_BLOCK=$(cat <<FED

  federation {
    bundle_endpoint {
      address = "0.0.0.0"
      port    = 8443
      profile "https_spiffe" {}
    }
    federates_with "viaduct.aws" {
      bundle_endpoint_url = "https://${AWS_SPIRE_IP}:8443"
      bundle_endpoint_profile "https_spiffe" {
        endpoint_spiffe_id = "spiffe://viaduct.aws/spire/server"
      }
    }
  }
FED
)
fi

cat > /opt/spire/conf/server/server.conf <<EOF
server {
  bind_address          = "0.0.0.0"
  bind_port             = "8081"
  trust_domain          = "${TRUST_DOMAIN}"
  data_dir              = "/opt/spire/data/server"
  log_level             = "INFO"
  ca_ttl                = "168h"
  default_x509_svid_ttl = "1h"
${FEDERATION_BLOCK}
}

plugins {
  DataStore "sql" {
    plugin_data {
      database_type     = "sqlite3"
      connection_string = "/opt/spire/data/server/datastore.sqlite3"
    }
  }

  KeyManager "disk" {
    plugin_data { keys_path = "/opt/spire/data/server/keys.json" }
  }

  NodeAttestor "join_token" {
    plugin_data {}
  }

  UpstreamAuthority "vault" {
    plugin_data {
      vault_addr      = "https://127.0.0.1:8200"
      pki_mount_point = "pki"
      ca_cert_path    = "/opt/spire/conf/server/vault-ca.crt"
      approle_auth {
        approle_id = "${SPIRE_ROLE_ID}"
        # approle_secret_id is supplied via VAULT_APPROLE_SECRET_ID
        # (systemd EnvironmentFile /opt/spire/conf/server/spire.env, 0600).
      }
    }
  }
}
EOF

cat > /etc/systemd/system/spire-server.service <<'EOF'
[Unit]
Description=SPIRE Server
After=network-online.target vault.service
Wants=network-online.target

[Service]
User=spire
Group=spire
EnvironmentFile=-/opt/spire/conf/server/spire.env
ExecStart=/usr/local/bin/spire-server run -config /opt/spire/conf/server/server.conf
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
# /tmp: SPIRE creates its admin API socket at /tmp/spire-server (not PrivateTmp,
# so the CLI can reach it).
ReadWritePaths=/opt/spire/data /tmp

[Install]
WantedBy=multi-user.target
EOF

chown -R spire:spire /opt/spire
chmod 600 /opt/spire/conf/server/server.conf
systemctl daemon-reload
systemctl enable spire-server
systemctl restart spire-server

# ── 7. Vault Raft snapshot → GCS (weekly) ────────────────────────────────────
# Authenticates with the snapshot-saver AppRole (role_id from metadata, secret_id
# from /opt/vault-snapshot/secret-id placed out-of-band). Writes a UNIQUE,
# timestamped key each run (vault-<UTC>.snap): every upload is a pure create, so the
# instance needs only objectCreator and can never overwrite or delete a backup —
# append-only history. (A fixed key would need storage.objects.delete to overwrite,
# which we deliberately withhold — so a fixed-key writer works exactly once and then
# fails AccessDenied on every later snapshot.) GCS prunes old objects by age
# (lifecycle rule in main.tf), performing the delete itself, so the box still holds
# no delete. The snapshot is Vault's barrier-encrypted data, not plaintext.
mkdir -p /opt/vault-snapshot
chmod 0700 /opt/vault-snapshot

cat > /usr/local/bin/vault-snapshot.sh <<'SNAP'
#!/usr/bin/env bash
set -euo pipefail
export PATH="/snap/bin:$PATH"   # snap-provided gcloud, absent from systemd's default PATH
md() { curl -sf -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/$1"; }
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
ROLE_ID="$(md instance/attributes/snapshot-approle-role-id)"
BUCKET="$(md instance/attributes/snapshot-bucket)"
SECRET_ID="$(cat /opt/vault-snapshot/secret-id)"
VAULT_TOKEN="$(vault write -field=token auth/approle/login role_id="$ROLE_ID" secret_id="$SECRET_ID")"
export VAULT_TOKEN
# The snapshot carries the whole Vault datastore, so it gets the same treatment as
# the restore path: a predictable root-owned /tmp name is a symlink-redirect target.
# One UTC timestamp per run, shared by the Vault and SPIRE objects so a snapshot and
# its matching SPIRE archive are correlated. ISO basic (…Z) sorts lexically = by time,
# which the restore path relies on to pick the newest.
TS="$(date -u +%Y%m%dT%H%M%SZ)"
VSNAP="$(umask 077; mktemp /tmp/vault.snap.XXXXXXXX)"
vault operator raft snapshot save "$VSNAP"
gcloud storage cp "$VSNAP" "gs://$BUCKET/vault-$TS.snap"
rm -f "$VSNAP"

# SPIRE server state: a transaction-consistent sqlite copy (never a raw cp of a
# live DB) plus the disk KeyManager keys, so a rebuilt node restores the same
# datastore and the same viaduct.gcp CA — no re-attestation, no re-federation.
spdir="$(mktemp -d)"
sqlite3 /opt/spire/data/server/datastore.sqlite3 ".backup '$spdir/datastore.sqlite3'"
cp -a /opt/spire/data/server/keys.json "$spdir/keys.json"
tar -C "$spdir" -czf "$spdir/spire-data.tar.gz" datastore.sqlite3 keys.json
# keys.json holds the viaduct.gcp CA private keys. Uploaded in the clear, anyone who
# can read the snapshot bucket obtains the CA and can mint SVIDs for the whole trust
# domain. Encrypt with the KMS key the instance already holds encrypt/decrypt on, so
# bucket read alone is no longer sufficient.
KMS_REGION="$(md instance/attributes/region)"
KMS_KEYRING="$(md instance/attributes/kms-keyring)"
KMS_CRYPTOKEY="$(md instance/attributes/kms-cryptokey)"
gcloud kms encrypt \
  --location "$KMS_REGION" --keyring "$KMS_KEYRING" --key "$KMS_CRYPTOKEY" \
  --plaintext-file "$spdir/spire-data.tar.gz" \
  --ciphertext-file "$spdir/spire-data.tar.gz.enc"
gcloud storage cp "$spdir/spire-data.tar.gz.enc" "gs://$BUCKET/spire-data-$TS.tar.gz.enc"
rm -rf "$spdir"
SNAP
chmod 0755 /usr/local/bin/vault-snapshot.sh

cat > /etc/systemd/system/vault-snapshot.service <<'EOF'
[Unit]
Description=Vault Raft snapshot to GCS
After=vault.service
Wants=vault.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vault-snapshot.sh
EOF

cat > /etc/systemd/system/vault-snapshot.timer <<'EOF'
[Unit]
Description=Weekly Vault Raft snapshot

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now vault-snapshot.timer

# ── 7b. AWS cert-role refresh ────────────────────────────────────────────────
# Refreshes the Vault aws-vault-agent cert role with the current viaduct.aws CA
# from the federated bundle store. Invoked by aws/'s federation sync over IAP
# after an AWS rebuild (a fresh datastore mints a new CA, so the pinned CA in the
# role goes stale and AWS workloads can no longer authenticate). Auths with a
# scoped AppRole that may only update this one cert path; secret-id placed
# out-of-band like the others. Also run daily by refresh-aws-certrole.timer (below)
# for the 168h CA rotation.
mkdir -p /opt/vault-certrole
chmod 0700 /opt/vault-certrole

cat > /usr/local/bin/refresh-aws-certrole.sh <<'CERTROLE'
#!/usr/bin/env bash
set -euo pipefail
md() { curl -sf -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/$1"; }
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
TD="${1:-viaduct.aws}"

# Whatever this resolves to becomes a Vault client CA for the aws-workload policy, and
# TD itself lands in allowed_uri_sans. Constrain it to the two federated domains rather
# than accepting any caller-supplied name.
case "$TD" in
  viaduct.aws|viaduct.gcp) ;;
  *)
    echo "ERROR: refusing to refresh a cert role for unexpected trust domain '${TD}'" >&2
    echo "       Expected one of: viaduct.aws, viaduct.gcp" >&2
    exit 1
    ;;
esac

ROLE_ID="$(md instance/attributes/aws-certrole-approle-role-id)"
SECRET_ID="$(cat /opt/vault-certrole/secret-id)"

ca="$(mktemp)"; trap 'rm -f "$ca"' EXIT
spire-server bundle list -id "spiffe://${TD}" -format pem > "$ca"
[ -s "$ca" ] || { echo "ERROR: empty ${TD} bundle in the SPIRE store" >&2; exit 1; }
# Non-empty is not enough: this is about to become an accepted client CA, so require
# that it actually parses as a certificate.
openssl x509 -in "$ca" -noout >/dev/null 2>&1 || {
  echo "ERROR: ${TD} bundle is not a parseable PEM certificate; refusing to install it as a Vault client CA" >&2
  exit 1
}

VAULT_TOKEN="$(vault write -field=token auth/approle/login role_id="$ROLE_ID" secret_id="$SECRET_ID")"
export VAULT_TOKEN
vault write auth/cert/certs/aws-vault-agent \
  certificate=@"$ca" display_name=aws-vault-agent policies=aws-workload \
  allowed_uri_sans="spiffe://${TD}/vault-agent" token_ttl=20m token_max_ttl=1h
echo "OK: aws-vault-agent cert role refreshed with the current ${TD} CA"
CERTROLE
chmod 0755 /usr/local/bin/refresh-aws-certrole.sh

# The AWS SPIRE server rotates its CA every 168h (ca_ttl), and the role pins the CA.
# SPIRE publishes the next CA in the federated bundle days before it starts signing
# with it, so a daily refresh keeps the role holding both the current and the next CA
# and AWS workloads never present an SVID from a CA Vault doesn't know. Until AWS has
# federated, the refresh fails closed (empty bundle) and the timer simply retries.
cat > /etc/systemd/system/refresh-aws-certrole.service <<'EOF'
[Unit]
Description=Refresh Vault's aws-vault-agent cert role with the current viaduct.aws CA
After=vault.service spire-server.service
Wants=vault.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/refresh-aws-certrole.sh viaduct.aws
EOF

cat > /etc/systemd/system/refresh-aws-certrole.timer <<'EOF'
[Unit]
Description=Daily refresh of Vault's aws-vault-agent cert role

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
# Without an AWS node there is no CA to follow, and a refresh would keep Vault trusting
# whatever viaduct.aws bundle is left in the SPIRE store.
if [ -n "$AWS_SPIRE_IP" ]; then
  systemctl enable --now refresh-aws-certrole.timer
else
  systemctl disable --now refresh-aws-certrole.timer
fi

# ── 8. WireGuard hub (private mesh overlay) ───────────────────────────────────
# This node is the mesh hub: it listens on WG_PORT and Hetzner/AWS/the operator
# dial in (spokes need no inbound port). The hub key is DURABLE in Vault
# (kv/wireguard/hub): generated once on the first bootstrapped boot, then fetched
# on every boot into a tmpfs credential (/run), so the hub PUBLIC key is stable
# across rebuilds (spokes never have to re-learn it) and the private key never
# touches the persistent disk. ip_forward lets the hub route spoke-to-spoke
# traffic. Peers are added later by the mesh distribution step.
apt-get install -y wireguard-tools sqlite3 iptables

WG_ADDR="${WG_HUB_MESH_IP}/24"                  # hub address on the 10.99.0.0/24 mesh (defined once at top)
WG_PORT="$(md instance/attributes/wg-port)"
WG_RUN_KEY="/run/wireguard/wg0.key"             # tmpfs (RAM); cleared on reboot, rewritten each boot
mkdir -p /etc/wireguard && chmod 0700 /etc/wireguard
install -d -m 0700 /run/wireguard

# Peer reconcile: the hub derives its WireGuard peers from the Vault registry
# (kv/wireguard/peers/*), each entry a spoke's {public_key, mesh_ip, psk}. Run at
# boot (after wg0 is up, so a hub rebuild re-adds every registered spoke) and on
# demand by a spoke's provisioner right after it registers (so a spoke joins
# without waiting for a hub reboot). Idempotent: `wg set` upserts each peer. The
# PSK is passed via a process-substitution fd, never written to disk.
# Validators for anything arriving from the peer registry. Emitted once here and
# sourced by both peer scripts below.
#
# The repo-level scripts/lib/provision-guards.sh cannot be reused directly: gcp/main.tf
# loads this file with file(), not templatefile(), and the script is full of shell
# ${VAR} references that templatefile would try to interpolate. Keep these definitions
# in step with the canonical library.
install -d -m0755 /usr/local/bin/lib
cat > /usr/local/bin/lib/wg-validate.sh <<'WGVAL'
#!/usr/bin/env bash
# Sourced by wg-sync-peers.sh and wg-register-peer.sh. See scripts/lib/provision-guards.sh.

# base64 of exactly 32 bytes: 43 chars then '='. The 43rd char carries 4 significant
# bits + 2 zero padding bits, so its value is a multiple of 4: [AEIMQUYcgkosw048].
# (Omitting '0'/'8' rejected 1 in 8 valid keys — e.g. a pubkey ending '...6S0='.)
vh_is_wg_key()  { [[ "${1:-}" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }

# Any host address in the mesh /24, excluding network and broadcast.
vh_is_mesh_ip() { [[ "${1:-}" =~ ^10\.99\.0\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]]; }

# A PEER address: as above, but never the hub's own. A peer whose allowed-ips covers
# 10.99.0.1 would receive traffic addressed to the hub.
vh_is_peer_mesh_ip() { vh_is_mesh_ip "${1:-}" && [ "${1:-}" != "10.99.0.1" ]; }
WGVAL
chmod 0644 /usr/local/bin/lib/wg-validate.sh

cat > /usr/local/bin/wg-sync-peers.sh <<'SYNC'
#!/usr/bin/env bash
set -euo pipefail
. /usr/local/bin/lib/wg-validate.sh
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
VAULT_TOKEN="$(vault login -method=gcp -token-only role=wireguard-hub type=gce)"; export VAULT_TOKEN
names="$(vault kv list -format=json kv/wireguard/peers 2>/dev/null | jq -r '.[]?' || true)"

claimed_ips=""      # mesh IPs already applied in this pass (VULN-011)
applied_keys=""     # peer keys the registry authorises (VULN-015)

for name in $names; do
  json="$(vault kv get -format=json "kv/wireguard/peers/$name" 2>/dev/null || true)"
  [ -n "$json" ] || continue
  pub="$(printf '%s' "$json" | jq -r '.data.data.public_key // empty')"
  ip="$(printf '%s' "$json"  | jq -r '.data.data.mesh_ip // empty')"
  psk="$(printf '%s' "$json" | jq -r '.data.data.psk // empty')"

  # The registry is writable by anything holding the wireguard-hub policy, so treat
  # every field as untrusted before it reaches `wg set`.
  vh_is_wg_key "$pub" || { echo "wg-sync: peer '$name' has a malformed public_key; skipping" >&2; continue; }
  vh_is_peer_mesh_ip "$ip" || { echo "wg-sync: peer '$name' has an invalid or reserved mesh_ip '$ip'; skipping" >&2; continue; }

  # allowed-ips is the mesh's authorisation boundary: two peers sharing an address
  # means the later `wg set` silently displaces the earlier peer's routing.
  case " $claimed_ips " in
    *" $ip "*) echo "wg-sync: mesh_ip '$ip' already claimed in this pass; skipping peer '$name'" >&2; continue ;;
  esac

  # A missing psk must not silently drop the mesh's second factor. Fail this peer
  # closed rather than configuring it without a preshared key.
  if [ -z "$psk" ]; then
    echo "wg-sync: peer '$name' has no psk; refusing to configure it without a preshared key" >&2
    continue
  fi

  wg set wg0 peer "$pub" preshared-key <(printf '%s' "$psk") allowed-ips "$ip/32"
  claimed_ips="$claimed_ips $ip"
  applied_keys="$applied_keys $pub"
done

# Converge: drop peers configured on the interface that the registry no longer lists.
# Without this, deleting a registry entry does not revoke anything until a reboot.
#
# Safe to remove unconditionally here: the hub's own /etc/wireguard/wg0.conf declares
# [Interface] only and no [Peer] sections, so every peer present on wg0 arrived through
# this reconcile. If a static peer is ever added to wg0.conf, it must be excluded here
# or this loop will delete it on the next run.
for existing in $(wg show wg0 peers 2>/dev/null || true); do
  case " $applied_keys " in
    *" $existing "*) ;;
    *) echo "wg-sync: removing peer no longer in the registry: $existing" >&2
       wg set wg0 peer "$existing" remove ;;
  esac
done

unset VAULT_TOKEN
SYNC
chmod 0755 /usr/local/bin/wg-sync-peers.sh

# Register a spoke in the mesh registry, apply it to the running hub, and echo
# back what the spoke needs. Called by a spoke's provisioner over IAP.
#   args:   <name> <public_key> <mesh_ip>
#   stdout: "hub_public_key <key>" then "psk <value>"
# Idempotent: an existing peer keeps its PSK across re-provisions.
cat > /usr/local/bin/wg-register-peer.sh <<'REG'
#!/usr/bin/env bash
set -euo pipefail
name="${1:?peer name required}"; pub="${2:?public key required}"; ip="${3:?mesh ip required}"
case "$name" in *[!a-z0-9-]*) echo "invalid peer name: $name" >&2; exit 1 ;; esac
. /usr/local/bin/lib/wg-validate.sh
vh_is_wg_key "$pub"       || { echo "invalid public key for peer '$name'" >&2; exit 1; }
vh_is_peer_mesh_ip "$ip"  || { echo "invalid or reserved mesh ip '$ip' for peer '$name'" >&2; exit 1; }
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
VAULT_TOKEN="$(vault login -method=gcp -token-only role=wireguard-hub type=gce)"; export VAULT_TOKEN

# Registration is idempotent for an IDENTICAL key and refused otherwise.
#
# Previously any caller could re-register an existing name: the script returned that
# peer's PSK on stdout and overwrote its public_key, so invoking it was a complete
# takeover of an established peer. Requiring the key to match makes the PSK disclosure
# conditional on already holding that peer's identity.
#
# The identical-key path must keep working: terraform_data.provision re-runs on any
# users.txt, alloy or probe/ change, and re-registers 'hetzner' with the key cloud-init
# generated once (it persists — see the `[ ! -f /etc/wireguard/wg0.key ]` guard).
existing_pub="$(vault kv get -field=public_key "kv/wireguard/peers/$name" 2>/dev/null || true)"
if [ -n "$existing_pub" ] && [ "$existing_pub" != "$pub" ]; then
  echo "ERROR: peer '$name' is already registered with a different public key." >&2
  echo "       Refusing to replace it or disclose its preshared key." >&2
  echo "       A genuinely rebuilt spoke must have its registry entry removed first:" >&2
  echo "         vault kv delete kv/wireguard/peers/$name" >&2
  unset VAULT_TOKEN
  exit 1
fi

# A mesh_ip may be held by exactly one name. The applier skips a duplicate claim,
# but that only decides which peer wins — the loser is still evicted, and the winner
# is chosen by lexical order of the registry, so a well-named attacker takes the
# address. Refusing the registration is what actually keeps the binding stable.
for existing_name in $(vault kv list -format=json kv/wireguard/peers 2>/dev/null \
                       | tr -d '[]", ' | grep -v '^$' || true); do
  [ "$existing_name" = "$name" ] && continue
  existing_ip="$(vault kv get -field=mesh_ip "kv/wireguard/peers/$existing_name" 2>/dev/null || true)"
  if [ "$existing_ip" = "$ip" ]; then
    echo "ERROR: mesh ip '$ip' is already registered to peer '$existing_name'." >&2
    echo "       Refusing to register '$name' on an address another peer holds." >&2
    unset VAULT_TOKEN
    exit 1
  fi
done

psk="$(vault kv get -field=psk "kv/wireguard/peers/$name" 2>/dev/null || true)"
[ -n "$psk" ] || psk="$(wg genpsk)"
vault kv put "kv/wireguard/peers/$name" public_key="$pub" mesh_ip="$ip" psk="$psk" >/dev/null
hub_pub="$(vault kv get -field=public_key kv/wireguard/hub)"
unset VAULT_TOKEN
/usr/local/bin/wg-sync-peers.sh   # apply to the running hub now, no wait for a reboot
printf 'hub_public_key %s\npsk %s\n' "$hub_pub" "$psk"
REG
chmod 0755 /usr/local/bin/wg-register-peer.sh

# Deregister a spoke: clear its mesh registry entry so a genuinely rebuilt spoke
# can register a fresh key + PSK. Called by a spoke's provisioner over IAP ONLY
# after it has detected a real rebuild (the cloud instance id changed) — the hub
# cannot verify that itself, so deletion stays an authorised act the operator's
# trusted provisioner drives, exactly as the manual `vault kv delete` did. Scoped
# to the wireguard-hub role (peer registry only), not admin. Idempotent: a no-op
# when the peer is absent (a first deploy). It does NOT sync the running hub, so
# the old peer keeps working until the follow-up register replaces it — a failed
# re-register never strands the mesh.
cat > /usr/local/bin/wg-deregister-peer.sh <<'DEREG'
#!/usr/bin/env bash
set -euo pipefail
name="${1:?peer name required}"
case "$name" in *[!a-z0-9-]*) echo "invalid peer name: $name" >&2; exit 1 ;; esac
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
VAULT_TOKEN="$(vault login -method=gcp -token-only role=wireguard-hub type=gce)"; export VAULT_TOKEN
# Deleting a non-existent key is a success here (the goal is "entry absent", and a first
# deploy has none). Only a real failure — above all a permission denial — must surface, so
# the caller's fallback message shows instead of a silent "success" that deletes nothing.
if ! err="$(vault kv delete "kv/wireguard/peers/$name" 2>&1)"; then
  if printf '%s' "$err" | grep -qiE 'permission denied|403'; then
    echo "ERROR: denied delete on kv/wireguard/peers/$name — the wireguard-hub policy has no" >&2
    echo "  'delete' on peers. On a snapshot-restored hub that grant predates the restore, so" >&2
    echo "  re-run bootstrap-vault.sh (fresh root token), or clear it by hand as admin:" >&2
    echo "    vault kv delete kv/wireguard/peers/$name" >&2
    unset VAULT_TOKEN
    exit 1
  fi
fi
unset VAULT_TOKEN
echo "deregistered peer '$name'"
DEREG
chmod 0755 /usr/local/bin/wg-deregister-peer.sh

# Fetch (or first-time generate) the hub key from Vault. Vault is local and, by
# this point in startup, unsealed (§6a restores it on a rebuild; a plain reboot
# auto-unseals via KMS). Auth is the box's own GCE identity via the scoped
# wireguard-hub gcp-auth role (no secret-id on disk), created in BOOTSTRAP.
# Guarded: on the first-ever deploy Vault is not bootstrapped yet, so the login
# fails and we defer wg0 to the next boot rather than aborting startup.
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
WG_HUB_KEY=""
if WG_TOKEN="$(vault login -method=gcp -token-only role=wireguard-hub type=gce 2>/dev/null)"; then
  export VAULT_TOKEN="$WG_TOKEN"
  WG_HUB_KEY="$(vault kv get -field=private_key kv/wireguard/hub 2>/dev/null || true)"
  if [ -z "$WG_HUB_KEY" ]; then
    WG_HUB_KEY="$(wg genkey)"
    vault kv put kv/wireguard/hub \
      private_key="$WG_HUB_KEY" \
      public_key="$(printf '%s' "$WG_HUB_KEY" | wg pubkey)" >/dev/null
  fi
  unset VAULT_TOKEN WG_TOKEN
fi

if [ -n "$WG_HUB_KEY" ]; then
  ( umask 077; printf '%s\n' "$WG_HUB_KEY" > "$WG_RUN_KEY" )
  printf '%s' "$WG_HUB_KEY" | wg pubkey > /etc/wireguard/wg0.pub   # non-secret, for inspection
  WG_HUB_KEY=""

  # Interface only; peers are added later by the mesh distribution step. The
  # private key is loaded from tmpfs at start, never inlined into this on-disk file.
  cat > /etc/wireguard/wg0.conf <<WGCONF
[Interface]
Address = ${WG_ADDR}
ListenPort = ${WG_PORT}
PostUp = wg set %i private-key ${WG_RUN_KEY}
WGCONF
  chmod 0600 /etc/wireguard/wg0.conf

  # A reboot clears /run, so wg0 must not auto-start before startup.sh rewrites
  # the key. ConditionPathExists makes the boot-time start SKIP (not fail) while
  # the key is absent; the explicit restart below brings it up once it is placed.
  mkdir -p /etc/systemd/system/wg-quick@wg0.service.d
  cat > /etc/systemd/system/wg-quick@wg0.service.d/10-runkey.conf <<DROPIN
[Unit]
ConditionPathExists=${WG_RUN_KEY}
DROPIN

  # Hub routes spoke-to-spoke traffic over the mesh.
  echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-wireguard-forward.conf
  sysctl -p /etc/sysctl.d/99-wireguard-forward.conf

  # The hub keeps its key in tmpfs, outside the /etc/wireguard the `wg` AppArmor profile
  # allows (os-baseline.sh explains the profile).
  osb_wg_apparmor "${WG_RUN_KEY}"

  systemctl daemon-reload
  systemctl enable wg-quick@wg0
  systemctl restart wg-quick@wg0

  # Re-add every registered spoke from the Vault registry. Non-fatal: an empty
  # registry (no spokes yet) or a transient Vault hiccup must not abort startup,
  # since wg0 itself is already up.
  /usr/local/bin/wg-sync-peers.sh || echo "WireGuard hub: peer reconcile deferred (empty registry or Vault not ready)."

  # MSS clamp for TCP the hub FORWARDS between mesh peers (laptop or spoke to a
  # spoke). Large segments black-hole when path-MTU discovery fails across the
  # tunnel; clamping the SYN's MSS to the path MTU fixes it. Applied here (not as a
  # wg-quick PostUp) and idempotently (-C guard), so it never gates the hub's wg0
  # bringup — a broken clamp must not take the whole mesh down.
  iptables -t mangle -C FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
    || iptables -t mangle -A FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu \
    || echo "WireGuard hub: MSS clamp not applied (iptables unavailable); large forwarded segments may need PMTU."
else
  echo "WireGuard hub: Vault not bootstrapped yet (wireguard-hub role/kv absent); deferring wg0 to the next boot after BOOTSTRAP."
fi

# ── rsyslog hygiene (do this before shipping logs anywhere) ───────────────────
# GCE's stock /etc/rsyslog.d/90-google.conf routes `daemon,kern.*` to /dev/console,
# which on this image is console=ttyS0,115200. A 115200-baud serial line cannot absorb
# the daemon-facility rate, so the omfile action suspends and resumes continuously —
# ~22 events a minute — and because those notices are themselves daemon-facility they
# feed the loop. Measured before this change: 44% of everything the node shipped to
# Loki was that churn, i.e. we were paying Grafana Cloud to store rsyslog complaining
# about rsyslog. Narrowing to err+ keeps what the rule is actually for (Google's own
# comment: "logging information in case of an unexpected crash during boot") — a panic
# is crit/emerg and still reaches the serial console — while dropping the chatter.
#
# The ufw and mail rules go too: ufw is inactive on this box and there is no MTA, so
# neither target ever receives a message and neither file is ever created.
#
# Idempotent (each edit is guarded by a match on the un-edited form) and never fatal:
# log hygiene must not gate the control-plane boot, so nothing here is allowed to trip
# `set -e` — the same lesson as the Alloy install below.
RSYSLOG_CHANGED=0
if [ -f /etc/rsyslog.d/90-google.conf ] && grep -q '^daemon,kern\.\* /dev/console' /etc/rsyslog.d/90-google.conf; then
  sed -i 's|^daemon,kern\.\* /dev/console|daemon,kern.err /dev/console|' /etc/rsyslog.d/90-google.conf && RSYSLOG_CHANGED=1
fi
if [ -f /etc/rsyslog.d/20-ufw.conf ] && grep -q '^:msg,contains,"\[UFW " ' /etc/rsyslog.d/20-ufw.conf; then
  sed -i 's|^:msg,contains,"\[UFW " |#:msg,contains,"[UFW " |' /etc/rsyslog.d/20-ufw.conf && RSYSLOG_CHANGED=1
fi
if [ -f /etc/rsyslog.d/50-default.conf ] && grep -qE '^mail\.' /etc/rsyslog.d/50-default.conf; then
  sed -i -E 's|^(mail\.[a-z*]+[[:space:]])|#\1|' /etc/rsyslog.d/50-default.conf && RSYSLOG_CHANGED=1
fi
if [ "$RSYSLOG_CHANGED" = "1" ]; then
  # Validate before restarting: a syntax error here would take the box's logging down,
  # including the audit trail, which is worse than the flap being fixed.
  if rsyslogd -N1 >/dev/null 2>&1; then
    systemctl restart rsyslog || echo "rsyslog: restart failed after config edit; check journalctl -u rsyslog" >&2
  else
    echo "rsyslog: edited config failed validation; NOT restarting (flap persists, logging intact)" >&2
  fi
fi

# ── Control-plane log shipper: Grafana Alloy → Loki ───────────────────────────
# Ships journald to Grafana Cloud Loki so control-plane behaviour is queryable
# centrally alongside the data-plane nodes: Vault's audit records (its syslog audit
# device lands them in journald), the SPIRE server, the WireGuard hub, and sshd.
# Fully best-effort and guarded: nothing here can gate the control-plane boot, and it
# stays dormant until the operator sets alloy-sha256 (empty = disabled). Credentials
# are fetched at runtime via the box's own GCE identity (gcp-auth role 'alloy', policy
# read kv/gcp/grafana) — no secret on disk, matching the rest of the control plane.
ALLOY_VERSION="$(md instance/attributes/alloy-version || true)"
ALLOY_SHA256="$(md instance/attributes/alloy-sha256 || true)"
if [ -n "$ALLOY_SHA256" ]; then
  # Install when the binary is missing OR is not the pinned version: an install-if-missing
  # check never applies a pin bump to a box that already has Alloy, even across reboots.
  # The `|| true` keeps a missing binary or unparseable output from tripping `set -e`.
  ALLOY_INSTALLED="$(alloy --version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  ALLOY_UPGRADED=""
  if [ "$ALLOY_INSTALLED" != "$ALLOY_VERSION" ]; then
    # apt-daily.service and unattended-upgrades hold the dpkg lock for a minute or more at
    # a time, and this landed inside exactly that window once (2026-09-04): the install
    # failed, `unzip` stayed absent, and the then-unguarded extraction below returned
    # non-zero — which under this script's `set -e` aborted the WHOLE startup script, not
    # just the shipper. Wait for the lock rather than racing it, re-test for the binary
    # afterwards, and let every step here fail soft. The comment above promises this
    # section cannot gate the control plane; these guards are what make that true.
    if ! command -v unzip >/dev/null 2>&1; then
      apt-get -o DPkg::Lock::Timeout=180 install -y -qq unzip >/dev/null 2>&1 || true
    fi
    AZIP="alloy-linux-amd64.zip"
    # Disk-backed work dir: on Ubuntu 26.04 /tmp is a tmpfs capped at half of this box's
    # ~1 GB RAM, too small for the zip plus the extracted binary, and every byte there is
    # memory Vault needs.
    AWORK="$(umask 077; mktemp -d /var/tmp/alloy-install.XXXXXXXX)"
    if ! command -v unzip >/dev/null 2>&1; then
      echo "alloy: unzip unavailable (dpkg lock held?); control-plane log shipper not installed" >&2
    elif curl -fsSL -o "$AWORK/$AZIP" "https://github.com/grafana/alloy/releases/download/${ALLOY_VERSION}/${AZIP}" \
       && echo "${ALLOY_SHA256}  $AWORK/$AZIP" | sha256sum -c - >/dev/null; then
      if ( cd "$AWORK" && unzip -oq "$AZIP" && install -m 0755 alloy-linux-amd64 /usr/local/bin/alloy ); then
        ALLOY_UPGRADED=1
      else
        echo "alloy: extraction failed; control-plane log shipper not installed" >&2
      fi
    else
      echo "alloy: download or checksum failed; control-plane log shipper not installed" >&2
    fi
    rm -rf "$AWORK"
  fi

  if command -v alloy >/dev/null 2>&1; then
    id alloy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/alloy --shell /usr/sbin/nologin alloy
    usermod -aG systemd-journal alloy 2>/dev/null || true   # read the journal (Vault audit, spire, sshd)
    install -d -o alloy -g alloy -m 0750 /var/lib/alloy
    mkdir -p /etc/alloy

    cat > /etc/alloy/config.alloy <<'ALLOYCFG'
// Control-plane log shipper. journald carries Vault (syslog audit device), the SPIRE
// server, the WireGuard hub and sshd; all forwarded to Grafana Cloud Loki.
// The rules below are consumed by loki.source.journal's `relabel_rules` argument, NOT
// forwarded. Journal fields arrive as internal __journal_* labels, and Alloy drops every
// __-prefixed label before handing entries to `forward_to` — so a loki.relabel component
// chained downstream sees none of them and silently produces nothing. That is exactly what
// happened here: Loki held only {job, node} and every unit/level panel read "No data".
// forward_to = [] is deliberate and is what the upstream example specifies.
loki.relabel "journal" {
  forward_to = []
  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
  }
  rule {
    source_labels = ["__journal_priority_keyword"]
    target_label  = "level"
  }
}
loki.source.journal "journal" {
  forward_to    = [loki.write.grafana_cloud.receiver]
  relabel_rules = loki.relabel.journal.rules
  labels        = { job = "systemd-journal" }
  max_age       = "12h"
}
loki.write "grafana_cloud" {
  external_labels = { node = "gcp" }
  endpoint {
    url = sys.env("GRAFANA_LOKI_URL")
    basic_auth {
      username = sys.env("GRAFANA_LOKI_USER")
      password = sys.env("GRAFANA_KEY")
    }
  }
}
ALLOYCFG

    cat > /usr/local/bin/gcp-alloy-fetch.sh <<'FETCH'
#!/usr/bin/env bash
# Fetch the Grafana Cloud Loki push credential from local Vault via the box's GCE
# identity and render Alloy's EnvironmentFile. Fails (retried by systemd) until Vault
# is bootstrapped and the gcp-auth 'alloy' role exists.
set -euo pipefail
export VAULT_ADDR="https://127.0.0.1:8200" VAULT_CACERT="/opt/vault/tls/vault.crt"
TOKEN="$(vault login -method=gcp -token-only role=alloy type=gce)"
export VAULT_TOKEN="$TOKEN"
LURL="$(vault kv get -field=loki_url  kv/gcp/grafana)"
LUSER="$(vault kv get -field=loki_user kv/gcp/grafana)"
LKEY="$(vault kv get -field=api_key   kv/gcp/grafana)"
unset VAULT_TOKEN
# Shape-check before writing the EnvironmentFile: a newline in a value would declare a
# further environment variable that systemd would hand to Alloy.
case "$LURL" in https://*) ;; *) echo "gcp-alloy-fetch: bad loki_url" >&2; exit 1 ;; esac
printf '%s' "$LUSER" | grep -qE '^[A-Za-z0-9._@-]+$'   || { echo "gcp-alloy-fetch: bad loki_user" >&2; exit 1; }
printf '%s' "$LKEY"  | grep -qE '^[A-Za-z0-9._=+/-]+$' || { echo "gcp-alloy-fetch: bad api_key"   >&2; exit 1; }
install -d -m 0750 /run/gcp-alloy
umask 077
{
  printf 'GRAFANA_LOKI_URL=%s\n'  "$LURL"
  printf 'GRAFANA_LOKI_USER=%s\n' "$LUSER"
  printf 'GRAFANA_KEY=%s\n'       "$LKEY"
} > /run/gcp-alloy/grafana.env
chgrp alloy /run/gcp-alloy/grafana.env && chmod 0640 /run/gcp-alloy/grafana.env
FETCH
    chmod 0755 /usr/local/bin/gcp-alloy-fetch.sh

    cat > /etc/systemd/system/gcp-alloy-fetch.service <<'EOF'
[Unit]
Description=Fetch Grafana Loki credential for control-plane Alloy
After=vault.service network-online.target
Wants=network-online.target
# No start-rate limit: the fetch retries for as long as it takes Vault to be bootstrapped
# and the gcp-auth 'alloy' role to exist, and must not be limiter-killed first. This key
# belongs in [Unit] (systemd >= 229); in [Service] it is an unknown key and ignored.
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/gcp-alloy-fetch.sh
# Retry until Vault is bootstrapped and the gcp-auth 'alloy' role exists.
Restart=on-failure
RestartSec=30
[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/alloy.service <<'EOF'
[Unit]
Description=Grafana Alloy (control-plane log shipper)
After=gcp-alloy-fetch.service network-online.target
Wants=network-online.target
Requires=gcp-alloy-fetch.service
[Service]
User=alloy
Group=alloy
EnvironmentFile=/run/gcp-alloy/grafana.env
ExecStart=/usr/local/bin/alloy run --storage.path=/var/lib/alloy --server.http.listen-addr=127.0.0.1:12345 --server.http.enable-pprof=false /etc/alloy/config.alloy
Restart=always
RestartSec=15
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/alloy
[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now gcp-alloy-fetch.service 2>/dev/null || true
    systemctl enable --now alloy.service 2>/dev/null || true
    # The unit is enabled, so systemd may already be running the previous binary by the time
    # this replaces it; `enable --now` does not restart a running service.
    if [ -n "$ALLOY_UPGRADED" ]; then
      systemctl try-restart alloy.service 2>/dev/null || true
    fi
  fi
fi
