"""Security test: VULN-020 — refresh-aws-certrole must validate before writing a Vault CA.

CWE-863. refresh-aws-certrole.sh takes a trust domain as $1, pulls whatever
`spire-server bundle list -id spiffe://$TD` returns, and writes it straight into
auth/cert/certs/aws-vault-agent — a Vault cert-auth role granting the aws-workload
policy. The only check was `-s` (non-empty), and $TD also lands in allowed_uri_sans.

The script is emitted from gcp/scripts/startup.sh as a heredoc; these tests extract it
and execute it against stubs so they exercise the emitted script.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STARTUP = REPO_ROOT / "gcp" / "scripts" / "startup.sh"

VALID_PEM = subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.devnull,
     "-days", "1", "-subj", "/CN=ca"], capture_output=True, text=True).stdout


def certrole_script() -> str:
    text = STARTUP.read_text()
    m = re.search(r"cat > /usr/local/bin/refresh-aws-certrole\.sh <<'CERTROLE'\n(.*?)^CERTROLE$",
                  text, re.S | re.M)
    if not m:
        raise AssertionError("could not locate the refresh-aws-certrole.sh heredoc")
    return m.group(1)


def run_certrole(tmp: str, td: str, bundle_out: str) -> subprocess.CompletedProcess:
    binp = Path(tmp) / "bin"; binp.mkdir()
    marker = Path(tmp) / "vault_write"
    (binp / "curl").write_text("#!/usr/bin/env bash\necho stub\n")
    (binp / "spire-server").write_text(
        "#!/usr/bin/env bash\ncat <<'PEMEOF'\n%s\nPEMEOF\n" % bundle_out)
    (binp / "vault").write_text(
        '#!/usr/bin/env bash\n'
        'if [ "$1" = "write" ]; then\n'
        '  case "$2" in auth/cert/certs/*) : > "%s" ;; esac\n'
        '  echo stub-token\n'
        'fi\nexit 0\n' % marker)
    for f in binp.iterdir():
        f.chmod(0o755)
    (Path(tmp) / "secret-id").write_text("x")

    script = certrole_script().replace("/opt/vault-certrole/secret-id", str(Path(tmp) / "secret-id"))
    env = dict(os.environ, PATH=f"{binp}:{os.environ['PATH']}")
    proc = subprocess.run(["bash", "-c", script, "_", td],
                          capture_output=True, text=True, env=env, timeout=60)
    proc.wrote_cert_role = marker.exists()
    return proc


class CertRoleRefreshTest(unittest.TestCase):
    def test_rejects_an_unexpected_trust_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run_certrole(tmp, "attacker.example", VALID_PEM)
            self.assertFalse(
                p.wrote_cert_role,
                "an arbitrary trust domain was accepted: its bundle becomes a Vault "
                "client CA and its name lands in allowed_uri_sans",
            )

    def test_rejects_a_non_pem_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run_certrole(tmp, "viaduct.aws", "not a certificate at all")
            self.assertFalse(
                p.wrote_cert_role,
                "a bundle that is not a parseable certificate was written into "
                "auth/cert/certs/aws-vault-agent",
            )

    def test_accepts_the_federated_domain_with_a_real_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run_certrole(tmp, "viaduct.aws", VALID_PEM)
            self.assertTrue(
                p.wrote_cert_role,
                f"the legitimate refresh must still work (rc={p.returncode}, "
                f"stderr={p.stderr[:200]})",
            )


def unit_file(name: str) -> str:
    """The body of a systemd unit heredoc written by startup.sh."""
    text = STARTUP.read_text()
    m = re.search(r"cat > /etc/systemd/system/%s <<'EOF'\n(.*?)^EOF$" % re.escape(name),
                  text, re.S | re.M)
    if not m:
        raise AssertionError(f"startup.sh does not write /etc/systemd/system/{name}")
    return m.group(1)


class CertRoleRotationTimerTest(unittest.TestCase):
    """The role pins the AWS SPIRE CA, which rotates every 168h; a refresh that runs only
    after an AWS rebuild leaves the role stale a week later and AWS workloads lose Vault."""

    def test_service_refreshes_the_aws_trust_domain(self):
        svc = unit_file("refresh-aws-certrole.service")
        self.assertRegex(svc, r"(?m)^Type=oneshot$")
        self.assertRegex(svc, r"(?m)^ExecStart=/usr/local/bin/refresh-aws-certrole\.sh viaduct\.aws$")

    def test_timer_runs_well_inside_the_ca_ttl(self):
        timer = unit_file("refresh-aws-certrole.timer")
        self.assertRegex(timer, r"(?m)^OnCalendar=daily$",
                         "the refresh must run far more often than the 168h CA rotation")
        self.assertRegex(timer, r"(?m)^Persistent=true$",
                         "a run missed while the node was down must catch up at boot")

    def test_timer_follows_whether_an_aws_node_is_configured(self):
        m = re.search(r'(?m)^if \[ -n "\$AWS_SPIRE_IP" \]; then\n'
                      r"  systemctl enable --now refresh-aws-certrole\.timer\n.*?^fi$",
                      STARTUP.read_text(), re.S)
        self.assertIsNotNone(m, "the timer is not conditional on AWS_SPIRE_IP")
        for ip, verb in (("10.99.0.3", "enable"), ("", "disable")):
            with self.subTest(aws_spire_ip=ip):
                out = subprocess.run(["bash", "-euc", 'systemctl() { echo "$*"; }\n' + m.group(0)],
                                     env={**os.environ, "AWS_SPIRE_IP": ip},
                                     capture_output=True, text=True, check=True).stdout
                self.assertEqual(out.strip(), f"{verb} --now refresh-aws-certrole.timer")


if __name__ == "__main__":
    unittest.main()
