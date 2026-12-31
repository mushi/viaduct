"""The runbook has to stay executable without looking anything up.

It now carries the operational consequences of the 46-finding remediation: the
commands that unstick a fail-closed apply, the pins to refresh, the gauges to alert
on, and the two wrapped commands the `ops` account has left. Every one of those is
a claim about code elsewhere in the repo, and a runbook whose commands have quietly
stopped matching is worse than no runbook — an operator follows it under pressure.

These assert the claims against their sources. They are cheap and they fail loudly
the moment a rename drifts.
"""

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = REPO_ROOT / "docs" / "RUNBOOK.md"
TPL = REPO_ROOT / "cloud-init.yaml.tpl"
GUARDRAIL = REPO_ROOT / "aws" / "scripts" / "egress-guardrail.sh"
GUARDS = REPO_ROOT / "scripts" / "lib" / "provision-guards.sh"
PROVISION = REPO_ROOT / "scripts" / "provision.sh"
CHECKSUMS = REPO_ROOT / "scripts" / "get-checksums.sh"
ALLOY = REPO_ROOT / "aws" / "k8s" / "20-alloy.yaml"
GCP_STARTUP = REPO_ROOT / "gcp" / "scripts" / "startup.sh"
ROOT_VARS = REPO_ROOT / "variables.tf"
AWS_VARS = REPO_ROOT / "aws" / "variables.tf"
PINS = REPO_ROOT / "pins.json"


class RunbookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = RUNBOOK.read_text()

    def test_it_was_read(self):
        """Anchor: an empty file would satisfy every assertNotIn below."""
        self.assertGreater(len(self.text), 5000)
        for heading in ("## If an apply or boot stops", "## Routine maintenance",
                        "## Alerts", "## Day-to-day on the Hetzner node"):
            self.assertIn(heading, self.text, f"{heading} is missing")

    def test_every_aws_output_the_runbook_reads_exists(self):
        names = set(re.findall(r"terraform output -raw ([a-z_]+)", self.text))
        self.assertTrue(names, "anchor: no terraform output commands found")
        outputs = (REPO_ROOT / "aws" / "outputs.tf").read_text()
        for name in names:
            with self.subTest(output=name):
                self.assertIn(f'output "{name}"', outputs,
                              f"the runbook reads terraform output {name}, which aws/ does not define")

    def test_the_host_key_reset_variable_exists(self):
        self.assertIn("VIADUCT_HOST_KEY_RESET=1", self.text)
        self.assertIn("VIADUCT_HOST_KEY_RESET",
                      PROVISION.read_text() + GUARDS.read_text(),
                      "the runbook names an env var no script reads")

    def test_every_alert_gauge_is_actually_emitted(self):
        body = GUARDRAIL.read_text()
        for gauge in re.findall(r"`(aws_[a-z_]+)\s*==", self.text):
            with self.subTest(gauge=gauge):
                self.assertIn(gauge, body,
                              f"the runbook tells the operator to alert on {gauge}, "
                              f"which the guardrail never publishes")

    def test_the_pins_procedure_points_at_pins_json(self):
        block = self.text[self.text.index("## Routine maintenance"):]
        block = block[: block.index("## Alerts")]
        self.assertIn("`pins.json`", block, "the runbook does not say where pins live")
        self.assertIn("get-checksums.sh --write", block, "the runbook does not say how to record new digests")
        self.assertTrue(PINS.exists(), "the runbook points at pins.json, which does not exist")

    def test_get_checksums_checks_every_digest_in_pins_json(self):
        """The runbook says the script re-derives every digest; make that true."""
        script = CHECKSUMS.read_text()
        pins = json.loads(PINS.read_text())
        for component, entry in pins.items():
            if component in ("$comment", "images", "ubuntu", "vault"):
                continue
            digests = entry.get("sha256") or entry.get("installer_sha256")
            keys = [None] if isinstance(digests, str) else list(digests)
            field = "installer_sha256" if "installer_sha256" in entry else "sha256"
            for key in keys:
                path = f".{component}.{field}" + (f'["{key}"]' if key else "")
                with self.subTest(pin=path):
                    self.assertIn(path, script, f"get-checksums.sh never checks {path}")
        self.assertIn(".images | keys[]", script, "get-checksums.sh does not check the image digests")
        self.assertIn("apt.releases.hashicorp.com", script, "get-checksums.sh does not check the Vault apt version")

    def test_the_control_plane_upgrade_matches_the_boot_script(self):
        """The section exists because the boot script never upgrades these; its commands read
        instance metadata, paths and units that live in gcp/."""
        start = self.text.index("## Upgrading Vault and SPIRE on the running control plane")
        block = self.text[start: self.text.index("\n## ", start + 1)]
        boot = GCP_STARTUP.read_text()
        metadata = (REPO_ROOT / "gcp" / "main.tf").read_text()
        for binary in ("vault", "spire-server"):
            with self.subTest(binary=binary):
                self.assertIn(f"if ! command -v {binary} >/dev/null", boot,
                              f"{binary} is no longer install-if-missing; the manual steps are out of date")
        for key in set(re.findall(r"\$\(md ([a-z0-9-]+)\)", block)):
            with self.subTest(metadata=key):
                self.assertRegex(metadata, rf"(?m)^\s*{key}\s*=", f"the instance has no metadata key {key}")
        for unit in ("vault-snapshot.service", "gcp-alloy-fetch.service"):
            with self.subTest(unit=unit):
                self.assertIn(unit, block)
                self.assertIn(f"/etc/systemd/system/{unit}", boot)
        for path in ("/opt/vault/tls/vault.crt", "/usr/local/bin/spire-server"):
            with self.subTest(path=path):
                self.assertIn(path, block)
                self.assertIn(path, boot)

    def test_the_ops_unit_allowlist_matches_the_wrapper(self):
        m = re.search(r'ALLOWED="([^"]+)"', TPL.read_text())
        self.assertIsNotNone(m, "the ops-journal allowlist vanished")
        for unit in m.group(1).split():
            with self.subTest(unit=unit):
                self.assertIn(unit, self.text,
                              f"unit {unit} is accepted by ops-journal but the runbook "
                              f"does not list it, so an operator cannot know to use it")

    def test_the_ops_commands_exist(self):
        tpl = TPL.read_text()
        for cmd in ("ops-journal", "ops-wg-status"):
            with self.subTest(cmd=cmd):
                self.assertIn(f"sudo {cmd}", self.text)
                self.assertIn(f"- path: /usr/local/bin/{cmd}", tpl,
                              f"the runbook documents {cmd}, which is never installed")

    def test_the_port_forward_target_matches_the_manifest(self):
        # Read the namespace out of BOTH sides rather than pinning it here: Alloy moved from
        # `viaduct` to `viaduct-obs` (Pod Security baseline forbids its hostPath mounts), and
        # a hardcoded name turns that into a test failure instead of catching the thing the
        # test is for — the runbook and the manifest drifting apart.
        m = re.search(r"port-forward deploy/alloy 12345:12345", self.text)
        self.assertIsNotNone(m, "the runbook no longer documents how to reach Alloy's UI")
        runbook_ns = re.search(r"kubectl -n (\S+) port-forward deploy/alloy", self.text)
        self.assertIsNotNone(runbook_ns, "the port-forward command names no namespace")
        manifest_ns = re.search(r"metadata: \{ name: alloy, namespace: (\S+) \}",
                                ALLOY.read_text())
        self.assertIsNotNone(manifest_ns, "20-alloy.yaml has no alloy Deployment")
        self.assertEqual(runbook_ns.group(1), manifest_ns.group(1),
                         "the runbook port-forwards deploy/alloy in a different namespace "
                         "than the one the manifest deploys it into")
        self.assertIn("--server.http.listen-addr=127.0.0.1:12345", ALLOY.read_text(),
                      "the runbook says the UI is loopback-only; the manifest disagrees")

    def test_the_audit_log_path_matches(self):
        self.assertIn("/var/log/vault/audit.log", self.text)
        self.assertIn("/var/log/vault/audit.log", GCP_STARTUP.read_text())

    def test_the_fail_closed_messages_are_real_strings(self):
        """Each row tells the operator to match a message. It has to be emitted."""
        sources = "".join(p.read_text() for p in
                          (TPL, GCP_STARTUP, PROVISION, GUARDS,
                           REPO_ROOT / "scripts" / "fetch-hetzner-secrets.sh"))
        for phrase in ("already registered with a different public key",
                       "already registered to peer",
                       "does not contain a UUID",
                       "could not determine a public IPv4"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, self.text, f"{phrase!r} left the runbook")
                self.assertIn(phrase, sources,
                              f"the runbook tells the operator to match {phrase!r}, "
                              f"which nothing emits any more")


if __name__ == "__main__":
    unittest.main()
