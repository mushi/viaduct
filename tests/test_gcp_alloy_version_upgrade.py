"""The GCP control plane must apply an Alloy pin bump to a box that already runs Alloy.

gcp/scripts/startup.sh installed Alloy only `if ! command -v alloy`, so a box that already had
Alloy kept its old version forever, across reboots: pins.json moved Alloy to v1.22.0 while the
control plane kept running v1.21.3. The install now runs when the installed version differs
from the pinned one, and a successful upgrade restarts the already-running service.

These tests extract the install-decision block from startup.sh and run it against stubbed
`alloy`, `curl`, `unzip`, `install` and `apt-get`, so they exercise the emitted script.
"""

import hashlib
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STARTUP = REPO_ROOT / "gcp" / "scripts" / "startup.sh"
PINNED = "v1.22.0"


def install_block() -> str:
    """From the installed-version probe through the end of the download/install branch."""
    text = STARTUP.read_text()
    m = re.search(r"^  ALLOY_INSTALLED=.*?^    rm -rf \"\$AWORK\"\n  fi\n", text, re.S | re.M)
    if not m:
        raise AssertionError("could not locate the Alloy install block in gcp/scripts/startup.sh")
    return m.group(0)


def run(tmp: str, installed_version):
    binp = Path(tmp) / "bin"; binp.mkdir()
    log = Path(tmp) / "calls.log"
    zip_bytes = b"fake alloy zip"
    (Path(tmp) / "payload").write_bytes(zip_bytes)
    if installed_version is not None:
        (binp / "alloy").write_text(
            f"#!/usr/bin/env bash\necho 'alloy, version {installed_version} (branch: HEAD, revision: x)'\n")
    (binp / "curl").write_text(
        '#!/usr/bin/env bash\necho curl >> "%s"\n'
        'while [ $# -gt 0 ]; do [ "$1" = "-o" ] && { cp "%s" "$2"; shift; }; shift; done\n' % (log, Path(tmp) / "payload"))
    (binp / "unzip").write_text('#!/usr/bin/env bash\n: > alloy-linux-amd64\n')
    (binp / "install").write_text('#!/usr/bin/env bash\necho "install $*" >> "%s"\n' % log)
    (binp / "apt-get").write_text("#!/usr/bin/env bash\nexit 0\n")
    (binp / "mktemp").write_text('#!/usr/bin/env bash\nmkdir -p "%s/work"; echo "%s/work"\n' % (tmp, tmp))
    for f in binp.iterdir():
        f.chmod(0o755)
    script = ("set -e\n"
              f'ALLOY_VERSION="{PINNED}"\n'
              f'ALLOY_SHA256="{hashlib.sha256(zip_bytes).hexdigest()}"\n'
              + install_block() +
              'echo "UPGRADED=${ALLOY_UPGRADED}"\n')
    # Stubs first, then the system dirs (sha256sum is in /sbin on macOS, /usr/bin on Linux);
    # the caller's own PATH is left out so no real `alloy` can leak in.
    env = dict(os.environ, PATH=f"{binp}:/usr/bin:/bin:/usr/sbin:/sbin")
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)
    proc.calls = log.read_text().splitlines() if log.exists() else []
    return proc


class AlloyVersionUpgradeTest(unittest.TestCase):
    def test_pinned_version_already_installed_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run(tmp, PINNED)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.calls, [], "re-downloaded although the pinned version is installed")
            self.assertIn("UPGRADED=\n", p.stdout)

    def test_older_installed_version_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run(tmp, "v1.21.3")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("curl", p.calls, "a pin bump was not applied to an existing install")
            self.assertTrue(any(c.startswith("install") and "/usr/local/bin/alloy" in c for c in p.calls))
            self.assertIn("UPGRADED=1", p.stdout)

    def test_missing_binary_is_installed_without_tripping_set_e(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = run(tmp, None)
            self.assertEqual(p.returncode, 0, f"set -e aborted with no alloy on PATH: {p.stderr}")
            self.assertIn("curl", p.calls)
            self.assertIn("UPGRADED=1", p.stdout)

    def test_upgrade_restarts_the_running_service(self):
        text = STARTUP.read_text()
        enable = text.index("systemctl enable --now alloy.service")
        restart = text.find("systemctl try-restart alloy.service", enable)
        self.assertNotEqual(restart, -1, "an upgraded binary is never picked up by the running service")
        self.assertIn('if [ -n "$ALLOY_UPGRADED" ]', text[enable:restart])


if __name__ == "__main__":
    unittest.main()
