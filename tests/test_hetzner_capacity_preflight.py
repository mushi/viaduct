"""A Hetzner rebuild must fail at plan time when the location is sold out of the server type.

`-replace` deletes the old server before creating the new one. If Hetzner then has no
stock, the node is gone until stock returns. The precondition on hcloud_server reads
Hetzner's per-location availability at plan time, so the plan fails while the old server
still runs. These checks keep it wired to the same server type and location the server
uses, and keep it on by default.
"""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MAIN = (REPO_ROOT / "main.tf").read_text()
VARIABLES = (REPO_ROOT / "variables.tf").read_text()


def block(text, header):
    """The body of the first block whose opening line matches header (brace-balanced)."""
    m = re.search(header, text)
    assert m, header
    i = text.index("{", m.start())
    depth = 0
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[i:j + 1]
    raise AssertionError(f"unbalanced block: {header}")


SERVER = block(MAIN, r'resource "hcloud_server" "conduit"')
DATA = block(MAIN, r'data "hcloud_server_type" "conduit"')
PRECONDITION = block(SERVER, r"precondition\s*\{")


class CapacityPreflightTest(unittest.TestCase):
    def test_server_and_check_use_one_server_type(self):
        self.assertRegex(SERVER, r"(?m)^\s*server_type\s*=\s*local\.hetzner_server_type\s*$")
        self.assertRegex(DATA, r"(?m)^\s*name\s*=\s*local\.hetzner_server_type\s*$")
        self.assertRegex(MAIN, r'(?m)^\s*hetzner_server_type\s*=\s*"[a-z0-9]+"\s*$')

    def test_check_reads_the_servers_location_and_availability(self):
        self.assertRegex(SERVER, r"(?m)^\s*location\s*=\s*var\.location\s*$")
        self.assertIn("data.hcloud_server_type.conduit.locations", PRECONDITION)
        self.assertRegex(PRECONDITION, r"l\.name\s*==\s*var\.location\s*&&\s*l\.available")

    def test_check_is_on_by_default_and_only_skipped_on_request(self):
        var = block(VARIABLES, r'variable "hetzner_capacity_check"')
        self.assertRegex(var, r"(?m)^\s*default\s*=\s*true\s*$")
        self.assertRegex(PRECONDITION, r"condition\s*=\s*!var\.hetzner_capacity_check\s*\|\|")

    def test_error_says_nothing_was_changed(self):
        self.assertIn("Nothing has been changed", PRECONDITION)


if __name__ == "__main__":
    unittest.main()
