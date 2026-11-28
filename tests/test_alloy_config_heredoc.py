"""The Alloy config heredoc must expand only the validated Vault values, nothing else.

aws/k8s/20-alloy.yaml renders config.alloy with an unquoted `<<CFG` heredoc so that the
five values fetched from Vault (and validated just above it) are interpolated. In an
unquoted heredoc the shell also runs backticks and $(...) as commands, so any of those in
the config text, comments included, executes in the init container at render time.
"""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ALLOY = REPO_ROOT / "aws" / "k8s" / "20-alloy.yaml"
VALIDATED = {"URL", "U", "K", "LURL", "LU"}


def heredoc_body() -> str:
    m = re.search(r"cat > /rendered/config\.alloy <<CFG\n(.*?)^\s*CFG\s*$",
                  ALLOY.read_text(), re.S | re.M)
    if not m:
        raise AssertionError("could not locate the config.alloy heredoc in 20-alloy.yaml")
    return m.group(1)


class AlloyConfigHeredocTest(unittest.TestCase):
    def test_no_command_substitution(self):
        body = heredoc_body()
        self.assertNotIn("`", body, "a backtick in the unquoted heredoc runs as a command")
        self.assertNotIn("$(", body, "$(...) in the unquoted heredoc runs as a command")

    def test_expands_only_validated_values(self):
        names = set(re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", heredoc_body()))
        self.assertEqual(names - VALIDATED, set(),
                         "the heredoc expands a variable that the vh_check gate did not validate")


if __name__ == "__main__":
    unittest.main()
