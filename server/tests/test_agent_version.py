import hashlib
import os
import tempfile
import unittest

from app.services import agent_version
from tests.helpers import override


class InstallerHashTests(unittest.TestCase):
    def test_hash_ignores_crlf_and_follows_changes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "install.sh")
            with open(path, "wb") as fh:
                fh.write(b"#!/usr/bin/env bash\r\necho uno\r\n")
            with override(agent_installer_path=path):
                lf = hashlib.sha256(b"#!/usr/bin/env bash\necho uno\n").hexdigest()
                self.assertEqual(agent_version.installer_sha256(), lf)  # igual que en GitHub (LF)
                with open(path, "wb") as fh:
                    fh.write(b"#!/usr/bin/env bash\necho dos, mas largo\n")
                self.assertEqual(agent_version.installer_sha256(),
                                 hashlib.sha256(b"#!/usr/bin/env bash\necho dos, mas largo\n").hexdigest())

    def test_missing_file(self):
        with override(agent_installer_path="/no/existe/install.sh"):
            self.assertIsNone(agent_version.installer_sha256())


if __name__ == "__main__":
    unittest.main()
