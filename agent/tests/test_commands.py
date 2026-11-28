"""Comandos del panel: cambio de modo del WAF."""

import os
import unittest
from unittest import mock

import support  # noqa: F401

try:
    import commands  # importa discovery, que usa pwd (solo Linux)
except ImportError:
    commands = None


@unittest.skipIf(commands is None, "commands importa discovery (solo Linux)")
class WafModeTests(unittest.TestCase):
    def run_cmd(self, payload, exists=True, result=(True, "Modo del WAF: bloqueo.")):
        with mock.patch.object(commands.os.path, "exists", return_value=exists), \
                mock.patch.object(commands, "_run", return_value=result) as run:
            ok, out = commands.execute({"action": "waf_mode", "payload": payload}, "shinjisoc")
        return ok, out, run

    def test_runs_exact_sudo_command(self):
        ok, out, run = self.run_cmd({"mode": "bloqueo"})
        self.assertTrue(ok)
        # Tiene que coincidir letra por letra con la linea de sudoers.
        run.assert_called_once_with(["sudo", "-n", "/usr/local/sbin/shinji-soc-waf", "modo", "bloqueo"])

    def test_rejects_other_modes(self):
        for mode in ("off", "bloqueo; rm -rf /", None, ""):
            ok, out, run = self.run_cmd({"mode": mode})
            self.assertFalse(ok)
            run.assert_not_called()

    def test_waf_not_installed(self):
        ok, out, run = self.run_cmd({"mode": "deteccion"}, exists=False)
        self.assertFalse(ok)
        self.assertIn("no esta instalado", out)
        run.assert_not_called()

    def test_old_sudoers_says_reinstall(self):
        ok, out, _ = self.run_cmd({"mode": "bloqueo"}, result=(False, "sudo: a password is required"))
        self.assertFalse(ok)
        self.assertIn("reinstala el agente", out)

    def test_sudoers_allows_exactly_these(self):
        path = os.path.join(os.path.dirname(commands.AGENT_DIR + "/"), "sudoers", "shinji-soc-agent")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for mode in commands.WAF_MODES:
            self.assertIn(f"/usr/local/sbin/shinji-soc-waf modo {mode}", text)
        self.assertNotIn("shinji-soc-waf modo *", text)
        self.assertNotIn("shinji-soc-waf *", text)


if __name__ == "__main__":
    unittest.main()
