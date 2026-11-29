"""Quien lanzo un proceso, leido de un /proc de prueba."""

import os
import tempfile
import unittest

import support  # noqa: F401  (agrega agent/ al path y stubs)

import proc_context


def write_proc(root, pid, name, ppid, uid=0, cmdline="", cgroup="0::/\n", loginuid="4294967295"):
    d = os.path.join(root, str(pid))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "status"), "w") as fh:
        fh.write(f"Name:\t{name}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    with open(os.path.join(d, "cmdline"), "w") as fh:
        fh.write(cmdline.replace(" ", "\0"))
    with open(os.path.join(d, "cgroup"), "w") as fh:
        fh.write(cgroup)
    with open(os.path.join(d, "loginuid"), "w") as fh:
        fh.write(loginuid)
    with open(os.path.join(d, "stat"), "w") as fh:
        fh.write(f"{pid} ({name}) S {ppid} " + " ".join(["0"] * 17) + " 12345 0 0\n")


class CgroupTests(unittest.TestCase):
    def test_service(self):
        self.assertEqual(proc_context.parse_cgroup("0::/system.slice/nginx.service\n"), {"unit": "nginx.service"})

    def test_session(self):
        out = proc_context.parse_cgroup("0::/user.slice/user-1000.slice/session-5.scope\n")
        self.assertEqual(out["session_uid"], 1000)
        self.assertNotIn("unit", out)

    def test_user_service(self):
        out = proc_context.parse_cgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/web.service\n")
        self.assertEqual((out["session_uid"], out["unit"]), (1000, "web.service"))

    def test_containers(self):
        self.assertEqual(proc_context.parse_cgroup("0::/machine.slice/libpod-0123456789abcdef.scope/container\n")
                         ["container"], "podman 0123456789ab")
        self.assertEqual(proc_context.parse_cgroup("0::/system.slice/docker-abcdefabcdef1234.scope\n")["container"],
                         "docker abcdefabcdef")

    def test_cgroup_v1(self):
        text = "12:cpu:/\n1:name=systemd:/system.slice/ssh.service\n"
        self.assertEqual(proc_context.parse_cgroup(text)["unit"], "ssh.service")


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        root = self.dir.name
        write_proc(root, 1, "systemd", 0, cmdline="/sbin/init")
        write_proc(root, 600, "sshd", 1, cmdline="sshd: andy [priv]")
        write_proc(root, 700, "bash", 600, uid=1000, cmdline="-bash",
                   cgroup="0::/user.slice/user-1000.slice/session-5.scope\n", loginuid="1000")
        write_proc(root, 800, "python3", 700, uid=1000, cmdline="python3 -m http.server 9000",
                   cgroup="0::/user.slice/user-1000.slice/session-5.scope\n", loginuid="1000")
        write_proc(root, 900, "nginx", 1, cmdline="/usr/sbin/nginx -g daemon", cgroup="0::/system.slice/nginx.service\n")

    def test_by_hand(self):
        ctx = proc_context.context(800, self.dir.name, with_package=False)
        self.assertEqual([p["name"] for p in ctx["parents"]], ["bash", "sshd", "systemd"])
        self.assertIn("session_user", ctx)
        self.assertIn("login_user", ctx)
        self.assertEqual(ctx["program"], "python3")
        self.assertNotIn("unit", ctx)

    def test_systemd_service(self):
        ctx = proc_context.context(900, self.dir.name, with_package=False)
        self.assertEqual(ctx["unit"], "nginx.service")
        self.assertNotIn("login_user", ctx)
        self.assertEqual(ctx["parents"], [{"pid": 1, "name": "systemd", "user": "root", "cmdline": ""}])

    def test_gone_process(self):
        self.assertIsNone(proc_context.context(4242, self.dir.name))
        self.assertIsNone(proc_context.context(None, self.dir.name))

    def test_cache(self):
        cache = proc_context.Cache()
        first = cache.get(900, self.dir.name)
        self.assertIs(cache.get(900, self.dir.name), first)


if __name__ == "__main__":
    unittest.main()
