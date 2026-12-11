import base64
import importlib.util
import json
import os
import stat
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ghp_runtime", ROOT / "runtime" / "ghp_runtime.py")
rt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rt)

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
ID = "3f1c2b8e-6a7d-4e2f-9b1a-0c5d4e3f2a10"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def values(**overrides):
    base = {
        "GHP_TUNNEL_ENDPOINT": "94.101.185.175:8443",
        "GHP_TUNNEL_PORTS": "24400-24402",
        "GHP_TUNNEL_CONTROL_PORT": "24407",
        "GHP_TUNNEL_KEY": b64(KEY),
        "GHP_TUNNEL_KNOWN_HOSTS": b64("[94.101.185.175]:8443 ssh-ed25519 AAAAC3Nza"),
        "GHP_TUNNEL_ID": ID,
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


class FakePopen:
    count = 0

    def __init__(self, cmd):
        FakePopen.count += 1
        self.pid = 1000 + FakePopen.count
        self.cmd = cmd
        self.code = None
        self.terminated = False

    def poll(self):
        return self.code

    def terminate(self):
        self.terminated = True
        self.code = -15


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class ParseTests(unittest.TestCase):
    def test_valid(self):
        config = rt.parse(values())
        self.assertEqual(config.host, "94.101.185.175")
        self.assertEqual(config.ssh_port, 8443)
        self.assertEqual(config.ports, [24400, 24401, 24402])
        self.assertEqual(config.control_port, 24407)
        self.assertEqual(config.user, "ghp-tunnel")
        self.assertTrue(config.key.endswith("\n"))

    def test_port_list(self):
        self.assertEqual(rt.parse_ports("24400, 24402"), [24400, 24402])

    def test_rejects(self):
        cases = {
            "missing": values(GHP_TUNNEL_ID=None),
            "endpoint": values(GHP_TUNNEL_ENDPOINT="no-port"),
            "too many": values(GHP_TUNNEL_PORTS="24400-24407"),
            "duplicate": values(GHP_TUNNEL_PORTS="24400,24400"),
            "low port": values(GHP_TUNNEL_PORTS="80"),
            "control overlap": values(GHP_TUNNEL_CONTROL_PORT="24401"),
            "bad base64": values(GHP_TUNNEL_KEY="***"),
            "not a key": values(GHP_TUNNEL_KEY=b64("hello")),
            "bad uuid": values(GHP_TUNNEL_ID="nope"),
            "bad user": values(GHP_TUNNEL_USER="Root;"),
        }
        for name, case in cases.items():
            with self.subTest(name), self.assertRaises(rt.ConfigError):
                rt.parse(case)

    def test_summary_has_no_secrets(self):
        summary = json.dumps(rt.parse(values()).summary())
        for secret in (ID, "PRIVATE KEY", "ssh-ed25519"):
            self.assertNotIn(secret, summary)
        self.assertNotIn(ID, repr(rt.parse(values())))


class SourceTests(unittest.TestCase):
    def test_env_wins(self):
        found, source = rt.collect(values(), path="/nonexistent")
        self.assertEqual(source, "env")

    def test_file_is_base64_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env-secrets"
            lines = [f"{k}={b64(v)}" for k, v in values().items()] + ["OTHER=eA==", "garbage"]
            path.write_text("\n".join(lines) + "\n")
            found, source = rt.collect({}, path=path)
            self.assertEqual(source, "file")
            self.assertEqual(rt.parse(found).ports, [24400, 24401, 24402])
            self.assertNotIn("OTHER", found)

    def test_incomplete(self):
        found, source = rt.collect({"GHP_TUNNEL_ID": ID}, path="/nonexistent")
        self.assertEqual(source, "incomplete")
        with self.assertRaises(rt.ConfigError):
            rt.parse(found)


class FilesAndCommandsTests(unittest.TestCase):
    def test_files_are_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            rt.write_files(rt.parse(values()), state)
            self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o700)
            for name in ("key", "known_hosts", "xray.json"):
                self.assertEqual(stat.S_IMODE(os.stat(state / name).st_mode), 0o600, name)
            xray = json.loads((state / "xray.json").read_text())
            inbound = xray["inbounds"][0]
            self.assertEqual((inbound["listen"], inbound["port"], inbound["protocol"]),
                             ("127.0.0.1", rt.VLESS_PORT, "vless"))
            self.assertEqual(inbound["settings"]["clients"], [{"id": ID}])

    def test_plan_has_one_tunnel_per_port_and_a_control(self):
        processes = rt.plan(rt.parse(values()), Path("/s"))
        self.assertEqual(list(processes), ["xray", "t0", "t1", "t2", "control"])
        t1 = processes["t1"][0]
        self.assertIn("127.0.0.1:24401:127.0.0.1:10800", t1)
        self.assertIn("ghp-tunnel@94.101.185.175", t1)
        self.assertIn("StrictHostKeyChecking=yes", t1)
        self.assertIn("ExitOnForwardFailure=yes", t1)
        # Dead tunnels must be noticed within about 15 s so the endpoint frees the port soon.
        self.assertIn("ServerAliveInterval=5", t1)
        self.assertIn("127.0.0.1:24407:127.0.0.1:10801", processes["control"][0])


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.spawned = []

        def spawn(cmd):
            proc = FakePopen(cmd)
            self.spawned.append(proc)
            return proc

        self.sup = rt.Supervisor({"xray": (["x"], "x"), "t0": (["s"], "t")}, spawn=spawn, clock=self.clock)

    def test_starts_all_and_backs_off(self):
        self.sup.step()
        self.assertEqual(len(self.spawned), 2)
        t0 = self.sup.processes["t0"]
        t0.popen.code = 255
        self.clock.now += 3
        self.sup.step()
        self.assertIsNone(t0.popen)
        self.assertEqual(t0.backoff, 4)
        self.clock.now += 3
        self.sup.step()
        self.assertIsNone(t0.popen)
        self.clock.now += 2
        self.sup.step()
        self.assertIsNotNone(t0.popen)
        self.assertEqual(t0.restarts, 1)

    def test_stable_run_resets_backoff(self):
        self.assertEqual(rt.next_backoff(40, 120), rt.BACKOFF_MIN)
        self.assertEqual(rt.next_backoff(40, 1), rt.BACKOFF_MAX)
        self.assertEqual(rt.next_backoff(rt.BACKOFF_MIN, 1), 4)

    def test_requested_restart_is_immediate(self):
        self.sup.step()
        first = self.sup.processes["t0"].popen
        self.assertTrue(self.sup.request_restart("t0"))
        self.assertTrue(first.terminated)
        self.sup.step()
        self.assertIsNot(self.sup.processes["t0"].popen, first)
        self.assertFalse(self.sup.request_restart("xray"))
        self.assertFalse(self.sup.request_restart("t9"))

    def test_stop_terminates_and_does_not_restart(self):
        self.sup.step()
        self.sup.stop()
        self.sup.step()
        self.assertTrue(all(p.terminated for p in self.spawned))
        self.assertEqual(len(self.spawned), 2)


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.sup = rt.Supervisor({"t0": (["s"], "t")}, spawn=FakePopen, clock=Clock())
        self.sup.step()
        self.server = rt.start_control(self.sup, ID, port=0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, token=ID):
        request = urllib.request.Request(self.base + path, method=method,
                                         headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_requires_token(self):
        self.assertEqual(self.call("GET", "/status", token=None)[0], 401)
        self.assertEqual(self.call("GET", "/status", token="wrong")[0], 401)

    def test_status_and_restart(self):
        code, body = self.call("GET", "/status")
        self.assertEqual(code, 200)
        self.assertEqual(body["processes"][0]["name"], "t0")
        self.assertEqual(self.call("POST", "/tunnels/t0/restart")[0], 202)
        self.assertEqual(self.call("POST", "/tunnels/t7/restart")[0], 404)
        self.assertEqual(self.call("POST", "/tunnels/control/restart")[0], 404)


if __name__ == "__main__":
    unittest.main()
