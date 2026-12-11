#!/usr/bin/python3 -I
"""gh-proxy runtime: keep reverse tunnels from a Codespace to the gh-proxy VPS endpoint.

The Codespace dials out over SSH and asks the endpoint to bind loopback ports on the
VPS (`ssh -R 127.0.0.1:<port>:127.0.0.1:<inbound>`). Every data port forwards to a local
Xray VLESS inbound, so the destination travels with the first data. One extra port
forwards to a small control endpoint that reports status and restarts one tunnel.

Commands:
  run           supervise Xray and the tunnels in the foreground (the image CMD)
  ensure        start `run` detached unless a supervisor already runs (postStartCommand)
  check-config  validate the secrets and print a redacted summary

Secrets come from the environment, or from the Codespaces secrets file, whose lines are
`NAME=<base64 of value>`. Secret values are never logged.
"""

import base64
import binascii
import fcntl
import hmac
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.0.0"
SECRETS_FILE = Path("/workspaces/.codespaces/shared/.env-secrets")
STATE_DIR = Path(os.environ.get("GHP_RUNTIME_STATE_DIR", "/tmp/ghp-runtime"))
XRAY_BIN = os.environ.get("GHP_RUNTIME_XRAY", "/usr/local/bin/xray")
SSH_BIN = os.environ.get("GHP_RUNTIME_SSH", "ssh")
VLESS_PORT = 10800
CONTROL_PORT = 10801
MAX_DATA_PORTS = 7
DEFAULT_USER = "ghp-tunnel"
WAIT_SECONDS = 30
# A reconnect is one TCP and SSH handshake to our own endpoint, so a short backoff costs little, while a long one
# keeps a tunnel down on a lossy path where connections often die within a minute.
BACKOFF_MIN, BACKOFF_MAX, STABLE_SECONDS = 2, 15, 30

REQUIRED = ("GHP_TUNNEL_ENDPOINT", "GHP_TUNNEL_PORTS", "GHP_TUNNEL_CONTROL_PORT",
            "GHP_TUNNEL_KEY", "GHP_TUNNEL_KNOWN_HOSTS", "GHP_TUNNEL_ID")
OPTIONAL = ("GHP_TUNNEL_USER",)


class ConfigError(Exception):
    pass


def log(message):
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {message}", flush=True)


def read_secrets_file(path=SECRETS_FILE):
    """Return the GHP_TUNNEL_* values from the Codespaces secrets file (base64 per line)."""
    values = {}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return values
    for line in lines:
        name, sep, encoded = line.partition("=")
        if not sep or not name.startswith("GHP_TUNNEL_"):
            continue
        try:
            values[name] = base64.b64decode(encoded.strip(), validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            continue
    return values


def collect(environ=None, path=SECRETS_FILE):
    """Environment first, then the secrets file. Returns (values, source)."""
    environ = os.environ if environ is None else environ
    from_env = {n: environ[n] for n in REQUIRED + OPTIONAL if environ.get(n)}
    if all(n in from_env for n in REQUIRED):
        return from_env, "env"
    from_file = read_secrets_file(path)
    if all(n in from_file for n in REQUIRED):
        return from_file, "file"
    best = from_env if len(from_env) >= len(from_file) else from_file
    return best, "incomplete"


def _port(text, what):
    try:
        port = int(text)
    except (TypeError, ValueError):
        raise ConfigError(f"{what} is not a number") from None
    if not 1024 <= port <= 65535:
        raise ConfigError(f"{what} is out of range")
    return port


def parse_ports(text):
    """Accept `24400,24401` or `24400-24402`."""
    ports = []
    for part in str(text).replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            first, last = (_port(p, "GHP_TUNNEL_PORTS") for p in part.split("-", 1))
            if last < first:
                raise ConfigError("GHP_TUNNEL_PORTS has a reversed range")
            ports.extend(range(first, last + 1))
        else:
            ports.append(_port(part, "GHP_TUNNEL_PORTS"))
    if not ports:
        raise ConfigError("GHP_TUNNEL_PORTS is empty")
    if len(ports) > MAX_DATA_PORTS or len(set(ports)) != len(ports):
        raise ConfigError(f"GHP_TUNNEL_PORTS needs 1-{MAX_DATA_PORTS} distinct ports")
    return ports


def _b64_text(value, what):
    try:
        return base64.b64decode(value.strip(), validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        raise ConfigError(f"{what} is not valid base64") from None


@dataclass
class Config:
    host: str
    ssh_port: int
    user: str
    ports: list
    control_port: int
    key: str = field(repr=False)
    known_hosts: str = field(repr=False)
    client_id: str = field(repr=False)
    source: str = "env"

    def summary(self):
        return {"endpoint": f"{self.host}:{self.ssh_port}", "user": self.user, "ports": self.ports,
                "control_port": self.control_port, "source": self.source, "version": VERSION}


def parse(values, source="env"):
    missing = [n for n in REQUIRED if not values.get(n)]
    if missing:
        raise ConfigError("missing " + ", ".join(missing))
    host, sep, port = values["GHP_TUNNEL_ENDPOINT"].strip().rpartition(":")
    if not sep or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ConfigError("GHP_TUNNEL_ENDPOINT must be host:port")
    ports = parse_ports(values["GHP_TUNNEL_PORTS"])
    control = _port(values["GHP_TUNNEL_CONTROL_PORT"].strip(), "GHP_TUNNEL_CONTROL_PORT")
    if control in ports:
        raise ConfigError("GHP_TUNNEL_CONTROL_PORT must differ from the data ports")
    key = _b64_text(values["GHP_TUNNEL_KEY"], "GHP_TUNNEL_KEY")
    if "PRIVATE KEY" not in key:
        raise ConfigError("GHP_TUNNEL_KEY is not a private key")
    known = _b64_text(values["GHP_TUNNEL_KNOWN_HOSTS"], "GHP_TUNNEL_KNOWN_HOSTS")
    if not known.strip():
        raise ConfigError("GHP_TUNNEL_KNOWN_HOSTS is empty")
    try:
        client_id = str(uuid.UUID(values["GHP_TUNNEL_ID"].strip()))
    except ValueError:
        raise ConfigError("GHP_TUNNEL_ID must be a UUID") from None
    user = (values.get("GHP_TUNNEL_USER") or DEFAULT_USER).strip()
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise ConfigError("GHP_TUNNEL_USER is not a valid user name")
    return Config(host, _port(port, "GHP_TUNNEL_ENDPOINT port"), user, ports, control,
                  key if key.endswith("\n") else key + "\n", known.strip() + "\n", client_id, source)


def xray_config(config):
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": VLESS_PORT, "protocol": "vless",
            "settings": {"clients": [{"id": config.client_id}], "decryption": "none"},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }


def write_files(config, state_dir=STATE_DIR):
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    files = {"key": config.key, "known_hosts": config.known_hosts,
             "xray.json": json.dumps(xray_config(config), indent=2) + "\n"}
    for name, text in files.items():
        path = state_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
    return state_dir


def ssh_command(config, remote_port, local_port, state_dir=STATE_DIR):
    return [SSH_BIN, "-N", "-T", "-p", str(config.ssh_port), "-i", str(state_dir / "key"),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={state_dir / 'known_hosts'}", "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=10",
            "-o", "LogLevel=ERROR",
            "-R", f"127.0.0.1:{remote_port}:127.0.0.1:{local_port}", f"{config.user}@{config.host}"]


def plan(config, state_dir=STATE_DIR):
    """Name -> (command, description) for every supervised process."""
    processes = {"xray": ([XRAY_BIN, "run", "-c", str(state_dir / "xray.json")], "Xray VLESS inbound")}
    for index, port in enumerate(config.ports):
        processes[f"t{index}"] = (ssh_command(config, port, VLESS_PORT, state_dir), f"tunnel to {port}")
    processes["control"] = (ssh_command(config, config.control_port, CONTROL_PORT, state_dir),
                            f"control to {config.control_port}")
    return processes


def next_backoff(current, lived):
    if lived >= STABLE_SECONDS:
        return BACKOFF_MIN
    return min(max(current, BACKOFF_MIN) * 2, BACKOFF_MAX)


class Process:
    def __init__(self, name, command, description):
        self.name, self.command, self.description = name, command, description
        self.popen = None
        self.started = None
        self.restarts = 0
        self.last_exit = None
        self.backoff = BACKOFF_MIN
        self.not_before = 0.0
        self.restart_requested = False

    def status(self, now):
        running = self.popen is not None and self.popen.poll() is None
        return {"name": self.name, "description": self.description, "running": running,
                "pid": self.popen.pid if running else None,
                "up_seconds": int(now - self.started) if running and self.started else 0,
                "restarts": self.restarts, "last_exit": self.last_exit}


class Supervisor:
    def __init__(self, processes, spawn=None, clock=time.monotonic):
        self.processes = {name: Process(name, cmd, desc) for name, (cmd, desc) in processes.items()}
        self.spawn = spawn or (lambda cmd: subprocess.Popen(cmd, stdin=subprocess.DEVNULL))
        self.clock = clock
        self.lock = threading.Lock()
        self.stopping = False

    def step(self):
        """Reap exited processes and start the ones that are due."""
        with self.lock:
            now = self.clock()
            for proc in self.processes.values():
                if proc.popen is not None:
                    code = proc.popen.poll()
                    if code is None:
                        continue
                    lived = now - (proc.started or now)
                    proc.last_exit = code
                    proc.popen = None
                    if proc.restart_requested:
                        proc.restart_requested = False
                        proc.backoff, proc.not_before = BACKOFF_MIN, now
                    else:
                        proc.backoff = next_backoff(proc.backoff, lived)
                        proc.not_before = now + proc.backoff
                    log(f"{proc.name} exited with {code} after {int(lived)}s; next start in "
                        f"{int(proc.not_before - now)}s")
                if self.stopping or now < proc.not_before:
                    continue
                try:
                    proc.popen = self.spawn(proc.command)
                except OSError as error:
                    proc.backoff = next_backoff(proc.backoff, 0)
                    proc.not_before = now + proc.backoff
                    log(f"{proc.name} failed to start: {error.strerror}")
                    continue
                proc.started = now
                if proc.last_exit is not None:
                    proc.restarts += 1
                log(f"{proc.name} started ({proc.description})")

    def request_restart(self, name):
        with self.lock:
            proc = self.processes.get(name)
            if proc is None or name in ("xray", "control"):
                return False
            proc.restart_requested = True
            if proc.popen is not None and proc.popen.poll() is None:
                proc.popen.terminate()
            else:
                proc.restart_requested = False
                proc.backoff, proc.not_before = BACKOFF_MIN, 0.0
            return True

    def status(self):
        with self.lock:
            now = self.clock()
            return {"version": VERSION, "processes": [p.status(now) for p in self.processes.values()]}

    def stop(self):
        with self.lock:
            self.stopping = True
            for proc in self.processes.values():
                if proc.popen is not None and proc.popen.poll() is None:
                    proc.popen.terminate()


def control_handler(supervisor, token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ghp-runtime"

        def log_message(self, *args):
            pass

        def _authorized(self):
            given = self.headers.get("Authorization", "")
            return hmac.compare_digest(given.encode(), f"Bearer {token}".encode())

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            if self.path == "/status":
                return self._send(200, supervisor.status())
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            match = re.fullmatch(r"/tunnels/(t[0-9])/restart", self.path)
            if match and supervisor.request_restart(match.group(1)):
                log(f"restart of {match.group(1)} requested through the control endpoint")
                return self._send(202, {"restarting": match.group(1)})
            return self._send(404, {"error": "not found"})

    return Handler


def start_control(supervisor, token, port=CONTROL_PORT):
    server = ThreadingHTTPServer(("127.0.0.1", port), control_handler(supervisor, token))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="control", daemon=True).start()
    return server


def wait_for_config():
    reported = None
    while True:
        values, source = collect()
        try:
            return parse(values, source)
        except ConfigError as error:
            if str(error) != reported:
                log(f"waiting for secrets: {error}")
                reported = str(error)
        time.sleep(WAIT_SECONDS)


def lock_file():
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    return open(STATE_DIR / "supervisor.lock", "a+")


def run():
    handle = lock_file()
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another supervisor is running; exiting")
        return 0
    log(f"gh-proxy runtime {VERSION} starting")
    config = wait_for_config()
    write_files(config)
    log("config: " + json.dumps(config.summary()))
    supervisor = Supervisor(plan(config))
    server = start_control(supervisor, config.client_id)
    done = threading.Event()

    def stop(signum, _frame):
        log(f"signal {signum}; stopping")
        done.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not done.is_set():
        try:
            supervisor.step()
        except Exception as error:  # keep the container alive; one bad round must not end it
            log(f"supervisor round failed: {type(error).__name__}: {error}")
        done.wait(1)
    supervisor.stop()
    server.shutdown()
    return 0


def ensure():
    handle = lock_file()
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("ghp-runtime already running")
        return 0
    fcntl.flock(handle, fcntl.LOCK_UN)
    handle.close()
    out = open(STATE_DIR / "runtime.log", "a")
    subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "run"], stdin=subprocess.DEVNULL,
                     stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    print("ghp-runtime started")
    return 0


def check_config():
    values, source = collect()
    try:
        config = parse(values, source)
    except ConfigError as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    print(json.dumps(config.summary(), indent=2))
    return 0


def main(argv):
    commands = {"run": run, "ensure": ensure, "check-config": check_config}
    if len(argv) != 2 or argv[1] not in commands:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return commands[argv[1]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
