# gh-proxy runtime

The image that gh-proxy Codespaces run. Each Codespace dials out to the gh-proxy
VPS over SSH and keeps a few reverse tunnels open. Traffic from the VPS enters
the tunnels, reaches a local Xray VLESS inbound in the Codespace, and leaves to
the Internet from the Codespace (a US exit).

This replaces the old path, which reached Codespaces through Dev Tunnels and
needed Shecan from Iran. The design and its evidence are in the gh-proxy
repository: `docs/2026-12-08-reverse-tunnel-plan.md` and
`docs/2026-12-08-reverse-tunnel-spike.md`.

```
VPS 127.0.0.1:<port>  <==  ssh -R  ==  Codespace: ghp-runtime  ->  Xray VLESS 127.0.0.1:10800  ->  Internet
VPS 127.0.0.1:<ctl>   <==  ssh -R  ==  Codespace: control endpoint 127.0.0.1:10801
```

## How it starts

- The image `CMD` is `ghp-runtime run`, and `devcontainer.json` sets
  `"overrideCommand": false` so Codespaces keeps it. No SSH or editor session
  is needed.
- `postStartCommand` runs `ghp-runtime ensure`, which starts a supervisor only
  if none is running (a lock file). In the Phase 0 spike it never started a
  tunnel on its own; it stays as a harmless second chance.
- Codespaces do not pass user secrets to the `CMD` process as environment
  variables. The runtime reads them from
  `/workspaces/.codespaces/shared/.env-secrets` (`NAME=<base64>` per line),
  with the environment as the first source. Until every secret is there, it
  waits and logs what is missing, and checks again every 30 s.
- Secrets are read once, when the runtime starts. A changed secret takes effect
  at the next Codespace start.

## Secrets

The gh-proxy backend writes these Codespaces user secrets for each account,
limited to this repository and its mirror.

| Secret | Value |
|---|---|
| `GHP_TUNNEL_ENDPOINT` | `host:port` of the VPS tunnel endpoint |
| `GHP_TUNNEL_PORTS` | VPS loopback ports for data, `24400-24402` or `24400,24401` (1–7 ports) |
| `GHP_TUNNEL_CONTROL_PORT` | VPS loopback port for the control endpoint |
| `GHP_TUNNEL_KEY` | Base64 of the account's OpenSSH private key |
| `GHP_TUNNEL_KNOWN_HOSTS` | Base64 of the endpoint's `known_hosts` line(s) |
| `GHP_TUNNEL_ID` | The account's VLESS UUID; also the control endpoint's bearer token |
| `GHP_TUNNEL_USER` | Optional SSH user on the endpoint (default `ghp-tunnel`) |

All ports of one account come from that account's block on the VPS. The
endpoint lets each key bind only its own block (`permitlisten`).

## Processes

| Name | What |
|---|---|
| `xray` | VLESS inbound on `127.0.0.1:10800`, no TLS (SSH encrypts), freedom outbound, no access log |
| `t0`…`t6` | One `ssh -N -R 127.0.0.1:<port>:127.0.0.1:10800` per data port |
| `control` | `ssh -N -R 127.0.0.1:<control port>:127.0.0.1:10801` |

The supervisor restarts any process that exits: after 2 s, doubling to 15 s
while it keeps failing, back to 2 s once it has run for 30 s. SSH uses strict
host key checking, `ExitOnForwardFailure`, a 10 s connect timeout and 5 s
keepalives, so a dead tunnel is noticed in about 15 s.

Keys and configs are written to `/tmp/ghp-runtime/` (directory `0700`, files
`0600`). Secret values never appear in logs or in `check-config` output.

## Control endpoint

Reached from the VPS at `127.0.0.1:<control port>`, with
`Authorization: Bearer <GHP_TUNNEL_ID>`.

| Request | Answer |
|---|---|
| `GET /status` | `200`, the version and every process (running, pid, uptime, restarts, last exit) |
| `POST /tunnels/t<n>/restart` | `202`; the tunnel is stopped and started again at once. Used to replace a slow flow |

Anything else, or a missing or wrong token, gets `401` or `404`.

## Commands

```bash
ghp-runtime run            # the supervisor (image CMD)
ghp-runtime ensure         # start it detached unless it runs (postStartCommand)
ghp-runtime check-config   # validate the secrets, print a redacted summary
```

When `ensure` starts the supervisor, its log is `/tmp/ghp-runtime/runtime.log`;
otherwise the log is the container output.

## Versions

- Base: `debian:bookworm-slim`.
- Xray: the same release as the gh-proxy backend (`XRAY_VERSION` in the
  `Dockerfile`), verified against the SHA-256 that the Xray release publishes.
  To change it, update both build arguments and check the backend's version.

## Tests

```bash
python3 -I -m unittest discover -s tests -v   # unit tests, no Docker
tests/integration/run.sh                      # end to end, needs Docker
```

The end-to-end test builds the image, runs a restricted `sshd` endpoint and an
HTTP target, and checks: all tunnels and the control tunnel come up, data flows
through a reverse port and VLESS, a wrong VLESS id and a missing token are
rejected, one tunnel restarts through the control endpoint, `ensure` is
idempotent, state files are private, a port outside the account block is
refused, the runtime waits without secrets, and no secret reaches the log. CI
runs the same checks on every push.

## Releases and the mirror

The primary repository is `wproxy97/gh-proxy-runtime`; the mirror is
`ghproxy3/gh-proxy-runtime`. The backend creates Codespaces only from a pinned
tag, from the primary first and the mirror if the primary is unavailable.

1. Merge to `main` with CI green.
2. Tag the commit `vX.Y.Z` (semantic version; also bump `VERSION` in
   `runtime/ghp_runtime.py`).
3. Push `main` and the tag to both repositories. The mirror must hold the same
   commits and tags, never its own changes.
4. Change the backend's pinned ref to the new tag. Running Codespaces keep the
   old image until they are recreated.

Neither repository has collaborators, branch rules beyond the defaults, or
secrets. Never add a secret or a credential to this repository: it is public.
