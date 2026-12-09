# AGENTS.md

This is the public image that gh-proxy Codespaces run (reverse tunnels to the
gh-proxy VPS endpoint plus an Xray VLESS inbound). Read `README.md` first.

- The repository is public and mirrored. Never commit secrets, keys, endpoint
  credentials, generated configs, or logs. Test keys are generated at test time
  and deleted.
- Keep the secrets contract (`GHP_TUNNEL_*`), the ports `10800`/`10801`, and the
  control API compatible with the gh-proxy backend, or change both together.
- Keep Xray on the backend's version, with the SHA-256 check.
- Stdlib-only Python in `runtime/`; no new runtime dependencies without the
  owner's OK.
- Before committing: `python3 -I -m unittest discover -s tests -v`,
  `tests/integration/run.sh`, `shellcheck tests/integration/run.sh`, and
  hadolint on the `Dockerfile`.
- Releases follow `README.md` ("Releases and the mirror"). Codespaces are
  created only from tags.
- English for code, comments, commits and docs. Conventional Commits.
