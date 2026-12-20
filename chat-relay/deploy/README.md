# LDW Chat Relay — `ldw-beats-01` Deployment Template (Disabled by Default)

This directory holds the **disabled-by-default** non-root `systemd --user` service template for `ldw-beats-01` (`Ubuntu 26.04.1 LTS`, `Python 3.14.4`).

## Safety Boundaries

- **Not enabled or started automatically.** No standing listener is permitted until Eddie explicitly approves it.
- **Loopback-only (`127.0.0.1`).** Never bind `0.0.0.0` or expose public ports.
- **Zero secrets in git.** Any master secret or role token must live outside the repo (mode `0600`) or be injected via `EnvironmentFile=` / `LoadCredential=`.
- **Synthetic / public data only.** No customer or regulated data.
- **Muse / Vesper `#207` exclusion lifted (Dec 20, 2026)** — strictly `poll_only` / `wake_authority="NONE"` under `BO#458`.

## Manual Enable Gate (Eddie Only)

1. Run the verification workflow first:
   ```bash
   gh workflow run chat-relay-beats01-proof.yml
   ```
2. Copy the template to `~/.config/systemd/user/ldw-relay-beats01.service`.
3. Create the synthetic journal directory with mode `0700`:
   ```bash
   install -d -m 0700 ~/.local/share/ldw-relay-synthetic
   ```
4. Reload and inspect (do **not** enable until reviewed):
   ```bash
   systemctl --user daemon-reload
   systemctl --user start ldw-relay-beats01.service
   systemctl --user status ldw-relay-beats01.service
   ```
5. Disable/stop cleanly at any time:
   ```bash
   systemctl --user disable --now ldw-relay-beats01.service
   ```

## Windows (`OfficePC`) Fallback Note

`ldw-beats-01` is the primary host. If `OfficePC` is ever used as a fallback, run `relay_cli.py` directly on demand rather than installing this Linux `systemd --user` unit.
