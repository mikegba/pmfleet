# Deploying `pmfleet` as a Managed Background Service

`pmfleet` has **zero third-party runtime dependencies** (Python 3.12+ standard library only) and supports native TLS 1.2+ and optional mutual TLS (mTLS) out of the box.

## 1. Windows (Scheduled Task — Non-Admin Default)

Clone an isolated deployment copy under `%LOCALAPPDATA%\pmfleet\app` and register the task:

```powershell
git clone https://github.com/mikegba/pmfleet.git "$env:LOCALAPPDATA\pmfleet\app"
& "$env:LOCALAPPDATA\pmfleet\app\deploy\windows\Register-PmfleetTask.ps1" -BindHost 127.0.0.1 -Port 8775
```

With TLS 1.2+ / mTLS:

```powershell
& "$env:LOCALAPPDATA\pmfleet\app\deploy\windows\Register-PmfleetTask.ps1" `
  -BindHost 127.0.0.1 -Port 8775 `
  -TlsCert C:\certs\pmfleet.crt -TlsKey C:\certs\pmfleet.key -TlsCaCert C:\certs\ca.crt
```

To remove:

```powershell
& "$env:LOCALAPPDATA\pmfleet\app\deploy\windows\Register-PmfleetTask.ps1" -Unregister
```

## 2. Linux (`systemd --user` with `NoNewPrivileges` & `ProtectSystem=strict`)

```bash
mkdir -p ~/.local/share/pmfleet ~/.local/state/pmfleet ~/.config/systemd/user ~/.config/pmfleet
git clone https://github.com/mikegba/pmfleet.git ~/.local/share/pmfleet/app
cp ~/.local/share/pmfleet/app/deploy/linux/pmfleet.service ~/.config/systemd/user/pmfleet.service
systemctl --user daemon-reload
systemctl --user enable --now pmfleet.service
systemctl --user status pmfleet.service
```

Optional TLS/RBAC configuration (`chmod 600 ~/.config/pmfleet/pmfleet.env`):

```ini
PMFLEET_TLS_CERT=/home/you/.config/pmfleet/server.crt
PMFLEET_TLS_KEY=/home/you/.config/pmfleet/server.key
PMFLEET_TLS_CA_CERT=/home/you/.config/pmfleet/ca.crt
PMFLEET_RBAC_TOKEN=replace-with-strong-random-token
```

Note: On POSIX systems, `pmfleet` enforces mode `<= 0600` on private key files (`chmod 600 server.key`).

## 3. macOS (`launchd` Production Service)

Provision a dedicated unprivileged `_pmfleet:_pmfleet` service user (never run `pmfleet` as `root`), install an isolated checkout into `/Library/Application Support/pmfleet/app`, store any HMAC/RBAC secrets in `0600` files owned by `_pmfleet`, and bootstrap `deploy/macos/com.pmfleet.agent.plist`:

```bash
# 1. Create dedicated unprivileged service user & hardened directories
sudo dscl . -create /Groups/_pmfleet && sudo dscl . -create /Groups/_pmfleet PrimaryGroupID 433
sudo dscl . -create /Users/_pmfleet && sudo dscl . -create /Users/_pmfleet UniqueID 433 \
  && sudo dscl . -create /Users/_pmfleet PrimaryGroupID 433 \
  && sudo dscl . -create /Users/_pmfleet UserShell /usr/bin/false
sudo mkdir -p "/Library/Application Support/pmfleet/secrets" /Library/Logs/pmfleet
sudo chown -h _pmfleet:_pmfleet "/Library/Application Support/pmfleet/secrets" /Library/Logs/pmfleet
sudo chmod 0700 "/Library/Application Support/pmfleet/secrets"
sudo chmod 0750 /Library/Logs/pmfleet

# 2. Clone isolated checkout (as root) & install LaunchDaemon plist
sudo git clone https://github.com/mikegba/pmfleet.git "/Library/Application Support/pmfleet/app"
sudo cp "/Library/Application Support/pmfleet/app/deploy/macos/com.pmfleet.agent.plist" \
  /Library/LaunchDaemons/com.pmfleet.agent.plist
# On Intel Macs, change /opt/homebrew/bin/python3.12 -> /usr/local/bin/python3.12.
# Store secrets in mode 0600 files referenced via PMFLEET_HMAC_SECRET_FILE / PMFLEET_RBAC_TOKEN_FILE
# (never embed plaintext secrets in the 0644 plist).
sudo chown root:wheel /Library/LaunchDaemons/com.pmfleet.agent.plist
sudo chmod 0644 /Library/LaunchDaemons/com.pmfleet.agent.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.pmfleet.agent.plist
```

Or install via Homebrew (`brew install --HEAD ./Formula/pmfleet.rb && brew services start pmfleet`) or build a `.pkg` via `bash packaging/macos/build-pkg.sh 0.4.0`.
