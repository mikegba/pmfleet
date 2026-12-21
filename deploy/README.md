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

## 3. macOS (`launchd` User Agent)

```bash
mkdir -p ~/Library/LaunchAgents
cp deploy/macos/com.pmfleet.agent.plist ~/Library/LaunchAgents/com.pmfleet.agent.plist
# Edit WorkingDirectory to point to your cloned pmfleet checkout
launchctl load -w ~/Library/LaunchAgents/com.pmfleet.agent.plist
```
