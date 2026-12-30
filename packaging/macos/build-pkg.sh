#!/usr/bin/env bash
# Reproducible macOS installer package (.pkg) builder for pmfleet (MDM / Jamf rollout).
# Optional: set INSTALLER_SIGN_IDENTITY="Developer ID Installer: ..." to sign the .pkg.
set -euo pipefail

VERSION="${1:-0.4.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
STAGE="${DIST_DIR}/pkg-pmfleet-${VERSION}"
PAYLOAD="${STAGE}/payload"
SCRIPTS="${STAGE}/scripts"
COMP_PKG="${STAGE}/pmfleet-component-${VERSION}.pkg"
FINAL_PKG="${DIST_DIR}/pmfleet-${VERSION}-macos.pkg"

rm -rf "${STAGE}" "${FINAL_PKG}"
mkdir -p "${PAYLOAD}/Library/Application Support/pmfleet/app" \
         "${PAYLOAD}/usr/local/bin" \
         "${SCRIPTS}"

cp -a "${REPO_ROOT}/pmfleet" "${PAYLOAD}/Library/Application Support/pmfleet/app/pmfleet"
cp -a "${REPO_ROOT}/deploy" "${PAYLOAD}/Library/Application Support/pmfleet/app/deploy"
cp -a "${REPO_ROOT}/grafana" "${PAYLOAD}/Library/Application Support/pmfleet/app/grafana"
find "${PAYLOAD}" -type d -name "__pycache__" -exec rm -rf {} +
find "${PAYLOAD}/Library/Application Support/pmfleet/app" -type f -exec chmod 0644 {} +
find "${PAYLOAD}/Library/Application Support/pmfleet/app" -type d -exec chmod 0755 {} +

cat > "${PAYLOAD}/usr/local/bin/pmfleet" <<'EOF'
#!/usr/bin/env sh
export PYTHONPATH="/Library/Application Support/pmfleet/app${PYTHONPATH:+:$PYTHONPATH}"
for py in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3 /usr/local/bin/python3.12 /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "$py" ] && "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
        exec "$py" -u -m pmfleet.web_server "$@"
    fi
done
echo "ERROR: Python 3.12+ not found. Install via 'brew install python@3.12'." >&2
exit 1
EOF
chmod 0755 "${PAYLOAD}/usr/local/bin/pmfleet"

cat > "${SCRIPTS}/postinstall" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Provision unprivileged _pmfleet:_pmfleet service user & hardened directories (0750 logs, 0700 secrets).
if ! dscl . -read /Groups/_pmfleet >/dev/null 2>&1; then
    GID_CAND=433
    while dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "${GID_CAND}"; do
        GID_CAND=$((GID_CAND + 1))
    done
    dscl . -create /Groups/_pmfleet
    dscl . -create /Groups/_pmfleet PrimaryGroupID "${GID_CAND}"
    dscl . -create /Groups/_pmfleet RealName "pmfleet Service"
fi
PMF_GID="$(dscl . -read /Groups/_pmfleet PrimaryGroupID | awk '{print $2}')"
if ! dscl . -read /Users/_pmfleet >/dev/null 2>&1; then
    UID_CAND=433
    while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "${UID_CAND}"; do
        UID_CAND=$((UID_CAND + 1))
    done
    dscl . -create /Users/_pmfleet
    dscl . -create /Users/_pmfleet UniqueID "${UID_CAND}"
    dscl . -create /Users/_pmfleet PrimaryGroupID "${PMF_GID}"
    dscl . -create /Users/_pmfleet UserShell /usr/bin/false
    dscl . -create /Users/_pmfleet NFSHomeDirectory "/Library/Application Support/pmfleet"
    dscl . -create /Users/_pmfleet RealName "pmfleet Service"
fi
mkdir -p /Library/Logs/pmfleet "/Library/Application Support/pmfleet/secrets"
chown -h _pmfleet:_pmfleet /Library/Logs/pmfleet "/Library/Application Support/pmfleet/secrets"
chmod 0750 /Library/Logs/pmfleet
chmod 0700 "/Library/Application Support/pmfleet/secrets"
EOF
chmod 0755 "${SCRIPTS}/postinstall"

if command -v pkgbuild >/dev/null 2>&1 && command -v productbuild >/dev/null 2>&1; then
    pkgbuild \
        --root "${PAYLOAD}" \
        --scripts "${SCRIPTS}" \
        --ownership recommended \
        --identifier "com.pmfleet.agent" \
        --version "${VERSION}" \
        --install-location "/" \
        "${COMP_PKG}"
    SIGN_ARGS=()
    if [[ -n "${INSTALLER_SIGN_IDENTITY:-}" ]]; then
        SIGN_ARGS=(--sign "${INSTALLER_SIGN_IDENTITY}")
    fi
    productbuild \
        "${SIGN_ARGS[@]}" \
        --package "${COMP_PKG}" \
        "${FINAL_PKG}"
    echo "Built macOS installer package: ${FINAL_PKG}"
else
    echo "Staged macOS pkg tree at ${STAGE} (run on macOS with pkgbuild + productbuild to assemble ${FINAL_PKG})"
fi
