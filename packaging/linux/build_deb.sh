#!/usr/bin/env bash
# Reproducible Debian (.deb) package builder for pmfleet v0.3.0.
# Security invariant: static root ownership via `dpkg-deb --root-owner-group` and explicit
# non-recursive `install -m` calls (no recursive `chown -R` or `chmod -R` in maintainer scripts).
set -euo pipefail

VERSION="${1:-0.3.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
STAGE="${DIST_DIR}/deb-pmfleet-${VERSION}"
DEB_OUT="${DIST_DIR}/pmfleet_${VERSION}_all.deb"

rm -rf "${STAGE}" "${DEB_OUT}"
mkdir -p "${STAGE}/DEBIAN" \
         "${STAGE}/usr/lib/pmfleet" \
         "${STAGE}/usr/bin" \
         "${STAGE}/usr/lib/systemd/user"

cp -a "${REPO_ROOT}/pmfleet" "${STAGE}/usr/lib/pmfleet/pmfleet"
find "${STAGE}/usr/lib/pmfleet/pmfleet" -type d -name "__pycache__" -exec rm -rf {} +
find "${STAGE}/usr/lib/pmfleet/pmfleet" -type f -exec chmod 0644 {} +
find "${STAGE}/usr/lib/pmfleet/pmfleet" -type d -exec chmod 0755 {} +

install -m 0644 "${REPO_ROOT}/deploy/linux/pmfleet.service" "${STAGE}/usr/lib/systemd/user/pmfleet.service"

cat > "${STAGE}/usr/bin/pmfleet" <<'EOF'
#!/usr/bin/env sh
export PYTHONPATH="/usr/lib/pmfleet${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m pmfleet "$@"
EOF
chmod 0755 "${STAGE}/usr/bin/pmfleet"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: pmfleet
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Depends: python3 (>= 3.12)
Maintainer: Mike Gigante <mikegba@users.noreply.github.com>
Description: Tri-OS Fleet Good-Minute SLO, Blast-Radius Attribution & Six-Lens Posture Control Tower
 Zero-dependency Python 3.12+ stdlib multi-host fleet control tower polling PCP pmcd/pmproxy
 hierarchies and emitting stateless HMAC-SHA256 transition webhooks and OpenMetrics.
EOF
chmod 0644 "${STAGE}/DEBIAN/control"

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --root-owner-group --build "${STAGE}" "${DEB_OUT}"
  echo "Built Debian package: ${DEB_OUT}"
else
  echo "Staged Debian tree at ${STAGE} (install dpkg-deb to assemble ${DEB_OUT})"
fi
