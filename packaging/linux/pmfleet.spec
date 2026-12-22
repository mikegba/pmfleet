Name:           pmfleet
Version:        0.3.0
Release:        1%{?dist}
Summary:        Tri-OS Fleet Good-Minute SLO, Blast-Radius Attribution & Six-Lens Posture Control Tower
License:        MIT
URL:            https://github.com/mikegba/pmfleet
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3 >= 3.12

%description
Zero-dependency Python 3.12+ stdlib multi-host fleet Good-Minute SLO control tower
supporting direct host pmcd, hierarchical aggregator tiers, pmlogger archive replay,
stateless HMAC-SHA256 transition webhooks, and OpenMetrics export.

%prep
%autosetup

%build
# Pure Python stdlib package; no native compilation required.

%install
mkdir -p %{buildroot}/usr/lib/pmfleet %{buildroot}/usr/bin %{buildroot}%{_userunitdir}
cp -a pmfleet %{buildroot}/usr/lib/pmfleet/pmfleet
find %{buildroot}/usr/lib/pmfleet/pmfleet -type d -name "__pycache__" -exec rm -rf {} +
install -m 0644 deploy/linux/pmfleet.service %{buildroot}%{_userunitdir}/pmfleet.service
cat > %{buildroot}/usr/bin/pmfleet <<'EOF'
#!/usr/bin/env sh
export PYTHONPATH="/usr/lib/pmfleet${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m pmfleet "$@"
EOF
chmod 0755 %{buildroot}/usr/bin/pmfleet

%files
%defattr(0644,root,root,0755)
/usr/lib/pmfleet/pmfleet
%{_userunitdir}/pmfleet.service
%attr(0755,root,root) /usr/bin/pmfleet

%changelog
* Tue Dec 22 2026 Mike Gigante <mikegba@users.noreply.github.com> - 0.3.0-1
- v0.3.0 release: pmlogger archive replay targets (kind=pmcd_archive), stateless
  SSRF-guarded HMAC-SHA256 transition webhooks, and self-monitoring watchdog metrics.
