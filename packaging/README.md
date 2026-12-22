# `pmfleet` Native OS Packaging (`v0.3.0`)

Reproducible packaging definitions for Windows and Linux requiring zero third-party Python runtime dependencies (`Python >= 3.12` stdlib only):

- **Windows Portable Bundle (`windows/Build-PortableBundle.ps1`):**
  ```powershell
  pwsh -File packaging/windows/Build-PortableBundle.ps1 -Version 0.3.0
  ```
  Produces `dist/pmfleet-0.3.0-windows-portable.zip` containing `pmfleet.cmd`, `pmfleet/`, and `deploy-windows/`.
- **Windows MSI (`windows/pmfleet.wxs`, WiX Toolset v4+):**
  ```powershell
  pwsh -File packaging/windows/Build-PortableBundle.ps1 -Version 0.3.0
  wix build packaging/windows/pmfleet.wxs -d SourceDir=dist\pmfleet-0.3.0-windows-portable -o dist\pmfleet-0.3.0.msi
  ```
- **Debian / Ubuntu `.deb` (`linux/build_deb.sh`):**
  ```bash
  bash packaging/linux/build_deb.sh 0.3.0
  ```
  Assembles `dist/pmfleet_0.3.0_all.deb` with `dpkg-deb --root-owner-group` (static root ownership, zero recursive `chown` scripts).
- **RHEL / Fedora `.rpm` (`linux/pmfleet.spec`):**
  ```bash
  git archive --format=tar.gz --prefix=pmfleet-0.3.0/ HEAD > ~/rpmbuild/SOURCES/pmfleet-0.3.0.tar.gz
  rpmbuild -ba packaging/linux/pmfleet.spec
  ```
