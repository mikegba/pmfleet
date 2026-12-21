"""Tests for Track 5: Native TLS 1.2+, Optional mTLS, Key Permission Guard & ssl_context Propagation."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from pmfleet.edge_bridge import (
    build_client_ssl_context,
    build_server_ssl_context,
    check_private_key_permissions,
    fetch_edge_pmhost_safe,
    push_upstream_envelope_safe,
    sign_fleet_payload,
)
from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.web_server import FleetRequestHandler, ResilientFleetHTTPServer, allowed_hosts


def _find_openssl() -> str | None:
    exe = shutil.which("openssl")
    if exe:
        return exe
    for cand in (
        r"C:\Users\adm1xrw\msys64\mingw64\bin\openssl.exe",
        r"C:\Users\adm1xrw\msys64\usr\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
    ):
        if Path(cand).is_file():
            return cand
    return None


def _generate_test_pki(out_dir: Path, openssl_exe: str) -> dict[str, Path]:
    """Generate ephemeral CA + server (SAN=127.0.0.1,localhost) + client certs for mTLS testing."""
    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"
    srv_key = out_dir / "server.key"
    srv_csr = out_dir / "server.csr"
    srv_crt = out_dir / "server.crt"
    cli_key = out_dir / "client.key"
    cli_csr = out_dir / "client.csr"
    cli_crt = out_dir / "client.crt"
    srv_ext = out_dir / "server.ext"
    srv_ext.write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    cli_ext = out_dir / "client.ext"
    cli_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")

    def _run(args: list[str]) -> None:
        res = subprocess.run([openssl_exe, *args], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"openssl failed: {res.stderr}")

    _run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=pmfleet-test-ca"])
    _run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost"])
    _run(["x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext)])
    _run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=pmhost-edge-01"])
    _run(["x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_crt), "-days", "1", "-extfile", str(cli_ext)])

    for k in (ca_key, srv_key, cli_key):
        try:
            os.chmod(k, 0o600)
        except OSError:
            pass

    return {
        "ca_crt": ca_crt,
        "srv_crt": srv_crt,
        "srv_key": srv_key,
        "cli_crt": cli_crt,
        "cli_key": cli_key,
    }


class TestTlsMtlsAndPackaging(unittest.TestCase):
    def test_missing_private_key_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            check_private_key_permissions(Path("/nonexistent/private/key.pem"))

    def test_posix_permissive_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            k = Path(tmp) / "weak.key"
            k.write_text("dummy", encoding="utf-8")

            class _FakeStat:
                st_mode = 0o100644

            with patch("pmfleet.edge_bridge.os.name", "posix"), patch.object(Path, "stat", return_value=_FakeStat()):
                with self.assertRaises(PermissionError):
                    check_private_key_permissions(k)

    def test_live_tls12_and_mtls_handshake_with_pmfleet_server(self) -> None:
        openssl_exe = _find_openssl()
        if not openssl_exe:
            self.skipTest("openssl binary not available on test host")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            pki = _generate_test_pki(tmp_p, openssl_exe)
            srv_ctx = build_server_ssl_context(pki["srv_crt"], pki["srv_key"], ca_file=pki["ca_crt"])
            self.assertEqual(srv_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(srv_ctx.verify_mode, ssl.CERT_REQUIRED)

            collector = FleetTelemetryCollector(state_file=tmp_p / "culprits.db")
            server = ResilientFleetHTTPServer(("127.0.0.1", 0), FleetRequestHandler)
            server.allowed_hosts = allowed_hosts("127.0.0.1")
            server.hmac_secret = "mtls-secret"
            server.tls_context = srv_ctx
            server.collector = collector
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Valid mTLS client succeeds via push_upstream_envelope_safe (verifying ssl_context propagation)
                good_cli_ctx = build_client_ssl_context(
                    ca_file=pki["ca_crt"],
                    cert_file=pki["cli_crt"],
                    key_file=pki["cli_key"],
                )
                self.assertEqual(good_cli_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
                ok, err = push_upstream_envelope_safe(
                    f"https://127.0.0.1:{port}",
                    {
                        "host_id": "mtls-host-01",
                        "machine_id": "mid-mtls-1",
                        "hostname": "mtls-host-01.internal",
                        "os_kind": "linux",
                        "boot_id": "boot-1",
                        "metrics": {"cpu.busy_pct": 18.0},
                        "slis": {"SLI-A4": True},
                        "provenance": {"psi": "measured: /proc/pressure"},
                    },
                    secret="mtls-secret",
                    timeout_sec=3.0,
                    ssl_context=good_cli_ctx,
                )
                self.assertTrue(ok, f"Expected mTLS push to succeed, got {err}")
                rec = collector.get_host_snapshot("mtls-host-01")
                self.assertIsNotNone(rec)

                # 2. Client WITHOUT client cert is rejected by mTLS server
                no_cert_ctx = build_client_ssl_context(ca_file=pki["ca_crt"])
                ok2, err2 = push_upstream_envelope_safe(
                    f"https://127.0.0.1:{port}",
                    {"host_id": "mtls-rejected", "machine_id": "m2"},
                    secret="mtls-secret",
                    timeout_sec=3.0,
                    ssl_context=no_cert_ctx,
                )
                self.assertFalse(ok2)
                self.assertIsNotNone(err2)
            finally:
                server.shutdown()
                server.server_close()
                collector.close()


if __name__ == "__main__":
    unittest.main()
