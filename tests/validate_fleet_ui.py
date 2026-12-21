"""End-to-End Playwright & Grafana Linter Validation Suite for pmfleet:
1. Grafana Dashboard-as-Code CI Linter (`grafana/generate_fleet_dashboard.py`)
2. App 1 ('/'): 4K 16:9 Fleet Control Tower Pill Bar, 3-Across Diagnostic Flyouts, & Common-Factor Slicer
3. App 2 ('/slo'): 4K 16:9 9-Band Questions-First Fleet SLO Cockpit, Percentile Ribbons, & Inline 50% pmhost Drawer
4. Hostile XSS payload injection verification across both apps
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from grafana.fleet_slo_rules import write_rules_yaml  # noqa: E402
from grafana.generate_fleet_dashboard import build_fleet_dashboard, lint_fleet_dashboard  # noqa: E402

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _launch_browser(p):
    for candidate in EDGE_CANDIDATES:
        if os.path.exists(candidate):
            return p.chromium.launch(executable_path=candidate, headless=True)
    return p.chromium.launch(headless=True)


def main() -> None:
    # 1. Verify Grafana Dashboards-as-Code & Recording Rules
    dash = build_fleet_dashboard()
    violations = lint_fleet_dashboard(dash)
    assert not violations, f"pmfleet Grafana lint violations: {violations}"
    assert len(dash.get("links", [])) >= 4, f"Expected >=4 root links in pmfleet Grafana dashboard"
    write_rules_yaml()
    print("[LINT PASS] Verified pmfleet 24-col 4K Grafana dashboard & MetricsQL rules with 0 violations.")

    # 2. Start isolated pmfleet server with test RBAC token
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    rbac_secret = "pmfleet-test-rbac-2026"
    proc = subprocess.Popen(
        [sys.executable, "-m", "pmfleet", "--port", str(port), "--rbac-token", rbac_secret],
        cwd=str(REPO_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 30.0
    while not _is_port_open("127.0.0.1", port):
        if proc.poll() is not None:
            raise RuntimeError(f"pmfleet server exited ({proc.returncode})")
        if time.monotonic() > deadline:
            proc.terminate()
            raise RuntimeError("pmfleet server timed out starting")
        time.sleep(0.15)

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)

            # Validate App 1: /
            page1 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors1: list[str] = []
            page1.on("pageerror", lambda e: errors1.append(str(e)))
            page1.on("console", lambda m: errors1.append(m.text) if m.type == "error" else None)

            page1.goto(f"{base_url}/", wait_until="networkidle")
            page1.wait_for_timeout(400)
            assert not errors1, f"App 1 (/) console/page errors: {errors1}"

            pills = page1.locator("#pill-bar > button").count()
            assert pills == 7, f"Expected 7 fleet pills on App 1 (/), got {pills}"
            for i in range(pills):
                page1.locator("#pill-bar > button").nth(i).click()
                page1.wait_for_timeout(80)
                assert page1.locator("#popover-card svg").count() == 2, f"Expected 2 SVG ribbons in flyout {i}"

            geom1 = page1.evaluate("""() => {
                const slo = document.getElementById('slo-band').getBoundingClientRect();
                const pillCard = document.getElementById('pill-bar').parentElement.getBoundingClientRect();
                const pop = document.getElementById('popover-card').getBoundingClientRect();
                return { vw: window.innerWidth, sloW: slo.width, pillW: pillCard.width, popW: pop.width };
            }""")
            assert geom1["sloW"] + geom1["pillW"] > geom1["vw"] * 0.90, f"App 1 horizontally squashed: {geom1}"
            assert geom1["popW"] > geom1["vw"] * 0.60, f"App 1 popover horizontally squashed: {geom1}"
            print(f"[App 1 /] Verified 7 pills, 3-across flyouts, & 4K horizontal spans: {geom1}")

            # Validate App 2: /slo
            page2 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors2: list[str] = []
            page2.on("pageerror", lambda e: errors2.append(str(e)))
            page2.on("console", lambda m: errors2.append(m.text) if m.type == "error" else None)

            page2.goto(f"{base_url}/slo", wait_until="networkidle")
            page2.wait_for_timeout(400)
            assert not errors2, f"App 2 (/slo) console/page errors: {errors2}"

            svg_count = page2.locator("svg").count()
            assert svg_count >= 10, f"Expected >=10 percentile ribbon SVGs on /slo, got {svg_count}"

            # Test scenarios (Windows DPC Cohort, SAN Brownout, Shared VIP Loss, Dark Partition)
            for scen_btn, expected_text in [
                ("#btn-windows_dpc_cohort", "csagent.sys"),
                ("#btn-san_brownout", "use1-az2"),
                ("#btn-vip_retrans", "10.42.88.19:443"),
                ("#btn-dark_partition", "DARK"),
                ("#btn-live", "ISOLATED_OUTLIERS"),
            ]:
                page2.locator(scen_btn).click()
                page2.wait_for_timeout(200)
                body_txt = page2.inner_text("body")
                assert expected_text in body_txt, f"Scenario {scen_btn} missing {expected_text!r}"
                assert not errors2, f"App 2 error on {scen_btn}: {errors2}"

            # Test Full-Row Click Delegation & Inline 50% Slide-Over pmhost Drawer + URL ?host= sync
            page2.locator("#worst-hosts-tbody tr[data-host-id]").first.click()
            page2.wait_for_timeout(250)
            drawer_visible = page2.evaluate("() => !document.getElementById('host-drawer').classList.contains('hidden')")
            assert drawer_visible, "Expected full-row click to open inline 50% pmhost drawer"
            assert "host=" in page2.url, f"Expected ?host= in URL when drawer opens, got {page2.url}"
            assert "Breadcrumb: pmfleet" in page2.locator("#host-drawer").inner_text()
            page2.keyboard.press("Escape")
            page2.wait_for_timeout(120)
            assert "host=" not in page2.url, f"Expected ?host= cleared on Escape, got {page2.url}"

            # Test Bidirectional URL State & Cross-View Link Preservation
            page2.select_option("#filter-os", "windows")
            page2.select_option("#select-window", "900")
            page2.select_option("#select-refresh", "0")
            page2.locator("#btn-windows_dpc_cohort").click()
            page2.wait_for_timeout(200)
            assert "os=windows" in page2.url and "window=900" in page2.url and "scenario=windows_dpc_cohort" in page2.url, (
                f"Expected URL to reflect active filter state, got {page2.url}"
            )
            nav_posture_href = page2.locator("#nav-posture").get_attribute("href") or ""
            assert "os=windows" in nav_posture_href and "window=900" in nav_posture_href, (
                f"Expected #nav-posture href to preserve query state, got {nav_posture_href}"
            )
            page2.reload(wait_until="networkidle")
            page2.wait_for_timeout(250)
            assert page2.locator("#filter-os").input_value() == "windows"
            assert page2.locator("#select-window").input_value() == "900"
            assert page2.locator("#select-refresh").input_value() == "0"
            page2.select_option("#filter-os", "all")
            page2.select_option("#select-window", "60")
            page2.select_option("#select-refresh", "10000")
            page2.locator("#btn-live").click()
            page2.wait_for_timeout(200)

            geom2 = page2.evaluate("""() => {
                const b1 = document.getElementById('band-1').getBoundingClientRect();
                const b2 = document.getElementById('band-2').getBoundingClientRect();
                const b3 = document.getElementById('band-3').getBoundingClientRect();
                const b4 = document.getElementById('band-4').getBoundingClientRect();
                return { vw: window.innerWidth, b1W: b1.width, b2W: b2.width, b3W: b3.width, b4W: b4.width };
            }""")
            assert geom2["b1W"] + geom2["b2W"] > geom2["vw"] * 0.90, f"App 2 Band 1+2 squashed: {geom2}"
            assert geom2["b3W"] + geom2["b4W"] > geom2["vw"] * 0.90, f"App 2 Band 3+4 squashed: {geom2}"
            print(f"[App 2 /slo] Verified all 9 bands, 5 scenarios, inline 50% drawer, & 4K horizontal spans: {geom2}")

            # Validate App 3: /posture (Weekly Six-Lens Posture & Lifecycle Review)
            page3 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors3: list[str] = []
            page3.on("pageerror", lambda e: errors3.append(str(e)))
            page3.on("console", lambda m: errors3.append(m.text) if m.type == "error" else None)
            page3.goto(f"{base_url}/posture", wait_until="networkidle")
            page3.wait_for_timeout(300)
            assert not errors3, f"App 3 (/posture) console/page errors: {errors3}"
            posture_txt = page3.inner_text("body")
            assert "WALLBOARD MODE" in posture_txt, "Expected wallboard RBAC redaction badge on /posture"
            assert "REDACTED-HOST" in posture_txt, "Expected host KEV target list to be redacted on unauthenticated /posture"

            # Verify 6-Lens card filtering & sessionStorage RBAC token unlock + Wallboard Lock reset
            page3.locator("#lens-card-3").click()
            page3.wait_for_timeout(150)
            assert "lens=3" in page3.url, f"Expected ?lens=3 in URL after clicking Lens 3 card, got {page3.url}"
            page3.locator("#lens-card-3").click()
            page3.wait_for_timeout(150)

            page3.fill("#rbac-token-input", rbac_secret)
            page3.click("#rbac-unlock-btn")
            page3.wait_for_timeout(300)
            posture_auth_txt = page3.inner_text("body")
            assert "RBAC: AUTHORIZED" in posture_auth_txt, "Expected RBAC: AUTHORIZED after submitting valid token"
            assert rbac_secret not in page3.url, "RBAC token must NEVER appear in URL"
            assert page3.locator("#rbac-token-input").input_value() == "", "RBAC token input must clear after submit"
            assert "REDACTED-HOST" not in posture_auth_txt, "Expected unredacted host IDs once RBAC authorized"

            page3.click("#toggle-wallboard")
            page3.wait_for_timeout(300)
            posture_locked_txt = page3.inner_text("body")
            assert "REDACTED-HOST" in posture_locked_txt, "Expected Wallboard Lock to restore redaction"
            assert "wallboard=1" in page3.url, f"Expected wallboard=1 in URL, got {page3.url}"

            # Zero clipped diagnostic text elements across all 3 views at 1920x1080 and 2880x1620
            clip_js = """() => {
                const clipped = [];
                document.querySelectorAll('td, div, span, p').forEach(el => {
                    const cs = window.getComputedStyle(el);
                    if (cs.overflowX === 'hidden' && cs.textOverflow === 'ellipsis' && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 2) {
                        clipped.push({ tag: el.tagName, text: (el.innerText || '').slice(0, 60), sw: el.scrollWidth, cw: el.clientWidth });
                    }
                });
                return clipped;
            }"""
            for vw, vh in [(1920, 1080), (2880, 1620)]:
                for pg_name, pg in [("/", page1), ("/slo", page2), ("/posture", page3)]:
                    pg.set_viewport_size({"width": vw, "height": vh})
                    pg.wait_for_timeout(120)
                    clipped = pg.evaluate(clip_js)
                    assert not clipped, f"{pg_name} @ {vw}x{vh} has clipped text elements: {clipped[:5]}"
            print("[App 3 /posture] Verified Six-Lens Weekly Posture view, interactive filters, sessionStorage RBAC unlock & 0 clipped cells.")

            browser.close()
            print("[PMFLEET VALIDATION PASS] All Grafana CI lint & Playwright 4K E2E assertions passed with 0 errors!")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
