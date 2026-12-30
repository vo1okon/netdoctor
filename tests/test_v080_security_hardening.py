"""Regression tests for Tako v0.8.0 scoped security hardening (SEC-1 through SEC-9)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import socket
import stat
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from netdoctor.api.routes_core import _clean_domain_input
from netdoctor.api.routes_expert import _read_monitor_logs
from netdoctor.api.server import ApiServerThread, create_app
from netdoctor.config_gen import update_dpi_routes_atomic
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.diagnostics_bundle import (
    build_diagnostics_bundle,
    open_path_in_explorer,
    validate_explorer_path,
)
from netdoctor.storage import Storage
from netdoctor.tray import build_autostart_command, create_gui_shortcut, terminate_pid_gracefully
import netdoctor.ui_v2.launcher as launcher_mod
import netdoctor.updater as updater_mod
from netdoctor.updater import _guard_release_request, _is_trusted_release_url, apply_app_update
from netdoctor.vpn import (
    decode_amnezia_vpn_uri,
    fetch_subscription,
    validate_subscription_input,
)

TOKEN = "v080-test-api-token-9876543210"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    cfg_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    logs_dir = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    for d in (cfg_dir, lists_dir, logs_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)
    return NetdoctorEngine(
        db_path=str(tmp_path / "netdoctor.db"),
        configs_dir=str(cfg_dir),
        lists_dir=str(lists_dir),
        logs_dir=str(logs_dir),
        bin_dir=str(bin_dir),
    )


def _make_zip_bytes(entries: dict[str, bytes], *, symlink_entries: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        for name, target in (symlink_entries or {}).items():
            zi = zipfile.ZipInfo(name)
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, target)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# SEC-1: Local API Host / DNS Rebinding / Origin / CSRF / WebSocket Auth
# ---------------------------------------------------------------------------


def test_sec1_api_host_origin_csrf_and_ws_auth(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text(
        "<!doctype html><html><head><title>Tako</title></head><body>ok</body></html>",
        encoding="utf-8",
    )
    eng = _make_engine(tmp_path)
    try:
        app = create_app(eng, api_token=TOKEN, dist_dir=dist_dir)
        client = TestClient(app)

        # Evil Host header blocked on /, /api/v1/health, and /api/v1/status (no token leak)
        r_root_bad = client.get("/", headers={"Host": "evil.com:8000"})
        assert r_root_bad.status_code == 403
        assert "nd-token" not in r_root_bad.text
        assert TOKEN not in r_root_bad.text
        assert client.get("/api/v1/health", headers={"Host": "evil.com:8000"}).status_code == 403
        assert client.get(
            "/api/v1/status",
            headers={"Host": "evil.com:8000", "X-Netdoctor-Token": TOKEN},
        ).status_code == 403

        # Cross-origin / null Origin / cross-port / Sec-Fetch-Site: cross-site blocked
        for bad_headers in (
            {"Origin": "https://evil.com"},
            {"Origin": "null"},
            {"Origin": "http://127.0.0.1:9999"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            r = client.get("/api/v1/status", headers={"X-Netdoctor-Token": TOKEN, **bad_headers})
            assert r.status_code == 403, f"Expected 403 for {bad_headers}, got {r.status_code}"

        # Missing/wrong token & non-dev OPTIONS blocked
        assert client.get("/api/v1/status").status_code == 401
        assert client.get("/api/v1/status", headers={"X-Netdoctor-Token": "wrong"}).status_code == 401
        assert client.options("/api/v1/status").status_code == 401

        # Valid same-origin + token succeeds and sets security headers
        ok = client.get(
            "/api/v1/status",
            headers={"X-Netdoctor-Token": TOKEN, "Origin": "http://testserver"},
        )
        assert ok.status_code == 200
        assert ok.headers.get("x-frame-options") == "DENY"
        assert ok.headers.get("x-content-type-options") == "nosniff"
        assert ok.headers.get("referrer-policy") == "no-referrer"

        # WebSocket auth + Origin + Host enforcement
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/events"):
                pass
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/events?token=wrong"):
                pass
        with pytest.raises(Exception):
            with client.websocket_connect(
                f"/ws/events?token={TOKEN}",
                headers={"Origin": "https://evil.com"},
            ):
                pass
        with pytest.raises(Exception):
            with client.websocket_connect(
                f"/ws/events?token={TOKEN}",
                headers={"Host": "evil.com"},
            ):
                pass
        with client.websocket_connect(
            f"/ws/events?token={TOKEN}",
            headers={"Origin": "http://testserver"},
        ) as ws:
            msg = ws.receive_json()
            assert msg["type"] == "status"

        # Real TCP socket rejects spoofed Host: testserver:<port>, accepts 127.0.0.1:<port>
        srv = ApiServerThread(eng, api_token=TOKEN, dist_dir=dist_dir)
        srv.start()
        try:
            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as sock:
                sock.sendall(
                    f"GET /api/v1/health HTTP/1.1\r\nHost: testserver:{srv.port}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                resp_bad = sock.recv(1024).decode("latin-1", errors="replace")
            assert resp_bad.startswith("HTTP/1.1 403") or resp_bad.startswith("HTTP/1.0 403"), resp_bad

            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as sock:
                sock.sendall(
                    f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                resp_ok = sock.recv(1024).decode("latin-1", errors="replace")
            assert resp_ok.startswith("HTTP/1.1 200")
            assert "x-frame-options: deny" in resp_ok.lower()
            assert "x-content-type-options: nosniff" in resp_ok.lower()
            assert "referrer-policy: no-referrer" in resp_ok.lower()
        finally:
            srv.stop()
    finally:
        eng._shutting_down = True
        eng.close_storage()


# ---------------------------------------------------------------------------
# SEC-4: Static / Asset / Log Path Traversal & Sibling Prefix Collision
# ---------------------------------------------------------------------------


def test_sec4_static_and_asset_prefix_collision_traversal_blocked(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text("<html><head></head><body>spa</body></html>", encoding="utf-8")
    (assets_dir / "ok.js").write_text("console.log('ok');", encoding="utf-8")

    # Sibling directories whose string path shares the prefix of dist_dir / assets_dir
    dist_secret = tmp_path / "dist_secret"
    dist_secret.mkdir()
    (dist_secret / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")
    assets_secret = dist_dir / "assets_secret"
    assets_secret.mkdir()
    (assets_secret / "secret.js").write_text("TOP_SECRET", encoding="utf-8")

    eng = _make_engine(tmp_path)
    try:
        app = create_app(eng, api_token=TOKEN, dist_dir=dist_dir)
        client = TestClient(app)

        assert client.get("/assets/ok.js").status_code == 200
        for bad_url in (
            "/../dist_secret/secret.txt",
            "/assets/../../dist_secret/secret.txt",
            "/assets/..\\..\\dist_secret\\secret.txt",
            "/assets/%2e%2e/assets_secret/secret.js",
            "/assets/a%00b",
            "/%2e%2e/dist_secret/secret.txt",
        ):
            resp = client.get(bad_url)
            assert "TOP_SECRET" not in resp.text, f"Leaked sibling secret via {bad_url}"
            if "%2e" in bad_url.lower() and bad_url.startswith("/assets/"):
                assert resp.status_code == 404, f"Expected 404 for {bad_url}, got {resp.status_code}"
            elif "\\" in bad_url or "%00" in bad_url.lower():
                assert resp.status_code == 404, f"Expected 404 for {bad_url}, got {resp.status_code}"

        with pytest.raises(ValueError):
            _read_monitor_logs(eng, "../netdoctor.db", 50, "all")
    finally:
        eng._shutting_down = True
        eng.close_storage()


# ---------------------------------------------------------------------------
# SEC-5: Explorer open-folder & DesktopJsApi.reveal_path Traversal
# ---------------------------------------------------------------------------


def test_sec5_explorer_open_folder_and_js_api_traversal_blocked(tmp_path: Path) -> None:
    base_dir = tmp_path / "app"
    rep_dir = base_dir / "reports"
    outside_dir = tmp_path / "outside"
    rep_dir.mkdir(parents=True)
    outside_dir.mkdir(parents=True)
    (outside_dir / "secret.txt").write_text("nope", encoding="utf-8")

    eng = NetdoctorEngine(
        db_path=str(base_dir / "netdoctor.db"),
        configs_dir=str(base_dir / "configs"),
        lists_dir=str(base_dir / "lists"),
        logs_dir=str(base_dir / "logs"),
        bin_dir=str(base_dir / "bin"),
    )
    try:
        app = create_app(eng, api_token=TOKEN, dist_dir=base_dir / "dist")
        client = TestClient(app)
        headers = {"X-Netdoctor-Token": TOKEN}
        roots = (base_dir.resolve(), eng.logs_dir.resolve(), eng.configs_dir.resolve())

        bad_paths = [
            "../outside/secret.txt",
            str(outside_dir / "secret.txt"),
            r"\\attacker\share\x",
            "//attacker/share/x",
            "reports/a\x00b",
            r"/select,C:\Windows",
        ]
        for bad in bad_paths:
            resp = client.post("/api/v1/diagnostics/open-folder", json={"path": bad}, headers=headers)
            assert resp.status_code == 400, f"Expected 400 for {bad!r}, got {resp.status_code}"
            with pytest.raises(ValueError):
                validate_explorer_path(bad, roots)

        # Empty allowlist denies everything; valid allowlist permits reports/ and denies outside
        js_empty = launcher_mod.DesktopJsApi()
        assert js_empty.reveal_path(str(rep_dir)) is False

        js_api = launcher_mod.DesktopJsApi(allowed_roots=roots)
        for bad in bad_paths:
            assert js_api.reveal_path(bad) is False

        with patch("netdoctor.ui_v2.launcher.open_path_in_explorer", return_value={"ok": True}) as mock_ui_open:
            assert js_api.reveal_path(str(rep_dir)) is True
            mock_ui_open.assert_called_once()

        with patch("netdoctor.api.routes_core.open_path_in_explorer", return_value={"ok": True}) as mock_api_open:
            r_ok = client.post("/api/v1/diagnostics/open-folder", json={"path": str(rep_dir)}, headers=headers)
            assert r_ok.status_code == 200
            mock_api_open.assert_called_once()

        # Direct open_path_in_explorer rejects UNC/switch/control prefixes
        for direct_bad in (r"\\host\share\x", r"/select,C:\Windows", "-flag", "a\x00b"):
            with pytest.raises(ValueError):
                open_path_in_explorer(direct_bad)
    finally:
        eng._shutting_down = True
        eng.close_storage()


# ---------------------------------------------------------------------------
# SEC-6: Diagnostics ZIP Secret Scrubber
# ---------------------------------------------------------------------------


def test_sec6_diagnostics_bundle_scrubs_all_secrets_and_cyrillic_user(tmp_path: Path) -> None:
    sub_inner = "https://sub.example.test/abc12345secret"
    sub_deeplink = "happ://add/https%3A%2F%2Fsub.example.test%2Fabc12345secret"
    node_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    node_pwd = "NODE_PASSWORD_987654"
    node_pbk = "REALITY_PBK_XYZ123456"
    node_sid = "0123456789abcdef"
    xray_priv = "XRAY_PRIVATE_SECRET_KEY_111"
    xray_psk = "WG_PRESHARED_SECRET_222"
    tg_secret = "abcdef1234567890abcdef1234567890"
    clash_secret = "CLASH_API_SECRET_55555"
    api_token = "API_TOKEN_SECRET_666666"
    cli_sec = "CLI_FLAG_SECRET_777777"
    bearer_tok = "BEARER_TOKEN_SECRET_888888"
    auth_creds = "admin:pass1234"
    cyr_user = "Иван Иванов"

    cfg_dir = tmp_path / "configs"
    logs_dir = tmp_path / "logs"
    rep_dir = tmp_path / "reports"
    cfg_dir.mkdir()
    logs_dir.mkdir()

    db_path = tmp_path / "netdoctor.db"
    st = Storage(db_path)
    try:
        st.set_setting("tg_ws_secret", tg_secret)
        st.set_setting("clash_api_secret", clash_secret)
        st.set_setting("api_token", api_token)
        st.save_subscription(
            "sub1",
            sub_deeplink,
            [
                {
                    "tag": "n1",
                    "protocol": "vless",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "raw_outbound": {
                        "type": "vless",
                        "uuid": node_uuid,
                        "password": node_pwd,
                        "tls": {
                            "reality": {
                                "public_key": node_pbk,
                                "short_id": node_sid,
                            }
                        },
                        "secretKey": xray_priv,
                        "preSharedKey": xray_psk,
                    },
                }
            ],
        )
    finally:
        st.close()

    (cfg_dir / "sing-box.json").write_text(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "n1",
                        "uuid": node_uuid,
                        "password": node_pwd,
                        "tls": {"reality": {"public_key": node_pbk, "short_id": node_sid}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (cfg_dir / "xray.json").write_text(
        json.dumps(
            {
                "inbounds": [
                    {
                        "streamSettings": {
                            "realitySettings": {
                                "privateKey": xray_priv,
                                "publicKey": node_pbk,
                                "shortIds": [node_sid, "fedcba9876543210"],
                            }
                        }
                    }
                ],
                "outbounds": [{"settings": {"secretKey": xray_priv, "preSharedKey": xray_psk}}],
            }
        ),
        encoding="utf-8",
    )
    (logs_dir / "netdoctor.log").write_text(
        "\n".join(
            [
                f"ERROR tg://proxy?server=127.0.0.1&port=10808&secret=dd{tg_secret}",
                f"WARNING X-Netdoctor-Token: {api_token}",
                f"WARNING starting proxy --secret {cli_sec}",
                f"WARNING Authorization: Bearer {bearer_tok}",
                f"ERROR failed fetch https://{auth_creds}@panel.example/sub",
                f"WARNING path=/cygdrive/c/Users/{cyr_user}/Tako/configs",
                rf"WARNING win=C:\Users\{cyr_user}\Tako\logs",
                f"WARNING raw_sub={sub_inner}",
                f"WARNING clash={clash_secret}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    zip_path = build_diagnostics_bundle(
        tmp_path,
        user_comment="audit check",
        db_path=db_path,
        configs_dir=cfg_dir,
        logs_dir=logs_dir,
        reports_dir=rep_dir,
        extra_secrets=(api_token,),
    )
    assert zip_path.name.startswith("tako_report_")

    forbidden = [
        sub_inner,
        sub_deeplink,
        node_uuid,
        node_pwd,
        node_pbk,
        node_sid,
        "fedcba9876543210",
        xray_priv,
        xray_psk,
        tg_secret,
        f"dd{tg_secret}",
        clash_secret,
        api_token,
        cli_sec,
        bearer_tok,
        auth_creds,
        cyr_user,
    ]
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            content = zf.read(member).decode("utf-8", errors="replace")
            for secret in forbidden:
                assert secret not in content, f"Secret {secret!r} leaked in {member}"


# ---------------------------------------------------------------------------
# SEC-2: Updater URL Validation, Redirect Guard, Zip Slip & SHA256SUMS.txt
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sec2_updater_url_redirect_zipslip_symlink_and_sha256sums(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # URL allowlist & traversal checks
    bad_urls = [
        "https://github.com/vo1okon/netdoctor/../../evil/repo/archive/main.zip",
        "https://github.com/vo1okon/netdoctor/releases/download/v0.8.0/%2e%2e/evil.zip",
        "https://github.com/vo1okon/netdoctor/releases/download/v0.8.0/a%2fb.zip",
        "https://github.com/vo1okon/netdoctor/releases/download/v0.8.0/a%5cb.zip",
        "https://user@github.com/vo1okon/netdoctor/releases/download/v0.8.0/tako-v0.8.0.zip",
        "http://github.com/vo1okon/netdoctor/releases/download/v0.8.0/tako-v0.8.0.zip",
        "https://github.com:8443/vo1okon/netdoctor/releases/download/v0.8.0/tako-v0.8.0.zip",
        "https://evil.com/vo1okon/netdoctor/releases/download/v0.8.0/tako-v0.8.0.zip",
        "https://github.com/other/repo/releases/download/v0.8.0/tako.zip",
    ]
    for bad in bad_urls:
        assert _is_trusted_release_url(bad) is False, f"URL should be rejected: {bad}"

    good_dl = "https://github.com/vo1okon/netdoctor/releases/download/v0.8.0/tako-v0.8.0.zip"
    good_arch = "https://github.com/vo1okon/netdoctor/archive/refs/tags/v0.8.0.zip"
    assert _is_trusted_release_url(good_dl) is True
    assert _is_trusted_release_url(good_arch) is True

    # Redirect guard
    with pytest.raises(ValueError, match="Blocked untrusted release redirect"):
        await _guard_release_request(httpx.Request("GET", "https://evil.com/payload.zip"))
    await _guard_release_request(httpx.Request("GET", "https://objects.githubusercontent.com/abc/tako.zip"))
    await _guard_release_request(httpx.Request("GET", "https://codeload.github.com/vo1okon/netdoctor/zip/v0.8.0"))

    root = tmp_path / "portable"
    (root / "src" / "netdoctor").mkdir(parents=True)
    init_file = root / "src" / "netdoctor" / "__init__.py"
    init_file.write_text('__version__ = "0.7.11"\n', encoding="utf-8")

    patch_zip = _make_zip_bytes(
        {
            "tako-v0.8.0/src/netdoctor/__init__.py": b'__version__ = "0.8.0"\n',
            "tako-v0.8.0/pyproject.toml": b'[project]\nname = "netdoctor"\nversion = "0.8.0"\n',
            "tako-v0.8.0/../escape.txt": b"pwned",
        },
        symlink_entries={"tako-v0.8.0/src/netdoctor/link.py": b"../../../outside.py"},
    )
    valid_sha = hashlib.sha256(patch_zip).hexdigest()
    sums_url = "https://github.com/vo1okon/netdoctor/releases/download/v0.8.0/SHA256SUMS.txt"

    monkeypatch.setattr(
        updater_mod.subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    # Malformed explicit expected_sha256 rejected
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, content=patch_zip))
    ) as client_mal:
        res_mal = await apply_app_update(
            repo_root=root,
            download_url=good_dl,
            expected_sha256="not-hex",
            client=client_mal,
        )
    assert res_mal["ok"] is False
    assert "0.7.11" in init_file.read_text(encoding="utf-8")

    # Mismatched SHA256SUMS.txt fails strictly before extraction
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(200, content=patch_zip)
                if str(req.url) == good_dl
                else httpx.Response(200, text=f"{'0' * 64}  tako-v0.8.0.zip\n")
                if str(req.url) == sums_url
                else httpx.Response(404)
            )
        )
    ) as client_bad:
        res_bad = await apply_app_update(repo_root=root, download_url=good_dl, client=client_bad)
    assert res_bad["ok"] is False
    assert "0.7.11" in init_file.read_text(encoding="utf-8")

    # Legacy 404 (no SHA256SUMS.txt) soft fallback
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, content=patch_zip) if str(req.url) == good_dl else httpx.Response(404)
        )
    ) as client_404:
        res_404 = await apply_app_update(repo_root=root, download_url=good_dl, client=client_404)
    assert res_404["ok"] is True
    assert res_404["sha256_verified"] is False
    assert not (tmp_path / "escape.txt").exists()
    assert not (root / "src" / "netdoctor" / "link.py").exists()

    # Valid SHA256SUMS.txt verifies and returns sha256_verified=True
    init_file.write_text('__version__ = "0.7.11"\n', encoding="utf-8")
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(200, content=patch_zip)
                if str(req.url) == good_dl
                else httpx.Response(200, text=f"{valid_sha}  tako-v0.8.0.zip\n")
                if str(req.url) == sums_url
                else httpx.Response(404)
            )
        )
    ) as client_ok:
        res_ok = await apply_app_update(repo_root=root, download_url=good_dl, client=client_ok)
    assert res_ok["ok"] is True
    assert res_ok["sha256_verified"] is True
    assert "0.8.0" in init_file.read_text(encoding="utf-8")

    # Release workflow generates and uploads SHA256SUMS.txt
    wf_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"
    wf_text = wf_path.read_text(encoding="utf-8")
    assert "sha256sum" in wf_text
    assert "SHA256SUMS.txt" in wf_text


# ---------------------------------------------------------------------------
# SEC-7: VPN Subscription Scheme Validation, CRLF & Zlib Bomb Cap
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sec7_vpn_subscription_scheme_crlf_and_zlib_bomb_blocked() -> None:
    bad_inputs = [
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "data:text/plain,abc",
        "ftp://evil.com/sub",
        "happ://add/file:///etc/passwd",
        "sing-box://import-remote-profile?url=javascript:alert(1)",
        "https://sub.example.com/list\x00",
        "https://sub.example.com/list\r\nX-Injected: 1",
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError):
            validate_subscription_input(bad)
        with pytest.raises(ValueError):
            await fetch_subscription(bad)

    # Valid inputs still pass
    valid_url = "https://sub.example.com/profile"
    assert validate_subscription_input(valid_url) == valid_url
    valid_multi = (
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls#One\n"
        "vless://22222222-3333-4444-5555-555555555555@198.51.100.2:443?security=tls#Two"
    )
    assert validate_subscription_input(valid_multi) == valid_multi

    # 6 MiB zlib bomb inside Amnezia vpn:// URI must be rejected
    bomb_raw = b"A" * (6 * 1024 * 1024)
    compressed = struct.pack(">I", len(bomb_raw)) + zlib.compress(bomb_raw, level=9)
    bomb_uri = "vpn://" + base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")
    with pytest.raises(ValueError, match="5 MiB"):
        decode_amnezia_vpn_uri(bomb_uri)


# ---------------------------------------------------------------------------
# SEC-8: dpi_routes.tsv Injection & Domain Input Validation
# ---------------------------------------------------------------------------


def test_sec8_dpi_routes_tsv_injection_and_clean_domain_input(tmp_path: Path) -> None:
    tsv_path, _ver_path, _tok = update_dpi_routes_atomic(
        tmp_path,
        {
            "good.example": 2,
            "evil.com\t0\nyoutube.com": 3,
            "bad domain.com": 4,
            "a.com\r\nb.com": 5,
            "..evil.com": 6,
            "null\x00.com": 7,
            "bool.example": True,  # type: ignore[dict-item]
            "neg.example": -1,
        },
    )
    assert tsv_path.read_text(encoding="ascii") == "good.example\t2\n"

    for bad_dom in (
        "evil.com\t0",
        "a.com\r\nb.com",
        "bad domain.com",
        "bad\x00.com",
        "user@evil.com",
        "https://user:pass@evil.com/path",
    ):
        assert _clean_domain_input(bad_dom) == "", f"Expected rejected domain for {bad_dom!r}"
    assert _clean_domain_input("https://Example.COM/path") == "example.com"


# ---------------------------------------------------------------------------
# SEC-3 & SEC-9: Launcher, Tray, Cyrillic/Spaces/(1) Paths & Win10 cmd.exe
# ---------------------------------------------------------------------------


def test_sec3_sec9_launcher_tray_and_bat_cyrillic_spaces_parens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. _resolve_win32_hwnd rejects foreign PID window
    if sys.platform == "win32":
        import ctypes

        fake_user32 = MagicMock()
        fake_user32.FindWindowW.return_value = 0x1234

        def _fake_get_pid(_hwnd: Any, pid_ptr: Any) -> int:
            pid_ptr._obj.value = os.getpid() + 9999
            return 1

        fake_user32.GetWindowThreadProcessId.side_effect = _fake_get_pid
        with patch.object(ctypes.windll, "user32", fake_user32):
            assert launcher_mod._resolve_win32_hwnd(SimpleNamespace(native=None), "Tako") == 0

    # 2. _fallback_to_browser uses fb_server.url without ?token=
    eng = _make_engine(tmp_path)
    try:
        opened_urls: list[str] = []

        class _FakeServer:
            url = "http://127.0.0.1:45678"
            ctx = SimpleNamespace(api_token=TOKEN)

            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            def start(self) -> None:
                pass

            def stop(self) -> None:
                pass

        class _FakeTray:
            is_running = False
            icon_added = False

            def __init__(self, *, on_exit, **_kw: Any) -> None:
                self._on_exit = on_exit

            def start(self) -> None:
                self._on_exit()

            def stop(self) -> None:
                pass

        monkeypatch.setattr(launcher_mod, "ApiServerThread", _FakeServer)
        monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
        monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, None))
        monkeypatch.setattr(launcher_mod, "release_single_instance_mutex", lambda _h: None)
        monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: False)
        monkeypatch.setattr(launcher_mod.webbrowser, "open", lambda u: opened_urls.append(u) or True)
        res = launcher_mod.launch_ui_v2(
            db_path=str(eng.db_path),
            logs_dir=str(eng.logs_dir),
            configs_dir=str(eng.configs_dir),
            bin_dir=str(eng.bin_dir),
            allow_legacy_fallback=True,
        )
        assert res == {"fallback": "browser", "url": "http://127.0.0.1:45678"}
        assert opened_urls == ["http://127.0.0.1:45678/"]
        assert "token=" not in opened_urls[0]
    finally:
        eng._shutting_down = True
        eng.close_storage()

    # 3. terminate_pid_gracefully refuses unrelated python.exe
    fake_proc = MagicMock()
    fake_proc.name.return_value = "python.exe"
    fake_proc.cmdline.return_value = ["python.exe", "unrelated_script.py"]
    with patch("netdoctor.tray.psutil.Process", return_value=fake_proc):
        assert terminate_pid_gracefully(os.getpid() + 12345) is False
    fake_proc.terminate.assert_not_called()

    # 4. Cyrillic + spaces + (1) path for autostart & real .lnk creation
    tricky_dir = tmp_path / "Иван Иванов" / "Tako (1)"
    tricky_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_autostart_command(tricky_dir)
    assert "netdoctor.cli" in cmd
    assert '"' in cmd
    with pytest.raises(ValueError):
        build_autostart_command(str(tricky_dir) + "\r\necho pwn")

    if os.name == "nt":
        dummy_exe = tricky_dir / "pythonw.exe"
        dummy_exe.write_bytes(b"")
        lnk_path = tricky_dir / "Tako.lnk"
        sc_res = create_gui_shortcut(
            lnk_path,
            dummy_exe,
            working_dir=tricky_dir,
            arguments="-m netdoctor.ui_v2.launcher",
            run_as_admin=True,
        )
        assert sc_res["ok"] is True, sc_res
        raw_lnk = lnk_path.read_bytes()
        assert (struct.unpack_from("<I", raw_lnk, 20)[0] & 0x2000) == 0x2000

    # 5. install.bat & run.bat: chcp 65001 before cd, strict CRLF, real cmd.exe in "Иван Иванов\Tako (1)"
    repo_root = Path(__file__).resolve().parents[1]
    for bat_name in ("install.bat", "run.bat"):
        src_bat = repo_root / bat_name
        raw = src_bat.read_bytes()
        assert b"\r\n" in raw
        assert b"\n" not in raw.replace(b"\r\n", b""), f"{bat_name} must preserve CRLF"
        text = raw.decode("utf-8")
        lines_low = [ln.strip().lower() for ln in text.splitlines()]
        chcp_idx = next(i for i, ln in enumerate(lines_low) if ln.startswith("chcp 65001"))
        cd_idx = next(i for i, ln in enumerate(lines_low) if ln.startswith("cd /d"))
        assert chcp_idx < cd_idx, f"{bat_name} must execute chcp 65001 before cd /d"

    if os.name == "nt":
        copied_install = tricky_dir / "install.bat"
        copied_install.write_bytes((repo_root / "install.bat").read_bytes())
        proc = subprocess.run(
            ["cmd.exe", "/c", str(copied_install), "--no-pause"],
            cwd=str(tricky_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )
        combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        assert proc.returncode == 1
        assert "src" not in combined.lower() or "tako" in combined.lower()
        assert "was unexpected at this time" not in combined.lower()
        assert "непредвиденное появление" not in combined.lower()


# ---------------------------------------------------------------------------
# H2: Strict Subscription Outbound Allowlist & Broken Node Isolation
# ---------------------------------------------------------------------------


def test_h2_subscription_allowlist_and_singbox_broken_node_isolation(tmp_path: Path) -> None:
    from netdoctor.config_gen import generate_singbox_config
    from netdoctor.models import Decision, VpnNode
    from netdoctor.vpn import _parse_json_subscription

    payload = json.dumps(
        {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "good-vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "private_key_path": "/etc/secret.key",
                    "state_directory": "/tmp/evil",
                    "torrc": {"ControlPort": "9051"},
                    "plugin": "obfs-local",
                    "plugin_opts": "obfs=http",
                    "detour": "vpn-select",
                    "tls": {
                        "enabled": True,
                        "server_name": "cdn.example.com",
                        "certificate_path": "/etc/cert.pem",
                    },
                },
                {"type": "ssh", "tag": "bad-ssh", "server": "198.51.100.11", "server_port": 22, "user": "root"},
                {"type": "tor", "tag": "bad-tor", "server": "198.51.100.12", "server_port": 9050, "torrc": {}},
                {"type": "tailscale", "tag": "bad-ts", "server": "198.51.100.13", "server_port": 443},
                {"type": "Direct", "tag": "sneaky-direct", "server": "198.51.100.14", "server_port": 443},
            ],
            "endpoints": [
                {"type": "tailscale", "tag": "bad-ts-ep", "auth_key": "tskey-secret", "state_directory": "/tmp/ts"},
                {
                    "type": "wireguard",
                    "tag": "good-wg",
                    "address": ["10.8.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "state_directory": "/tmp/wg",
                    "peers": [
                        {
                            "address": "198.51.100.20",
                            "port": 51820,
                            "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                            "allowed_ips": ["0.0.0.0/0"],
                        }
                    ],
                },
            ],
        }
    )
    nodes = _parse_json_subscription(payload, subscription_id="sub-h2")
    assert nodes is not None
    tags = [n.tag for n in nodes]
    assert tags == ["good-vless", "good-wg"]
    v_raw = nodes[0].raw_outbound
    assert "private_key_path" not in v_raw
    assert "state_directory" not in v_raw
    assert "torrc" not in v_raw
    assert "plugin" not in v_raw
    assert "plugin_opts" not in v_raw
    assert "detour" not in v_raw
    assert "certificate_path" not in v_raw["tls"]
    assert "state_directory" not in nodes[1].raw_outbound

    # Broken node in generate_singbox_config must be isolated without breaking valid nodes or sing-box check
    broken_vless = VpnNode(
        tag="broken-vless",
        protocol="vless",
        server="198.51.100.30",
        server_port=443,
        raw_outbound={"type": "vless", "tag": "broken-vless", "server": "198.51.100.30", "server_port": 443},
        subscription_id="sub-h2",
    )
    disallowed_tor = VpnNode(
        tag="tor-direct",
        protocol="tor",
        server="198.51.100.31",
        server_port=9050,
        raw_outbound={"type": "tor", "tag": "tor-direct", "server": "198.51.100.31", "server_port": 9050},
        subscription_id="sub-h2",
    )
    malformed_wg = VpnNode(
        tag="malformed-wg",
        protocol="wireguard",
        server="198.51.100.32",
        server_port=51820,
        raw_outbound={
            "type": "wireguard",
            "tag": "malformed-wg",
            "server": "198.51.100.32",
            "server_port": 51820,
            "mtu": "not-an-int",
        },
        subscription_id="sub-h2",
    )
    cfg = generate_singbox_config(
        decisions=[Decision(network_key="net", domain="example.org", layer="vpn", strategy_id="vpn-select")],
        vpn_nodes=[*nodes, broken_vless, disallowed_tor, malformed_wg],
        use_wireguard_endpoints=True,
        extended_core=False,
    )
    out_tags = {ob.get("tag") for ob in cfg.get("outbounds", [])}
    ep_tags = {ep.get("tag") for ep in cfg.get("endpoints", [])}
    assert "good-vless" in out_tags
    assert "good-wg" in ep_tags
    assert "broken-vless" not in out_tags
    assert "tor-direct" not in out_tags
    assert "malformed-wg" not in ep_tags

    singbox_exe = Path("bin") / "sing-box.exe"
    if singbox_exe.is_file():
        cfg_file = tmp_path / "sb-h2.json"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        proc = subprocess.run([str(singbox_exe), "check", "-c", str(cfg_file)], capture_output=True, text=True)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"


# ---------------------------------------------------------------------------
# H6 + M4: Diagnostics Bundle Secret & MAC Scrubbing Hardening
# ---------------------------------------------------------------------------


def test_h6_m4_diagnostics_bundle_doh_path_encryption_and_mac_scrubbing(tmp_path: Path) -> None:
    from netdoctor.diagnostics_bundle import _collect_db_secret_literals, _scrub_json_text, scrub_secrets
    from netdoctor.storage import Storage

    db_path = tmp_path / "h6.db"
    st = Storage(db_path)
    try:
        st.set_setting("custom_doh_url", "https://dns.example.net/supersecret-doh-path")
        st.save_custom_dns(
            {
                "id": "my-custom-doh",
                "name": "Private DoH",
                "ip": "198.51.100.53",
                "doh_url": "https://doh.example.org/private-token-9876",
            }
        )
        with st.conn:
            st.conn.execute(
                "INSERT INTO subscriptions (id, name, url_or_uri, nodes_json, updated_at) VALUES (?, ?, ?, ?, ?)",
                (
                    "s1",
                    "TestSub",
                    "https://sub.example.com/list",
                    json.dumps(
                        [
                            {
                                "raw_outbound": {
                                    "encryption": "mlkem768x25519plus.native.600s.SECRETKEY",
                                    "plugin_opts": "obfs=http;obfs-host=secret.example",
                                    "peer_public_key": "PEERPUBKEY1234567890",
                                    "pbk": "REALITYPBK1234567890",
                                    "sid": "0123456789abcdef",
                                    "auth_key": "tskey-auth-SECRET999",
                                    "control_url": "https://control.example.com/hs-secret",
                                }
                            }
                        ]
                    ),
                    "2026-12-29T00:00:00Z",
                ),
            )
    finally:
        st.close()

    lits = _collect_db_secret_literals(db_path)
    for expected in (
        "supersecret-doh-path",
        "private-token-9876",
        "mlkem768x25519plus.native.600s.SECRETKEY",
        "obfs=http;obfs-host=secret.example",
        "PEERPUBKEY1234567890",
        "REALITYPBK1234567890",
        "0123456789abcdef",
        "tskey-auth-SECRET999",
        "https://control.example.com/hs-secret",
    ):
        assert expected in lits, f"Missing secret literal: {expected}"

    sb_json = json.dumps(
        {
            "dns": {
                "servers": [
                    {"tag": "doh-std", "type": "https", "server": "1.1.1.1", "path": "/dns-query"},
                    {"tag": "doh-priv", "type": "https", "server": "dns.nextdns.io", "path": "/abc123priv"},
                ]
            },
            "outbounds": [
                {"type": "vless", "encryption": "none", "plugin_opts": "secret-plugin-opt"},
                {"type": "vless", "encryption": "mlkem768x25519plus.native.xyz"},
            ],
        }
    )
    scrubbed_json = _scrub_json_text(sb_json, extra_literals=lits)
    assert '"/dns-query"' in scrubbed_json
    assert "abc123priv" not in scrubbed_json
    assert '"/***REDACTED***"' in scrubbed_json
    assert '"encryption": "none"' in scrubbed_json
    assert "mlkem768x25519plus.native.xyz" not in scrubbed_json
    assert "secret-plugin-opt" not in scrubbed_json

    raw_log = "\n".join(
        [
            "net=AS12345:home:aa:bb:cc:dd:ee:ff started",
            'cfg password="quoted-secret-val" encryption=none encryption="pq-secret-enc"',
            "cmd --api-key=SUPERAPIKEY123 --token=MYTOK999",
            "url https://single_bearer_tok@api.example.com/v1",
            "link1 sing-box://import-remote-profile?url=https://secret.example/sub",
            "link2 streisand://import/https://secret.example/sub2",
            "link3 tg://proxy?server=1.2.3.4&port=443&secret=dd00112233445566",
        ]
    )
    scrubbed_log = scrub_secrets(raw_log, extra_literals=lits)
    for forbidden in (
        "aa:bb:cc:dd:ee:ff",
        "quoted-secret-val",
        "pq-secret-enc",
        "SUPERAPIKEY123",
        "MYTOK999",
        "single_bearer_tok",
        "secret.example/sub",
        "secret.example/sub2",
        "dd00112233445566",
    ):
        assert forbidden not in scrubbed_log, f"Secret leaked in scrubbed log: {forbidden}\n{scrubbed_log}"
    assert "AS12345:home:" in scrubbed_log
    assert "encryption=none" in scrubbed_log
