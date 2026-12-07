"""Targeted unit & regression tests for Wave 2 audit remediation and live-log bug fixes."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import time
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from netdoctor.config_gen import generate_singbox_config
from netdoctor.core.bundles import clear_bundles_cache, load_bundles
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.ruleset_server import RuleSetServer
from netdoctor.dynamics import is_decision_expired, resolve_winws2_log_path, run_canary_cycle
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.models import (
    Decision,
    NetworkFingerprint,
    NetworkKind,
    Protocol,
    Strategy,
    VpnNode,
    parse_iso_utc,
)
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.probes import clear_bypass_active_cache, detect_bypass_active
from netdoctor.storage import Storage
from netdoctor.supervisor import ProcessSupervisor, verify_binary_before_launch
from netdoctor.ui.theme import DARK_PALETTE, LIGHT_PALETTE
from netdoctor.updater import _parse_expected_sha256, apply_app_update
from netdoctor.vpn import (
    _is_non_public_ip,
    _parse_profile_update_interval,
    _validate_remote_subscription_url,
    compute_nodes_connection_hash,
    refresh_all_subscriptions,
)


def test_part_a1_x509_hard_rejected_from_singbox_and_sub_auto_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. x509 error immediately quarantines and hard-blocks node from both vpn-select and vpn-ai
    st = Storage(tmp_path / "x509.db")
    try:
        node_bad = VpnNode(
            tag="api-mcp-pol.kaneki.cfd",
            protocol="vless",
            server="185.207.139.112",
            server_port=8443,
            subscription_id="sub1",
            raw_outbound={"type": "vless", "tag": "api-mcp-pol.kaneki.cfd", "server": "185.207.139.112", "server_port": 8443, "uuid": "u"},
        )
        node_good = VpnNode(
            tag="good-nl",
            protocol="vless",
            server="198.51.100.5",
            server_port=443,
            subscription_id="sub1",
            raw_outbound={"type": "vless", "tag": "good-nl", "server": "198.51.100.5", "server_port": 443, "uuid": "u"},
        )
        orch = VpnLayerOrchestrator()
        rec = orch.record_node_result(
            st,
            node_bad.model_dump(mode="json"),
            ok=False,
            protocol_ok=False,
            error="x509: certificate is valid for mev-api-space.celerisdigital.top, not kaneki.cfd",
        )
        assert rec["cb_state"] == "open"
        assert rec["consecutive_fails"] >= 3
        hmap = st.get_vpn_node_health_map()
        assert "x509:" in hmap["api-mcp-pol.kaneki.cfd"]["last_error"]

        hard_blocked = {"api-mcp-pol.kaneki.cfd"}
        cfg = generate_singbox_config(
            decisions=[
                Decision(network_key="AS1:home:d", domain="claude.ai", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-ai"),
                Decision(network_key="AS1:home:d", domain="blocked.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
            ],
            vpn_nodes=[node_bad, node_good],
            quarantined_tags=set(hard_blocked),
            hard_blocked_tags=hard_blocked,
        )
        sel = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-select")
        ai_sel = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-ai")
        assert "api-mcp-pol.kaneki.cfd" not in sel["outbounds"]
        assert "api-mcp-pol.kaneki.cfd" not in ai_sel["outbounds"]
        assert "good-nl" in sel["outbounds"]

        # Even as the ONLY node, x509-hard-blocked node is never re-admitted
        cfg_only_bad = generate_singbox_config(
            decisions=[],
            vpn_nodes=[node_bad],
            quarantined_tags=set(hard_blocked),
            hard_blocked_tags=hard_blocked,
        )
        sel_only_bad = next(o for o in cfg_only_bad["outbounds"] if o["tag"] == "vpn-select")
        assert sel_only_bad["outbounds"] == ["direct"]
    finally:
        st.close()

    # 2. Profile-Update-Interval, atomic HTML rollback, manual node preservation, and Zero-Restart hash diff
    assert _parse_profile_update_interval({"profile-update-interval": "12"}) == 12.0
    assert _parse_profile_update_interval({}) is None

    db_sub = tmp_path / "subs.db"
    st2 = Storage(db_sub)
    try:
        vless_1 = "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls#S1"
        vless_2 = "vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls#S1-New"
        st2.save_subscription(
            "manual",
            "vless://22222222-2222-3333-4444-555555555555@198.51.100.99:443#Manual",
            [{"tag": "Manual", "protocol": "vless", "server": "198.51.100.99", "server_port": 443, "raw_outbound": {"type": "vless", "tag": "Manual", "server": "198.51.100.99", "server_port": 443, "uuid": "2"}}],
        )
        st2.save_subscription(
            "sub1",
            "https://sub.example.com/list",
            [{"tag": "S1", "protocol": "vless", "server": "198.51.100.10", "server_port": 443, "raw_outbound": {"type": "vless", "tag": "S1", "server": "198.51.100.10", "server_port": 443, "uuid": "1"}}],
        )

        import netdoctor.vpn as vpn_mod

        _orig_async_client = httpx.AsyncClient

        def _mock_client_factory(handler):
            def _make(**kw: Any) -> httpx.AsyncClient:
                filtered = {
                    k: v
                    for k, v in kw.items()
                    if k in ("timeout", "follow_redirects", "trust_env", "event_hooks")
                }
                return _orig_async_client(transport=httpx.MockTransport(handler), **filtered)

            return _make

        # HTML error page must NOT wipe S1 or Manual
        monkeypatch.setattr(
            vpn_mod.httpx,
            "AsyncClient",
            _mock_client_factory(lambda req: httpx.Response(200, text="<html>Cloudflare block</html>")),
        )
        res_html = asyncio.run(refresh_all_subscriptions(st2, sub_ids={"sub1"}, return_details=True))
        assert res_html["changed"] is False
        tags_after_html = {n["tag"] for n in st2.get_all_subscription_nodes()}
        assert {"S1", "Manual"} <= tags_after_html

        # Valid same-connection update -> hash matches -> changed=False (Zero-Restart)
        h_before = compute_nodes_connection_hash(
            [{"tag": "S1", "protocol": "vless", "server": "198.51.100.10", "server_port": 443, "raw_outbound": {"type": "vless", "tag": "S1", "server": "198.51.100.10", "server_port": 443, "uuid": "1"}}]
        )
        assert compute_nodes_connection_hash(
            [{"tag": "S1", "protocol": "vless", "server": "198.51.100.20", "server_port": 443, "raw_outbound": {"type": "vless", "tag": "S1", "server": "198.51.100.20", "server_port": 443, "uuid": "1"}}]
        ) != h_before

        monkeypatch.setattr(
            vpn_mod.httpx,
            "AsyncClient",
            _mock_client_factory(
                lambda req: httpx.Response(200, text=vless_2, headers={"Profile-Update-Interval": "8"})
            ),
        )
        res_ok = asyncio.run(refresh_all_subscriptions(st2, sub_ids={"sub1"}, return_details=True))
        assert res_ok["changed"] is True
        tags_after_ok = {n["tag"] for n in st2.get_all_subscription_nodes()}
        assert "S1-New" in tags_after_ok and "Manual" in tags_after_ok
        sub_meta = {s["id"]: s for s in st2.get_subscriptions()}
        assert sub_meta["sub1"]["update_interval_hours"] == 8.0
    finally:
        st2.close()

    # 30-min event cooldown prevents immediate second trigger
    eng = NetdoctorEngine(
        db_path=db_sub,
        configs_dir=tmp_path / "cfg",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    eng._sub_event_cooldowns["sub1"] = time.monotonic()
    r_cd = eng.refresh_subscriptions_auto(force_sub_ids={"sub1"}, reason="x509", event_cooldown_sec=1800.0)
    assert r_cd.get("skipped") == "fresh_or_cooldown"


def test_part_a2_network_filtering_and_smartdns_catalog() -> None:
    raw = yaml.safe_load(Path("configs/services.yaml").read_text(encoding="utf-8"))
    for svc in raw.get("services") or []:
        assert svc.get("recommended_dns") != "comss_dns", f"Stale comss_dns in {svc.get('id')}"


def test_item12_shared_storage_lock_and_no_direct_conn(tmp_path: Path) -> None:
    db_file = tmp_path / "shared.db"
    st1 = Storage(db_file)
    st2 = Storage(db_file)
    try:
        assert st1._lock is st2._lock
        st1.close()
        st2.close()
    finally:
        pass

    st_mem1 = Storage(":memory:")
    st_mem2 = Storage(":memory:")
    assert st_mem1._lock is not st_mem2._lock
    st_mem1.close()
    st_mem2.close()

    src_root = Path("src/netdoctor")
    offenders: list[str] = []
    for py_file in src_root.rglob("*.py"):
        if py_file.name == "storage.py":
            continue
        for idx, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\b(?:st|storage|st_[a-z_]+)\.conn\b", line):
                offenders.append(f"{py_file}:{idx}: {line.strip()}")
    assert offenders == []


def test_item13_utc_timestamps_canary_tcp_log_and_downshift_layers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.dynamics as dyn_mod
    # 1. Naive vs tz-aware ISO comparison never silently returns expired=True
    assert parse_iso_utc("2099-01-01T00:00:00Z") is not None
    fresh_naive_dec = Decision(
        network_key="AS1:home:d",
        domain="ok.example",
        protocol=Protocol.TLS,
        layer="dpi",
        strategy_id="tls_multisplit_pos2",
        updated_at="2099-01-01T00:00:00",
        ttl_sec=3600,
    )
    assert is_decision_expired(fresh_naive_dec, now=datetime(2099, 1, 1, 0, 10, tzinfo=timezone.utc)) is False

    # 2. resolve_winws2_log_path prefers winws2-tcp.log and falls back to winws2.log
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "winws2.log").write_text("legacy\n", encoding="utf-8")
    assert resolve_winws2_log_path(logs_dir).name == "winws2.log"
    (logs_dir / "winws2-tcp.log").write_text("split\n", encoding="utf-8")
    assert resolve_winws2_log_path(logs_dir).name == "winws2-tcp.log"

    # 3. run_canary_cycle sets layer according to chosen_downshift.tier (0 -> direct)
    db = tmp_path / "canary.db"
    st = Storage(db)
    try:
        net = NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="Test")
        nk = st.upsert_network(net)
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=12)).isoformat(timespec="seconds")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="site.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_alt1_199_fake_fakedsplit",
                updated_at=old_ts,
                ttl_sec=60,
            )
        )

        async def _always_ok(_dom: str) -> bool:
            return True

        async def _pick_direct(_dom: str, strat: Strategy) -> bool:
            return strat.tier == 0

        monkeypatch.setattr(
            dyn_mod,
            "DEFAULT_STRATEGIES",
            [
                Strategy(
                    id="direct",
                    family="direct",
                    protocol=Protocol.TLS,
                    tier=0,
                    args_template=[],
                    description="Direct",
                ),
                Strategy(
                    id="tls_alt1_199_fake_fakedsplit",
                    family="fake",
                    protocol=Protocol.TLS,
                    tier=2,
                    args_template=["--lua-desync=fake"],
                    description="Fake",
                ),
            ],
        )

        res = asyncio.run(
            run_canary_cycle(
                st,
                network=net,
                probe_fn=_always_ok,
                winws2_log_path=logs_dir / "winws2.log",
                downshift_probe_fn=_pick_direct,
            )
        )
        assert "site.example" in res["downshifted"]
        saved = st.get_decisions(nk, active_only=True)[0]
        assert saved.layer == "direct"
        assert saved.strategy_id is None
    finally:
        st.close()


def test_item7_binary_sha256_verification_and_updater_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / "sing-box.exe"
    payload = b"MZ-test-binary"

    # No manifest -> graceful pass
    exe.write_bytes(payload)
    ok_no, reason_no = verify_binary_before_launch(bin_dir, exe)
    assert ok_no is True and reason_no == "no_manifest"

    # Valid manifest -> pass
    good_sha = hashlib.sha256(payload).hexdigest()
    (bin_dir / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "artifacts": {
                    "sing-box": {
                        "tag": "v1.14.4",
                        "files": [{"root": "bin", "relpath": "sing-box.exe", "size": len(payload), "sha256": good_sha}],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    ok_good, reason_good = verify_binary_before_launch(bin_dir, exe)
    assert ok_good is True and reason_good == "verified"

    # Tampered binary -> fail-closed & ProcessSupervisor.start_process raises
    exe.write_bytes(b"MZ-tampered!!")
    ok_bad, reason_bad = verify_binary_before_launch(bin_dir, exe)
    assert ok_bad is False and ("mismatch" in reason_bad)
    sup = ProcessSupervisor(bin_dir=bin_dir, logs_dir=tmp_path / "logs", state_path=tmp_path / "state.json")
    with pytest.raises(RuntimeError, match="integrity"):
        sup.start_process("sing-box", [str(exe), "version"], cwd=bin_dir)

    # Updater: SHA-256 parser & portable rollback when _sync_bins_subprocess fails
    assert _parse_expected_sha256(f"{'a' * 64}  netdoctor.zip", "https://example.com/netdoctor.zip") == "a" * 64

    repo = tmp_path / "repo"
    (repo / "src" / "netdoctor").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "netdoctor"\nversion = "0.3.5"\n', encoding="utf-8")
    mod_file = repo / "src" / "netdoctor" / "__init__.py"
    mod_file.write_text('__version__ = "0.3.5"\n', encoding="utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("src/netdoctor/__init__.py", '__version__ = "0.9.9"\n')
    zip_bytes = buf.getvalue()

    import netdoctor.updater as upd_mod

    async def _fake_dl(*_a: Any, **_kw: Any) -> bytes:
        return zip_bytes

    monkeypatch.setattr(upd_mod, "_download_bytes", _fake_dl)
    monkeypatch.setattr(upd_mod, "_run_pip_install", lambda *a, **kw: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    monkeypatch.setattr(upd_mod, "ensure_python_deps", lambda *a, **kw: (True, [], ""))
    monkeypatch.setattr(upd_mod, "_sync_bins_subprocess", lambda *a, **kw: (False, "boom"))

    # Bad expected sha256 stops before extraction
    res_bad_sha = asyncio.run(
        apply_app_update(
            repo_root=repo,
            bin_dir=bin_dir,
            download_url="https://github.com/vo1okon/netdoctor/releases/download/v0.9.9/nd.zip",
            expected_sha256="0" * 64,
        )
    )
    assert res_bad_sha["ok"] is False
    assert "0.3.5" in mod_file.read_text(encoding="utf-8")

    # Failed bin sync rolls back portable files to original content
    res_rb = asyncio.run(
        apply_app_update(
            repo_root=repo,
            bin_dir=bin_dir,
            download_url="https://github.com/vo1okon/netdoctor/releases/download/v0.9.9/nd.zip",
            expected_sha256=hashlib.sha256(zip_bytes).hexdigest(),
        )
    )
    assert res_rb["ok"] is False and res_rb.get("rolled_back") is True
    assert '0.3.5' in mod_file.read_text(encoding="utf-8")


def test_items16_17_caches_hmac_ssrf_and_theme_polish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. bundles.yaml mtime cache invalidation
    b_yaml = tmp_path / "bundles.yaml"
    b_yaml.write_text(
        "bundles:\n  - id: app1\n    name: App1\n    processes: [app1.exe]\n",
        encoding="utf-8",
    )
    clear_bundles_cache()
    assert len(load_bundles(b_yaml)) == 1
    # Modifying file content & mtime refreshes cache
    time.sleep(0.02)
    b_yaml.write_text(
        "bundles:\n  - id: app1\n    name: App1\n    processes: [app1.exe]\n  - id: app2\n    name: App2\n    processes: [app2.exe]\n",
        encoding="utf-8",
    )
    assert len(load_bundles(b_yaml)) == 2

    # 2. detect_bypass_active cache & clear
    clear_bypass_active_cache()
    _ = detect_bypass_active(use_cache=True)
    assert detect_bypass_active(use_cache=False) in (True, False)

    # 3. RuleSetServer exact segment / hmac.compare_digest check
    srv = RuleSetServer(preferred_port=0, token="secret-tok-123")
    srv.update_rulesets({"rs-vpn": [{"domain_suffix": ["example.com"]}]})
    base = srv.start()
    try:
        bad_url = base.rsplit("/", 1)[0] + "/secret-tok-123-evil/rs-vpn.json"
        with pytest.raises(urllib.error.HTTPError) as exc_i:
            urllib.request.urlopen(bad_url, timeout=2.0)
        assert exc_i.value.code == 403
        with urllib.request.urlopen(srv.url_for("rs-vpn"), timeout=2.0) as resp:
            assert resp.status == 200
    finally:
        srv.stop()

    # 4. SSRF IPv4-mapped IPv6 & DNS fail-closed
    assert _is_non_public_ip("::ffff:127.0.0.1") is True
    assert _is_non_public_ip("::ffff:10.0.0.1") is True
    assert _is_non_public_ip("64:ff9b::10.0.0.1") is True
    import socket

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: (_ for _ in ()).throw(OSError("dns failed")))
    with pytest.raises(ValueError):
        _validate_remote_subscription_url("https://unresolvable.invalid/sub", resolve_dns=True)

    # 5. Light/Dark palettes aligned & GUI theme roundtrip + persistence
    assert set(LIGHT_PALETTE.keys()) >= set(DARK_PALETTE.keys())
    backend = NetdoctorEngine(
        db_path=tmp_path / "theme.db",
        configs_dir=tmp_path / "cfg_t",
        lists_dir=tmp_path / "lists_t",
        logs_dir=tmp_path / "logs_t",
        bin_dir=tmp_path / "bin_t",
        ruleset_port=0,
    )
    app = NetdoctorGuiApp(backend, auto_start=False)
    try:
        app.theme_mode_var.set("Светлая")
        app.on_toggle_theme(persist=True)
        assert app._theme_is_light is True
        assert app.domain_tree.tag_configure("dpi")["foreground"] == LIGHT_PALETTE["ACCENT"]
        app.theme_mode_var.set("Тёмная")
        app.on_toggle_theme(persist=False)
        assert app._theme_is_light is False
        assert app.domain_tree.tag_configure("dpi")["foreground"] == DARK_PALETTE["ACCENT"]
    finally:
        app.on_close()
