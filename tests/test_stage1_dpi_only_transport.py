"""Regression tests for Stage 1: dpi_only transport, strategy catalog, unified dpi_routes, and sing-box rule order."""

from __future__ import annotations

import json
import re
from pathlib import Path

from netdoctor.config_gen import (
    build_dpi_routes_and_palette,
    build_main_tcp_windivert_filter,
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
    is_cdn_safe_default_strategy,
)
from netdoctor.core.bundles import compile_bundle_rules, load_bundles
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import get_dpi_primary_domains
from netdoctor.models import Decision, NetworkFingerprint, Protocol
from netdoctor.selector import load_strategies_from_yaml
from netdoctor.storage import Storage


def _read_tsv(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "\t" in line:
            dom, slot = line.split("\t", 1)
            out[dom.strip().lower()] = int(slot.strip())
    return out


def test_strategy_catalog_windows_safe_and_pq_ready() -> None:
    strats = load_strategies_from_yaml()
    tls = [s for s in strats if s.protocol == Protocol.TLS]
    assert 8 <= len(tls) <= 12

    banned_desync = ("oob", "tcpseg", "syndata", "multidisorder_legacy", "tls_client_hello_clone", "fakeddisorder")
    for s in tls:
        joined = " ".join(s.args_template)
        for tok in s.args_template:
            m = re.match(r"--lua-desync=([^:]+)", tok)
            assert m is not None, f"Invalid token {tok} in {s.id}"
            fn = m.group(1)
            assert fn not in banned_desync, f"Banned broken desync {fn} in {s.id}"
            if fn in ("fake", "fakedsplit", "hostfakesplit"):
                has_win_fooling = any(
                    k in tok for k in ("tcp_ack=", "ip_autottl=", "tcp_seq=", "tcp_md5")
                )
                assert has_win_fooling, f"Sole tcp_ts or missing Windows-safe fooling in {s.id}: {tok}"
        assert "tcp_ts=1" not in joined, f"Unsafe tcp_ts=1 in {s.id}"

    # Must include PQ-blob strategy and reassembled SNI-cutting strategies for 2-segment ClientHello.
    ids = {s.id for s in tls}
    assert "tls_fakedsplit_vk_kyber" in ids
    assert any("midsld" in " ".join(s.args_template) for s in tls)


def test_windivert_inbound_ports_cover_alt_tls() -> None:
    ports = (80, 443, 2053, 2083, 2087, 2096, 5222, 8443, 25565)
    wf = build_main_tcp_windivert_filter(tcp_ports=ports)
    for p in (80, 443, 2053, 2083, 2087, 2096, 5222, 8443):
        assert f"tcp.SrcPort == {p}" in wf
    assert "tcp.SrcPort == 25565" not in wf


def test_dpi_routes_slot_parity_and_stale_strategy_degradation(tmp_path: Path) -> None:
    db_path = tmp_path / "nd.db"
    eng = NetdoctorEngine(
        db_path=str(db_path),
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=Path("bin"),
    )
    st = Storage(db_path)
    eng._seed_default_strategies(st)
    st.set_setting("stack_mode", "dpi_only")
    nk = "AS1:home:test"
    st.upsert_network(NetworkFingerprint(network_key=nk, asn=1, kind="home", isp="TestISP"))
    st.save_network_profile(nk, best_tls_strategy="tls_fakedsplit_vk_kyber")

    strat_map = {s.id: s for s in st.get_strategies()}
    decs = [
        Decision(
            network_key=nk,
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_hostfakesplit_ozon",
        ),
        Decision(
            network_key=nk,
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_syndata_multisplit_seqovl",  # deleted/stale strategy from old DB
        ),
    ]
    for d in decs:
        st.save_decision(d)

    # Full generation in dpi_only (start_index=1)
    args, pal_full, routes_full = generate_winws2_tcp_config(
        decs,
        strat_map,
        tmp_path / "lists",
        configs_dir=tmp_path / "configs",
        bin_dir=Path("bin"),
        isp_best_tls="tls_fakedsplit_vk_kyber",
        bundle_dpi_domains=list(get_dpi_primary_domains()),
        default_on_dpi=True,
    )
    assert min(pal_full.values()) == 1
    assert any("netdoctor_router:fails=2:time=60:retrans=2:nld=2:" in a for a in args)
    # Deleted strategy degraded to CDN-safe default slot 1; non-CDN-safe isp_best_tls sits in slot 2.
    slot1_sid = next(sid for sid, slot in pal_full.items() if slot == 1)
    assert is_cdn_safe_default_strategy(strat_map[slot1_sid])
    assert routes_full["discord.com"] == 1
    assert pal_full["tls_fakedsplit_vk_kyber"] == 2
    assert routes_full["youtube.com"] == pal_full["tls_hostfakesplit_ozon"]
    assert routes_full["googlevideo.com"] == pal_full["tls_hostfakesplit_ozon"]

    # Hot-reload starting with cold in-memory palette must produce identical slot mapping.
    eng._dpi_palette_index = {}
    eng._dpi_routes_cache = {}
    hr = eng.apply_dpi_route_hot_reload(
        "youtube.com",
        "tls_hostfakesplit_ozon",
        layer="dpi",
        storage=st,
        net_key=nk,
        save=True,
    )
    assert hr["ok"] is True
    tsv = _read_tsv(tmp_path / "configs" / "dpi_routes.tsv")
    assert tsv["youtube.com"] == routes_full["youtube.com"]
    assert tsv["googlevideo.com"] == routes_full["googlevideo.com"]
    assert tsv["discord.com"] == routes_full["discord.com"] == 1
    assert eng._dpi_palette_index["tls_fakedsplit_vk_kyber"] == pal_full["tls_fakedsplit_vk_kyber"]
    assert min(eng._dpi_palette_index.values()) == 1

    # Hybrid mode uses start_index=2 (slot 1 reserved for pass).
    _, pal_hyb, routes_hyb, start_hyb = build_dpi_routes_and_palette(
        decs,
        strat_map,
        isp_best_tls="tls_fakedsplit_vk_kyber",
        default_on_dpi=False,
    )
    assert start_hyb == 2
    assert min(pal_hyb.values()) == 2
    assert routes_hyb["youtube.com"] == pal_hyb["tls_hostfakesplit_ozon"]
    st.close()


def test_dpi_only_suffix_protection_blocks_auto_demotion_on_ggc_shards(tmp_path: Path) -> None:
    db_path = tmp_path / "nd.db"
    eng = NetdoctorEngine(
        db_path=str(db_path),
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=Path("bin"),
    )
    st = Storage(db_path)
    eng._seed_default_strategies(st)
    st.set_setting("stack_mode", "dpi_only")
    nk = "AS1:home:test"
    st.upsert_network(NetworkFingerprint(network_key=nk, asn=1, kind="home", isp="TestISP"))
    st.save_decision(
        Decision(
            network_key=nk,
            domain="googlevideo.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fakedsplit_vk_kyber",
        )
    )
    st.save_decision(
        Decision(
            network_key=nk,
            domain="rr2---sn-5go7yner.googlevideo.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
        )
    )

    eng.apply_dpi_route_hot_reload(
        "youtube.com",
        "tls_fakedsplit_vk_kyber",
        layer="dpi",
        storage=st,
        net_key=nk,
        save=True,
    )
    tsv = _read_tsv(tmp_path / "configs" / "dpi_routes.tsv")
    assert tsv.get("rr2---sn-5go7yner.googlevideo.com") != 0
    assert tsv["googlevideo.com"] > 0

    # Also verify select_speculative_dpi_preset picks a live strategy (never deleted syndata).
    picked = eng.select_speculative_dpi_preset(storage=st, net_key=nk)
    assert picked in {s.id for s in st.get_strategies() if s.protocol == Protocol.TLS}
    assert picked != "tls_syndata_multisplit_seqovl"
    st.close()


def test_singbox_dpi_only_quic_above_apps_direct_and_doh_routing(tmp_path: Path) -> None:
    discord_b = [b for b in load_bundles() if b.id == "discord"]
    br = compile_bundle_rules(discord_b, {"discord": {"mode": "direct_dpi"}})
    assert "discord.com" not in br["direct_domains"]
    assert "discord.com" in br["dpi_auth_domains"]

    decs = [
        Decision(
            network_key="n",
            domain="googlevideo.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fakedsplit_vk_kyber",
        ),
    ]
    cfg = generate_singbox_config(
        decisions=decs,
        vpn_nodes=[],
        output_path=tmp_path / "sing-box.json",
        ruleset_dir=tmp_path / "rules",
        bundle_rules=br,
        routing_mode="no_vpn",
        enable_tun=True,
    )
    rules = cfg["route"]["rules"]
    idx_q = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-quic-reject"])
    idx_a = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    assert idx_q < idx_a

    rs_payload = build_singbox_rulesets_payload(decs, bundle_rules=br, routing_mode="no_vpn")
    doh_doms = set(rs_payload["rs-doh"][0]["domain_suffix"])
    dir_doms = set(rs_payload["rs-direct"][0]["domain_suffix"]) if rs_payload["rs-direct"] else set()
    quic_doms = set(rs_payload["rs-quic-reject"][0]["domain_suffix"])
    assert "discord.com" in doh_doms
    assert "discord.com" not in dir_doms
    assert "soundcloud.com" in doh_doms
    assert "googlevideo.com" in quic_doms
    assert "youtube.com" in quic_doms
    assert "discord.com" in quic_doms
