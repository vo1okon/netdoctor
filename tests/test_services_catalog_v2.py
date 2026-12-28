"""Integration and functional tests for services.yaml v2 (archetypes, per-target thresholds, direct_cdn)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from netdoctor.config_gen import build_singbox_rulesets_payload
from netdoctor.core.services import (
    BUILTIN_CATALOG_VERSION,
    BUILTIN_SERVICES_PATH,
    ensure_services_catalog_synced,
    get_cluster_raw_tcp_rules,
    get_direct_cdn_domains,
    get_service_specs,
    load_service_catalog,
    resolve_offload_target,
)
from netdoctor.models import Decision, Protocol
from netdoctor.orchestrators import VpnToDpiOffloadManager
from netdoctor.storage import Storage


def _extract_suffixes(rules: list[dict[str, Any]]) -> set[str]:
    return {
        str(d).strip().lower()
        for r in rules
        for d in (r.get("domain_suffix") or ())
        if str(d).strip()
    }


def test_catalog_v2_schema_integrity_and_builtin_match() -> None:
    cfg_path = Path("configs/services.yaml")
    assert cfg_path.is_file()
    assert BUILTIN_SERVICES_PATH.is_file()
    assert cfg_path.read_text(encoding="utf-8") == BUILTIN_SERVICES_PATH.read_text(encoding="utf-8")

    cat = load_service_catalog(cfg_path)
    assert cat["catalog_version"] >= 4
    assert cat["catalog_version"] == BUILTIN_CATALOG_VERSION
    assert {"direct_cdn", "dpi_media", "dpi_realtime", "dpi_web", "geo_vpn"}.issubset(
        set(cat["archetypes"].keys())
    )

    specs = get_service_specs(cfg_path)
    assert len(specs) >= 20

    # No duplicate domains across clusters with conflicting offload_policy or default_layer_vpn_first.
    seen_domains: dict[str, tuple[str, str, str | None]] = {}
    for spec in specs:
        all_doms = (*spec.domains, *spec.companion_domains)
        for dom in all_doms:
            low = dom.strip().lower()
            prev = seen_domains.get(low)
            if prev is not None:
                prev_id, prev_pol, prev_layer = prev
                assert prev_pol == spec.offload_policy and prev_layer == spec.default_layer_vpn_first, (
                    f"Conflicting policy for {low}: {prev_id} ({prev_pol}, {prev_layer}) "
                    f"vs {spec.id} ({spec.offload_policy}, {spec.default_layer_vpn_first})"
                )
            else:
                seen_domains[low] = (spec.id, spec.offload_policy, spec.default_layer_vpn_first)

        if spec.offload_policy == "eligible":
            assert spec.payload_probe_host and "." in spec.payload_probe_host, (
                f"Missing valid payload_probe_host for eligible cluster {spec.id}"
            )
            assert spec.offload_threshold_mb is not None and spec.offload_threshold_mb > 0, (
                f"Invalid offload_threshold_mb for eligible cluster {spec.id}"
            )

        if spec.archetype == "geo_vpn":
            assert spec.offload_policy == "never", f"geo_vpn cluster {spec.id} must have offload_policy=never"
            assert spec.geo_sensitive is True, f"geo_vpn cluster {spec.id} must have geo_sensitive=True"

    # Guardrails: never put shared bare roots or steamcommunity.com in direct_cdn.
    direct_cdns = set(get_direct_cdn_domains(cfg_path))
    assert "steamcontent.com" in direct_cdns
    assert "steamstatic.com" in direct_cdns
    assert "cdn.cloudflare.steamstatic.com" in direct_cdns
    assert "epicgames.dev" in direct_cdns
    assert "gog-statics.com" in direct_cdns
    assert "cdn-apple.com" in direct_cdns
    assert "download.jetbrains.com" in direct_cdns
    assert "files.pythonhosted.org" in direct_cdns
    assert "registry.npmjs.org" in direct_cdns
    assert "steamcommunity.com" not in direct_cdns
    assert "akamaihd.net" not in direct_cdns
    assert "akamaized.net" not in direct_cdns


def test_catalog_v4_ai_geo_and_no_forced_logins() -> None:
    from netdoctor.core.services import get_ai_cluster_domains, get_geo_vpn_domains

    ai_doms = set(get_ai_cluster_domains())
    for dom in (
        "aistudio.google.com",
        "generativelanguage.googleapis.com",
        "cursor.com",
        "cursor.sh",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "perplexity.ai",
        "deepseek.com",
        "elevenlabs.io",
        "huggingface.co",
        "antigravity.google",
    ):
        assert dom in ai_doms, f"Missing AI domain: {dom}"

    # Verify AI domains route into rs-ai and NOT rs-vpn
    payload = build_singbox_rulesets_payload(
        decisions=[],
        has_usable_vpn=True,
        routing_mode="vpn_first",
    )
    rs_ai = _extract_suffixes(payload["rs-ai"])
    rs_vpn = _extract_suffixes(payload["rs-vpn"])
    for dom in ("aistudio.google.com", "generativelanguage.googleapis.com", "cursor.com", "cursor.sh"):
        assert dom in rs_ai, f"{dom} must be in rs-ai"
        assert dom not in rs_vpn, f"{dom} must not be shadowed in rs-vpn"

    # Verify generic Microsoft/Google login hosts (except Antigravity OAuth accounts.google.com in rs-ai) are not forced into VPN or AI
    geo_doms = set(get_geo_vpn_domains(ignore_country=True))
    for forced_bad in ("login.live.com", "account.live.com", "clients6.google.com"):
        assert forced_bad not in ai_doms
        assert forced_bad not in geo_doms
        assert forced_bad not in rs_vpn
    assert "accounts.google.com" in rs_ai
    assert "accounts.google.com" not in rs_vpn

    # Verify Meta / X / Netflix / etc. are protected in geo_vpn
    for geo_ok in ("instagram.com", "facebook.com", "threads.net", "x.com", "twitter.com", "netflix.com", "linkedin.com", "figma.com", "notion.so"):
        assert geo_ok in geo_doms, f"{geo_ok} must be in geo_vpn"


def test_discord_inherits_dpi_realtime_and_offloads_at_1mb() -> None:
    dc = resolve_offload_target("discord.com")
    assert dc.policy == "atomic_cluster"
    assert dc.key == "cluster:discord"
    assert dc.offload_threshold_mb == 0.75
    assert dc.canary_idle_probe_confirm is True
    assert dc.strategy_family == "cloudflare"

    # Default global threshold is 12 MB, yet Discord must trigger at 1.0 MB via archetype threshold.
    mgr = VpnToDpiOffloadManager(traffic_threshold_bytes=12 * 1024 * 1024, traffic_window_sec=60.0)
    conns_below = [
        {
            "id": "dc-1",
            "chains": ["node-de", "vpn-select"],
            "metadata": {"host": "discord.com"},
            "download": 500 * 1024,
            "upload": 0,
        }
    ]
    assert mgr.record_vpn_connections(conns_below, now=100.0) == []

    conns_above = [
        {
            "id": "dc-1",
            "chains": ["node-de", "vpn-select"],
            "metadata": {"host": "discord.com"},
            "download": 1024 * 1024,
            "upload": 0,
        }
    ]
    ready = mgr.record_vpn_connections(conns_above, now=105.0)
    assert [t.key for t in ready] == ["cluster:discord"]


def test_direct_cdn_in_vpn_first_and_manual_vpn_pin_override(tmp_path: Path) -> None:
    # Without manual pin: steamcontent.com and steamstatic.com go into rs-direct in vpn_first.
    payload_default = build_singbox_rulesets_payload(
        decisions=[],
        has_usable_vpn=True,
        routing_mode="vpn_first",
    )
    rs_direct_def = _extract_suffixes(payload_default["rs-direct"])
    rs_vpn_def = _extract_suffixes(payload_default["rs-vpn"])
    assert "steamcontent.com" in rs_direct_def
    assert "steamstatic.com" in rs_direct_def
    assert "steamcontent.com" not in rs_vpn_def
    assert "steamstatic.com" not in rs_vpn_def

    # With manual pinned=True VPN decision: steamcontent.com moves to rs-vpn and leaves rs-direct.
    st = Storage(tmp_path / "netdoctor.db")
    try:
        st.save_decision(
            Decision(
                network_key="nk",
                domain="steamcontent.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
                pinned=True,
            )
        )
        decs = st.get_decisions("nk", active_only=True)
    finally:
        st.close()

    payload_pinned = build_singbox_rulesets_payload(
        decisions=decs,
        has_usable_vpn=True,
        routing_mode="vpn_first",
    )
    rs_direct_pin = _extract_suffixes(payload_pinned["rs-direct"])
    rs_vpn_pin = _extract_suffixes(payload_pinned["rs-vpn"])
    assert "steamcontent.com" not in rs_direct_pin
    assert "steamcontent.com" in rs_vpn_pin
    assert "steamstatic.com" in rs_direct_pin


def test_youtube_and_spotify_preserve_v0511_contracts() -> None:
    yt = resolve_offload_target("youtube.com")
    assert yt.policy == "atomic_cluster"
    assert yt.key == "cluster:youtube"
    assert yt.offload_threshold_mb == 12.0
    assert yt.strategy_family == "video"
    assert yt.canary_idle_probe_confirm is False
    assert yt.payload_probe_host == "www.youtube.com"
    assert yt.stream_discovery_url
    assert yt.stream_host_regex
    assert yt.stream_probe_path == "/generate_204"

    sp = resolve_offload_target("spotify.com")
    assert sp.policy == "never"
    assert sp.key == "cluster:spotify"
    assert sp.default_layer_vpn_first == "vpn"

    raw_rules = get_cluster_raw_tcp_rules()
    sp_rule = next(r for r in raw_rules if r["id"] == "spotify")
    assert "Spotify.exe" in sp_rule["process_names"]
    assert 4070 in sp_rule["raw_tcp_ports"]


def test_ensure_services_catalog_synced_upgrades_v1_and_creates_backup(tmp_path: Path) -> None:
    target_yaml = tmp_path / "services.yaml"
    old_content = "clusters:\n  - id: old\n    domains: [old.example]\n"
    target_yaml.write_text(old_content, encoding="utf-8")

    changed = ensure_services_catalog_synced(target_yaml)
    assert changed is True
    bak_yaml = tmp_path / "services.yaml.bak"
    assert bak_yaml.is_file()
    assert bak_yaml.read_text(encoding="utf-8") == old_content

    synced_cat = load_service_catalog(target_yaml)
    assert synced_cat["catalog_version"] >= 2

    # Second call is a no-op because catalog_version is already current.
    assert ensure_services_catalog_synced(target_yaml) is False

    # Missing file is created cleanly.
    missing_yaml = tmp_path / "sub" / "services.yaml"
    assert ensure_services_catalog_synced(missing_yaml) is True
    assert missing_yaml.is_file()
    assert load_service_catalog(missing_yaml)["catalog_version"] >= 2


def test_v076_locked_session_roots_and_domain_groups() -> None:
    from netdoctor.core.services import (
        SHARED_ROOT_DOMAINS,
        get_direct_cdn_domains,
        get_domain_group,
        get_locked_session_roots,
        load_service_catalog,
    )

    cat = load_service_catalog()
    assert cat["catalog_version"] >= 6

    # dl.google.com is declared in direct_cdn
    assert "dl.google.com" in get_direct_cdn_domains()

    # Dynamic session root lock (no hardcode)
    locked = get_locked_session_roots(cat, ai_route_active=True)
    assert locked.get("google.com") == "ai"
    assert locked.get("openai.com") == "ai"
    assert locked.get("anthropic.com") == "ai"
    assert locked.get("instagram.com") == "geo_vpn"
    assert "reddit.com" not in locked
    for shared in ("googleapis.com", "googleusercontent.com", "gstatic.com", "cloudfront.net", "amazonaws.com"):
        assert shared in SHARED_ROOT_DOMAINS
        assert shared not in locked

    # When ai_route_active=False, AI roots are omitted while geo_vpn remains locked
    locked_no_ai = get_locked_session_roots(cat, ai_route_active=False)
    assert "google.com" not in locked_no_ai
    assert "openai.com" not in locked_no_ai
    assert locked_no_ai.get("instagram.com") == "geo_vpn"

    # Domain grouping for Monitor
    assert get_domain_group("www.youtube.com", cat) == ("svc:youtube", "YouTube")
    assert get_domain_group("youtubei.googleapis.com", cat) == ("svc:youtube", "YouTube")
    assert get_domain_group("www.reddit.com", cat) == ("svc:reddit", "Reddit")
    assert get_domain_group("preview.redd.it", cat) == ("svc:reddit", "Reddit")
    assert get_domain_group("www.example.org", cat) == ("root:example.org", "example.org")
    assert get_domain_group("d123.cloudfront.net", cat) == ("host:d123.cloudfront.net", "d123.cloudfront.net")
    assert get_domain_group("1.1.1.1", cat) == ("host:1.1.1.1", "1.1.1.1")
