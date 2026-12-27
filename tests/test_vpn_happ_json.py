from __future__ import annotations

import asyncio
import base64
import json
import platform

import httpx
import pytest

from netdoctor import vpn


def _make_xray_array_payload() -> list[dict]:
    return [
        {
            "remarks": "🇩🇪 Германия VLESS",
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"},
                {
                    "protocol": "vless",
                    "tag": "proxy",
                    "settings": {
                        "vnext": [
                            {
                                "address": "1.1.1.1",
                                "port": 443,
                                "users": [
                                    {
                                        "id": "11111111-1111-1111-1111-111111111111",
                                        "flow": "xtls-rprx-vision",
                                        "encryption": "none",
                                    }
                                ],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "cdn.example.com",
                            "fingerprint": "chrome",
                            "alpn": ["h2", "http/1.1"],
                        },
                    },
                },
                {
                    "protocol": "trojan",
                    "tag": "secondary-ignored",
                    "settings": {"servers": [{"address": "8.8.8.8", "port": 443, "password": "pw"}]},
                },
            ],
        },
        {
            "outbounds": [
                {
                    "protocol": "vless",
                    "tag": "fallback-tag-node",
                    "settings": {
                        "vnext": [
                            {
                                "address": "9.9.9.9",
                                "port": 8443,
                                "users": [{"id": "22222222-2222-2222-2222-222222222222"}],
                            }
                        ]
                    },
                    "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/ws"}},
                }
            ]
        },
    ]


def test_parse_xray_json_array_raw_and_base64() -> None:
    payload_json = json.dumps(_make_xray_array_payload(), ensure_ascii=False)
    raw_with_meta = f"#profile-title: Happ Sub\n#profile-update-interval: 12\n{payload_json}"

    for raw in (
        raw_with_meta,
        base64.b64encode(raw_with_meta.encode("utf-8")).decode("ascii"),
    ):
        nodes = vpn.parse_subscription_payload(raw, subscription_id="happ")
        assert len(nodes) == 2

        first = nodes[0]
        assert first.tag == "🇩🇪 Германия VLESS"
        assert first.display_name == "🇩🇪 Германия VLESS"
        assert first.protocol == "vless"
        assert first.server == "1.1.1.1"
        assert first.server_port == 443
        assert first.transport == "tls"
        assert first.region == "eu"
        assert first.raw_outbound["uuid"] == "11111111-1111-1111-1111-111111111111"
        assert first.raw_outbound["flow"] == "xtls-rprx-vision"
        assert "encryption" not in first.raw_outbound
        assert first.raw_outbound["tls"]["server_name"] == "cdn.example.com"
        assert first.raw_outbound["tls"]["alpn"] == ["h2", "http/1.1"]

        assert nodes[1].tag == "fallback-tag-node"
        assert nodes[1].transport == "ws"


def test_parse_xray_single_json_filters_non_proxy_outbounds() -> None:
    single = {
        "outbounds": [
            {"protocol": "direct", "tag": "direct"},
            {"protocol": "block", "tag": "block"},
            {"protocol": "freedom", "tag": "freedom-out"},
            {"protocol": "blackhole", "tag": "bh"},
            {"protocol": "dns", "tag": "dns-out"},
            {
                "protocol": "vless",
                "tag": "node-reality",
                "settings": {
                    "vnext": [
                        {
                            "address": "1.0.0.1",
                            "port": 443,
                            "users": [
                                {
                                    "id": "33333333-3333-3333-3333-333333333333",
                                    "flow": "xtls-rprx-vision",
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "dl.google.com",
                        "publicKey": "pub-key-123",
                        "shortId": "abcd",
                        "fingerprint": "chrome",
                    },
                },
            },
            {
                "protocol": "trojan",
                "tag": "node-xhttp",
                "settings": {"servers": [{"address": "8.8.4.4", "port": 443, "password": "secret"}]},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "xhttpSettings": {"host": "x.example.com", "path": "/xh"},
                },
            },
            {
                "protocol": "wireguard",
                "tag": "node-wg",
                "settings": {
                    "secretKey": "privkey==",
                    "address": ["10.8.0.2/32"],
                    "peers": [{"endpoint": "4.2.2.1:51820", "publicKey": "pubkey=="}],
                },
            },
        ]
    }

    nodes = vpn.parse_subscription_payload(json.dumps(single), subscription_id="remna")
    assert [n.tag for n in nodes] == ["node-reality", "node-xhttp", "node-wg"]
    assert nodes[0].transport == "reality"
    assert nodes[0].raw_outbound["tls"]["reality"]["public_key"] == "pub-key-123"
    assert nodes[1].transport == "xhttp"
    assert nodes[1].raw_outbound["transport"]["path"] == "/xh"
    assert nodes[2].protocol == "wireguard"
    assert nodes[2].server == "4.2.2.1"
    assert nodes[2].server_port == 51820


def test_fetch_subscription_user_agent_fallback_after_html(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_uas: list[str] = []
    valid_json = json.dumps(_make_xray_array_payload()[:1], ensure_ascii=False)

    def handler(request: httpx.Request) -> httpx.Response:
        ua = request.headers.get("User-Agent", "")
        seen_uas.append(ua)
        if ua == "Happ/3.0":
            return httpx.Response(200, text=valid_json, headers={"Profile-Update-Interval": "6"})
        if ua == "v2rayN/7.0":
            return httpx.Response(403, text="Forbidden")
        return httpx.Response(200, text="<!doctype html><html><body>Browser only</body></html>")

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(vpn.httpx, "AsyncClient", patched_async_client)

    res = asyncio.run(vpn.fetch_subscription_with_meta("https://sub.example.com/happ", subscription_id="s1"))
    assert len(res["nodes"]) == 1
    assert res["nodes"][0].tag == "🇩🇪 Германия VLESS"
    assert res["profile_update_interval_hours"] == 6.0
    assert seen_uas == [
        "v2rayN/7.0",
        "v2rayN/7.0",
        "Happ/3.0",
        "ClashMeta",
        "HiddifyNext/2.5.7",
    ]


def test_encrypted_happ_url_returns_clear_error() -> None:
    with pytest.raises(ValueError) as exc_info:
        asyncio.run(vpn.fetch_subscription("happ://crypt3/AbCdEf123456"))
    msg = str(exc_info.value)
    assert "happ://" in msg
    assert "Happ" in msg
    assert "https://" in msg

    with pytest.raises(ValueError, match="happ://"):
        vpn.parse_subscription_payload("happ://crypt/AbCdEf123456")

    assert vpn._unwrap_subscription_deeplink("happ://add/https://sub.example.com/1") == "https://sub.example.com/1"


def test_fetch_subscription_sends_hwid_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETDOCTOR_HWID", raising=False)
    auto_hwid = vpn._get_device_hwid()
    assert len(auto_hwid) == 32
    assert auto_hwid == vpn._get_device_hwid()
    assert all(ch in "0123456789abcdef" for ch in auto_hwid)

    monkeypatch.setenv("NETDOCTOR_HWID", "custom-hwid-12345")
    seen_headers: list[dict[str, str]] = []
    valid_json = json.dumps(_make_xray_array_payload()[:1], ensure_ascii=False)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        return httpx.Response(200, text=valid_json)

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(vpn.httpx, "AsyncClient", patched_async_client)

    nodes = asyncio.run(vpn.fetch_subscription("https://sub.example.com/hwid", subscription_id="s-hwid"))
    assert len(nodes) == 1
    assert len(seen_headers) >= 1
    for hdrs in seen_headers:
        assert hdrs["x-hwid"] == "custom-hwid-12345"
        assert hdrs["x-device-os"] == "Windows"
        assert hdrs["x-ver-os"] == (platform.version() or "10.0")
        assert hdrs["x-device-model"] == "PC"


def test_placeholder_zero_ip_and_zero_uuid_raises_panel_message(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_uri = (
        "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1"
        "?type=tcp#%D0%92%D0%BA%D0%BB%D1%8E%D1%87%D0%B8%D1%82%D0%B5%20%D0%BE%D1%82%D0%BF%D1%80%D0%B0%D0%B2%D0%BA%D1%83%20HWID"
    )
    stub_b64 = base64.b64encode(stub_uri.encode("utf-8")).decode("ascii")

    for payload in (stub_uri, stub_b64):
        with pytest.raises(ValueError) as exc_info:
            vpn.parse_subscription_payload(payload, subscription_id="s-stub")
        msg = str(exc_info.value)
        assert "Панель вернула сообщение:" in msg
        assert "Включите отправку HWID" in msg

    zero_uuid_public = (
        "vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443"
        "?type=tcp#%D0%9F%D1%80%D0%B8%D0%B2%D1%8F%D0%B6%D0%B8%D1%82%D0%B5%20HWID"
    )
    with pytest.raises(ValueError, match="Привяжите HWID"):
        vpn.parse_subscription_payload(zero_uuid_public, subscription_id="s-stub")

    loopback_uri = (
        "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443"
        "?type=tcp#%D0%9B%D0%BE%D0%BA%D0%B0%D0%BB%D1%8C%D0%BD%D0%B0%D1%8F%20%D0%B7%D0%B0%D0%B3%D0%BB%D1%83%D1%88%D0%BA%D0%B0"
    )
    with pytest.raises(ValueError, match="Локальная заглушка"):
        vpn.parse_subscription_payload(loopback_uri, subscription_id="s-stub")

    real_uri = (
        "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443"
        "?type=tcp#Real%20Node"
    )
    mixed_nodes = vpn.parse_subscription_payload(f"{stub_uri}\n{real_uri}", subscription_id="s-mixed")
    assert len(mixed_nodes) == 1
    assert mixed_nodes[0].server == "1.1.1.1"

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, text=stub_uri))
    orig_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(vpn.httpx, "AsyncClient", patched_async_client)

    with pytest.raises(ValueError) as fetch_exc:
        asyncio.run(vpn.fetch_subscription("https://sub.example.com/stub", subscription_id="s-stub"))
    assert "Панель вернула сообщение:" in str(fetch_exc.value)
    assert "Включите отправку HWID" in str(fetch_exc.value)
