"""SQLite storage for networks, verdicts, decisions, strategies, and VPN subscriptions."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netdoctor.core.domain_utils import (
    MULTI_LABEL_TLDS as _MULTI_LABEL_TLDS,
    SKIP_ETLD_SUFFIXES as _SKIP_ETLD_SUFFIXES,
    extract_etld1,
    is_ip_address,
    normalize_host,
)
from netdoctor.core.services import get_default_probe_host, is_multi_tenant_cdn_host
from netdoctor.self_exclusion import is_barrier_process, is_generic_install_root, is_wrapper_service_exe
from netdoctor.models import (
    Decision,
    DiagnosticReport,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    RecommendedAction,
    Strategy,
    VerdictClass,
    parse_iso_utc,
)


CURRENT_DB_VERSION = 16

# _MULTI_LABEL_TLDS and _SKIP_ETLD_SUFFIXES are imported from netdoctor.core.domain_utils.

_PRESERVED_FUNCTIONAL_DOMAINS: frozenset[str] = frozenset(
    {
        "googlevideo.com",
        "googleapis.com",
        "clients6.google.com",
        "storage.googleapis.com",
        "ytimg.com",
        "ggpht.com",
        "api.telegram.org",
        "web.telegram.org",
        "telesco.pe",
        "telegram-cdn.org",
        "api.openai.com",
        "chat.openai.com",
        "api.anthropic.com",
        "gemini.google.com",
        "gemini.gstatic.com",
        "fonts.gstatic.com",
        "aistudio.google.com",
        "copilot.microsoft.com",
        "steamcontent.com",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
    }
)

_PRESERVED_AUTH_SUBDOMAINS: frozenset[str] = frozenset(
    {
        "login",
        "auth",
        "account",
        "accounts",
        "sso",
        "oauth",
        "signin",
        "id",
    }
)


def normalize_domain_etld1(domain: str) -> str:
    """Normalize a hostname to eTLD+1 while preserving shared cloud hosts, functional API/CDN/auth subdomains, and IP/rDNS tokens."""
    clean = normalize_host(domain)
    if not clean or "." not in clean:
        return clean
    if is_ip_address(clean):
        return clean
    if any(clean.endswith(sfx) for sfx in _SKIP_ETLD_SUFFIXES):
        return clean
    if is_multi_tenant_cdn_host(clean):
        return clean
    for preserved in _PRESERVED_FUNCTIONAL_DOMAINS:
        if clean == preserved or clean.endswith("." + preserved):
            return preserved
    parts = [p for p in clean.split(".") if p]
    if len(parts) == 3 and parts[0] in _PRESERVED_AUTH_SUBDOMAINS:
        return ".".join(parts)
    return extract_etld1(clean)


def resolve_probe_host(
    domain: str,
    *,
    decision: Decision | None = None,
    storage: "Storage | None" = None,
    net_key: str | None = None,
) -> str:
    """Return a concrete probing hostname for `domain`, keeping routing key and probe host separate."""
    clean = (domain or "").strip().lower().strip(".")
    if not clean:
        return ""
    if clean != normalize_domain_etld1(clean):
        return clean
    if decision is not None:
        d_probe = (getattr(decision, "probe_host", None) or "").strip().lower().strip(".")
        if d_probe:
            return d_probe
    if storage is not None and net_key:
        try:
            for d in storage.get_decisions(net_key, active_only=False):
                if d.domain.strip().lower() == clean and getattr(d, "probe_host", None):
                    p_host = str(d.probe_host).strip().lower().strip(".")
                    if p_host:
                        return p_host
        except Exception:
            pass
    default_probe = get_default_probe_host(clean)
    if default_probe:
        return default_probe
    return clean

_INITIALIZED_DB_SIGNATURES: dict[str, tuple[int, int]] = {}
_INIT_DB_LOCK = threading.Lock()
_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: dict[str, threading.RLock] = {}


def _get_db_lock(resolved_key: str) -> threading.RLock:
    """Return a shared re-entrant lock per resolved database path (unique lock for :memory:)."""
    if not resolved_key:
        return threading.RLock()
    with _DB_LOCKS_GUARD:
        lock = _DB_LOCKS.get(resolved_key)
        if lock is None:
            if len(_DB_LOCKS) > 128:
                _DB_LOCKS.clear()
            lock = threading.RLock()
            _DB_LOCKS[resolved_key] = lock
        return lock


class Storage:
    def __init__(self, db_path: str | Path = "netdoctor.db") -> None:
        self.db_path = Path(db_path)
        is_memory = str(db_path) == ":memory:"
        pre_sig: tuple[int, int] | None = None
        resolved_key = ""
        if not is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            resolved_key = str(self.db_path.resolve())
            try:
                st = self.db_path.stat()
                if st.st_size > 0:
                    pre_sig = (int(st.st_dev), int(st.st_ino))
            except OSError:
                pre_sig = None
        self._lock = _get_db_lock(resolved_key)

        self.conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._closed = False
        try:
            with self._lock:
                self.conn.execute("PRAGMA synchronous=NORMAL")
                self.conn.execute("PRAGMA busy_timeout=10000")
                if is_memory:
                    self._init_schema()
                elif resolved_key:
                    with _INIT_DB_LOCK:
                        need_init = pre_sig is None or _INITIALIZED_DB_SIGNATURES.get(resolved_key) != pre_sig
                        if not need_init:
                            try:
                                if self.get_schema_version() < CURRENT_DB_VERSION:
                                    need_init = True
                            except sqlite3.Error:
                                need_init = True
                        if need_init:
                            try:
                                self.conn.execute("PRAGMA journal_mode=WAL")
                            except (OSError, sqlite3.OperationalError):
                                pass
                            self._init_schema()
                            try:
                                st_after = self.db_path.stat()
                                if st_after.st_size > 0:
                                    if len(_INITIALIZED_DB_SIGNATURES) > 64:
                                        _INITIALIZED_DB_SIGNATURES.clear()
                                    _INITIALIZED_DB_SIGNATURES[resolved_key] = (
                                        int(st_after.st_dev),
                                        int(st_after.st_ino),
                                    )
                            except OSError:
                                pass
        except Exception:
            self.conn.close()
            raise

    def get_schema_version(self) -> int:
        """Return the SQLite `PRAGMA user_version` schema version."""
        with self._lock:
            row = self.conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row else 0

    def _init_schema(self) -> None:
        with self._lock:
            ver = self.get_schema_version()
            if ver >= CURRENT_DB_VERSION:
                return
            if ver < 1:
                self.conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS networks (
                        network_key TEXT PRIMARY KEY,
                        asn INTEGER NOT NULL,
                        kind TEXT NOT NULL,
                        isp TEXT DEFAULT '',
                        gateway_mac TEXT DEFAULT '',
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS verdicts (
                        network_key TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        verdicts_json TEXT NOT NULL,
                        probes_json TEXT NOT NULL,
                        recommended_json TEXT NOT NULL,
                        confidence REAL NOT NULL,
                        bypass_active INTEGER NOT NULL DEFAULT 0,
                        checked_at TEXT NOT NULL,
                        ttl_sec INTEGER NOT NULL,
                        PRIMARY KEY (network_key, domain, protocol)
                    );

                    CREATE TABLE IF NOT EXISTS decisions (
                        network_key TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        layer TEXT NOT NULL,
                        strategy_id TEXT,
                        probe_host TEXT NOT NULL DEFAULT '',
                        fallback_json TEXT NOT NULL DEFAULT '[]',
                        ttfb_ms REAL,
                        throughput_kbps REAL,
                        consecutive_fails INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'active',
                        pinned INTEGER NOT NULL DEFAULT 0,
                        source TEXT NOT NULL DEFAULT 'runtime',
                        updated_at TEXT NOT NULL,
                        ttl_sec INTEGER NOT NULL DEFAULT 21600,
                        PRIMARY KEY (network_key, domain, protocol)
                    );

                    CREATE TABLE IF NOT EXISTS strategies (
                        id TEXT PRIMARY KEY,
                        family TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        tier INTEGER NOT NULL,
                        args_json TEXT NOT NULL,
                        description TEXT DEFAULT '',
                        source TEXT NOT NULL DEFAULT ''
                    );

                    CREATE TABLE IF NOT EXISTS subscriptions (
                        id TEXT PRIMARY KEY,
                        url_or_uri TEXT NOT NULL,
                        name TEXT NOT NULL DEFAULT '',
                        nodes_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        update_interval_hours REAL,
                        last_status TEXT NOT NULL DEFAULT '',
                        last_attempt_at TEXT NOT NULL DEFAULT '',
                        nodes_hash TEXT NOT NULL DEFAULT ''
                    );

                    CREATE TABLE IF NOT EXISTS settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS custom_dns (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        doh_url TEXT DEFAULT '',
                        description TEXT DEFAULT '',
                        category TEXT DEFAULT 'custom',
                        badges_json TEXT DEFAULT '["DoH"]',
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS vpn_node_health (
                        node_tag TEXT PRIMARY KEY,
                        subscription_id TEXT NOT NULL DEFAULT 'default',
                        cb_state TEXT NOT NULL DEFAULT 'closed',
                        consecutive_fails INTEGER NOT NULL DEFAULT 0,
                        quarantined_until TEXT DEFAULT '',
                        ewma_rtt_ms REAL,
                        protocol_ok INTEGER NOT NULL DEFAULT 1,
                        egress_ip TEXT DEFAULT '',
                        egress_country TEXT DEFAULT '',
                        effective_geo TEXT NOT NULL DEFAULT '',
                        geo_ru_tainted INTEGER NOT NULL DEFAULT 0,
                        geo_checked_at TEXT NOT NULL DEFAULT '',
                        target_caps_json TEXT DEFAULT '{}',
                        last_error TEXT DEFAULT '',
                        last_checked_at TEXT NOT NULL DEFAULT ''
                    );

                    CREATE TABLE IF NOT EXISTS domain_tests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        network_key TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        service_group TEXT NOT NULL DEFAULT '',
                        preset_id TEXT NOT NULL DEFAULT '',
                        layer TEXT NOT NULL DEFAULT '',
                        strategy_id TEXT NOT NULL DEFAULT '',
                        ok INTEGER NOT NULL,
                        status_code INTEGER,
                        latency_ms REAL,
                        stage TEXT NOT NULL DEFAULT 'https',
                        error TEXT NOT NULL DEFAULT '',
                        tested_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_domain_tests_net_dom
                        ON domain_tests (network_key, domain, id DESC);

                    CREATE TABLE IF NOT EXISTS zapret_presets (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        description TEXT NOT NULL DEFAULT '',
                        content TEXT NOT NULL,
                        source TEXT NOT NULL DEFAULT 'user',
                        is_working INTEGER NOT NULL DEFAULT 1,
                        success_rate REAL,
                        last_tested_at TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 1")
                ver = 1

            if ver < 2:
                with self.conn:
                    dec_cols = {
                        str(r["name"])
                        for r in self.conn.execute("PRAGMA table_info(decisions)").fetchall()
                    }
                    if "pinned" not in dec_cols:
                        self.conn.execute("ALTER TABLE decisions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")
                    self.conn.execute("PRAGMA user_version = 2")
                ver = 2

            if ver < 3:
                self.conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS network_profiles (
                        network_key TEXT PRIMARY KEY,
                        base_dns_id TEXT NOT NULL DEFAULT '',
                        best_tls_strategy TEXT NOT NULL DEFAULT '',
                        quic_blocked INTEGER NOT NULL DEFAULT 0,
                        calibrated_at TEXT NOT NULL DEFAULT '',
                        meta_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS bundle_modes (
                        network_key TEXT NOT NULL,
                        bundle_id TEXT NOT NULL,
                        mode TEXT NOT NULL DEFAULT 'direct_clean',
                        custom_processes_json TEXT NOT NULL DEFAULT '[]',
                        pinned INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (network_key, bundle_id)
                    );
                    """
                )
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 3")
                ver = 3

            bm_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(bundle_modes)").fetchall()
            }
            if bm_cols and "pinned" not in bm_cols:
                with self.conn:
                    self.conn.execute("ALTER TABLE bundle_modes ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")

            strat_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(strategies)").fetchall()
            }
            if strat_cols and "source" not in strat_cols:
                with self.conn:
                    self.conn.execute("ALTER TABLE strategies ADD COLUMN source TEXT NOT NULL DEFAULT ''")

            if ver < 4:
                self.conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS apps (
                        exe_path TEXT PRIMARY KEY,
                        install_root TEXT NOT NULL DEFAULT '',
                        publisher TEXT NOT NULL DEFAULT '',
                        mtime INTEGER NOT NULL DEFAULT 0,
                        size INTEGER NOT NULL DEFAULT 0,
                        has_raw_sockets INTEGER NOT NULL DEFAULT 0,
                        route_mode TEXT NOT NULL DEFAULT 'auto' CHECK (route_mode IN ('auto', 'direct', 'direct_dpi', 'tcp_vpn_udp_direct', 'vpn')),
                        last_seen TEXT NOT NULL DEFAULT ''
                    );
                    CREATE INDEX IF NOT EXISTS idx_apps_install_root ON apps (install_root);
                    CREATE INDEX IF NOT EXISTS idx_apps_publisher ON apps (publisher);
                    CREATE INDEX IF NOT EXISTS idx_apps_route_mode ON apps (route_mode);

                    CREATE TABLE IF NOT EXISTS app_edges (
                        src_exe TEXT NOT NULL,
                        dst_exe TEXT NOT NULL,
                        kind TEXT NOT NULL CHECK (kind IN ('parent', 'publisher', 'shared_domain')),
                        last_seen TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (src_exe, dst_exe, kind)
                    );
                    CREATE INDEX IF NOT EXISTS idx_app_edges_src ON app_edges (src_exe);
                    CREATE INDEX IF NOT EXISTS idx_app_edges_dst ON app_edges (dst_exe);
                    CREATE INDEX IF NOT EXISTS idx_app_edges_kind ON app_edges (kind);

                    CREATE TABLE IF NOT EXISTS app_domains (
                        exe_path TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        last_seen TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (exe_path, domain)
                    );
                    CREATE INDEX IF NOT EXISTS idx_app_domains_domain ON app_domains (domain);
                    CREATE INDEX IF NOT EXISTS idx_app_domains_last_seen ON app_domains (last_seen);
                    """
                )
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 4")
                ver = 4

            if ver < 5:
                self.cleanup_poisoned_records()
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 5")
                ver = 5

            if ver < 6:
                if ver > 0:
                    existing_tables = {
                        str(r["name"])
                        for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    with self.conn:
                        if "app_edges" in existing_tables:
                            self.conn.execute("DELETE FROM app_edges WHERE kind IN ('shared_domain', 'publisher')")
                        if "apps" in existing_tables:
                            self.conn.execute("DELETE FROM apps WHERE lower(exe_path) NOT LIKE '%.exe'")
                        if "decisions" in existing_tables:
                            self.conn.execute(
                                "DELETE FROM decisions WHERE lower(domain) = 'discord.gg' AND layer = 'direct' AND pinned = 0"
                            )
                        self.conn.execute("PRAGMA user_version = 6")
                else:
                    with self.conn:
                        self.conn.execute("PRAGMA user_version = 6")
                ver = 6

            if ver < 8:
                self.normalize_legacy_smartdns_decisions()
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 8")
                ver = 8

            if ver < 10:
                self.normalize_legacy_vpn_decisions()
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 10")
                ver = 10

            if ver < 13:
                self._rebuild_apps_table_if_needed()
                with self.conn:
                    self.conn.execute("PRAGMA user_version = 13")
                ver = 13

            # Single idempotent column-migration pass per table.
            self._ensure_column("subscriptions", "name", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("subscriptions", "update_interval_hours", "REAL")
            self._ensure_column("subscriptions", "last_status", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("subscriptions", "last_attempt_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("subscriptions", "nodes_hash", "TEXT NOT NULL DEFAULT ''")

            self._ensure_column("vpn_node_health", "effective_geo", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("vpn_node_health", "geo_ru_tainted", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("vpn_node_health", "geo_checked_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("vpn_node_health", "https_verified", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("vpn_node_health", "verified_country", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("vpn_node_health", "http_ttfb_ms", "INTEGER")
            self._ensure_column("vpn_node_health", "ru_egress", "INTEGER NOT NULL DEFAULT 0")

            self._ensure_column("domain_tests", "layer", "TEXT NOT NULL DEFAULT ''")

            # Migrate legacy v14 strategy_stats (wins/attempts) to EWMA/Bayes schema if needed.
            ss_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(strategy_stats)").fetchall()
            }
            if ss_cols and "strategy_family" not in ss_cols:
                with self.conn:
                    self.conn.execute("ALTER TABLE strategy_stats RENAME TO _strategy_stats_v14")
                    self.conn.execute(
                        """
                        CREATE TABLE strategy_stats (
                            network_key TEXT NOT NULL,
                            strategy_family TEXT NOT NULL,
                            strategy_id TEXT NOT NULL,
                            ewma_wins REAL NOT NULL DEFAULT 0.0,
                            ewma_fails REAL NOT NULL DEFAULT 0.0,
                            consecutive_fails INTEGER NOT NULL DEFAULT 0,
                            ewma_ttfb_ms REAL,
                            cooldown_until REAL NOT NULL DEFAULT 0.0,
                            updated_at TEXT NOT NULL,
                            PRIMARY KEY (network_key, strategy_family, strategy_id)
                        )
                        """
                    )
                    self.conn.execute(
                        """
                        INSERT INTO strategy_stats (
                            network_key, strategy_family, strategy_id,
                            ewma_wins, ewma_fails, consecutive_fails,
                            ewma_ttfb_ms, cooldown_until, updated_at
                        )
                        SELECT
                            network_key, 'general', strategy_id,
                            CAST(wins AS REAL), CAST(MAX(0, attempts - wins) AS REAL), 0,
                            NULL, 0.0, updated_at
                        FROM _strategy_stats_v14
                        """
                    )
                    self.conn.execute("DROP TABLE _strategy_stats_v14")
            else:
                self.conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS strategy_stats (
                        network_key TEXT NOT NULL,
                        strategy_family TEXT NOT NULL,
                        strategy_id TEXT NOT NULL,
                        ewma_wins REAL NOT NULL DEFAULT 0.0,
                        ewma_fails REAL NOT NULL DEFAULT 0.0,
                        consecutive_fails INTEGER NOT NULL DEFAULT 0,
                        ewma_ttfb_ms REAL,
                        cooldown_until REAL NOT NULL DEFAULT 0.0,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (network_key, strategy_family, strategy_id)
                    );
                    """
                )
            with self.conn:
                self.conn.execute(
                    """
                    UPDATE strategy_stats
                    SET ewma_wins = ewma_wins * (6.0 / (ewma_wins + ewma_fails)),
                        ewma_fails = ewma_fails * (6.0 / (ewma_wins + ewma_fails))
                    WHERE (ewma_wins + ewma_fails) > 6.0
                    """
                )
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS routing_policies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    target TEXT NOT NULL,
                    action TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'user',
                    priority INTEGER NOT NULL DEFAULT 100,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL,
                    UNIQUE(scope, target, source)
                );
                CREATE TABLE IF NOT EXISTS domain_vpn_usage (
                    host TEXT PRIMARY KEY,
                    root_domain TEXT DEFAULT '',
                    vpn_bytes_total INTEGER DEFAULT 0,
                    vpn_visits INTEGER DEFAULT 0,
                    last_visit_at REAL DEFAULT 0,
                    status TEXT DEFAULT 'tracking',
                    demoted_strategy_id TEXT DEFAULT '',
                    last_probe_at REAL DEFAULT 0,
                    cooldown_until REAL DEFAULT 0,
                    updated_at REAL DEFAULT 0
                );
                """
            )
            self._ensure_column("decisions", "probe_host", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("decisions", "source", "TEXT NOT NULL DEFAULT 'runtime'")
            if ver < CURRENT_DB_VERSION:
                with self.conn:
                    self.conn.execute(f"PRAGMA user_version = {CURRENT_DB_VERSION}")
            self.migrate_legacy_policies_if_empty()

    def _ensure_column(self, table: str, column: str, ddl_type: str) -> None:
        """Idempotently add `column` to `table` if the table exists and lacks it."""
        cols = {
            str(r["name"])
            for r in self.conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if cols and column not in cols:
            with self.conn:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}")

    def _rebuild_apps_table_if_needed(self) -> None:
        """Rebuild legacy `apps` table once when `route_mode` CHECK constraint lacks `'direct'`."""
        row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='apps'"
        ).fetchone()
        if row is None:
            return
        create_sql = str(row["sql"] or "")
        if "'direct'" in create_sql and "'direct_dpi'" in create_sql and "'tcp_vpn_udp_direct'" in create_sql:
            return
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE apps_new (
                    exe_path TEXT PRIMARY KEY,
                    install_root TEXT NOT NULL DEFAULT '',
                    publisher TEXT NOT NULL DEFAULT '',
                    mtime INTEGER NOT NULL DEFAULT 0,
                    size INTEGER NOT NULL DEFAULT 0,
                    has_raw_sockets INTEGER NOT NULL DEFAULT 0,
                    route_mode TEXT NOT NULL DEFAULT 'auto' CHECK (route_mode IN ('auto', 'direct', 'direct_dpi', 'tcp_vpn_udp_direct', 'vpn')),
                    last_seen TEXT NOT NULL DEFAULT ''
                )
                """
            )
            self.conn.execute(
                """
                INSERT INTO apps_new (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen)
                SELECT exe_path, install_root, publisher, mtime, size, has_raw_sockets,
                       CASE WHEN route_mode IN ('auto', 'direct', 'direct_dpi', 'tcp_vpn_udp_direct', 'vpn') THEN route_mode ELSE 'auto' END,
                       last_seen
                FROM apps
                """
            )
            self.conn.execute("DROP TABLE apps")
            self.conn.execute("ALTER TABLE apps_new RENAME TO apps")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_apps_install_root ON apps (install_root)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_apps_publisher ON apps (publisher)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_apps_route_mode ON apps (route_mode)")

    def upsert_network(self, net: NetworkFingerprint) -> str:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        target_net = net
        with self._lock:
            if target_net.asn == 0 and target_net.gateway_mac:
                existing_row = self.conn.execute(
                    """
                    SELECT network_key, asn, isp
                    FROM networks
                    WHERE kind = ? AND gateway_mac = ? AND asn > 0
                    ORDER BY (SELECT COUNT(*) FROM decisions d WHERE d.network_key = networks.network_key) DESC,
                             last_seen DESC
                    LIMIT 1
                    """,
                    (target_net.kind.value, target_net.gateway_mac),
                ).fetchone()
                if existing_row is not None:
                    isp_norm = str(target_net.isp or "").strip().lower()
                    recovered_isp = (
                        target_net.isp
                        if isp_norm not in ("", "unknown", "unknown isp")
                        else str(existing_row["isp"] or "Unknown ISP")
                    )
                    target_net = target_net.model_copy(
                        update={
                            "asn": int(existing_row["asn"]),
                            "isp": recovered_isp,
                        }
                    )
            with self.conn:
                row = self.conn.execute(
                    "SELECT first_seen FROM networks WHERE network_key = ?", (target_net.key,)
                ).fetchone()
                first_seen = row["first_seen"] if row else now
                self.conn.execute(
                    """
                    INSERT INTO networks (network_key, asn, kind, isp, gateway_mac, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(network_key) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        isp = excluded.isp
                    """,
                    (
                        target_net.key,
                        target_net.asn,
                        target_net.kind.value,
                        target_net.isp,
                        target_net.gateway_mac,
                        first_seen,
                        now,
                    ),
                )
                if target_net.asn > 0 and target_net.gateway_mac:
                    existing_cnt = int(
                        self.conn.execute(
                            "SELECT COUNT(*) FROM decisions WHERE network_key = ?", (target_net.key,)
                        ).fetchone()[0]
                    )
                    if existing_cnt == 0:
                        legacy_key = f"AS0:{target_net.kind.value}:{target_net.gateway_mac}"
                        self.conn.execute(
                            """
                            INSERT OR IGNORE INTO decisions (
                                network_key, domain, protocol, layer, strategy_id, probe_host, fallback_json,
                                ttfb_ms, throughput_kbps, consecutive_fails, status, pinned, updated_at, ttl_sec
                            )
                            SELECT
                                ?, domain, protocol, layer, strategy_id, probe_host, fallback_json,
                                ttfb_ms, throughput_kbps, consecutive_fails, status, pinned, updated_at, ttl_sec
                            FROM decisions
                            WHERE network_key = ?
                              AND (
                                  pinned = 1
                                  OR layer IN ('dns', 'vpn')
                                  OR domain IN (
                                      SELECT domain FROM verdicts
                                      WHERE network_key = ?
                                        AND (
                                            verdicts_json LIKE '%sni_dpi%'
                                            OR verdicts_json LIKE '%throttle%'
                                            OR verdicts_json LIKE '%ip_block%'
                                        )
                                  )
                              )
                            """,
                            (target_net.key, legacy_key, legacy_key),
                        )
            return target_net.key

    def save_verdict(
        self,
        network_key: str,
        report: DiagnosticReport,
        protocol: Protocol = Protocol.TLS,
    ) -> None:
        norm_domain = normalize_domain_etld1(report.domain)
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO verdicts (
                    network_key, domain, protocol, verdicts_json, probes_json,
                    recommended_json, confidence, bypass_active, checked_at, ttl_sec
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(network_key, domain, protocol) DO UPDATE SET
                    verdicts_json = excluded.verdicts_json,
                    probes_json = excluded.probes_json,
                    recommended_json = excluded.recommended_json,
                    confidence = excluded.confidence,
                    bypass_active = excluded.bypass_active,
                    checked_at = excluded.checked_at,
                    ttl_sec = excluded.ttl_sec
                """,
                (
                    network_key,
                    norm_domain,
                    protocol.value,
                    json.dumps([v.value for v in report.verdicts]),
                    report.probes.model_dump_json(),
                    json.dumps([r.model_dump() for r in report.recommended]),
                    report.confidence,
                    1 if report.bypass_active else 0,
                    report.checked_at,
                    report.ttl_sec,
                ),
            )

    def get_verdict(
        self,
        network_key: str,
        domain: str,
        protocol: Protocol = Protocol.TLS,
    ) -> DiagnosticReport | None:
        norm_domain = normalize_domain_etld1(domain)
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM verdicts WHERE network_key = ? AND domain = ? AND protocol = ?",
                (network_key, norm_domain, protocol.value),
            ).fetchone()
            if not row and norm_domain != domain.strip().lower():
                row = self.conn.execute(
                    "SELECT * FROM verdicts WHERE network_key = ? AND domain = ? AND protocol = ?",
                    (network_key, domain.strip().lower(), protocol.value),
                ).fetchone()
            if not row:
                return None
            net_row = self.conn.execute(
                "SELECT asn, kind, gateway_mac FROM networks WHERE network_key = ?", (network_key,)
            ).fetchone()
        if net_row:
            net_dict: dict[str, Any] = {"asn": net_row["asn"], "kind": net_row["kind"]}
            if net_row["gateway_mac"]:
                net_dict["gateway_mac"] = net_row["gateway_mac"]
        else:
            net_dict = {"asn": 0, "kind": NetworkKind.HOME.value}
        return DiagnosticReport(
            domain=row["domain"],
            network=net_dict,
            checked_at=row["checked_at"],
            bypass_active=bool(row["bypass_active"]),
            probes=ProbesSummary.model_validate_json(row["probes_json"]),
            verdicts=[VerdictClass(v) for v in json.loads(row["verdicts_json"])],
            confidence=row["confidence"],
            recommended=[RecommendedAction(**r) for r in json.loads(row["recommended_json"])],
            ttl_sec=row["ttl_sec"],
        )

    def save_decision(
        self,
        decision: Decision,
        *,
        preserve_subdomain: bool = False,
        source: str | None = None,
    ) -> None:
        raw_domain = (decision.domain or "").strip().lower().rstrip(".")
        norm_domain = raw_domain if (getattr(decision, "pinned", False) or preserve_subdomain) else normalize_domain_etld1(raw_domain)
        explicit_probe = (getattr(decision, "probe_host", None) or "").strip().lower().rstrip(".")
        probe_host = explicit_probe or (raw_domain if raw_domain and raw_domain != norm_domain else "")
        eff_strategy_id = (
            "vpn-select" if decision.layer == "vpn" and decision.strategy_id == "vpn-ai" else decision.strategy_id
        )
        eff_source = str(source or getattr(decision, "source", None) or "runtime").strip() or "runtime"
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO decisions (
                    network_key, domain, protocol, layer, strategy_id, probe_host, fallback_json,
                    ttfb_ms, throughput_kbps, consecutive_fails, status, pinned, source, updated_at, ttl_sec
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(network_key, domain, protocol) DO UPDATE SET
                    layer = excluded.layer,
                    strategy_id = excluded.strategy_id,
                    probe_host = COALESCE(NULLIF(excluded.probe_host, ''), decisions.probe_host),
                    fallback_json = excluded.fallback_json,
                    ttfb_ms = excluded.ttfb_ms,
                    throughput_kbps = excluded.throughput_kbps,
                    consecutive_fails = excluded.consecutive_fails,
                    status = excluded.status,
                    pinned = MAX(decisions.pinned, excluded.pinned),
                    source = excluded.source,
                    updated_at = excluded.updated_at,
                    ttl_sec = excluded.ttl_sec
                """,
                (
                    decision.network_key,
                    norm_domain,
                    decision.protocol.value,
                    decision.layer,
                    eff_strategy_id,
                    probe_host,
                    json.dumps(decision.fallback_strategies),
                    decision.ttfb_ms,
                    decision.throughput_kbps,
                    decision.consecutive_fails,
                    decision.status,
                    1 if decision.pinned else 0,
                    eff_source,
                    decision.updated_at,
                    decision.ttl_sec,
                ),
            )

    def set_decision_pinned(
        self,
        network_key: str,
        domain: str,
        protocol: Protocol | str,
        pinned: bool,
    ) -> bool:
        proto_val = protocol.value if isinstance(protocol, Protocol) else str(protocol).strip().lower()
        clean_dom = domain.strip().lower().rstrip(".")
        norm_dom = normalize_domain_etld1(clean_dom)
        updated = 0
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE decisions SET pinned = ? WHERE network_key = ? AND domain = ? AND protocol = ?",
                (1 if pinned else 0, network_key, norm_dom, proto_val),
            )
            updated += cur.rowcount
            if norm_dom != clean_dom:
                cur2 = self.conn.execute(
                    "UPDATE decisions SET pinned = ? WHERE network_key = ? AND domain = ? AND protocol = ?",
                    (1 if pinned else 0, network_key, clean_dom, proto_val),
                )
                updated += cur2.rowcount
        return updated > 0

    def get_pinned_domains(self, network_key: str) -> set[str]:
        """Return pinned decision domains scoped strictly to the given network_key."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT DISTINCT domain FROM decisions WHERE network_key = ? AND pinned = 1",
                (network_key,),
            ).fetchall()
        return {str(r[0]).strip().lower() for r in rows if r and r[0]}

    def get_decisions(self, network_key: str, active_only: bool = True) -> list[Decision]:
        query = "SELECT * FROM decisions WHERE network_key = ?"
        params: list[Any] = [network_key]
        if active_only:
            query += " AND status IN ('active', 'offloaded')"
        with self._lock:
            rows = self.conn.execute(query, params).fetchall()
        return [
            Decision(
                network_key=r["network_key"],
                domain=r["domain"],
                protocol=Protocol(r["protocol"]),
                layer=r["layer"],
                strategy_id="vpn-select" if r["layer"] == "vpn" and r["strategy_id"] == "vpn-ai" else r["strategy_id"],
                probe_host=(str(r["probe_host"]).strip() or None) if "probe_host" in r.keys() and r["probe_host"] else None,
                fallback_strategies=json.loads(r["fallback_json"]),
                ttfb_ms=r["ttfb_ms"],
                throughput_kbps=r["throughput_kbps"],
                consecutive_fails=r["consecutive_fails"],
                status=r["status"],
                pinned=bool(r["pinned"]) if "pinned" in r.keys() else False,
                source=(str(r["source"]).strip() or "runtime") if "source" in r.keys() and r["source"] else "runtime",
                updated_at=r["updated_at"],
                ttl_sec=r["ttl_sec"],
            )
            for r in rows
        ]

    def upsert_strategies(self, strategies: list[Strategy], *, source: str | None = None) -> None:
        with self._lock, self.conn:
            for s in strategies:
                if source is not None:
                    self.conn.execute(
                        """
                        INSERT INTO strategies (id, family, protocol, tier, args_json, description, source)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            family = excluded.family,
                            protocol = excluded.protocol,
                            tier = excluded.tier,
                            args_json = excluded.args_json,
                            description = excluded.description,
                            source = excluded.source
                        """,
                        (
                            s.id,
                            s.family,
                            s.protocol.value,
                            s.tier,
                            json.dumps(s.args_template),
                            s.description,
                            source,
                        ),
                    )
                else:
                    self.conn.execute(
                        """
                        INSERT INTO strategies (id, family, protocol, tier, args_json, description, source)
                        VALUES (?, ?, ?, ?, ?, ?, '')
                        ON CONFLICT(id) DO UPDATE SET
                            family = excluded.family,
                            protocol = excluded.protocol,
                            tier = excluded.tier,
                            args_json = excluded.args_json,
                            description = excluded.description
                        """,
                        (
                            s.id,
                            s.family,
                            s.protocol.value,
                            s.tier,
                            json.dumps(s.args_template),
                            s.description,
                        ),
                    )

    def prune_strategies_not_in(self, valid_ids: set[str]) -> int:
        if not valid_ids:
            return 0
        placeholders = ",".join("?" for _ in valid_ids)
        with self._lock, self.conn:
            cur = self.conn.execute(
                f"""
                DELETE FROM strategies
                WHERE id NOT IN ({placeholders})
                  AND (
                    source = 'builtin'
                    OR (
                      source = ''
                      AND (id LIKE 'tls_%' OR id LIKE 'quic_%' OR id LIKE 'http_%' OR id LIKE 'udp_%')
                    )
                  )
                """,
                tuple(sorted(valid_ids)),
            )
            return int(cur.rowcount or 0)

    def get_strategies(self, protocol: Protocol | None = None) -> list[Strategy]:
        with self._lock:
            if protocol:
                rows = self.conn.execute(
                    "SELECT * FROM strategies WHERE protocol = ? ORDER BY tier ASC, id ASC",
                    (protocol.value,),
                ).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM strategies ORDER BY tier ASC, id ASC").fetchall()
        return [
            Strategy(
                id=r["id"],
                family=r["family"],
                protocol=Protocol(r["protocol"]),
                tier=r["tier"],
                args_template=json.loads(r["args_json"]),
                description=r["description"],
            )
            for r in rows
        ]

    def save_subscription(
        self,
        sub_id: str,
        url_or_uri: str,
        nodes: list[dict[str, Any]],
        *,
        name: str = "",
        update_interval_hours: float | None = None,
        last_status: str = "ok",
        last_attempt_at: str = "",
        nodes_hash: str = "",
    ) -> None:
        from netdoctor.vpn import compute_nodes_connection_hash, derive_subscription_name

        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        attempt_ts = last_attempt_at or now
        eff_hash = nodes_hash or compute_nodes_connection_hash(nodes)
        explicit_name = str(name or "").strip()
        fallback_name = derive_subscription_name(url_or_uri, explicit_name)
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO subscriptions (
                    id, url_or_uri, name, nodes_json, updated_at,
                    update_interval_hours, last_status, last_attempt_at, nodes_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    url_or_uri = excluded.url_or_uri,
                    name = CASE
                        WHEN ? != '' THEN ?
                        WHEN subscriptions.name != '' THEN subscriptions.name
                        ELSE excluded.name
                    END,
                    nodes_json = excluded.nodes_json,
                    updated_at = excluded.updated_at,
                    update_interval_hours = COALESCE(excluded.update_interval_hours, subscriptions.update_interval_hours),
                    last_status = excluded.last_status,
                    last_attempt_at = excluded.last_attempt_at,
                    nodes_hash = excluded.nodes_hash
                """,
                (
                    sub_id,
                    url_or_uri,
                    explicit_name or fallback_name,
                    json.dumps(nodes),
                    now,
                    update_interval_hours,
                    last_status,
                    attempt_ts,
                    eff_hash,
                    explicit_name,
                    explicit_name,
                ),
            )

    def delete_subscription(self, sub_id: str) -> bool:
        """Delete a stored subscription by id. Returns True if a row was removed."""
        clean_id = str(sub_id or "").strip()
        if not clean_id:
            return False
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM subscriptions WHERE id = ?", (clean_id,))
        return bool(cur.rowcount)

    def record_subscription_refresh_attempt(
        self,
        sub_id: str,
        *,
        status: str,
        attempted_at: str = "",
    ) -> None:
        """Record subscription refresh attempt status without overwriting existing cached nodes."""
        ts = attempted_at or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE subscriptions SET last_status = ?, last_attempt_at = ? WHERE id = ?",
                (str(status)[:200], ts, sub_id),
            )

    def get_subscriptions(self) -> list[dict[str, Any]]:
        from netdoctor.vpn import derive_subscription_name

        with self._lock:
            rows = self.conn.execute(
                """
                SELECT id, url_or_uri, name, nodes_json, updated_at,
                       update_interval_hours, last_status, last_attempt_at, nodes_hash
                FROM subscriptions ORDER BY updated_at ASC, id ASC
                """
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            nodes = json.loads(r["nodes_json"])
            url_or_uri = str(r["url_or_uri"] or "")
            out.append(
                {
                    "id": r["id"],
                    "url_or_uri": url_or_uri,
                    "name": str(r["name"] or "").strip() or derive_subscription_name(url_or_uri),
                    "nodes": nodes,
                    "nodes_count": len(nodes),
                    "updated_at": r["updated_at"],
                    "update_interval_hours": r["update_interval_hours"],
                    "last_status": str(r["last_status"] or ""),
                    "last_attempt_at": str(r["last_attempt_at"] or ""),
                    "nodes_hash": str(r["nodes_hash"] or ""),
                }
            )
        return out

    def clear_vpn_node_health_for_tags(self, tags: list[str] | tuple[str, ...] | set[str]) -> int:
        """Reset health/quarantine state for specific node tags (e.g. after subscription params changed)."""
        clean_tags = [str(t).strip() for t in tags if str(t).strip()]
        if not clean_tags:
            return 0
        placeholders = ",".join("?" for _ in clean_tags)
        with self._lock, self.conn:
            cur = self.conn.execute(
                f"""
                UPDATE vpn_node_health
                SET cb_state = 'closed',
                    consecutive_fails = 0,
                    quarantined_until = '',
                    protocol_ok = 1,
                    effective_geo = '',
                    geo_ru_tainted = 0,
                    geo_checked_at = '',
                    https_verified = 0,
                    verified_country = '',
                    http_ttfb_ms = NULL,
                    ru_egress = 0,
                    last_error = ''
                WHERE node_tag IN ({placeholders})
                """,
                clean_tags,
            )
        return int(cur.rowcount or 0)

    def get_vpn_sub_auto_update_settings(self) -> dict[str, Any]:
        """Return VPN subscription auto-update settings (enabled, interval_hours)."""
        with self._lock:
            en_raw = self.get_setting("vpn_sub_auto_update_enabled", "1").strip().lower()
            hours_raw = self.get_setting("vpn_sub_auto_update_hours", "6").strip()
        enabled = en_raw not in ("0", "false", "no", "off")
        try:
            hours = float(hours_raw)
        except (TypeError, ValueError):
            hours = 6.0
        if hours <= 0:
            hours = 6.0
        return {"enabled": enabled, "interval_hours": max(1.0, min(168.0, hours))}

    def set_vpn_sub_auto_update_settings(self, enabled: bool, interval_hours: float) -> dict[str, Any]:
        """Persist VPN subscription auto-update settings."""
        hours = max(1.0, min(168.0, float(interval_hours or 6.0)))
        rows = [
            ("vpn_sub_auto_update_enabled", "1" if enabled else "0"),
            ("vpn_sub_auto_update_hours", str(int(hours) if hours.is_integer() else round(hours, 2))),
        ]
        with self._lock, self.conn:
            self.conn.executemany(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                rows,
            )
        return {"enabled": bool(enabled), "interval_hours": hours}

    def get_all_subscription_nodes(self) -> list[dict[str, Any]]:
        from netdoctor.vpn import derive_subscription_name, infer_node_region, node_dedup_key

        with self._lock:
            rows = self.conn.execute(
                "SELECT id, url_or_uri, name, nodes_json FROM subscriptions ORDER BY updated_at ASC, id ASC"
            ).fetchall()
            priorities_map = self.get_vpn_selection_policy()["priorities"]
        all_nodes: list[dict[str, Any]] = []
        seen: set[str] = set()
        seen_endpoints: set[tuple[Any, ...]] = set()
        for r in rows:
            sub_id = str(r["id"] or "default")
            sub_url = str(r["url_or_uri"] or "")
            sub_name = str(r["name"] or "").strip() or derive_subscription_name(sub_url)
            for raw_node in json.loads(r["nodes_json"]):
                node = dict(raw_node)
                ep_key = node_dedup_key(node)
                if ep_key[0] and ep_key[1] > 0:
                    if ep_key in seen_endpoints:
                        continue
                    seen_endpoints.add(ep_key)
                orig_tag = str(node.get("tag") or "").strip() or "vpn-node"
                shown_name = str(node.get("display_name") or orig_tag).strip() or orig_tag
                node["display_name"] = shown_name
                node_sub_id = str(node.get("subscription_id") or sub_id)
                node["subscription_id"] = node_sub_id
                node["sub_url"] = sub_url
                node["sub_name"] = sub_name
                if orig_tag in seen:
                    base_tag = f"{node_sub_id}__{orig_tag}"
                    final_tag = base_tag
                    suffix = 2
                    while final_tag in seen:
                        final_tag = f"{base_tag}_{suffix}"
                        suffix += 1
                else:
                    final_tag = orig_tag
                seen.add(final_tag)
                node["tag"] = final_tag
                raw_outbound = node.get("raw_outbound")
                if isinstance(raw_outbound, dict):
                    updated_ob = dict(raw_outbound)
                    updated_ob["tag"] = final_tag
                    node["raw_outbound"] = updated_ob
                if final_tag in priorities_map:
                    node["priority"] = int(priorities_map[final_tag])
                elif node.get("priority") is None:
                    node["priority"] = 100
                else:
                    node["priority"] = int(node["priority"])
                raw_reg = str(node.get("region") or "").strip().lower()
                if not raw_reg or raw_reg == "other":
                    node["region"] = infer_node_region(shown_name, str(node.get("server") or ""))
                if "enabled" not in node or node.get("enabled") is None:
                    node["enabled"] = True
                else:
                    node["enabled"] = bool(node["enabled"])
                all_nodes.append(node)
        return all_nodes

    def has_usable_vpn(self) -> bool:
        """Return True when hybrid VPN mode is active and at least one usable VPN node is configured."""
        with self._lock:
            stack_mode = self.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            if stack_mode == "dpi_only":
                return False
            nodes = self.get_all_subscription_nodes()
        from netdoctor.vpn import has_usable_vpn_nodes

        return has_usable_vpn_nodes(nodes)

    def get_foreign_vpn_status(self) -> tuple[bool, str]:
        """Return (has_live_foreign_vpn, reason_code) where reason_code in {'ok','dpi_only','no_vpn','only_ru_vpn','all_foreign_dead'}."""
        with self._lock:
            stack_mode = self.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            if stack_mode == "dpi_only":
                return False, "dpi_only"
            nodes = self.get_all_subscription_nodes()
            health_map = self.get_vpn_node_health_map()
        from netdoctor.vpn import infer_node_region, is_egress_ru_tainted, is_placeholder_node

        real_nodes = [n for n in nodes if n.get("enabled", True) and not is_placeholder_node(n)]
        if not real_nodes:
            return False, "no_vpn"
        now_utc = datetime.now(timezone.utc)
        foreign_nodes: list[dict[str, Any]] = []
        for n in real_nodes:
            tag = str(n.get("tag") or "").strip()
            hrec = health_map.get(tag) or {}
            reg = str(n.get("region") or "").strip().lower() or infer_node_region(
                str(n.get("display_name") or tag),
                str(n.get("server") or ""),
            )
            if reg == "ru" or is_egress_ru_tainted(hrec):
                continue
            foreign_nodes.append(n)
        if not foreign_nodes:
            return False, "only_ru_vpn"
        alive_foreign = 0
        for n in foreign_nodes:
            tag = str(n.get("tag") or "").strip()
            hrec = health_map.get(tag) or {}
            if str(hrec.get("cb_state") or "closed") == "open":
                q_until_raw = str(hrec.get("quarantined_until") or "").strip()
                expired = False
                if q_until_raw:
                    try:
                        q_dt = parse_iso_utc(q_until_raw)
                        expired = q_dt is not None and now_utc >= q_dt
                    except Exception:
                        expired = False
                if not expired:
                    continue
            alive_foreign += 1
        if alive_foreign == 0:
            return False, "all_foreign_dead"
        return True, "ok"

    def upsert_vpn_node_health(self, record: dict[str, Any]) -> None:
        node_tag = str(record.get("node_tag") or record.get("tag") or "").strip()
        if not node_tag:
            raise ValueError("node_tag is required")
        subscription_id = str(record.get("subscription_id") or "default")
        cb_state = str(record.get("cb_state") or "closed")
        consecutive_fails = int(record.get("consecutive_fails") or 0)
        quarantined_until = str(record.get("quarantined_until") or "")
        ewma_raw = record.get("ewma_rtt_ms")
        ewma_rtt_ms = float(ewma_raw) if ewma_raw is not None else None
        protocol_ok = 1 if record.get("protocol_ok", True) else 0
        egress_ip = str(record.get("egress_ip") or "")
        verified_country = str(record.get("verified_country") or "").strip().upper()
        if len(verified_country) != 2 or not verified_country.isalpha():
            verified_country = ""
        https_verified = 1 if record.get("https_verified") else 0
        raw_ttfb = record.get("http_ttfb_ms")
        http_ttfb_ms: int | None = None
        if isinstance(raw_ttfb, (int, float)) and not isinstance(raw_ttfb, bool) and raw_ttfb >= 0:
            http_ttfb_ms = int(round(raw_ttfb))
        effective_geo = str(
            record.get("effective_geo") or record.get("egress_country") or verified_country or ""
        ).strip().upper()
        egress_country = str(record.get("egress_country") or effective_geo or verified_country).strip().upper()
        if "ru_egress" in record:
            ru_egress = 1 if record.get("ru_egress") else 0
        else:
            ru_egress = 1 if verified_country == "RU" else 0
        if verified_country == "RU":
            ru_egress = 1
            effective_geo = "RU"
            egress_country = "RU"
        if "geo_ru_tainted" in record:
            geo_ru_tainted = 1 if (record.get("geo_ru_tainted") or ru_egress) else 0
        else:
            geo_ru_tainted = 1 if (effective_geo == "RU" or ru_egress) else 0
        geo_checked_at = str(record.get("geo_checked_at") or "")
        if "target_caps_json" in record and isinstance(record["target_caps_json"], str):
            target_caps_json = record["target_caps_json"]
        elif isinstance(record.get("target_caps"), dict):
            target_caps_json = json.dumps(record["target_caps"])
        elif isinstance(record.get("target_caps_json"), dict):
            target_caps_json = json.dumps(record["target_caps_json"])
        else:
            target_caps_json = "{}"
        last_error = str(record.get("last_error") or "")
        if "last_checked_at" in record:
            last_checked_at = str(record.get("last_checked_at") or "")
        else:
            last_checked_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO vpn_node_health (
                    node_tag, subscription_id, cb_state, consecutive_fails, quarantined_until,
                    ewma_rtt_ms, protocol_ok, egress_ip, egress_country, effective_geo,
                    geo_ru_tainted, geo_checked_at, https_verified, verified_country,
                    http_ttfb_ms, ru_egress, target_caps_json, last_error, last_checked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_tag) DO UPDATE SET
                    subscription_id = excluded.subscription_id,
                    cb_state = excluded.cb_state,
                    consecutive_fails = excluded.consecutive_fails,
                    quarantined_until = excluded.quarantined_until,
                    ewma_rtt_ms = excluded.ewma_rtt_ms,
                    protocol_ok = excluded.protocol_ok,
                    egress_ip = excluded.egress_ip,
                    egress_country = excluded.egress_country,
                    effective_geo = excluded.effective_geo,
                    geo_ru_tainted = excluded.geo_ru_tainted,
                    geo_checked_at = excluded.geo_checked_at,
                    https_verified = excluded.https_verified,
                    verified_country = excluded.verified_country,
                    http_ttfb_ms = excluded.http_ttfb_ms,
                    ru_egress = excluded.ru_egress,
                    target_caps_json = excluded.target_caps_json,
                    last_error = excluded.last_error,
                    last_checked_at = excluded.last_checked_at
                """,
                (
                    node_tag,
                    subscription_id,
                    cb_state,
                    consecutive_fails,
                    quarantined_until,
                    ewma_rtt_ms,
                    protocol_ok,
                    egress_ip,
                    egress_country,
                    effective_geo,
                    geo_ru_tainted,
                    geo_checked_at,
                    https_verified,
                    verified_country,
                    http_ttfb_ms,
                    ru_egress,
                    target_caps_json,
                    last_error,
                    last_checked_at,
                ),
            )

    def batch_upsert_vpn_node_health(
        self,
        records: list[dict[str, Any]],
        *,
        half_open_tags: list[str] | None = None,
    ) -> None:
        """Persist multiple `vpn_node_health` records and optional `half_open` CB resets in a single SQLite transaction."""
        if not records and not half_open_tags:
            return
        rows: list[tuple[Any, ...]] = []
        now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        for record in records:
            node_tag = str(record.get("node_tag") or record.get("tag") or "").strip()
            if not node_tag:
                continue
            verified_country = str(record.get("verified_country") or "").strip().upper()
            if len(verified_country) != 2 or not verified_country.isalpha():
                verified_country = ""
            raw_ttfb = record.get("http_ttfb_ms")
            http_ttfb_ms = (
                int(round(raw_ttfb))
                if isinstance(raw_ttfb, (int, float)) and not isinstance(raw_ttfb, bool) and raw_ttfb >= 0
                else None
            )
            effective_geo = str(
                record.get("effective_geo") or record.get("egress_country") or verified_country or ""
            ).strip().upper()
            egress_country = str(record.get("egress_country") or effective_geo or verified_country).strip().upper()
            ru_egress = (1 if record.get("ru_egress") else 0) if "ru_egress" in record else (1 if verified_country == "RU" else 0)
            if verified_country == "RU":
                ru_egress = 1
                effective_geo = "RU"
                egress_country = "RU"
            geo_ru_tainted = (
                (1 if (record.get("geo_ru_tainted") or ru_egress) else 0)
                if "geo_ru_tainted" in record
                else (1 if (effective_geo == "RU" or ru_egress) else 0)
            )
            if "target_caps_json" in record and isinstance(record["target_caps_json"], str):
                target_caps_json = record["target_caps_json"]
            elif isinstance(record.get("target_caps"), dict):
                target_caps_json = json.dumps(record["target_caps"])
            elif isinstance(record.get("target_caps_json"), dict):
                target_caps_json = json.dumps(record["target_caps_json"])
            else:
                target_caps_json = "{}"
            ewma_raw = record.get("ewma_rtt_ms")
            rows.append(
                (
                    node_tag,
                    str(record.get("subscription_id") or "default"),
                    str(record.get("cb_state") or "closed"),
                    int(record.get("consecutive_fails") or 0),
                    str(record.get("quarantined_until") or ""),
                    float(ewma_raw) if ewma_raw is not None else None,
                    1 if record.get("protocol_ok", True) else 0,
                    str(record.get("egress_ip") or ""),
                    egress_country,
                    effective_geo,
                    geo_ru_tainted,
                    str(record.get("geo_checked_at") or ""),
                    1 if record.get("https_verified") else 0,
                    verified_country,
                    http_ttfb_ms,
                    ru_egress,
                    target_caps_json,
                    str(record.get("last_error") or ""),
                    str(record.get("last_checked_at") or now_iso) if "last_checked_at" in record else now_iso,
                )
            )
        clean_ho = [(str(t).strip(),) for t in (half_open_tags or ()) if str(t or "").strip()]
        with self._lock, self.conn:
            if clean_ho:
                self.conn.executemany(
                    "UPDATE vpn_node_health SET cb_state = 'half_open' WHERE node_tag = ?",
                    clean_ho,
                )
            if rows:
                self.conn.executemany(
                    """
                    INSERT INTO vpn_node_health (
                        node_tag, subscription_id, cb_state, consecutive_fails, quarantined_until,
                        ewma_rtt_ms, protocol_ok, egress_ip, egress_country, effective_geo,
                        geo_ru_tainted, geo_checked_at, https_verified, verified_country,
                        http_ttfb_ms, ru_egress, target_caps_json, last_error, last_checked_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(node_tag) DO UPDATE SET
                        subscription_id = excluded.subscription_id,
                        cb_state = excluded.cb_state,
                        consecutive_fails = excluded.consecutive_fails,
                        quarantined_until = excluded.quarantined_until,
                        ewma_rtt_ms = excluded.ewma_rtt_ms,
                        protocol_ok = excluded.protocol_ok,
                        egress_ip = excluded.egress_ip,
                        egress_country = excluded.egress_country,
                        effective_geo = excluded.effective_geo,
                        geo_ru_tainted = excluded.geo_ru_tainted,
                        geo_checked_at = excluded.geo_checked_at,
                        https_verified = excluded.https_verified,
                        verified_country = excluded.verified_country,
                        http_ttfb_ms = excluded.http_ttfb_ms,
                        ru_egress = excluded.ru_egress,
                        target_caps_json = excluded.target_caps_json,
                        last_error = excluded.last_error,
                        last_checked_at = excluded.last_checked_at
                    """,
                    rows,
                )

    def get_vpn_node_health_map(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM vpn_node_health ORDER BY node_tag ASC").fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            raw_caps = str(r["target_caps_json"] or "{}")
            try:
                parsed_caps = json.loads(raw_caps)
                if not isinstance(parsed_caps, dict):
                    parsed_caps = {}
            except (json.JSONDecodeError, TypeError):
                parsed_caps = {}
            tag = str(r["node_tag"])
            keys = set(r.keys())
            verified_country = str(r["verified_country"] or "").strip().upper() if "verified_country" in keys else ""
            https_verified = bool(r["https_verified"]) if "https_verified" in keys else False
            raw_ttfb = r["http_ttfb_ms"] if "http_ttfb_ms" in keys else None
            http_ttfb_ms = int(raw_ttfb) if raw_ttfb is not None else None
            ru_egress = (bool(r["ru_egress"]) if "ru_egress" in keys else False) or verified_country == "RU"
            eff_geo = str(r["effective_geo"] or r["egress_country"] or verified_country or "").strip().upper()
            out[tag] = {
                "node_tag": tag,
                "subscription_id": str(r["subscription_id"] or "default"),
                "cb_state": str(r["cb_state"] or "closed"),
                "consecutive_fails": int(r["consecutive_fails"] or 0),
                "quarantined_until": str(r["quarantined_until"] or ""),
                "ewma_rtt_ms": r["ewma_rtt_ms"],
                "protocol_ok": bool(r["protocol_ok"]),
                "egress_ip": str(r["egress_ip"] or ""),
                "egress_country": str(r["egress_country"] or eff_geo),
                "effective_geo": eff_geo,
                "geo_ru_tainted": bool(r["geo_ru_tainted"]) or eff_geo == "RU" or ru_egress,
                "geo_checked_at": str(r["geo_checked_at"] or ""),
                "https_verified": https_verified,
                "verified_country": verified_country,
                "http_ttfb_ms": http_ttfb_ms,
                "ru_egress": ru_egress,
                "target_caps_json": raw_caps,
                "target_caps": parsed_caps,
                "last_error": str(r["last_error"] or ""),
                "last_checked_at": str(r["last_checked_at"] or ""),
            }
        return out

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self.conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, str(value)),
            )

    def get_vpn_selection_policy(self) -> dict[str, Any]:
        """Read persisted VPN node selection mode (`auto` | `priority`), preferred node tag, AI node, sticky IP, and priority map."""
        with self._lock:
            raw_mode = self.get_setting("vpn_selection_mode", "auto").strip().lower()
            mode = "priority" if raw_mode == "priority" else "auto"
            priority_node = self.get_setting("vpn_priority_node", "").strip()
            ai_node = self.get_setting("preferred_ai_node", "").strip()
            raw_sticky = self.get_setting("vpn_sticky_ip", "1").strip().lower()
            sticky_ip = raw_sticky not in ("0", "false", "no", "off")
            raw_prio = self.get_setting("vpn_node_priorities", "{}")
        priorities: dict[str, int] = {}
        try:
            parsed = json.loads(raw_prio)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    clean_tag = str(k or "").strip()
                    if not clean_tag:
                        continue
                    try:
                        val = max(1, min(999, int(v)))
                    except (TypeError, ValueError):
                        continue
                    priorities[clean_tag] = val
        except (json.JSONDecodeError, TypeError):
            priorities = {}
        return {
            "mode": mode,
            "priority_node": priority_node,
            "ai_node": ai_node,
            "sticky_ip": sticky_ip,
            "priorities": priorities,
        }

    def set_vpn_selection_policy(
        self,
        *,
        mode: str | None = None,
        priority_node: str | None = None,
        ai_node: str | None = None,
        sticky_ip: bool | None = None,
        priorities: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Persist VPN selection mode, preferred priority node tag, AI node tag, sticky IP flag, and/or per-node priority mapping."""
        rows: list[tuple[str, str]] = []
        if mode is not None:
            clean_mode = "priority" if str(mode).strip().lower() == "priority" else "auto"
            rows.append(("vpn_selection_mode", clean_mode))
        if priority_node is not None:
            rows.append(("vpn_priority_node", str(priority_node).strip()))
        if ai_node is not None:
            rows.append(("preferred_ai_node", str(ai_node).strip()))
        if sticky_ip is not None:
            rows.append(("vpn_sticky_ip", "1" if sticky_ip else "0"))
        if priorities is not None:
            sanitized: dict[str, int] = {}
            for k, v in priorities.items():
                clean_tag = str(k or "").strip()
                if not clean_tag:
                    continue
                try:
                    sanitized[clean_tag] = max(1, min(999, int(v)))
                except (TypeError, ValueError):
                    continue
            rows.append(("vpn_node_priorities", json.dumps(sanitized, ensure_ascii=False)))
        with self._lock, self.conn:
            if rows:
                self.conn.executemany(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    rows,
                )
        return self.get_vpn_selection_policy()

    def save_custom_dns(self, entry: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        dns_id = str(entry["id"]).strip()
        name = str(entry["name"]).strip()
        ip = str(entry["ip"]).strip()
        doh_url = str(entry.get("doh_url") or "").strip()
        desc = str(entry.get("description") or "").strip()
        category = str(entry.get("category") or "custom").strip() or "custom"
        badges = list(entry.get("badges") or (["DoH"] if doh_url else ["Custom"]))
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO custom_dns (id, name, ip, doh_url, description, category, badges_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    ip = excluded.ip,
                    doh_url = excluded.doh_url,
                    description = excluded.description,
                    category = excluded.category,
                    badges_json = excluded.badges_json
                """,
                (dns_id, name, ip, doh_url, desc, category, json.dumps(badges), now),
            )
        return {
            "id": dns_id,
            "name": name,
            "ip": ip,
            "doh_url": doh_url,
            "description": desc,
            "category": category,
            "badges": badges,
            "builtin": False,
            "created_at": now,
        }

    def delete_custom_dns(self, dns_id: str) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM custom_dns WHERE id = ?", (dns_id,))
        return cur.rowcount > 0

    def get_custom_dns_list(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, ip, doh_url, description, category, badges_json, created_at FROM custom_dns ORDER BY created_at ASC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                badges = list(json.loads(r["badges_json"] or "[]"))
            except (json.JSONDecodeError, TypeError):
                badges = []
            out.append(
                {
                    "id": str(r["id"]),
                    "name": str(r["name"]),
                    "ip": str(r["ip"]),
                    "doh_url": str(r["doh_url"] or ""),
                    "description": str(r["description"] or ""),
                    "category": str(r["category"] or "custom"),
                    "badges": badges,
                    "builtin": False,
                    "created_at": str(r["created_at"]),
                }
            )
        return out

    # ---------------------------------------------------------------- Domain Connectivity Test History

    def record_domain_test(
        self,
        network_key: str,
        domain: str,
        *,
        ok: bool,
        service_group: str = "",
        preset_id: str = "",
        layer: str = "",
        strategy_id: str = "",
        status_code: int | None = None,
        latency_ms: float | None = None,
        stage: str = "https",
        error: str = "",
        tested_at: str | None = None,
        decision_domain: str | None = None,
    ) -> dict[str, Any]:
        ts = tested_at or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        clean_dom = domain.strip().lower()
        clean_dec_dom = (decision_domain or "").strip().lower()
        clean_layer = (layer or "").strip().lower()
        with self._lock, self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO domain_tests (
                    network_key, domain, service_group, preset_id, layer, strategy_id,
                    ok, status_code, latency_ms, stage, error, tested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    network_key,
                    clean_dom,
                    service_group.strip(),
                    preset_id.strip(),
                    clean_layer,
                    strategy_id.strip(),
                    1 if ok else 0,
                    int(status_code) if status_code is not None else None,
                    round(float(latency_ms), 1) if latency_ms is not None else None,
                    stage.strip() or "https",
                    error.strip(),
                    ts,
                ),
            )
            row_id = int(cur.lastrowid or 0)
            dec_row = None
            has_decisions = (
                self.conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'decisions'"
                ).fetchone()
                is not None
            )
            if has_decisions:
                for cand_dom in dict.fromkeys(d for d in (clean_dom, clean_dec_dom) if d):
                    dec_row = self.conn.execute(
                        """
                        SELECT domain, layer, status, pinned, updated_at, ttl_sec, consecutive_fails
                        FROM decisions
                        WHERE network_key = ? AND domain = ? AND protocol = 'tls'
                        """,
                        (network_key, cand_dom),
                    ).fetchone()
                    if dec_row is not None:
                        break
            if dec_row is not None:
                target_dom = str(dec_row["domain"])
                if ok:
                    if str(dec_row["status"]) == "active":
                        self.conn.execute(
                            """
                            UPDATE decisions
                            SET consecutive_fails = 0, updated_at = ?
                            WHERE network_key = ? AND domain = ? AND protocol = 'tls'
                            """,
                            (ts, network_key, target_dom),
                        )
                    else:
                        self.conn.execute(
                            """
                            UPDATE decisions
                            SET consecutive_fails = 0
                            WHERE network_key = ? AND domain = ? AND protocol = 'tls'
                            """,
                            (network_key, target_dom),
                        )
                else:
                    new_fails = int(dec_row["consecutive_fails"] or 0) + 1
                    is_dpi_unpinned = str(dec_row["layer"]) == "dpi" and not bool(dec_row["pinned"])
                    updated_dt = parse_iso_utc(str(dec_row["updated_at"] or ""))
                    ttl_sec = int(dec_row["ttl_sec"] or 0)
                    now_utc = datetime.now(timezone.utc)
                    expired = updated_dt is None or (now_utc - updated_dt).total_seconds() >= ttl_sec
                    if is_dpi_unpinned and expired:
                        self.conn.execute(
                            """
                            UPDATE decisions
                            SET status = 'degraded', consecutive_fails = ?, updated_at = ?
                            WHERE network_key = ? AND domain = ? AND protocol = 'tls'
                            """,
                            (new_fails, ts, network_key, target_dom),
                        )
                    else:
                        self.conn.execute(
                            """
                            UPDATE decisions
                            SET consecutive_fails = ?
                            WHERE network_key = ? AND domain = ? AND protocol = 'tls'
                            """,
                            (new_fails, network_key, target_dom),
                        )
            # Keep bounded history (last 30 runs per network+domain)
            self.conn.execute(
                """
                DELETE FROM domain_tests
                WHERE network_key = ? AND domain = ? AND id NOT IN (
                    SELECT id FROM domain_tests
                    WHERE network_key = ? AND domain = ?
                    ORDER BY id DESC LIMIT 30
                )
                """,
                (network_key, clean_dom, network_key, clean_dom),
            )
        return {
            "id": row_id,
            "network_key": network_key,
            "domain": clean_dom,
            "service_group": service_group.strip(),
            "preset_id": preset_id.strip(),
            "layer": clean_layer,
            "strategy_id": strategy_id.strip(),
            "ok": bool(ok),
            "status_code": status_code,
            "latency_ms": round(float(latency_ms), 1) if latency_ms is not None else None,
            "stage": stage.strip() or "https",
            "error": error.strip(),
            "tested_at": ts,
        }

    def get_domain_test_stats(
        self,
        network_key: str,
        window: int = 10,
        domain_layers: dict[str, str] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Aggregate recent test pass/fail stats and success rate (%) per domain, optionally filtered by active layer."""
        win = max(int(window), 1)
        layer_map = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in (domain_layers or {}).items()
            if str(k).strip() and str(v).strip()
        }
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT id, domain, service_group, preset_id, layer, strategy_id,
                       ok, status_code, latency_ms, stage, error, tested_at
                FROM (
                    SELECT id, domain, service_group, preset_id, layer, strategy_id,
                           ok, status_code, latency_ms, stage, error, tested_at,
                           ROW_NUMBER() OVER (PARTITION BY domain, layer ORDER BY id DESC) AS rn
                    FROM domain_tests
                    WHERE network_key = ?
                )
                WHERE rn <= ?
                ORDER BY id DESC
                """,
                (network_key, win),
            ).fetchall()

        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            dom = str(r["domain"]).lower()
            row_layer = str(r["layer"] or "").strip().lower()
            cur_layer = layer_map.get(dom)
            if cur_layer and row_layer != cur_layer:
                continue
            bucket = grouped.setdefault(dom, [])
            if len(bucket) < win:
                bucket.append(
                    {
                        "id": int(r["id"]),
                        "domain": dom,
                        "service_group": str(r["service_group"] or ""),
                        "preset_id": str(r["preset_id"] or ""),
                        "layer": row_layer,
                        "strategy_id": str(r["strategy_id"] or ""),
                        "ok": bool(r["ok"]),
                        "status_code": r["status_code"],
                        "latency_ms": r["latency_ms"],
                        "stage": str(r["stage"] or ""),
                        "error": str(r["error"] or ""),
                        "tested_at": str(r["tested_at"] or ""),
                    }
                )

        stats: dict[str, dict[str, Any]] = {}
        for dom, items in grouped.items():
            total = len(items)
            passed = sum(1 for x in items if x["ok"])
            latencies = [float(x["latency_ms"]) for x in items if x["ok"] and x["latency_ms"] is not None]
            latest = items[0]
            stats[dom] = {
                "domain": dom,
                "total_runs": total,
                "passed_runs": passed,
                "failed_runs": total - passed,
                "success_rate": round((passed / total) * 100.0, 1) if total else None,
                "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
                "last_ok": latest["ok"],
                "last_status_code": latest["status_code"],
                "last_latency_ms": latest["latency_ms"],
                "last_layer": latest["layer"],
                "last_stage": latest["stage"],
                "last_error": latest["error"],
                "last_tested_at": latest["tested_at"],
                "service_group": latest["service_group"],
                "recent": items[:5],
            }
        return stats

    def get_overall_test_summary(
        self,
        network_key: str,
        window: int = 10,
        domain_layers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Compute overall domain & key-service connectivity success rates."""
        per_dom = self.get_domain_test_stats(network_key, window=window, domain_layers=domain_layers)
        if not per_dom:
            return {
                "tested_domains": 0,
                "passing_domains": 0,
                "total_runs": 0,
                "passed_runs": 0,
                "overall_success_rate": None,
                "by_service": {},
                "by_domain": {},
            }
        total_runs = sum(int(s["total_runs"]) for s in per_dom.values())
        passed_runs = sum(int(s["passed_runs"]) for s in per_dom.values())
        passing_domains = sum(1 for s in per_dom.values() if s["last_ok"] is True)
        by_service_acc: dict[str, dict[str, Any]] = {}
        for dom, s in per_dom.items():
            sg = s.get("service_group") or "other"
            entry = by_service_acc.setdefault(
                sg,
                {"service_group": sg, "domains": [], "passed_latest": 0, "total_latest": 0, "runs": 0, "passed_runs": 0, "latencies": []},
            )
            entry["domains"].append(dom)
            entry["total_latest"] += 1
            if s["last_ok"]:
                entry["passed_latest"] += 1
            entry["runs"] += int(s["total_runs"])
            entry["passed_runs"] += int(s["passed_runs"])
            if s["last_latency_ms"] is not None:
                entry["latencies"].append(float(s["last_latency_ms"]))
        by_service: dict[str, dict[str, Any]] = {}
        for sg, info in by_service_acc.items():
            runs = info["runs"]
            lats = info["latencies"]
            by_service[sg] = {
                "service_group": sg,
                "domains": sorted(info["domains"]),
                "passing_domains": info["passed_latest"],
                "total_domains": info["total_latest"],
                "ok": info["passed_latest"] > 0 and info["passed_latest"] == info["total_latest"],
                "partial": 0 < info["passed_latest"] < info["total_latest"],
                "success_rate": round((info["passed_runs"] / runs) * 100.0, 1) if runs else None,
                "avg_latency_ms": round(sum(lats) / len(lats), 1) if lats else None,
            }
        return {
            "tested_domains": len(per_dom),
            "passing_domains": passing_domains,
            "total_runs": total_runs,
            "passed_runs": passed_runs,
            "overall_success_rate": round((passed_runs / total_runs) * 100.0, 1) if total_runs else None,
            "by_service": by_service,
            "by_domain": per_dom,
        }

    # ---------------------------------------------------------------- User Zapret2 Presets

    def save_zapret_preset(self, entry: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        pid = str(entry["id"]).strip()
        name = str(entry["name"]).strip()
        desc = str(entry.get("description") or "").strip()
        content = str(entry.get("content") or "")
        source = str(entry.get("source") or "user").strip() or "user"
        is_working = 1 if entry.get("is_working", True) else 0
        success_rate = entry.get("success_rate")
        last_tested_at = str(entry.get("last_tested_at") or "")
        with self._lock, self.conn:
            existing = self.conn.execute("SELECT created_at FROM zapret_presets WHERE id = ?", (pid,)).fetchone()
            created_at = str(existing["created_at"]) if existing else now
            self.conn.execute(
                """
                INSERT INTO zapret_presets (
                    id, name, description, content, source, is_working,
                    success_rate, last_tested_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    content = excluded.content,
                    source = excluded.source,
                    is_working = excluded.is_working,
                    success_rate = COALESCE(excluded.success_rate, zapret_presets.success_rate),
                    last_tested_at = CASE
                        WHEN excluded.last_tested_at != '' THEN excluded.last_tested_at
                        ELSE zapret_presets.last_tested_at
                    END,
                    updated_at = excluded.updated_at
                """,
                (
                    pid,
                    name,
                    desc,
                    content,
                    source,
                    is_working,
                    float(success_rate) if success_rate is not None else None,
                    last_tested_at,
                    created_at,
                    now,
                ),
            )
        return {
            "id": pid,
            "name": name,
            "description": desc,
            "content": content,
            "source": source,
            "is_working": bool(is_working),
            "success_rate": float(success_rate) if success_rate is not None else None,
            "last_tested_at": last_tested_at,
            "builtin": False,
            "created_at": created_at,
            "updated_at": now,
        }

    def get_zapret_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM zapret_presets ORDER BY is_working DESC, updated_at DESC, name ASC"
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "name": str(r["name"]),
                "description": str(r["description"] or ""),
                "content": str(r["content"] or ""),
                "source": str(r["source"] or "user"),
                "is_working": bool(r["is_working"]),
                "success_rate": r["success_rate"],
                "last_tested_at": str(r["last_tested_at"] or ""),
                "builtin": False,
                "created_at": str(r["created_at"] or ""),
                "updated_at": str(r["updated_at"] or ""),
            }
            for r in rows
        ]

    def get_zapret_preset(self, preset_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self.conn.execute("SELECT * FROM zapret_presets WHERE id = ?", (preset_id.strip(),)).fetchone()
        if not r:
            return None
        return {
            "id": str(r["id"]),
            "name": str(r["name"]),
            "description": str(r["description"] or ""),
            "content": str(r["content"] or ""),
            "source": str(r["source"] or "user"),
            "is_working": bool(r["is_working"]),
            "success_rate": r["success_rate"],
            "last_tested_at": str(r["last_tested_at"] or ""),
            "builtin": False,
            "created_at": str(r["created_at"] or ""),
            "updated_at": str(r["updated_at"] or ""),
        }

    def delete_zapret_preset(self, preset_id: str) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM zapret_presets WHERE id = ?", (preset_id.strip(),))
        return cur.rowcount > 0

    def update_zapret_preset_test_stats(
        self,
        preset_id: str,
        success_rate: float,
        is_working: bool | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            if is_working is not None:
                self.conn.execute(
                    """
                    UPDATE zapret_presets
                    SET success_rate = ?, is_working = ?, last_tested_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (round(float(success_rate), 1), 1 if is_working else 0, now, now, preset_id.strip()),
                )
            else:
                self.conn.execute(
                    """
                    UPDATE zapret_presets
                    SET success_rate = ?, last_tested_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (round(float(success_rate), 1), now, now, preset_id.strip()),
                )

    _STALE_DECISIONS_DELETE_SQL = """
        DELETE FROM decisions
        WHERE network_key = ?
          AND COALESCE(pinned, 0) = 0
          AND (
              layer = 'direct'
              OR domain LIKE '%.in-addr.arpa'
              OR domain LIKE '%.ip6.arpa'
              OR domain LIKE '%.1e100.net'
              OR domain LIKE '%.akamaitechnologies.com'
              OR domain LIKE '%.bc.googleusercontent.com'
              OR domain LIKE '%.compute.amazonaws.com'
              OR domain LIKE '%.compute-1.amazonaws.com'
              OR domain LIKE 'ec2-%'
              OR domain LIKE 'server-%'
              OR domain LIKE '%.local'
          )
    """

    def cleanup_stale_decisions(self, network_key: str) -> int:
        """Delete stale non-pinned direct/rDNS/DNS-infra decisions from a network bucket."""
        with self._lock, self.conn:
            cur = self.conn.execute(self._STALE_DECISIONS_DELETE_SQL, (network_key,))
        return int(cur.rowcount or 0)

    def reset_unhealthy_state(self, network_key: str) -> dict[str, int]:
        """Clear stale/failing unpinned decisions and reset quarantined VPN nodes for a fresh auto-tune."""
        with self._lock, self.conn:
            cur_stale = self.conn.execute(self._STALE_DECISIONS_DELETE_SQL, (network_key,))
            cur_fail = self.conn.execute(
                """
                DELETE FROM decisions
                WHERE network_key = ?
                  AND COALESCE(pinned, 0) = 0
                  AND (consecutive_fails >= 2 OR status != 'active')
                """,
                (network_key,),
            )
            cur_vpn = self.conn.execute(
                """
                UPDATE vpn_node_health
                SET cb_state = 'closed',
                    consecutive_fails = 0,
                    quarantined_until = '',
                    protocol_ok = 1,
                    last_error = ''
                WHERE cb_state != 'closed'
                   OR consecutive_fails > 0
                   OR protocol_ok = 0
                   OR quarantined_until != ''
                """
            )
        return {
            "stale_removed": int(cur_stale.rowcount or 0),
            "failing_removed": int(cur_fail.rowcount or 0),
            "vpn_reset": int(cur_vpn.rowcount or 0),
        }

    # ---------------------------------------------------------------- Network Profiles & AppBundle Modes (v3)

    def save_network_profile(
        self,
        network_key: str,
        *,
        base_dns_id: str = "",
        best_tls_strategy: str = "",
        best_tls_by_family: dict[str, str] | None = None,
        quic_blocked: bool = False,
        calibrated_at: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = calibrated_at or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        merged_meta = dict(meta or {})
        if best_tls_by_family is not None:
            merged_meta["best_tls_by_family"] = {
                str(k).strip().lower(): str(v).strip()
                for k, v in best_tls_by_family.items()
                if str(k).strip() and str(v).strip()
            }
        meta_json = json.dumps(merged_meta, ensure_ascii=False)
        with self._lock:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO network_profiles (
                        network_key, base_dns_id, best_tls_strategy, quic_blocked, calibrated_at, meta_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(network_key) DO UPDATE SET
                        base_dns_id = excluded.base_dns_id,
                        best_tls_strategy = excluded.best_tls_strategy,
                        quic_blocked = excluded.quic_blocked,
                        calibrated_at = excluded.calibrated_at,
                        meta_json = excluded.meta_json
                    """,
                    (
                        network_key,
                        str(base_dns_id or "").strip(),
                        str(best_tls_strategy or "").strip(),
                        1 if quic_blocked else 0,
                        ts,
                        meta_json,
                    ),
                )
            return self.get_network_profile(network_key) or {}

    def get_network_profile(self, network_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM network_profiles WHERE network_key = ?",
                (network_key,),
            ).fetchone()
        if not row:
            return None
        try:
            meta = json.loads(str(row["meta_json"] or "{}"))
            if not isinstance(meta, dict):
                meta = {}
        except (TypeError, ValueError):
            meta = {}
        raw_by_fam = meta.get("best_tls_by_family")
        by_fam = (
            {str(k).strip().lower(): str(v).strip() for k, v in raw_by_fam.items() if str(k).strip() and str(v).strip()}
            if isinstance(raw_by_fam, dict)
            else {}
        )
        return {
            "network_key": str(row["network_key"]),
            "base_dns_id": str(row["base_dns_id"] or ""),
            "best_tls_strategy": str(row["best_tls_strategy"] or ""),
            "best_tls_by_family": by_fam,
            "quic_blocked": bool(row["quic_blocked"]),
            "calibrated_at": str(row["calibrated_at"] or ""),
            "meta": meta,
        }

    def get_best_tls_for_family(self, network_key: str, strategy_family: str = "general") -> str:
        """Return calibrated TLS strategy for `strategy_family`, falling back to `best_tls_strategy`."""
        prof = self.get_network_profile(network_key) or {}
        fam = (strategy_family or "general").strip().lower() or "general"
        by_fam = prof.get("best_tls_by_family") or {}
        picked = str(by_fam.get(fam) or "").strip()
        if picked:
            return picked
        if fam == "general":
            return str(prof.get("best_tls_strategy") or "").strip()
        return str(by_fam.get("general") or prof.get("best_tls_strategy") or "").strip()

    def set_bundle_mode(
        self,
        network_key: str,
        bundle_id: str,
        mode: str,
        *,
        custom_processes: list[str] | None = None,
        pinned: bool | None = None,
    ) -> dict[str, Any]:
        clean_mode = str(mode or "direct_clean").strip().lower()
        if clean_mode not in ("direct_clean", "direct_dpi", "vpn", "tcp_vpn_udp_direct"):
            raise ValueError(f"Unsupported bundle mode: {mode!r}")
        clean_id = str(bundle_id or "").strip().lower()
        if not clean_id:
            raise ValueError("bundle_id is required")
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock:
            existing = self.conn.execute(
                "SELECT custom_processes_json, pinned FROM bundle_modes WHERE network_key = ? AND bundle_id = ?",
                (network_key, clean_id),
            ).fetchone()
            if custom_processes is None:
                procs_json = str(existing["custom_processes_json"]) if existing else "[]"
            else:
                procs_json = json.dumps([str(p).strip() for p in custom_processes if str(p).strip()], ensure_ascii=False)
            pinned_val = (
                (1 if pinned else 0)
                if pinned is not None
                else (int(existing["pinned"]) if existing is not None else 0)
            )
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO bundle_modes (network_key, bundle_id, mode, custom_processes_json, pinned, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(network_key, bundle_id) DO UPDATE SET
                        mode = excluded.mode,
                        custom_processes_json = excluded.custom_processes_json,
                        pinned = excluded.pinned,
                        updated_at = excluded.updated_at
                    """,
                    (network_key, clean_id, clean_mode, procs_json, pinned_val, now),
                )
            return self.get_bundle_modes(network_key).get(clean_id, {})

    def set_bundle_pinned(self, network_key: str, bundle_id: str, pinned: bool) -> bool:
        clean_id = str(bundle_id or "").strip().lower()
        if not clean_id:
            return False
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO bundle_modes (network_key, bundle_id, mode, custom_processes_json, pinned, updated_at)
                VALUES (?, ?, 'direct_clean', '[]', ?, ?)
                ON CONFLICT(network_key, bundle_id) DO UPDATE SET
                    pinned = excluded.pinned,
                    updated_at = excluded.updated_at
                """,
                (network_key, clean_id, 1 if pinned else 0, now),
            )
        return True

    def get_bundle_modes(self, network_key: str) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM bundle_modes WHERE network_key = ? ORDER BY bundle_id ASC",
                (network_key,),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                procs = list(json.loads(str(r["custom_processes_json"] or "[]")))
            except (TypeError, ValueError):
                procs = []
            bid = str(r["bundle_id"])
            out[bid] = {
                "network_key": str(r["network_key"]),
                "bundle_id": bid,
                "mode": str(r["mode"] or "direct_clean"),
                "custom_processes": procs,
                "pinned": bool(r["pinned"]) if "pinned" in r.keys() else False,
                "updated_at": str(r["updated_at"] or ""),
            }
        return out

    def delete_bundle_mode(self, network_key: str, bundle_id: str) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "DELETE FROM bundle_modes WHERE network_key = ? AND bundle_id = ?",
                (network_key, str(bundle_id or "").strip().lower()),
            )
        return cur.rowcount > 0

    # ---------------------------------------------------------------- App Graph (v4)

    @staticmethod
    def _norm_exe_path(exe_path: str) -> str:
        raw = str(exe_path or "").strip()
        if not raw:
            return ""
        is_win_like = os.name == "nt" or (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha())
        if is_win_like:
            return os.path.normpath(raw.replace("/", "\\")).lower()
        return os.path.normpath(raw)

    def upsert_app(
        self,
        exe_path: str,
        *,
        install_root: str = "",
        publisher: str = "",
        mtime: int = 0,
        size: int = 0,
        has_raw_sockets: bool = False,
        route_mode: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        exe_clean = self._norm_exe_path(exe_path)
        if not exe_clean:
            return
        root_clean = self._norm_exe_path(install_root) if install_root else ""
        if route_mode is not None and route_mode not in ("auto", "direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn"):
            raise ValueError(f"Unsupported app route_mode: {route_mode!r}")
        now = last_seen or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        raw_val = 1 if has_raw_sockets else 0
        with self._lock, self.conn:
            if route_mode is None:
                self.conn.execute(
                    """
                    INSERT INTO apps (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, 'auto', ?)
                    ON CONFLICT(exe_path) DO UPDATE SET
                        install_root = excluded.install_root,
                        publisher = CASE WHEN excluded.publisher != '' THEN excluded.publisher ELSE apps.publisher END,
                        mtime = excluded.mtime,
                        size = excluded.size,
                        has_raw_sockets = MAX(apps.has_raw_sockets, excluded.has_raw_sockets),
                        last_seen = excluded.last_seen
                    """,
                    (exe_clean, root_clean, str(publisher or ""), int(mtime), int(size), raw_val, now),
                )
            else:
                self.conn.execute(
                    """
                    INSERT INTO apps (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(exe_path) DO UPDATE SET
                        install_root = excluded.install_root,
                        publisher = CASE WHEN excluded.publisher != '' THEN excluded.publisher ELSE apps.publisher END,
                        mtime = excluded.mtime,
                        size = excluded.size,
                        has_raw_sockets = MAX(apps.has_raw_sockets, excluded.has_raw_sockets),
                        route_mode = excluded.route_mode,
                        last_seen = excluded.last_seen
                    """,
                    (
                        exe_clean,
                        root_clean,
                        str(publisher or ""),
                        int(mtime),
                        int(size),
                        raw_val,
                        route_mode,
                        now,
                    ),
                )

    def get_app(self, exe_path: str) -> dict[str, Any] | None:
        exe_clean = self._norm_exe_path(exe_path)
        if not exe_clean:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM apps WHERE LOWER(REPLACE(exe_path, '/', '\\')) = ? OR exe_path = ?",
                (exe_clean.replace("/", "\\").lower(), exe_clean),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_apps(self, *, route_mode: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if route_mode is not None:
                rows = self.conn.execute(
                    "SELECT * FROM apps WHERE route_mode = ? ORDER BY exe_path ASC",
                    (route_mode,),
                ).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM apps ORDER BY exe_path ASC").fetchall()
        return [dict(r) for r in rows]

    def get_vpn_apps(self) -> list[dict[str, Any]]:
        return self.list_apps(route_mode="vpn")

    def get_tcp_vpn_apps(self) -> list[dict[str, Any]]:
        return self.list_apps(route_mode="tcp_vpn_udp_direct")

    def get_direct_dpi_apps(self) -> list[dict[str, Any]]:
        return self.list_apps(route_mode="direct_dpi")

    def get_direct_apps(self) -> list[dict[str, Any]]:
        return self.list_apps(route_mode="direct")

    def set_app_route_mode(self, exe_path: str, route_mode: str) -> bool:
        mode = str(route_mode or "").strip().lower()
        if mode not in ("auto", "direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn"):
            raise ValueError(f"Unsupported app route_mode: {route_mode!r}")
        exe_clean = self._norm_exe_path(exe_path)
        if not exe_clean:
            return False
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE apps SET route_mode = ?, last_seen = ? WHERE LOWER(REPLACE(exe_path, '/', '\\')) = ? OR exe_path = ?",
                (mode, now, exe_clean.replace("/", "\\").lower(), exe_clean),
            )
            if cur.rowcount == 0:
                self.conn.execute(
                    """
                    INSERT INTO apps (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen)
                    VALUES (?, '', '', 0, 0, 0, ?, ?)
                    ON CONFLICT(exe_path) DO UPDATE SET
                        route_mode = excluded.route_mode,
                        last_seen = excluded.last_seen
                    """,
                    (exe_clean, mode, now),
                )
        return True

    def upsert_app_edge(
        self,
        src_exe: str,
        dst_exe: str,
        kind: str,
        *,
        last_seen: str | None = None,
    ) -> None:
        if kind not in ("parent", "publisher", "shared_domain"):
            raise ValueError(f"Unsupported app_edge kind: {kind!r}")
        s = self._norm_exe_path(src_exe)
        d = self._norm_exe_path(dst_exe)
        if not s or not d or s == d:
            return
        now = last_seen or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO app_edges (src_exe, dst_exe, kind, last_seen)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(src_exe, dst_exe, kind) DO UPDATE SET last_seen = excluded.last_seen
                """,
                (s, d, kind, now),
            )

    def get_app_edges(self, exe_path: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if exe_path is not None:
                exe = self._norm_exe_path(exe_path)
                exe_sql = exe.replace("/", "\\").lower()
                rows = self.conn.execute(
                    "SELECT * FROM app_edges WHERE LOWER(REPLACE(src_exe, '/', '\\')) = ? OR LOWER(REPLACE(dst_exe, '/', '\\')) = ?",
                    (exe_sql, exe_sql),
                ).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM app_edges").fetchall()
        return [dict(r) for r in rows]

    def upsert_app_domain(
        self,
        exe_path: str,
        domain: str,
        *,
        last_seen: str | None = None,
    ) -> None:
        exe = self._norm_exe_path(exe_path)
        dom = str(domain or "").strip().lower()
        if not exe or not dom:
            return
        now = last_seen or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO app_domains (exe_path, domain, last_seen)
                VALUES (?, ?, ?)
                ON CONFLICT(exe_path, domain) DO UPDATE SET last_seen = excluded.last_seen
                """,
                (exe, dom, now),
            )

    def get_app_domains(self, exe_path: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if exe_path is not None:
                exe_sql = self._norm_exe_path(exe_path).replace("/", "\\").lower()
                rows = self.conn.execute(
                    "SELECT * FROM app_domains WHERE LOWER(REPLACE(exe_path, '/', '\\')) = ? ORDER BY domain ASC",
                    (exe_sql,),
                ).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM app_domains").fetchall()
        return [dict(r) for r in rows]

    def prune_expired_app_domains(self, cutoff_iso: str) -> int:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "DELETE FROM app_domains WHERE last_seen != '' AND last_seen < ?",
                (str(cutoff_iso),),
            )
            return int(cur.rowcount or 0)

    def get_app_group(self, exe_path: str, *, max_depth: int = 4) -> list[dict[str, Any]]:
        """Traverse apps + parent edges structurally with barrier isolation (no shared_domain/publisher)."""
        start = self._norm_exe_path(exe_path)
        if not start:
            return []
        visited: set[str] = {start}
        frontier: list[str] = [start]
        with self._lock:
            for _ in range(max_depth):
                if not frontier:
                    break
                next_frontier: list[str] = []
                for cur in frontier:
                    cur_sql = cur.replace("/", "\\").lower()
                    cur_barrier = is_barrier_process(cur)
                    # Directed parent -> child edges ONLY (never shared_domain or bare publisher)
                    down_rows = self.conn.execute(
                        "SELECT dst_exe FROM app_edges WHERE kind = 'parent' AND LOWER(REPLACE(src_exe, '/', '\\')) = ?",
                        (cur_sql,),
                    ).fetchall()
                    for dr in down_rows:
                        child = self._norm_exe_path(dr["dst_exe"] or "")
                        if not child or child in visited:
                            continue
                        if cur_barrier and not is_wrapper_service_exe(child):
                            continue
                        visited.add(child)
                        if not is_barrier_process(child):
                            next_frontier.append(child)
                    up_rows = self.conn.execute(
                        "SELECT src_exe FROM app_edges WHERE kind = 'parent' AND LOWER(REPLACE(dst_exe, '/', '\\')) = ?",
                        (cur_sql,),
                    ).fetchall()
                    for ur in up_rows:
                        parent = self._norm_exe_path(ur["src_exe"] or "")
                        if not parent or parent in visited:
                            continue
                        if is_barrier_process(parent) and not is_wrapper_service_exe(cur):
                            continue
                        visited.add(parent)
                        if not is_barrier_process(parent):
                            next_frontier.append(parent)
                    if cur_barrier:
                        continue
                    # Merge siblings sharing exact non-generic install_root (excluding barrier processes)
                    app_row = self.conn.execute(
                        "SELECT install_root FROM apps WHERE LOWER(REPLACE(exe_path, '/', '\\')) = ?",
                        (cur_sql,),
                    ).fetchone()
                    root = self._norm_exe_path(app_row["install_root"] or "") if app_row is not None else ""
                    if root and not is_generic_install_root(root):
                        root_sql = root.replace("/", "\\").lower()
                        sib_rows = self.conn.execute(
                            "SELECT exe_path FROM apps WHERE LOWER(REPLACE(install_root, '/', '\\')) = ?",
                            (root_sql,),
                        ).fetchall()
                        for sr in sib_rows:
                            cand = self._norm_exe_path(sr["exe_path"] or "")
                            if cand and not is_barrier_process(cand) and cand not in visited:
                                visited.add(cand)
                                next_frontier.append(cand)
                frontier = next_frontier

        visited_sql = sorted({v.replace("/", "\\").lower() for v in visited})
        with self._lock:
            placeholders = ",".join("?" for _ in visited_sql)
            rows = self.conn.execute(
                f"SELECT * FROM apps WHERE LOWER(REPLACE(exe_path, '/', '\\')) IN ({placeholders}) ORDER BY exe_path ASC",
                tuple(visited_sql),
            ).fetchall()
        return [dict(r) for r in rows]

    def normalize_legacy_smartdns_decisions(self) -> int:
        """Normalize legacy per-provider SmartDNS decisions (`dns:comss_*`, etc.) to abstract `smartdns`."""
        legacy_strategies = (
            "dns:comss_dns",
            "dns:comss_east",
            "dns:comss_west",
            "dns:zapret_dns",
            "dns:astracat",
            "dns:geohide",
            "dns:geohide_eu",
            "dns:geohide_us",
            "dns:malw_link",
            "dns:malw_link_2",
            "dns:bezmezhau",
            "dns:dns_ai",
            "dns:xbox_dns",
        )
        placeholders = ",".join("?" for _ in legacy_strategies)
        with self._lock:
            has_decisions = (
                self.conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='decisions'"
                ).fetchone()
                is not None
            )
            if not has_decisions:
                return 0
            with self.conn:
                cur = self.conn.execute(
                    f"""
                    UPDATE decisions
                    SET strategy_id = 'smartdns',
                        fallback_json = '[]'
                    WHERE layer = 'dns'
                      AND (strategy_id LIKE 'dns:comss\\_%' ESCAPE '\\' OR strategy_id IN ({placeholders}))
                    """,
                    legacy_strategies,
                )
                return int(cur.rowcount or 0)

    def normalize_legacy_vpn_decisions(self) -> int:
        """Keep `preferred_ai_node` intact; normalize legacy `vpn-ai` decisions only if needed."""
        return 0

    def cleanup_poisoned_records(self) -> dict[str, int]:
        """One-time cleanup of poisoned VPN decisions (.ru / unconfirmed IP_BLOCK) and false protocol_block quarantine."""
        deleted_vpn = 0
        reset_quarantine = 0
        with self._lock:
            existing_tables = {
                str(r["name"])
                for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "decisions" in existing_tables:
                dec_rows = self.conn.execute(
                    "SELECT network_key, domain, protocol, pinned FROM decisions WHERE layer = 'vpn'"
                ).fetchall()
                has_verdicts = "verdicts" in existing_tables
                to_delete: list[tuple[str, str, str]] = []
                for row in dec_rows:
                    if int(row["pinned"] or 0):
                        continue
                    nk = str(row["network_key"])
                    dom = str(row["domain"] or "").strip().lower()
                    proto = str(row["protocol"])
                    if dom == "ru" or dom.endswith(".ru"):
                        to_delete.append((nk, str(row["domain"]), proto))
                        continue

                    v_row = (
                        self.conn.execute(
                            "SELECT verdicts_json, probes_json FROM verdicts WHERE network_key = ? AND domain = ? AND protocol = ?",
                            (nk, str(row["domain"]), proto),
                        ).fetchone()
                        if has_verdicts
                        else None
                    )
                    if v_row is None:
                        to_delete.append((nk, str(row["domain"]), proto))
                        continue
                    try:
                        verdicts = json.loads(str(v_row["verdicts_json"] or "[]"))
                    except (TypeError, ValueError):
                        verdicts = []
                    try:
                        probes = json.loads(str(v_row["probes_json"] or "{}"))
                    except (TypeError, ValueError):
                        probes = {}
                    tcp_info = probes.get("tcp") if isinstance(probes, dict) else {}
                    tcp_res = str((tcp_info or {}).get("result") or "")
                    tcp_rtt = (tcp_info or {}).get("rtt_ms")
                    has_confirmed_tcp_block = tcp_res in ("timeout", "reset", "refused")
                    has_unreliable_rtt = tcp_rtt is not None and float(tcp_rtt) < 5.0
                    if "ip_block" not in verdicts or not has_confirmed_tcp_block or has_unreliable_rtt:
                        to_delete.append((nk, str(row["domain"]), proto))

                with self.conn:
                    for nk, dom_raw, proto in to_delete:
                        cur = self.conn.execute(
                            "DELETE FROM decisions WHERE network_key = ? AND domain = ? AND protocol = ?",
                            (nk, dom_raw, proto),
                        )
                        deleted_vpn += int(cur.rowcount or 0)

            if "vpn_node_health" in existing_tables:
                with self.conn:
                    cur_q = self.conn.execute(
                        """
                        UPDATE vpn_node_health
                        SET cb_state = 'closed',
                            consecutive_fails = 0,
                            quarantined_until = '',
                            protocol_ok = 1,
                            last_error = ''
                        WHERE last_error = 'protocol_block'
                           OR (cb_state = 'open' AND consecutive_fails < 3)
                        """
                    )
                    reset_quarantine = int(cur_q.rowcount or 0)
        removed_placeholders = self.purge_placeholder_subscription_nodes()
        return {
            "deleted_vpn_decisions": deleted_vpn,
            "reset_vpn_quarantine": reset_quarantine,
            "removed_placeholder_nodes": removed_placeholders,
        }

    def purge_placeholder_subscription_nodes(self) -> int:
        """Remove fake/placeholder info-nodes from persisted subscriptions.nodes_json."""
        from netdoctor.vpn import is_placeholder_node

        removed = 0
        with self._lock:
            existing = {
                str(r["name"])
                for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "subscriptions" not in existing:
                return 0
            rows = self.conn.execute("SELECT id, nodes_json FROM subscriptions").fetchall()
            with self.conn:
                for row in rows:
                    try:
                        nodes = json.loads(str(row["nodes_json"] or "[]"))
                    except (TypeError, ValueError):
                        continue
                    if not isinstance(nodes, list):
                        continue
                    kept = [n for n in nodes if not is_placeholder_node(n)]
                    if len(kept) != len(nodes):
                        removed += len(nodes) - len(kept)
                        self.conn.execute(
                            "UPDATE subscriptions SET nodes_json = ? WHERE id = ?",
                            (json.dumps(kept, ensure_ascii=False), str(row["id"])),
                        )
        return removed

    def record_strategy_outcome(
        self,
        network_key: str,
        strategy_id: str,
        won: bool,
        *,
        strategy_family: str = "general",
        ttfb_ms: float | None = None,
    ) -> None:
        """Delegate to unified `StrategyRanker` EWMA storage (single source of truth)."""
        from netdoctor.core.strategy_ranker import StrategyRanker

        StrategyRanker(self).record_outcome(
            network_key,
            strategy_family,
            strategy_id,
            won,
            ttfb_ms=ttfb_ms,
        )

    def get_top_strategies_for_network(
        self,
        network_key: str,
        limit: int = 2,
        *,
        strategy_family: str | None = None,
    ) -> list[str]:
        """Return top strategy_ids by EWMA win-rate in strategy_stats, padded from active DPI decisions."""
        nk = (network_key or "").strip()
        lim = max(1, int(limit))
        if not nk:
            return []
        result: list[str] = []
        seen: set[str] = set()
        with self._lock:
            if strategy_family:
                rows = self.conn.execute(
                    """
                    SELECT strategy_id
                    FROM strategy_stats
                    WHERE network_key = ? AND strategy_family = ? AND (ewma_wins + ewma_fails) > 0
                    ORDER BY ewma_wins / MAX(ewma_wins + ewma_fails, 1e-6) DESC, ewma_wins DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (nk, strategy_family.strip().lower(), lim),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT strategy_id
                    FROM strategy_stats
                    WHERE network_key = ? AND (ewma_wins + ewma_fails) > 0
                    ORDER BY ewma_wins / MAX(ewma_wins + ewma_fails, 1e-6) DESC, ewma_wins DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (nk, lim),
                ).fetchall()
            for r in rows:
                sid = str(r["strategy_id"] or "").strip()
                if sid and sid not in seen:
                    seen.add(sid)
                    result.append(sid)
            if len(result) < lim:
                dec_rows = self.conn.execute(
                    """
                    SELECT strategy_id
                    FROM decisions
                    WHERE network_key = ? AND layer = 'dpi' AND status IN ('active', 'offloaded')
                      AND strategy_id IS NOT NULL AND strategy_id != ''
                    GROUP BY strategy_id
                    ORDER BY COUNT(*) DESC, MAX(updated_at) DESC
                    LIMIT ?
                    """,
                    (nk, lim * 2),
                ).fetchall()
                for r in dec_rows:
                    sid = str(r["strategy_id"] or "").strip()
                    if sid and sid not in seen:
                        seen.add(sid)
                        result.append(sid)
                        if len(result) >= lim:
                            break
        return result[:lim]

    def migrate_legacy_policies_if_empty(self, network_key: str | None = None) -> int:
        """Idempotently migrate stack_mode/routing_mode, pinned decisions, and apps.route_mode into routing_policies."""
        browser_names = {
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "brave.exe",
            "opera.exe",
            "browser.exe",
            "vivaldi.exe",
        }
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        inserted = 0
        with self._lock, self.conn:
            tables = {
                str(r["name"])
                for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "routing_policies" not in tables:
                return 0
            if "settings" in tables:
                mig_row = self.conn.execute(
                    "SELECT value FROM settings WHERE key = 'legacy_policies_migrated'"
                ).fetchone()
                if mig_row and str(mig_row["value"] or "") == "1":
                    return 0
            count = int(self.conn.execute("SELECT COUNT(*) FROM routing_policies").fetchone()[0])
            if count > 0:
                if "settings" in tables:
                    self.conn.execute(
                        """
                        INSERT INTO settings (key, value) VALUES ('legacy_policies_migrated', '1')
                        ON CONFLICT(key) DO UPDATE SET value = '1'
                        """
                    )
                return 0

            # 1. routing_mode / stack_mode -> scope='default', target='*'
            raw_mode = ""
            if "settings" in tables:
                rm_row = self.conn.execute("SELECT value FROM settings WHERE key = 'routing_mode'").fetchone()
                sm_row = self.conn.execute("SELECT value FROM settings WHERE key = 'stack_mode'").fetchone()
                raw_mode = str(
                    (rm_row["value"] if rm_row else "") or (sm_row["value"] if sm_row else "hybrid")
                ).strip().lower()
            default_action = "direct" if raw_mode in ("dpi_only", "no_vpn", "direct") else "vpn"
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO routing_policies
                    (scope, target, action, source, priority, enabled, meta_json, updated_at)
                VALUES ('default', '*', ?, 'user', 100, 1, ?, ?)
                """,
                (default_action, json.dumps({"auto_escalate": True}, ensure_ascii=False), now),
            )
            inserted += max(0, cur.rowcount or 0)

            # 2. pinned=1 decisions -> scope='domain', source='user'
            if "decisions" in tables:
                if network_key:
                    dec_rows = self.conn.execute(
                        """
                        SELECT domain, protocol, layer, strategy_id
                        FROM decisions
                        WHERE pinned = 1 AND network_key = ?
                        ORDER BY updated_at DESC
                        """,
                        (network_key,),
                    ).fetchall()
                else:
                    dec_rows = self.conn.execute(
                        """
                        SELECT domain, protocol, layer, strategy_id
                        FROM decisions
                        WHERE pinned = 1
                        ORDER BY updated_at DESC
                        """
                    ).fetchall()
                layer_to_action = {
                    "direct": "direct",
                    "dpi": "dpi",
                    "vpn": "vpn",
                    "ai": "ai",
                    "vpn-ai": "ai",
                    "block": "block",
                    "dns": "direct",
                }
                for r in dec_rows:
                    dom = str(r["domain"] or "").strip().lower()
                    if not dom:
                        continue
                    act = layer_to_action.get(str(r["layer"] or "").strip().lower(), "auto")
                    meta = {
                        "strategy_id": r["strategy_id"],
                        "protocol": str(r["protocol"] or "tls"),
                    }
                    cur = self.conn.execute(
                        """
                        INSERT OR IGNORE INTO routing_policies
                            (scope, target, action, source, priority, enabled, meta_json, updated_at)
                        VALUES ('domain', ?, ?, 'user', 100, 1, ?, ?)
                        """,
                        (dom, act, json.dumps(meta, ensure_ascii=False), now),
                    )
                    inserted += max(0, cur.rowcount or 0)

            # 3. apps.route_mode != 'auto' -> scope='app', source='user'
            if "apps" in tables:
                app_rows = self.conn.execute(
                    "SELECT exe_path, route_mode FROM apps WHERE route_mode != 'auto'"
                ).fetchall()
                mode_to_action = {
                    "vpn": "vpn",
                    "tcp_vpn_udp_direct": "tcp_vpn",
                    "direct_dpi": "dpi",
                    "direct": "direct",
                }
                for r in app_rows:
                    exe_path = str(r["exe_path"] or "").strip()
                    if not exe_path:
                        continue
                    exe_name = Path(exe_path.replace("\\", "/")).name.strip().lower()
                    if not exe_name:
                        continue
                    act = mode_to_action.get(str(r["route_mode"] or "").strip().lower(), "auto")
                    meta: dict[str, Any] = {"exe_path": exe_path}
                    if exe_name in browser_names:
                        meta["yield_to_domain"] = True
                    cur = self.conn.execute(
                        """
                        INSERT OR IGNORE INTO routing_policies
                            (scope, target, action, source, priority, enabled, meta_json, updated_at)
                        VALUES ('app', ?, ?, 'user', 100, 1, ?, ?)
                        """,
                        (exe_name, act, json.dumps(meta, ensure_ascii=False), now),
                    )
                    inserted += max(0, cur.rowcount or 0)
            if "settings" in tables:
                self.conn.execute(
                    """
                    INSERT INTO settings (key, value) VALUES ('legacy_policies_migrated', '1')
                    ON CONFLICT(key) DO UPDATE SET value = '1'
                    """
                )
        return inserted

    def list_routing_policies(
        self,
        *,
        scope: str | None = None,
        source: str | None = None,
        enabled_only: bool = True,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if scope is not None:
            clauses.append("scope = ?")
            params.append(str(scope).strip().lower())
        if source is not None:
            clauses.append("source = ?")
            params.append(str(source).strip().lower())
        if enabled_only:
            clauses.append("enabled = 1")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self.conn.execute(
                f"""
                SELECT id, scope, target, action, source, priority, enabled, meta_json, updated_at
                FROM routing_policies
                {where_sql}
                ORDER BY priority ASC, id ASC
                """,
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                meta = json.loads(str(r["meta_json"] or "{}"))
                if not isinstance(meta, dict):
                    meta = {}
            except (ValueError, TypeError):
                meta = {}
            out.append(
                {
                    "id": int(r["id"]),
                    "scope": str(r["scope"]),
                    "target": str(r["target"]),
                    "action": str(r["action"]),
                    "source": str(r["source"]),
                    "priority": int(r["priority"]),
                    "enabled": bool(r["enabled"]),
                    "meta": meta,
                    "updated_at": str(r["updated_at"]),
                }
            )
        return out

    def upsert_routing_policy(
        self,
        scope: str,
        target: str,
        action: str,
        *,
        source: str = "user",
        priority: int = 100,
        enabled: bool = True,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_scope = str(scope or "").strip().lower()
        clean_target = str(target or "").strip().lower()
        clean_action = str(action or "").strip().lower()
        clean_source = str(source or "user").strip().lower()
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        meta_json = json.dumps(meta if isinstance(meta, dict) else {}, ensure_ascii=False)
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO routing_policies
                    (scope, target, action, source, priority, enabled, meta_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope, target, source) DO UPDATE SET
                    action = excluded.action,
                    priority = excluded.priority,
                    enabled = excluded.enabled,
                    meta_json = excluded.meta_json,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_scope,
                    clean_target,
                    clean_action,
                    clean_source,
                    int(priority),
                    1 if enabled else 0,
                    meta_json,
                    now,
                ),
            )
            row = self.conn.execute(
                """
                SELECT id, scope, target, action, source, priority, enabled, meta_json, updated_at
                FROM routing_policies
                WHERE scope = ? AND target = ? AND source = ?
                """,
                (clean_scope, clean_target, clean_source),
            ).fetchone()
        return {
            "id": int(row["id"]),
            "scope": str(row["scope"]),
            "target": str(row["target"]),
            "action": str(row["action"]),
            "source": str(row["source"]),
            "priority": int(row["priority"]),
            "enabled": bool(row["enabled"]),
            "meta": meta if isinstance(meta, dict) else {},
            "updated_at": str(row["updated_at"]),
        }

    def delete_routing_policy(self, scope: str, target: str, *, source: str = "user") -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "DELETE FROM routing_policies WHERE scope = ? AND target = ? AND source = ?",
                (str(scope).strip().lower(), str(target).strip().lower(), str(source).strip().lower()),
            )
            return (cur.rowcount or 0) > 0

    def get_strategy_args_map(self) -> dict[str, str]:
        """Return `{strategy_id: args_json}` map under Storage lock."""
        with self._lock:
            rows = self.conn.execute("SELECT id, args_json FROM strategies").fetchall()
            return {str(r[0]): str(r[1]) for r in rows}

    def get_network_row(self, net_key: str | None = None) -> dict[str, Any] | None:
        """Return the matching (or latest) network metadata row as a plain dict."""
        with self._lock:
            if net_key is not None:
                row = self.conn.execute(
                    "SELECT network_key, asn, kind, isp FROM networks WHERE network_key = ?",
                    (net_key,),
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT network_key, asn, kind, isp FROM networks ORDER BY last_seen DESC LIMIT 1"
                ).fetchone()
            return dict(row) if row is not None else None

    def get_latest_decision_network_key(self) -> str | None:
        """Return the most recently updated `network_key` from `decisions`, if any."""
        with self._lock:
            row = self.conn.execute(
                "SELECT network_key FROM decisions ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
            return str(row["network_key"]) if row is not None else None

    def query_domain_decision_rows(self, net_key: str) -> list[dict[str, Any]]:
        """Return joined decision + verdict + strategy rows for `net_key` under Storage lock."""
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT
                    d.network_key,
                    d.domain,
                    d.probe_host,
                    d.protocol,
                    d.layer,
                    d.strategy_id,
                    d.fallback_json,
                    d.ttfb_ms,
                    d.throughput_kbps,
                    d.consecutive_fails,
                    d.status,
                    d.updated_at,
                    d.ttl_sec,
                    d.pinned,
                    d.source,
                    v.verdicts_json,
                    v.confidence,
                    v.probes_json,
                    s.args_json,
                    s.description AS strategy_description,
                    s.tier
                FROM decisions d
                LEFT JOIN verdicts v
                    ON v.network_key = d.network_key
                    AND v.domain = d.domain
                    AND v.protocol = d.protocol
                LEFT JOIN strategies s
                    ON s.id = d.strategy_id
                WHERE d.network_key = ?
                ORDER BY d.domain ASC, d.protocol ASC
                """,
                (net_key,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                if d.get("layer") == "vpn" and d.get("strategy_id") == "vpn-ai":
                    d["strategy_id"] = "vpn-select"
                out.append(d)
            return out

    def get_decision_row(self, net_key: str, domain: str, protocol: str) -> dict[str, Any] | None:
        """Return stored fallback/timing metadata for a `(network_key, domain, protocol)` key."""
        with self._lock:
            row = self.conn.execute(
                """
                SELECT fallback_json, ttfb_ms, throughput_kbps, ttl_sec, pinned, source
                FROM decisions
                WHERE network_key = ? AND domain = ? AND protocol = ?
                """,
                (net_key, domain, protocol),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete_decisions(self, net_key: str, keys: list[tuple[str, str]] | tuple[tuple[str, str], ...]) -> int:
        """Delete multiple `(domain, protocol)` rows for `net_key` atomically under Storage lock."""
        items = [(net_key, str(dom), str(proto)) for dom, proto in keys if dom and proto]
        if not items:
            return 0
        with self._lock, self.conn:
            cur = self.conn.executemany(
                "DELETE FROM decisions WHERE network_key = ? AND domain = ? AND protocol = ?",
                items,
            )
            return int(cur.rowcount or 0)

    def reset_protocol_block_health_to_half_open(self, node_tags: list[str] | tuple[str, ...]) -> int:
        """Re-admit nodes quarantined for recoverable errors into `half_open` under Storage lock."""
        tags = [(str(t).strip(),) for t in node_tags if str(t).strip()]
        if not tags:
            return 0
        with self._lock, self.conn:
            cur = self.conn.executemany(
                """
                UPDATE vpn_node_health
                SET cb_state = 'half_open', consecutive_fails = 0, quarantined_until = ''
                WHERE node_tag = ?
                  AND cb_state = 'open'
                  AND (
                      last_error IN ('protocol_block', 'reset', 'transient_timeout', 'bridge_unavailable', '')
                      OR last_error LIKE 'tls_error:%'
                  )
                """,
                tags,
            )
            return int(cur.rowcount or 0)

    def reset_all_quarantined_to_half_open(self, node_tags: list[str] | tuple[str, ...]) -> int:
        """Re-admit all quarantined (`cb_state='open'`) nodes into `half_open` for a full re-probe."""
        tags = [(str(t).strip(),) for t in node_tags if str(t).strip()]
        if not tags:
            return 0
        with self._lock, self.conn:
            cur = self.conn.executemany(
                """
                UPDATE vpn_node_health
                SET cb_state = 'half_open', consecutive_fails = 0, quarantined_until = ''
                WHERE node_tag = ?
                  AND cb_state = 'open'
                """,
                tags,
            )
            return int(cur.rowcount or 0)

    def set_vpn_node_cb_state(self, node_tag: str, cb_state: str) -> None:
        """Update `cb_state` for a single node under Storage lock."""
        tag = (node_tag or "").strip()
        if not tag:
            return
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE vpn_node_health SET cb_state = ? WHERE node_tag = ?",
                (cb_state, tag),
            )

    def get_verdicts_signature(self) -> tuple[int, str, int]:
        """Return `(count, max_checked_at, sum_probes_len)` for cache invalidation under Storage lock."""
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(checked_at), ''), COALESCE(SUM(length(probes_json)), 0) FROM verdicts"
            ).fetchone()
            return (int(row[0]), str(row[1]), int(row[2])) if row else (0, "", 0)

    def list_verdict_probes(self) -> list[tuple[str, str]]:
        """Return `(domain, probes_json)` pairs from `verdicts` under Storage lock."""
        with self._lock:
            rows = self.conn.execute("SELECT domain, probes_json FROM verdicts").fetchall()
            return [(str(r["domain"]), str(r["probes_json"] or "{}")) for r in rows]

    def list_verdict_jsons(self, network_key: str) -> list[str]:
        """Return `verdicts_json` strings for `network_key` under Storage lock."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT verdicts_json FROM verdicts WHERE network_key = ?",
                (network_key,),
            ).fetchall()
            return [str(r["verdicts_json"] or "[]") for r in rows]

    def upsert_vpn_usage_batch(self, items: list[dict[str, Any]]) -> int:
        """Upsert accumulated per-FQDN VPN traffic deltas into `domain_vpn_usage`."""
        if not items:
            return 0
        now = time.time()
        rows_to_write: list[tuple[Any, ...]] = []
        for it in items:
            host = str(it.get("host") or "").strip().lower().rstrip(".")
            if not host:
                continue
            root_dom = str(it.get("root_domain") or normalize_domain_etld1(host)).strip().lower().rstrip(".")
            bytes_delta = max(0, int(it.get("bytes_delta") or 0))
            visits_delta = max(0, int(it.get("visits_delta") or 0))
            last_visit_at = float(it.get("last_visit_at") or 0.0)
            updated_at = float(it.get("updated_at") or now)
            rows_to_write.append((host, root_dom, bytes_delta, visits_delta, last_visit_at, updated_at))
        if not rows_to_write:
            return 0
        with self._lock, self.conn:
            self.conn.executemany(
                """
                INSERT INTO domain_vpn_usage (
                    host, root_domain, vpn_bytes_total, vpn_visits,
                    last_visit_at, status, demoted_strategy_id,
                    last_probe_at, cooldown_until, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'tracking', '', 0, 0, ?)
                ON CONFLICT(host) DO UPDATE SET
                    root_domain = COALESCE(NULLIF(excluded.root_domain, ''), domain_vpn_usage.root_domain),
                    vpn_bytes_total = domain_vpn_usage.vpn_bytes_total + excluded.vpn_bytes_total,
                    vpn_visits = domain_vpn_usage.vpn_visits + excluded.vpn_visits,
                    last_visit_at = MAX(domain_vpn_usage.last_visit_at, excluded.last_visit_at),
                    updated_at = MAX(domain_vpn_usage.updated_at, excluded.updated_at)
                """,
                rows_to_write,
            )
        return len(rows_to_write)

    def get_vpn_usage(self, host: str) -> dict[str, Any] | None:
        """Return a single `domain_vpn_usage` row for an exact normalized FQDN."""
        clean = str(host or "").strip().lower().rstrip(".")
        if not clean:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM domain_vpn_usage WHERE host = ?",
                (clean,),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_vpn_usage_map(self) -> dict[str, dict[str, Any]]:
        """Return `{host: row_dict}` for all rows in `domain_vpn_usage`."""
        with self._lock:
            rows = self.conn.execute("SELECT * FROM domain_vpn_usage").fetchall()
        return {str(r["host"]).strip().lower(): dict(r) for r in rows if r["host"]}

    def update_vpn_usage_status(
        self,
        host: str,
        status: str,
        *,
        demoted_strategy_id: str | None = None,
        last_probe_at: float | None = None,
        cooldown_until: float | None = None,
        updated_at: float | None = None,
    ) -> bool:
        """Update status/cooldown metadata for a tracked FQDN."""
        clean = str(host or "").strip().lower().rstrip(".")
        if not clean:
            return False
        now = float(updated_at if updated_at is not None else time.time())
        root_dom = normalize_domain_etld1(clean)
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO domain_vpn_usage (
                    host, root_domain, vpn_bytes_total, vpn_visits,
                    last_visit_at, status, demoted_strategy_id,
                    last_probe_at, cooldown_until, updated_at
                )
                VALUES (?, ?, 0, 0, 0, ?, ?, ?, ?, ?)
                ON CONFLICT(host) DO UPDATE SET
                    status = excluded.status,
                    demoted_strategy_id = CASE WHEN ? THEN excluded.demoted_strategy_id ELSE domain_vpn_usage.demoted_strategy_id END,
                    last_probe_at = CASE WHEN ? THEN excluded.last_probe_at ELSE domain_vpn_usage.last_probe_at END,
                    cooldown_until = CASE WHEN ? THEN excluded.cooldown_until ELSE domain_vpn_usage.cooldown_until END,
                    updated_at = excluded.updated_at
                """,
                (
                    clean,
                    root_dom,
                    status,
                    str(demoted_strategy_id or ""),
                    float(last_probe_at or 0.0),
                    float(cooldown_until or 0.0),
                    now,
                    1 if demoted_strategy_id is not None else 0,
                    1 if last_probe_at is not None else 0,
                    1 if cooldown_until is not None else 0,
                ),
            )
        return True

    def list_demotion_candidates(
        self,
        *,
        min_bytes: int = 5 * 1024 * 1024,
        min_visits: int = 3,
        min_visit_bytes: int = 256 * 1024,
        now: float | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return candidate FQDNs meeting traffic/visit thresholds and not in active cooldown."""
        eff_now = float(now if now is not None else time.time())
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT * FROM domain_vpn_usage
                WHERE status NOT IN ('demoted_direct', 'demoted_dpi', 'vpn_verified')
                  AND (cooldown_until IS NULL OR cooldown_until <= ?)
                  AND (
                      vpn_bytes_total >= ?
                      OR (vpn_visits >= ? AND vpn_bytes_total >= ?)
                  )
                ORDER BY vpn_bytes_total DESC, vpn_visits DESC, last_probe_at ASC
                LIMIT ?
                """,
                (eff_now, int(min_bytes), int(min_visits), int(min_visit_bytes), max(1, int(limit))),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_demoted_hosts(self) -> int:
        """Return number of hosts currently demoted from VPN to Direct or DPI."""
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) FROM domain_vpn_usage WHERE status IN ('demoted_direct', 'demoted_dpi')"
            ).fetchone()
        return int(row[0]) if row else 0

    def list_strategy_stats(self, network_key: str) -> list[dict[str, Any]]:
        """Return strategy_stats rows strictly for `network_key` (never leaks other networks)."""
        nk = str(network_key or "").strip()
        if not nk:
            return []
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT network_key, strategy_family, strategy_id, ewma_wins, ewma_fails,
                       consecutive_fails, ewma_ttfb_ms, cooldown_until, updated_at
                FROM strategy_stats
                WHERE network_key = ?
                ORDER BY (ewma_wins / MAX(ewma_wins + ewma_fails, 0.0001)) DESC, ewma_wins DESC
                """,
                (nk,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_strategy_stat_for_id(self, network_key: str, strategy_id: str) -> dict[str, Any] | None:
        """Return the highest-volume strategy_stats row for `(network_key, strategy_id)`."""
        nk = str(network_key or "").strip()
        sid = str(strategy_id or "").strip()
        if not nk or not sid:
            return None
        with self._lock:
            row = self.conn.execute(
                """
                SELECT network_key, strategy_family, strategy_id, ewma_wins, ewma_fails,
                       consecutive_fails, ewma_ttfb_ms, cooldown_until, updated_at
                FROM strategy_stats
                WHERE network_key = ? AND strategy_id = ?
                ORDER BY (ewma_wins + ewma_fails) DESC
                LIMIT 1
                """,
                (nk, sid),
            ).fetchone()
        return dict(row) if row is not None else None

    def clear_strategy_stats(self, network_key: str) -> int:
        """Delete all strategy_stats rows for `network_key` and return row count."""
        nk = str(network_key or "").strip()
        if not nk:
            return 0
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM strategy_stats WHERE network_key = ?", (nk,))
            return int(cur.rowcount or 0)

    def get_latest_domain_test(self, network_key: str, domain: str) -> dict[str, Any] | None:
        """Return the latest domain_tests row for `(network_key, domain)`."""
        nk = str(network_key or "").strip()
        dom = str(domain or "").strip().lower()
        if not nk or not dom:
            return None
        with self._lock:
            row = self.conn.execute(
                """
                SELECT ok, status_code, latency_ms, stage, error, tested_at
                FROM domain_tests
                WHERE network_key = ? AND domain = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (nk, dom),
            ).fetchone()
        return dict(row) if row is not None else None

    def delete_unpinned_decisions(self, network_key: str, *, problematic_only: bool = False) -> int:
        """Delete unpinned decisions for `network_key` (all or only problematic)."""
        nk = str(network_key or "").strip()
        if not nk:
            return 0
        with self._lock, self.conn:
            if problematic_only:
                cur = self.conn.execute(
                    "DELETE FROM decisions WHERE network_key = ? AND pinned = 0 AND (consecutive_fails > 0 OR status != 'active')",
                    (nk,),
                )
            else:
                cur = self.conn.execute(
                    "DELETE FROM decisions WHERE network_key = ? AND pinned = 0",
                    (nk,),
                )
            return int(cur.rowcount or 0)

    def reset_vpn_verified_usage(self) -> int:
        """Reset `vpn_verified` rows in `domain_vpn_usage` back to `tracking`."""
        with self._lock, self.conn:
            cur = self.conn.execute(
                """
                UPDATE domain_vpn_usage
                SET status = 'tracking', cooldown_until = 0.0, last_probe_at = 0.0
                WHERE status = 'vpn_verified'
                """
            )
            return int(cur.rowcount or 0)

    def cleanup_locked_root_demotions(
        self,
        locked_roots: set[str],
        normalize_host_fn: Any,
        compute_root_fn: Any,
        demotion_source: str,
    ) -> int:
        """Delete unpinned auto-demotion usage and decision rows belonging to `locked_roots`."""
        cleaned = 0
        with self._lock, self.conn:
            usage_rows = self.conn.execute(
                "SELECT host, status FROM domain_vpn_usage"
            ).fetchall()
            locked_usage_hosts: list[str] = []
            demoted_locked_hosts: set[str] = set()
            for row in usage_rows:
                u_host = normalize_host_fn(str(row[0] or ""))
                u_status = str(row[1] or "")
                if u_host and compute_root_fn(u_host) in locked_roots:
                    locked_usage_hosts.append(str(row[0]))
                    if u_status in ("demoted_direct", "demoted_dpi"):
                        demoted_locked_hosts.add(u_host)
            for raw_h in locked_usage_hosts:
                cur = self.conn.execute(
                    "DELETE FROM domain_vpn_usage WHERE host = ?",
                    (raw_h,),
                )
                cleaned += int(cur.rowcount or 0)

            dec_rows = self.conn.execute(
                "SELECT network_key, domain, protocol, strategy_id FROM decisions WHERE pinned = 0"
            ).fetchall()
            for d_row in dec_rows:
                d_nk, d_dom, d_proto, d_strat = d_row[0], d_row[1], d_row[2], d_row[3]
                norm_dom = normalize_host_fn(str(d_dom or ""))
                if not norm_dom or compute_root_fn(norm_dom) not in locked_roots:
                    continue
                strat_low = str(d_strat or "").strip().lower()
                if strat_low == demotion_source or norm_dom in demoted_locked_hosts:
                    cur = self.conn.execute(
                        """
                        DELETE FROM decisions
                        WHERE network_key = ? AND domain = ? AND protocol = ? AND pinned = 0
                        """,
                        (d_nk, d_dom, d_proto),
                    )
                    cleaned += int(cur.rowcount or 0)
        return cleaned

    def cleanup_dpi_primary_direct_demotions(
        self,
        is_dpi_primary_fn: Any,
        demotion_source: str = "auto_demotion",
    ) -> int:
        """Delete unpinned `layer='direct'` rows for dpi_primary domains and reset demoted usage."""
        _ = demotion_source
        cleaned = 0
        with self._lock, self.conn:
            dec_rows = self.conn.execute(
                """
                SELECT network_key, domain, protocol
                FROM decisions
                WHERE pinned = 0
                  AND layer = 'direct'
                """,
            ).fetchall()
            for d_nk, d_dom, d_proto in dec_rows:
                if d_dom and is_dpi_primary_fn(str(d_dom)):
                    cur = self.conn.execute(
                        """
                        DELETE FROM decisions
                        WHERE network_key = ? AND domain = ? AND protocol = ? AND pinned = 0 AND layer = 'direct'
                        """,
                        (d_nk, d_dom, d_proto),
                    )
                    cleaned += int(cur.rowcount or 0)

            usage_rows = self.conn.execute(
                "SELECT host FROM domain_vpn_usage WHERE status = 'demoted_direct'"
            ).fetchall()
            for (raw_host,) in usage_rows:
                if raw_host and is_dpi_primary_fn(str(raw_host)):
                    cur = self.conn.execute(
                        """
                        UPDATE domain_vpn_usage
                        SET status = 'tracking', demoted_strategy_id = '', cooldown_until = 0.0
                        WHERE host = ? AND status = 'demoted_direct'
                        """,
                        (raw_host,),
                    )
                    cleaned += int(cur.rowcount or 0)
        return cleaned

    def get_status_counts(self, network_key: str) -> tuple[int, int, int]:
        """Return `(domains_count, apps_count, subs_count)` for status snapshot."""
        with self._lock:
            domains_count = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE network_key = ? AND status != 'removed'",
                    (network_key,),
                ).fetchone()[0]
            )
            apps_count = int(self.conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0])
            subs_count = int(self.conn.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0])
        return domains_count, apps_count, subs_count

    def reset_vpn_node_quarantine(self, node_tag: str | None = None) -> int:
        """Reset quarantine/circuit-breaker state for one node or all unhealthy VPN nodes."""
        clean_tag = str(node_tag or "").strip()
        with self._lock, self.conn:
            if clean_tag:
                cur = self.conn.execute(
                    """
                    UPDATE vpn_node_health
                    SET cb_state = 'closed', consecutive_fails = 0, quarantined_until = '', protocol_ok = 1, last_error = ''
                    WHERE node_tag = ?
                    """,
                    (clean_tag,),
                )
                updated = int(cur.rowcount or 0)
                if updated == 0:
                    self.conn.execute(
                        """
                        INSERT OR REPLACE INTO vpn_node_health
                        (node_tag, cb_state, consecutive_fails, quarantined_until, protocol_ok, last_error)
                        VALUES (?, 'closed', 0, '', 1, '')
                        """,
                        (clean_tag,),
                    )
                    updated = 1
                return updated
            cur = self.conn.execute(
                """
                UPDATE vpn_node_health
                SET cb_state = 'closed', consecutive_fails = 0, quarantined_until = '', protocol_ok = 1, last_error = ''
                WHERE cb_state != 'closed' OR consecutive_fails > 0 OR COALESCE(quarantined_until, '') != ''
                """
            )
            return int(cur.rowcount or 0)

    def mark_vpn_node_half_open(self, node_tag: str) -> None:
        """Move a VPN node's health row to half_open before a manual re-probe."""
        clean_tag = str(node_tag or "").strip()
        if not clean_tag:
            return
        with self._lock, self.conn:
            self.conn.execute(
                """
                UPDATE vpn_node_health
                SET cb_state = 'half_open', consecutive_fails = 0, quarantined_until = ''
                WHERE node_tag = ?
                """,
                (clean_tag,),
            )

    def record_strategy_stat_outcome(
        self,
        network_key: str,
        strategy_family: str,
        strategy_id: str,
        *,
        ok: bool,
        ttfb_ms: float | None,
        now: float,
        ts_iso: str,
        decay: float,
        fail_streak_threshold: int,
        fail_streak_cooldown_sec: float,
        normalize_weights_fn: Any,
    ) -> None:
        """Atomically update EWMA win/fail stats for `(network_key, strategy_family, strategy_id)`."""
        win_add = 1.0 if ok else 0.0
        fail_add = 0.0 if ok else 1.0
        with self._lock, self.conn:
            row = self.conn.execute(
                """
                SELECT ewma_wins, ewma_fails, consecutive_fails, ewma_ttfb_ms, cooldown_until
                FROM strategy_stats
                WHERE network_key = ? AND strategy_family = ? AND strategy_id = ?
                """,
                (network_key, strategy_family, strategy_id),
            ).fetchone()
            if row is None:
                new_wins = win_add
                new_fails = fail_add
                new_streak = 0 if ok else 1
                new_ttfb = float(ttfb_ms) if (ok and ttfb_ms is not None and ttfb_ms >= 0) else None
                new_cooldown = 0.0
            else:
                prev_wins, prev_fails = normalize_weights_fn(row["ewma_wins"], row["ewma_fails"])
                new_wins, new_fails = normalize_weights_fn(prev_wins * decay + win_add, prev_fails * decay + fail_add)
                if ok:
                    new_streak = 0
                    new_cooldown = 0.0
                else:
                    new_streak = int(row["consecutive_fails"] or 0) + 1
                    new_cooldown = (
                        now + fail_streak_cooldown_sec
                        if new_streak >= fail_streak_threshold
                        else float(row["cooldown_until"] or 0.0)
                    )
                prev_ttfb = row["ewma_ttfb_ms"]
                if ok and ttfb_ms is not None and ttfb_ms >= 0:
                    new_ttfb = (
                        float(ttfb_ms)
                        if prev_ttfb is None
                        else float(prev_ttfb) * 0.7 + float(ttfb_ms) * 0.3
                    )
                else:
                    new_ttfb = float(prev_ttfb) if prev_ttfb is not None else None

            if not ok and new_streak >= fail_streak_threshold:
                new_cooldown = now + fail_streak_cooldown_sec

            self.conn.execute(
                """
                INSERT INTO strategy_stats (
                    network_key, strategy_family, strategy_id,
                    ewma_wins, ewma_fails, consecutive_fails,
                    ewma_ttfb_ms, cooldown_until, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(network_key, strategy_family, strategy_id) DO UPDATE SET
                    ewma_wins = excluded.ewma_wins,
                    ewma_fails = excluded.ewma_fails,
                    consecutive_fails = excluded.consecutive_fails,
                    ewma_ttfb_ms = excluded.ewma_ttfb_ms,
                    cooldown_until = excluded.cooldown_until,
                    updated_at = excluded.updated_at
                """,
                (network_key, strategy_family, strategy_id, new_wins, new_fails, new_streak, new_ttfb, new_cooldown, ts_iso),
            )

    def list_strategy_stats_for_family(self, network_key: str, strategy_family: str) -> list[dict[str, Any]]:
        """Return `strategy_stats` rows for `(network_key, strategy_family)`."""
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT strategy_id, ewma_wins, ewma_fails, consecutive_fails, ewma_ttfb_ms, cooldown_until
                FROM strategy_stats
                WHERE network_key = ? AND strategy_family = ?
                """,
                (network_key, strategy_family),
            ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self.conn.close()
