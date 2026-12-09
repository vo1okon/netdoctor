"""Expert Monitor & Domains tab (`Монитор`) for netdoctor v2."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from netdoctor.ui.theme import (
    ACCENT,
    ARGS_TEXT,
    BG,
    BORDER,
    BORDER_LIGHT,
    CARD,
    CARD_ALT,
    CONN_COLUMNS,
    DIM,
    DOMAIN_COLUMNS,
    ERR_TEXT,
    FG,
    FG_SOFT,
    FONT_H2,
    FONT_HERO,
    FONT_MICRO,
    FONT_SMALL,
    FONT_SMALL_B,
    FONT_UI_B,
    INPUT,
    LAVENDER,
    LAYER_FILTERS,
    LAYER_FILTER_LABELS,
    MUTED,
    OK_BG,
    OK_TEXT,
    OVERRIDE_LAYERS,
    OVERRIDE_LAYER_HINTS,
    PILL_ACTIVE_BG,
    PILL_ACTIVE_BORDER,
    PURPLE,
    SELECT_BG,
    SIDEBAR_BG,
    WARN_BG,
    WARN_TEXT,
)
from netdoctor.ui.widgets import LiveSparklineCanvas, RoundedCard


def build_monitor_tab(app: Any) -> None:
    """Build unified Expert Monitor (Domains + Live Connections + Rule Inspector)."""
    tab = app.tab_domains
    hdr = tk.Frame(tab, bg=BG)
    hdr.pack(fill="x", pady=(2, 6))

    app.radar_btn = app.make_button(
        hdr,
        "⏹ Остановить мониторинг",
        app.on_toggle_radar,
        "danger",
        font=FONT_SMALL_B,
        padx=10,
        pady=4,
        tooltip="Включает или приостанавливает сканирование активных подключений ПК в реальном времени.",
    )
    app.radar_btn.pack(side="right", padx=(8, 0))

    title_col = tk.Frame(hdr, bg=BG)
    title_col.pack(side="left", fill="x", expand=True)
    t_row = tk.Frame(title_col, bg=BG)
    t_row.pack(fill="x")
    tk.Label(t_row, text="МОНИТОР И ПРАВИЛА", bg=BG, fg=FG, font=FONT_HERO, anchor="w").pack(side="left")
    tk.Label(
        t_row,
        text="  LIVE  ",
        bg=PILL_ACTIVE_BG,
        fg=LAVENDER,
        font=FONT_MICRO,
        padx=6,
        pady=2,
    ).pack(side="left", padx=(8, 0))
    sub_lbl = tk.Label(
        title_col,
        text="Живая активность подключений, правила для сайтов и авто-маршруты программ и игр.",
        bg=BG,
        fg=MUTED,
        font=FONT_SMALL,
        anchor="w",
        justify="left",
    )
    sub_lbl.pack(fill="x", anchor="w", pady=(2, 0))
    app._bind_responsive_wrap(sub_lbl, min_wrap=260, pad=16)

    switch_bar = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    switch_bar.pack(fill="x", pady=(0, 6))

    sw_row = tk.Frame(switch_bar, bg=CARD)
    sw_row.pack(fill="x", padx=12, pady=6)

    app.make_button(
        sw_row,
        "▶ Проверить все сайты",
        lambda: app.on_run_connectivity_tests(include_picked=True),
        "cyan_ghost",
        font=FONT_SMALL_B,
        padx=10,
        pady=4,
        tooltip="Проверяет доступность всех сайтов из таблицы ниже.",
    ).pack(side="right", padx=(6, 0))

    app._subtab_domains_btn = app.make_button(
        sw_row,
        "Сайты (0)",
        lambda: app._switch_domains_subview("domains"),
        "pill_active",
        font=FONT_SMALL_B,
        padx=10,
        pady=4,
    )
    app._subtab_domains_btn.pack(side="left", padx=(0, 4))

    app._subtab_bundles_btn = app.make_button(
        sw_row,
        "Программы и игры (0)",
        lambda: app._switch_domains_subview("bundles"),
        "neutral",
        font=FONT_SMALL_B,
        padx=10,
        pady=4,
    )
    app._subtab_bundles_btn.pack(side="left", padx=(0, 4))

    app._subtab_conns_btn = app.make_button(
        sw_row,
        "Активные подключения (0)",
        lambda: app._switch_domains_subview("connections"),
        "neutral",
        font=FONT_SMALL_B,
        padx=10,
        pady=4,
    )
    app._subtab_conns_btn.pack(side="left", padx=(0, 10))

    app._domains_test_summary_lbl = tk.Label(
        sw_row,
        text="Успех проверок: —  •  Сайтов: 0  •  Подключений: 0",
        bg=CARD,
        fg=FG_SOFT,
        font=FONT_SMALL_B,
        anchor="w",
    )
    app._domains_test_summary_lbl.pack(side="left", fill="x", expand=True)

    app._domains_view_container = tk.Frame(tab, bg=BG)
    app._domains_view_container.pack(fill="both", expand=True)

    # ---- Sub-view 1: Domains & Inspector ----
    app._domains_subview = tk.Frame(app._domains_view_container, bg=BG)
    app._domains_subview.pack(fill="both", expand=True)

    toolbar = tk.Frame(app._domains_subview, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    toolbar.pack(fill="x", pady=(0, 6))

    filt_top = tk.Frame(toolbar, bg=CARD)
    filt_top.pack(fill="x", padx=12, pady=(7, 4))

    app.layer_filter_var = tk.StringVar(value="ALL")
    app.layer_filter_var.trace_add("write", lambda *_: app._sync_domain_filter_pills())
    pill_box = tk.Frame(filt_top, bg=CARD)
    pill_box.pack(side="right", padx=(8, 0))
    app._domain_filter_buttons.clear()
    for lid in LAYER_FILTERS:
        btn = app.make_button(
            pill_box,
            LAYER_FILTER_LABELS.get(lid, lid),
            lambda c=lid: app._set_domain_layer_filter(c),
            "pill_active" if lid == "ALL" else "neutral",
            font=FONT_SMALL,
            padx=8,
            pady=3,
        )
        btn.pack(side="left", padx=2)
        app._domain_filter_buttons[lid] = btn

    tk.Label(filt_top, text="Поиск:", bg=CARD, fg=MUTED, font=FONT_SMALL_B).pack(side="left", padx=(0, 6))
    app.search_var = tk.StringVar()
    app.search_var.trace_add("write", lambda *_: app.populate_domain_table())
    app.search_entry = app.make_entry(filt_top, app.search_var, 18)
    app.search_entry.pack(side="left", fill="x", expand=True, ipady=3)
    app.make_button(
        filt_top,
        "✕",
        lambda: app.search_var.set(""),
        "ghost",
        font=FONT_SMALL,
        padx=6,
        pady=2,
    ).pack(side="left", padx=(4, 0))

    tk.Frame(toolbar, bg=BORDER_LIGHT, height=1).pack(fill="x", padx=12)

    filt_bot = tk.Frame(toolbar, bg=CARD)
    filt_bot.pack(fill="x", padx=12, pady=(5, 7))
    app.make_button(
        filt_bot,
        "Проверить популярные сайты",
        app.on_diag_all,
        "neutral",
        font=FONT_SMALL_B,
        padx=10,
        pady=3,
        tooltip="Проводит диагностику и подбирает стратегии обхода для базового списка сайтов.",
    ).pack(side="right", padx=(8, 0))
    tk.Label(filt_bot, text="Добавить сайт:", bg=CARD, fg=ACCENT, font=FONT_SMALL_B).pack(side="left", padx=(0, 6))
    app.new_domain_var = tk.StringVar()
    entry = app.make_entry(filt_bot, app.new_domain_var, 22)
    entry.pack(side="left", fill="x", expand=True, ipady=3)
    entry.bind("<Return>", lambda _e: app.on_check_new_domain())
    app.make_button(
        filt_bot,
        "Подобрать обход",
        app.on_check_new_domain,
        "primary",
        font=FONT_SMALL_B,
        padx=10,
        pady=3,
    ).pack(side="left", padx=(8, 0))

    paned = ttk.PanedWindow(app._domains_subview, orient="vertical")
    paned.pack(fill="both", expand=True)

    tree_wrap = tk.Frame(paned, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    cols = tuple(c[0] for c in DOMAIN_COLUMNS)
    app.domain_tree = app.make_tree(tree_wrap, cols, height=8)
    for cid, title, width, anchor in DOMAIN_COLUMNS:
        heading_txt = f"{title} ▲" if cid == "domain" else title
        app.domain_tree.heading(cid, text=heading_txt, command=lambda c=cid: app.sort_domains(c))
        app.domain_tree.column(cid, width=width, anchor=anchor, stretch=cid in ("domain", "strategy"))  # type: ignore[arg-type]
    app.domain_tree.tag_configure("dpi", foreground=ACCENT)
    app.domain_tree.tag_configure("vpn", foreground=WARN_TEXT)
    app.domain_tree.tag_configure("dns", foreground=PURPLE)
    app.domain_tree.tag_configure("direct", foreground=OK_TEXT)
    app.domain_tree.tag_configure("other", foreground=FG)
    app.domain_tree.tag_configure("degraded", foreground=ERR_TEXT)
    app.domain_tree.tag_configure("expired", foreground=MUTED)
    app.domain_tree.bind("<<TreeviewSelect>>", app.on_domain_select)
    app.domain_tree.bind("<Button-3>", app._on_domain_context_menu)
    app._scrolled(tree_wrap, app.domain_tree, horizontal=True)
    paned.add(tree_wrap, weight=5)

    paned.add(app._build_inspector(paned), weight=4)

    app._domain_menu = tk.Menu(app, tearoff=0, bg=CARD_ALT, fg=FG, activebackground=SELECT_BG, activeforeground="#FFFFFF")
    app._domain_menu.add_command(label="▶ Проверить доступность сейчас", command=app.on_test_selected_domain)
    app._domain_menu.add_command(label="⚡ Подобрать лучший обход (все слои)", command=app.on_find_best_bypass_selected)
    app._domain_menu.add_command(label="📌 Зафиксировать / Снять фиксацию", command=app.on_toggle_pin_selected)
    app._domain_menu.add_separator()
    app._domain_menu.add_command(label="Подобрать обход DPI", command=app.on_recheck_selected)
    app._domain_menu.add_command(label="Подобрать персональный DNS", command=app.on_roll_dns_selected)
    app._domain_menu.add_command(label="Глубокий поиск стратегии (blockcheck2)", command=app.on_blockcheck2_selected)
    app._domain_menu.add_separator()
    app._domain_menu.add_command(label="Направить через VPN", command=lambda: app._quick_pin_selected("vpn", "vpn-select"))
    app._domain_menu.add_command(label="Открывать напрямую (без обхода)", command=lambda: app._quick_pin_selected("direct", None))
    app._domain_menu.add_command(label="Копировать адрес сайта", command=app._copy_selected_domain)

    # ---- Sub-view 2: Live Connections ----
    app._conns_subview = tk.Frame(app._domains_view_container, bg=BG)
    build_conns_subview(app, app._conns_subview)

    # ---- Sub-view 3: Programs & Games (AppBundles) ----
    app._bundles_subview = tk.Frame(app._domains_view_container, bg=BG)
    build_bundles_subview(app, app._bundles_subview)


def build_conns_subview(app: Any, parent: tk.Frame) -> None:
    metrics = tk.Frame(parent, bg=BG)
    metrics.pack(fill="x", pady=(0, 6))
    for col in range(3):
        metrics.columnconfigure(col, weight=1, uniform="rt_metrics")

    def _metric_card(col: int, title: str, fg_col: str, note: str) -> tk.Label:
        wrap = RoundedCard(metrics, bg=CARD, outer_bg=BG, border=BORDER, radius=13, pad=2)
        wrap.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 4, 0 if col == 2 else 4))
        c = wrap.body
        tk.Label(c, text=title, bg=CARD, fg=MUTED, font=FONT_MICRO, anchor="w").pack(fill="x", padx=12, pady=(5, 1))
        val = tk.Label(c, text="0", bg=CARD, fg=fg_col, font=("Segoe UI", 16, "bold"), anchor="w")
        val.pack(fill="x", padx=12)
        tk.Label(c, text=note, bg=CARD, fg=DIM, font=FONT_MICRO, anchor="w").pack(fill="x", padx=12, pady=(0, 5))
        return val

    app._rt_metric_total = _metric_card(0, "ПОДКЛЮЧЕНИЯ", FG, "Всего активных соединений")
    app._rt_metric_prot = _metric_card(1, "ПОД ЗАЩИТОЙ", ACCENT, "Обрабатываются обходом")
    app._rt_metric_fix = _metric_card(2, "ТРЕБУЮТ ВНИМАНИЯ", LAVENDER, "Зависшие или без правила")

    chart_wrap = RoundedCard(parent, bg=CARD, outer_bg=BG, border=BORDER, radius=13, pad=2)
    chart_wrap.pack(fill="x", pady=(0, 6))
    chart_card = chart_wrap.body
    ch_hdr = tk.Frame(chart_card, bg=CARD)
    ch_hdr.pack(fill="x", padx=12, pady=(5, 0))
    tk.Label(ch_hdr, text="АКТИВНОСТЬ В РЕАЛЬНОМ ВРЕМЕНИ", bg=CARD, fg=MUTED, font=FONT_MICRO).pack(side="left")
    tk.Label(ch_hdr, text="● ВСЕГО", bg=CARD, fg=LAVENDER, font=FONT_MICRO).pack(side="right", padx=(8, 0))
    tk.Label(ch_hdr, text="● ПОД ЗАЩИТОЙ", bg=CARD, fg=ACCENT, font=FONT_MICRO).pack(side="right")
    app.sparkline_canvas = LiveSparklineCanvas(chart_card, height=74, bg=CARD)
    app.sparkline_canvas.pack(fill="x", padx=6, pady=(2, 4))

    bar_wrap = RoundedCard(parent, bg=CARD, outer_bg=BG, border=BORDER, radius=13, pad=2)
    bar_wrap.pack(fill="x", pady=(0, 6))
    bar = bar_wrap.body

    top_r = tk.Frame(bar, bg=CARD)
    top_r.pack(fill="x", padx=12, pady=(5, 4))

    app.make_button(top_r, "Обновить список", app.refresh_realtime_async, "neutral", font=FONT_SMALL_B, pady=3).pack(
        side="right", padx=(6, 0)
    )
    app.conn_vpn_btn = app.make_button(
        top_r, "Через VPN", app._toggle_selected_conn_process_vpn, "cyan_ghost", font=FONT_SMALL_B, pady=3
    )
    app.conn_vpn_btn.pack(side="right", padx=(6, 0))
    app.make_button(
        top_r, "Подобрать обход", app.on_heal_selected_connection, "primary", font=FONT_SMALL_B, pady=3
    ).pack(side="right", padx=(8, 0))
    app._rt_summary_lbl = tk.Label(
        top_r,
        text="Всего: 0  •  Под защитой: 0  •  Нужна починка: 0  •  Напрямую: 0",
        bg=CARD,
        fg=FG_SOFT,
        font=FONT_SMALL_B,
        anchor="w",
    )
    app._rt_summary_lbl.pack(side="left", fill="x", expand=True)

    tk.Frame(bar, bg=BORDER_LIGHT, height=1).pack(fill="x", padx=12)

    bot_r = tk.Frame(bar, bg=CARD)
    bot_r.pack(fill="x", padx=12, pady=(4, 5))

    pill_wrap = tk.Frame(bot_r, bg=CARD)
    pill_wrap.pack(side="right", padx=(8, 0))
    app._conn_filter_buttons.clear()
    for fid, flabel in (("ALL", "Все"), ("needs_fix", "Требуют обхода"), ("protected", "Под защитой")):
        btn = app.make_button(
            pill_wrap,
            flabel,
            lambda f=fid: app._set_conn_health_filter(f),
            "pill_active" if fid == "ALL" else "neutral",
            font=FONT_SMALL,
            padx=8,
            pady=3,
        )
        btn.pack(side="left", padx=2)
        app._conn_filter_buttons[fid] = btn

    app.auto_heal_var = tk.BooleanVar(value=True)
    ah_row = app.make_toggle_row(
        bot_r,
        "Автоподбор обхода для зависших веб-подключений (80/443)",
        app.auto_heal_var,
        command=app.on_toggle_auto_heal,
        bg=CARD,
        font=FONT_SMALL_B,
        fg=FG,
        slider_width=36,
        slider_height=18,
    )
    ah_row.pack(side="left", fill="x", expand=True, padx=(0, 8))

    paned = ttk.PanedWindow(parent, orient="vertical")
    paned.pack(fill="both", expand=True)

    conn_wrap = tk.Frame(paned, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    cols = tuple(c[0] for c in CONN_COLUMNS)
    app.conn_tree = app.make_tree(conn_wrap, cols, height=8)
    for cid, title, width, anchor in CONN_COLUMNS:
        app.conn_tree.heading(cid, text=title)
        app.conn_tree.column(cid, width=width, anchor=anchor, stretch=cid in ("domain", "strategy"))  # type: ignore[arg-type]
    app.conn_tree.tag_configure("protected", foreground=ACCENT)
    app.conn_tree.tag_configure("needs_fix", foreground=ERR_TEXT)
    app.conn_tree.tag_configure("direct", foreground=MUTED)
    app.conn_tree.bind("<<TreeviewSelect>>", app.on_conn_select)
    app.conn_tree.bind("<Double-1>", lambda _e: app.on_heal_selected_connection())
    app.conn_tree.bind("<Button-3>", app._on_conn_context_menu)
    app._scrolled(conn_wrap, app.conn_tree, horizontal=True)
    paned.add(conn_wrap, weight=3)

    app._conn_menu = tk.Menu(app, tearoff=0, bg=CARD_ALT, fg=FG, activebackground=SELECT_BG, activeforeground="#FFFFFF")
    app._conn_menu.add_command(label="Подобрать обход для этого сайта", command=app.on_heal_selected_connection)
    app._conn_menu.add_command(label="Показать в таблице сайтов", command=app._open_selected_conn_domain)
    app._conn_menu.add_command(label="Копировать адрес сайта", command=app._copy_selected_conn_domain)
    app._conn_menu.add_separator()
    app._conn_menu_vpn_idx = 4
    app._conn_menu.add_command(label="Направить приложение через VPN", command=app._toggle_selected_conn_process_vpn)

    feed_panel = tk.Frame(paned, bg=BG)
    tk.Label(
        feed_panel,
        text="Журнал подключений и автоподбора",
        bg=BG,
        fg=ACCENT,
        font=FONT_SMALL_B,
        anchor="w",
    ).pack(fill="x", pady=(4, 3))
    feed_box = tk.Frame(feed_panel, bg=SIDEBAR_BG, highlightthickness=1, highlightbackground=BORDER)
    feed_box.pack(fill="both", expand=True)
    app.realtime_feed = app.make_text(feed_box, height=4, wrap="word")
    app.realtime_feed.tag_configure("ok", foreground=OK_TEXT)
    app.realtime_feed.tag_configure("muted", foreground=MUTED)
    app._scrolled(feed_box, app.realtime_feed)
    paned.add(feed_panel, weight=1)


def build_inspector(app: Any, parent: tk.Misc) -> tk.Frame:
    panel = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    panel.rowconfigure(0, weight=1, minsize=185)
    panel.columnconfigure(0, weight=7, minsize=340)
    panel.columnconfigure(1, weight=4, minsize=320)

    left = tk.Frame(panel, bg=CARD)
    left.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=8)
    app.inspector_title = tk.Label(
        left, text="Выберите сайт в таблице выше, чтобы увидеть результаты проверок", bg=CARD, fg=ACCENT, font=FONT_UI_B, anchor="w"
    )
    app.inspector_title.pack(fill="x")
    box = tk.Frame(left, bg=SIDEBAR_BG, highlightthickness=1, highlightbackground=BORDER)
    box.pack(fill="both", expand=True, pady=(6, 0))
    app.inspector = app.make_text(box, height=7, wrap="word")
    app.inspector.tag_configure("h", foreground=ACCENT, font=("Consolas", 10, "bold"))
    app.inspector.tag_configure("ok", foreground=OK_TEXT)
    app.inspector.tag_configure("bad", foreground=ERR_TEXT)
    app.inspector.tag_configure("muted", foreground=MUTED)
    app.inspector.tag_configure("warn", foreground=WARN_TEXT)
    app.inspector.tag_configure("args", foreground=ARGS_TEXT)
    app.inspector.configure(state="normal")
    app.inspector.insert(
        "1.0",
        "Выберите любой сайт в таблице выше — здесь появятся причины блокировки, "
        "подобранная стратегия и история проверок.\n",
        "muted",
    )
    app.inspector.configure(state="disabled")
    app._scrolled(box, app.inspector)

    right_outer = tk.Frame(panel, bg=CARD_ALT, highlightthickness=1, highlightbackground=BORDER)
    right_outer.grid(row=0, column=1, sticky="nsew", padx=(6, 10), pady=8)

    app.rule_canvas = tk.Canvas(
        right_outer, bg=CARD_ALT, highlightthickness=0, bd=0, height=195, yscrollincrement=18
    )
    rule_vsb = ttk.Scrollbar(right_outer, orient="vertical")
    app._rule_vsb = rule_vsb

    right = tk.Frame(app.rule_canvas, bg=CARD_ALT)
    app._rule_form_frame = right

    def _sync_rule_scrollbar(first: str, last: str) -> None:
        rule_vsb.set(first, last)
        try:
            canv_h = app.rule_canvas.winfo_height()
            req_h = right.winfo_reqheight()
            need_scroll = (req_h > canv_h + 4) if canv_h > 10 else (float(first) > 0.001 or float(last) < 0.999)
            if need_scroll:
                if not rule_vsb.winfo_ismapped():
                    rule_vsb.pack(side="right", fill="y")
            elif rule_vsb.winfo_ismapped() and (canv_h <= 10 or req_h <= canv_h - 4):
                rule_vsb.pack_forget()
                app.rule_canvas.yview_moveto(0.0)
        except (ValueError, tk.TclError):
            pass

    rule_vsb.configure(command=app.rule_canvas.yview)
    app.rule_canvas.configure(yscrollcommand=_sync_rule_scrollbar)
    app.rule_canvas.pack(side="left", fill="both", expand=True)

    app._rule_window_id = app.rule_canvas.create_window((0, 0), window=right, anchor="nw")

    def _on_rule_frame_cfg(_e: Any = None) -> None:
        try:
            bbox = app.rule_canvas.bbox("all")
            if bbox:
                app.rule_canvas.configure(scrollregion=bbox)
        except tk.TclError:
            pass

    def _on_rule_canvas_cfg(e: Any) -> None:
        try:
            w = max(240, int(getattr(e, "width", 0)))
            app.rule_canvas.itemconfigure(app._rule_window_id, width=w)
            bbox = app.rule_canvas.bbox("all")
            if bbox:
                app.rule_canvas.configure(scrollregion=bbox)
        except tk.TclError:
            pass

    right.bind("<Configure>", _on_rule_frame_cfg)
    app.rule_canvas.bind("<Configure>", _on_rule_canvas_cfg)

    tk.Label(right, text="Настройка правила", bg=CARD_ALT, fg=FG, font=FONT_UI_B, anchor="w").pack(
        fill="x", padx=10, pady=(5, 0)
    )
    sub_rule_lbl = tk.Label(
        right,
        text="Запустите автоподбор или задайте способ обхода вручную:",
        bg=CARD_ALT,
        fg=MUTED,
        font=FONT_SMALL,
        anchor="w",
        justify="left",
    )
    sub_rule_lbl.pack(fill="x", padx=10, pady=(0, 3))
    app._bind_responsive_wrap(sub_rule_lbl, min_wrap=200, pad=20)

    app.best_bypass_btn = app.make_button(
        right,
        "⚡ Подобрать лучший (все слои)",
        app.on_find_best_bypass_selected,
        "primary",
        font=FONT_SMALL_B,
        padx=6,
        pady=3,
    )
    app.best_bypass_btn.pack(fill="x", padx=10, pady=(0, 3))

    auto_row = tk.Frame(right, bg=CARD_ALT)
    auto_row.pack(fill="x", padx=10, pady=(0, 4))
    app.make_button(auto_row, "▶ Проверить", app.on_test_selected_domain, "success", font=FONT_SMALL_B, padx=5, pady=2).pack(
        side="left", fill="x", expand=True, padx=(0, 3)
    )
    app.make_button(
        auto_row,
        "Подбор DPI",
        app.on_recheck_selected,
        "primary",
        font=FONT_SMALL_B,
        padx=5,
        pady=2,
        tooltip="Подбирает DPI-стратегию параллельными волнами с Zero-Restart применением.",
    ).pack(side="left", fill="x", expand=True, padx=(0, 3))
    app.make_button(auto_row, "Подбор DNS", app.on_roll_dns_selected, "neutral", font=FONT_SMALL_B, padx=5, pady=2).pack(
        side="left", fill="x", expand=True
    )

    tk.Frame(right, bg=BORDER_LIGHT, height=1).pack(fill="x", padx=10, pady=(0, 3))

    tk.Label(right, text="Способ обхода и правило вручную:", bg=CARD_ALT, fg=FG_SOFT, font=FONT_SMALL_B, anchor="w").pack(
        fill="x", padx=10
    )
    app.override_layer_var = tk.StringVar(value="dpi")
    app.override_layer_cb = ttk.Combobox(
        right, textvariable=app.override_layer_var, values=OVERRIDE_LAYERS, state="readonly"
    )
    app.override_layer_cb.pack(fill="x", padx=10, pady=(2, 1))
    app.override_layer_cb.bind("<<ComboboxSelected>>", lambda _e: app._on_override_layer_changed())

    app._override_layer_hint_lbl = tk.Label(
        right,
        text=OVERRIDE_LAYER_HINTS["dpi"],
        bg=CARD_ALT,
        fg=MUTED,
        font=FONT_SMALL,
        anchor="w",
        wraplength=280,
        justify="left",
    )
    app._override_layer_hint_lbl.pack(fill="x", padx=10, pady=(0, 3))
    app._bind_responsive_wrap(app._override_layer_hint_lbl, min_wrap=200, pad=20)

    app.override_strategy_var = tk.StringVar()
    app.override_strategy_cb = ttk.Combobox(right, textvariable=app.override_strategy_var, state="readonly")
    app.override_strategy_cb.pack(fill="x", padx=10, pady=(0, 4))

    pin_row = tk.Frame(right, bg=CARD_ALT)
    pin_row.pack(fill="x", padx=10, pady=(0, 6))
    app.pin_btn = app.make_button(pin_row, "Сохранить правило", app.on_pin, "hero", font=FONT_SMALL_B, padx=8, pady=3)
    app.pin_btn.pack(side="left", fill="x", expand=True, padx=(0, 4))
    app.unpin_btn = app.make_button(
        pin_row, "Снять фиксацию", app.on_toggle_pin_selected, "neutral", font=FONT_SMALL, padx=8, pady=3
    )
    app.unpin_btn.pack(side="left")

    app._bind_rule_mousewheel(right_outer)
    return panel


def build_bundles_subview(app: Any, parent: tk.Frame) -> None:
    """Build the Expert `Программы и игры` subview inside `Монитор и правила`."""
    ctrl_wrap = RoundedCard(parent, bg=CARD, outer_bg=BG, border=BORDER, radius=13, pad=2)
    ctrl_wrap.pack(fill="x", pady=(0, 6))
    ctrl = ctrl_wrap.body
    top_row = tk.Frame(ctrl, bg=CARD)
    top_row.pack(fill="x", padx=12, pady=7)

    tk.Label(top_row, text="Поиск:", bg=CARD, fg=MUTED, font=FONT_SMALL_B).pack(side="left", padx=(0, 6))
    app.apps_search_var = tk.StringVar()
    app.apps_search_var.trace_add("write", lambda *_: render_bundles_subview(app))
    app.make_entry(top_row, app.apps_search_var, 26).pack(side="left", fill="x", expand=True, ipady=3)

    app.apps_running_only_var = tk.BooleanVar(value=True)
    app.make_toggle_row(
        top_row,
        "Только запущенные",
        app.apps_running_only_var,
        command=lambda: render_bundles_subview(app),
        bg=CARD,
        font=FONT_SMALL,
        fg=FG_SOFT,
        tooltip="Скрывать неактивные программы из истории, если в БД есть запущенные или с настроенным маршрутом.",
        slider_width=32,
        slider_height=16,
    ).pack(side="right", padx=(10, 0))

    app.make_button(
        top_row,
        "+ Добавить свою программу",
        lambda: open_add_bundle_dialog(app),
        "primary",
        font=FONT_SMALL_B,
        padx=10,
        pady=3,
        tooltip="Создать свой профиль (.exe процессы) и подобрать маршрут.",
    ).pack(side="right", padx=(10, 0))

    app._apps_alert_card = RoundedCard(parent, bg=WARN_BG, outer_bg=BG, border="#F59E0B", radius=12, pad=2)
    alert_body = app._apps_alert_card.body
    app._apps_alert_btns = tk.Frame(alert_body, bg=WARN_BG)
    app._apps_alert_btns.pack(side="right", padx=10, pady=5)
    app._apps_alert_lbl = tk.Label(
        alert_body,
        text="",
        bg=WARN_BG,
        fg=WARN_TEXT,
        font=FONT_SMALL_B,
        anchor="w",
        justify="left",
    )
    app._apps_alert_lbl.pack(side="left", fill="x", expand=True, padx=(12, 8), pady=5)
    app._bind_responsive_wrap(app._apps_alert_lbl, min_wrap=220, pad=24)

    outer_wrap = tk.Frame(parent, bg=BG, highlightthickness=1, highlightbackground=BORDER)
    outer_wrap.pack(fill="both", expand=True)

    canvas = tk.Canvas(outer_wrap, bg=BG, highlightthickness=0, bd=0, yscrollincrement=24)
    vsb = ttk.Scrollbar(outer_wrap, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=vsb.set)
    vsb.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)

    app.apps_list_frame = tk.Frame(canvas, bg=BG)
    win_id = canvas.create_window((0, 0), window=app.apps_list_frame, anchor="nw")
    app._apps_canvas = canvas
    app._apps_outer_wrap = outer_wrap
    app._apps_win_id = win_id
    last_w = [0]

    def _on_apps_canvas_cfg(e: Any) -> None:
        try:
            w = max(320, int(getattr(e, "width", 0)))
            if w != last_w[0]:
                last_w[0] = w
                canvas.itemconfigure(win_id, width=w)
        except tk.TclError:
            pass

    app.apps_list_frame.bind("<Configure>", lambda _e=None: _sync_apps_scrollregion(app))
    canvas.bind("<Configure>", _on_apps_canvas_cfg)
    _bind_apps_mousewheel(app)
    app._bundle_items_cache: list[dict[str, Any]] = []
    app._bundle_alerts_cache: list[dict[str, Any]] = []
    app._app_groups_cache: list[dict[str, Any]] = []
    app._app_group_widgets: dict[str, dict[str, Any]] = {}


def _sync_apps_scrollregion(app: Any, restore_y: float | None = None) -> None:
    canvas = getattr(app, "_apps_canvas", None)
    if canvas is None:
        return
    try:
        if not canvas.winfo_exists():
            return
        bbox = canvas.bbox("all")
        canvas.configure(scrollregion=bbox or (0, 0, 0, 0))
        if restore_y is not None:
            first, last = canvas.yview()
            if float(first) <= 0.001 and float(last) >= 0.999:
                canvas.yview_moveto(0.0)
            else:
                canvas.yview_moveto(max(0.0, min(1.0, float(restore_y))))
    except tk.TclError:
        pass


def _is_descendant(widget: Any, ancestor: Any) -> bool:
    cur = widget
    while cur is not None:
        if cur is ancestor:
            return True
        cur = getattr(cur, "master", None)
    return False


def _bind_apps_mousewheel(app: Any) -> None:
    if getattr(app, "_apps_wheel_bound", False):
        return
    app._apps_wheel_bound = True

    def _on_apps_wheel(event: Any) -> str | None:
        if getattr(app, "_closed", False):
            return None
        canvas = getattr(app, "_apps_canvas", None)
        wrap = getattr(app, "_apps_outer_wrap", None)
        if canvas is None or wrap is None:
            return None
        try:
            if not canvas.winfo_exists():
                return None
            if hasattr(app, "notebook") and hasattr(app, "tab_domains"):
                if str(app.notebook.select()) != str(app.tab_domains):
                    return None
            if hasattr(app, "_bundles_subview") and not app._bundles_subview.winfo_manager():
                return None
        except tk.TclError:
            return None

        target = None
        xr = getattr(event, "x_root", None)
        yr = getattr(event, "y_root", None)
        if xr is not None and yr is not None:
            try:
                target = app.winfo_containing(int(xr), int(yr))
            except (tk.TclError, TypeError, ValueError):
                target = None
        if target is None:
            target = getattr(event, "widget", None)
        if not _is_descendant(target, wrap):
            return None

        try:
            first, last = canvas.yview()
        except tk.TclError:
            return None
        if float(first) <= 0.001 and float(last) >= 0.999:
            return None

        num = getattr(event, "num", None)
        if num == 4:
            step = -3
        elif num == 5:
            step = 3
        else:
            delta = int(getattr(event, "delta", 0) or 0)
            if delta == 0:
                return None
            step = int(-delta / 120) * 3 if abs(delta) >= 120 else (-1 if delta > 0 else 1)

        if (step < 0 and float(first) <= 0.0) or (step > 0 and float(last) >= 1.0):
            return "break"
        canvas.yview_scroll(step, "units")
        return "break"

    for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        app.bind_all(seq, _on_apps_wheel, add="+")


APP_GROUP_MODE_DEFS: tuple[tuple[str, str, str], ...] = (
    ("auto", "Авто", "Подоменный обход (direct → DNS → DPI → VPN) без процессных правил"),
    ("direct", "Напрямую", "Принудительно напрямую мимо VPN и SmartDNS, без принудительного DPI"),
    ("direct_dpi", "DPI", "Принудительный прямой DPI-профиль для доменов группы без VPN"),
    ("tcp_vpn_udp_direct", "TCP→VPN", "TCP группы через VPN + dns-vpn, игровой/голосовой UDP напрямую"),
    ("vpn", "VPN", "Вся группа целиком (TCP и UDP) через VPN + dns-vpn"),
)

_APP_GROUP_MODE_LABELS: dict[str, str] = {
    "auto": "Авто",
    "direct": "Напрямую",
    "direct_dpi": "DPI",
    "tcp_vpn_udp_direct": "TCP→VPN / UDP→прямо",
    "vpn": "VPN",
}


def render_bundles_subview(
    app: Any,
    status_payload: dict[str, Any] | None = None,
    *,
    app_groups: list[dict[str, Any]] | None = None,
) -> None:
    """Render dynamic structural App Groups and 4-mode Routing Switcher inside Monitor -> `Программы и игры`."""
    if not hasattr(app, "apps_list_frame"):
        return
    if status_payload is not None:
        app._bundle_items_cache = list(status_payload.get("bundles") or [])
        app._bundle_alerts_cache = list(status_payload.get("alerts") or [])
        if app_groups is None and "app_groups" in status_payload:
            app_groups = list(status_payload.get("app_groups") or [])
    if app_groups is not None:
        app._app_groups_cache = [dict(g) for g in app_groups if isinstance(g, dict)]

    groups_all = list(getattr(app, "_app_groups_cache", []) or [])
    custom_all = [it for it in app._bundle_items_cache if it.get("custom")]

    if hasattr(app, "_subtab_bundles_btn"):
        run_cnt = sum(1 for g in groups_all if g.get("running")) + sum(1 for c in custom_all if c.get("running"))
        tot_cnt = len(groups_all) + len(custom_all)
        lbl_txt = f"Программы и игры ({run_cnt}/{tot_cnt})" if run_cnt else f"Программы и игры ({tot_cnt})"
        app._restyle_button(
            app._subtab_bundles_btn,
            lbl_txt,
            "pill_active" if getattr(app, "_domains_subview_mode", "domains") == "bundles" else "neutral",
        )

    alerts = app._bundle_alerts_cache
    alert_sig = tuple(
        (str(a.get("bundle_id") or ""), str(a.get("process") or ""), str(a.get("bundle_name") or ""))
        for a in alerts[:1]
    )
    if getattr(app, "_last_apps_alert_sig", None) != alert_sig:
        app._last_apps_alert_sig = alert_sig
        for w in app._apps_alert_btns.winfo_children():
            w.destroy()
        if alerts:
            top_alert = alerts[0]
            b_name = str(top_alert.get("bundle_name") or top_alert.get("process") or "Приложение")
            b_id = str(top_alert.get("bundle_id") or "")
            proc_name = str(top_alert.get("process") or "")
            msg = f"У {b_name} проблемы со связью — подобрать другой маршрут?"
            app._apps_alert_lbl.configure(text=msg)
            if b_id or proc_name:
                app.make_button(
                    app._apps_alert_btns,
                    "Подобрать маршрут",
                    lambda bid=b_id, pn=proc_name: app.on_escalate_bundle_alert(bid, pn),
                    "warn",
                    font=FONT_SMALL_B,
                    padx=10,
                    pady=3,
                ).pack(side="left", padx=(0, 6))
            app.make_button(
                app._apps_alert_btns,
                "Скрыть",
                lambda key=(b_id or proc_name): app.on_dismiss_bundle_alert(key),
                "neutral",
                font=FONT_SMALL_B,
                padx=8,
                pady=3,
            ).pack(side="left")
            if not app._apps_alert_card.winfo_manager():
                app._apps_alert_card.pack(fill="x", pady=(0, 6), before=app._apps_canvas.master)
        else:
            if app._apps_alert_card.winfo_manager():
                app._apps_alert_card.pack_forget()

    needle = app.apps_search_var.get().strip().lower() if hasattr(app, "apps_search_var") else ""
    running_only = bool(app.apps_running_only_var.get()) if hasattr(app, "apps_running_only_var") else True
    groups_matched = [
        g
        for g in groups_all
        if not needle
        or needle in str(g.get("name") or "").lower()
        or needle in str(g.get("root_exe") or "").lower()
        or needle in str(g.get("publisher") or "").lower()
        or any(needle in str(p).lower() for p in (g.get("processes") or ()))
        or any(needle in str(d).lower() for d in (g.get("domains") or ()))
    ]
    groups_matched.sort(key=lambda g: (0 if g.get("running") else 1, str(g.get("name") or "").lower(), str(g.get("root_exe") or "")))

    custom_matched = [
        it
        for it in custom_all
        if not needle
        or needle in str(it.get("name") or "").lower()
        or any(needle in str(p).lower() for p in (it.get("processes") or ()))
    ]
    custom_matched.sort(key=lambda x: (0 if x.get("running") else 1, str(x.get("name") or "").lower()))

    any_running = any(g.get("running") for g in groups_all) or any(c.get("running") for c in custom_all)
    if running_only and not needle:
        if any_running:
            interacted = getattr(app, "_interacted_app_groups", ())
            groups = [
                g
                for g in groups_matched
                if g.get("running")
                or str(g.get("route_mode") or "auto") != "auto"
                or str(g.get("root_exe") or "").strip().lower() in interacted
            ]
            custom_items = [
                c for c in custom_matched if c.get("running") or bool(c.get("pinned"))
            ]
        else:
            # Keep bounded fallback when monitoring is idle or in headless tests without running processes.
            groups = groups_matched[:25]
            custom_items = custom_matched[:25]
    else:
        groups = groups_matched if needle else groups_matched[:40]
        custom_items = custom_matched

    hidden_groups_count = max(0, len(groups_matched) - len(groups))

    sig = (
        tuple(
            (
                str(g.get("root_exe")),
                str(g.get("route_mode") or "auto"),
                bool(g.get("running")),
                tuple(sorted(str(x) for x in (g.get("running_processes") or ()))),
                tuple(sorted(str(x) for x in (g.get("processes") or ()))),
                tuple(sorted(str(x) for x in (g.get("domains") or ()))),
                str(g.get("publisher") or ""),
                bool(g.get("has_raw_sockets")),
            )
            for g in groups
        ),
        tuple(
            (
                str(i.get("id")),
                str(i.get("mode")),
                bool(i.get("pinned")),
                bool(i.get("running")),
                tuple(sorted(str(x) for x in (i.get("running_processes") or ()))),
            )
            for i in custom_items
        ),
        needle,
        running_only,
        hidden_groups_count,
    )
    if getattr(app, "_last_apps_render_sig", None) == sig:
        return
    app._last_apps_render_sig = sig

    prev_y = 0.0
    if hasattr(app, "_apps_canvas"):
        try:
            prev_y = float(app._apps_canvas.yview()[0])
        except tk.TclError:
            prev_y = 0.0

    if not hasattr(app, "_app_group_widgets"):
        app._app_group_widgets = {}
    app._app_group_widgets.clear()

    for w in app.apps_list_frame.winfo_children():
        w.destroy()

    if not groups and not custom_items:
        empty_msg = (
            "Совпадений не найдено."
            if needle
            else "Нет запущенных программ. Включите историю или снимите фильтр «Только запущенные»."
            if (running_only and hidden_groups_count > 0)
            else "Пока нет наблюдаемых групп приложений — откройте программу или включите мониторинг."
        )
        tk.Label(app.apps_list_frame, text=empty_msg, bg=BG, fg=MUTED, font=FONT_SMALL, pady=18).pack(fill="x")
        if running_only and hidden_groups_count > 0 and not needle:
            app.make_button(
                app.apps_list_frame,
                f"Показать историю (+{hidden_groups_count})",
                lambda: app.apps_running_only_var.set(False),
                "neutral",
                font=FONT_SMALL_B,
                padx=10,
                pady=4,
            ).pack(pady=(0, 12))
        _sync_apps_scrollregion(app, restore_y=0.0)
        return

    for grp in groups:
        root_exe = str(grp.get("root_exe") or "")
        root_name = str(grp.get("root_name") or root_exe)
        name = str(grp.get("name") or root_name)
        mode = str(grp.get("route_mode") or "auto").strip().lower()
        if mode not in _APP_GROUP_MODE_LABELS:
            mode = "auto"
        running = bool(grp.get("running"))
        run_procs = list(grp.get("running_processes") or ())
        procs = list(grp.get("processes") or ())
        domains = list(grp.get("domains") or ())
        publisher = str(grp.get("publisher") or "").strip()
        has_raw = bool(grp.get("has_raw_sockets"))

        card_wrap = tk.Frame(
            app.apps_list_frame,
            bg=CARD,
            highlightthickness=1,
            highlightbackground=PILL_ACTIVE_BORDER if running else BORDER,
        )
        card_wrap.pack(fill="x", padx=6, pady=3)
        body = card_wrap

        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x", padx=12, pady=7)

        info_col = tk.Frame(row, bg=CARD)
        info_col.pack(side="left", fill="x", expand=True)

        title_line = tk.Frame(info_col, bg=CARD)
        title_line.pack(fill="x")
        tk.Label(title_line, text=f"{name} ({root_name})", bg=CARD, fg=FG, font=FONT_UI_B, anchor="w").pack(side="left")

        if running:
            run_txt = f"● запущено ({', '.join(run_procs[:2])})" if run_procs else "● запущено"
            tk.Label(title_line, text=run_txt, bg=OK_BG, fg=OK_TEXT, font=FONT_MICRO, padx=6, pady=1).pack(
                side="left", padx=(6, 0)
            )
        else:
            tk.Label(title_line, text="○ в истории", bg=CARD_ALT, fg=MUTED, font=FONT_MICRO, padx=6, pady=1).pack(
                side="left", padx=(6, 0)
            )

        tk.Label(
            title_line,
            text=_APP_GROUP_MODE_LABELS.get(mode, mode),
            bg=PILL_ACTIVE_BG if mode != "auto" else INPUT,
            fg=LAVENDER if mode != "auto" else FG_SOFT,
            font=FONT_MICRO,
            padx=6,
            pady=1,
        ).pack(side="left", padx=(6, 0))

        if publisher:
            tk.Label(
                title_line,
                text=f"Издатель: {publisher}",
                bg=INPUT,
                fg=FG_SOFT,
                font=FONT_MICRO,
                padx=6,
                pady=1,
            ).pack(side="left", padx=(6, 0))

        if has_raw:
            tk.Label(
                title_line,
                text="⚡ Raw IP/UDP",
                bg=WARN_BG,
                fg=WARN_TEXT,
                font=FONT_MICRO,
                padx=6,
                pady=1,
            ).pack(side="left", padx=(6, 0))

        proc_preview = ", ".join(procs[:5]) + (f" (+{len(procs) - 5})" if len(procs) > 5 else "")
        dom_preview = (
            ", ".join(domains[:5]) + (f" (+{len(domains) - 5})" if len(domains) > 5 else "")
            if domains
            else "пока не наблюдались"
        )
        sub_parts = []
        if proc_preview:
            sub_parts.append(f"Процессы: {proc_preview}")
        sub_parts.append(f"Домены: {dom_preview}")
        tk.Label(
            info_col,
            text="  •  ".join(sub_parts),
            bg=CARD,
            fg=MUTED,
            font=FONT_MICRO,
            anchor="w",
        ).pack(fill="x", pady=(3, 0))

        btn_col = tk.Frame(row, bg=CARD)
        btn_col.pack(side="right", padx=(10, 0))
        fix_btn = app.make_button(
            btn_col,
            "Починить программу",
            lambda exe=root_exe, gn=name: app.on_fix_app_group(exe, group_name=gn),
            "cyan_ghost",
            font=FONT_MICRO,
            padx=8,
            pady=3,
            tooltip="Подобрать обход для группы приложений (direct → DNS → DPI → VPN).",
        )
        fix_btn.pack(side="left", padx=(0, 6))

        mode_btns: dict[str, Any] = {}
        for m_key, m_lbl, m_tip in APP_GROUP_MODE_DEFS:
            active = m_key == mode
            mb = app.make_button(
                btn_col,
                m_lbl,
                lambda exe=root_exe, mk=m_key, gn=name: app.on_set_app_group_route_mode(exe, mk, group_name=gn),
                "pill_active" if active else "neutral",
                font=FONT_MICRO,
                padx=7,
                pady=3,
                tooltip=m_tip,
            )
            mb.pack(side="left", padx=2)
            mode_btns[m_key] = mb

        app._app_group_widgets[root_exe] = {
            "card": card_wrap,
            "fix_btn": fix_btn,
            "mode_buttons": mode_btns,
            "mode": mode,
            "processes": procs,
            "domains": domains,
            "publisher": publisher,
            "has_raw_sockets": has_raw,
        }

    if custom_items:
        tk.Label(
            app.apps_list_frame,
            text="Пользовательские профили (.exe)",
            bg=BG,
            fg=MUTED,
            font=FONT_SMALL_B,
            anchor="w",
        ).pack(fill="x", padx=10, pady=(10, 2))
        custom_mode_defs: tuple[tuple[str, str], ...] = (
            ("direct_clean", "Напрямую"),
            ("direct_dpi", "DPI"),
            ("tcp_vpn_udp_direct", "TCP→VPN"),
            ("vpn", "VPN"),
        )
        for item in custom_items:
            bid = str(item.get("id") or "")
            name = str(item.get("name") or bid)
            mode = str(item.get("mode") or "direct_clean")
            pinned = bool(item.get("pinned"))
            running = bool(item.get("running"))
            run_procs = list(item.get("running_processes") or [])
            procs = list(item.get("processes") or [])
            is_game = str(item.get("category") or "") == "game" or bool(item.get("vpn_required"))

            card_wrap = tk.Frame(
                app.apps_list_frame,
                bg=CARD,
                highlightthickness=1,
                highlightbackground=PILL_ACTIVE_BORDER if running else BORDER,
            )
            card_wrap.pack(fill="x", padx=6, pady=3)
            body = card_wrap
            row = tk.Frame(body, bg=CARD)
            row.pack(fill="x", padx=12, pady=7)

            info_col = tk.Frame(row, bg=CARD)
            info_col.pack(side="left", fill="x", expand=True)
            title_line = tk.Frame(info_col, bg=CARD)
            title_line.pack(fill="x")
            tk.Label(title_line, text=name, bg=CARD, fg=FG, font=FONT_UI_B, anchor="w").pack(side="left")
            if running:
                tk.Label(
                    title_line,
                    text=f"● запущено ({', '.join(run_procs[:2])})",
                    bg=OK_BG,
                    fg=OK_TEXT,
                    font=FONT_MICRO,
                    padx=6,
                    pady=1,
                ).pack(side="left", padx=(6, 0))
            tk.Label(
                info_col,
                text=", ".join(procs[:4]) + ("…" if len(procs) > 4 else ""),
                bg=CARD,
                fg=MUTED,
                font=FONT_MICRO,
                anchor="w",
            ).pack(fill="x", pady=(2, 0))

            btn_col = tk.Frame(row, bg=CARD)
            btn_col.pack(side="right", padx=(10, 0))
            app.make_button(
                btn_col,
                "Починить программу",
                lambda b_id=bid: app.on_find_best_bypass_bundle(b_id),
                "cyan_ghost",
                font=FONT_MICRO,
                padx=7,
                pady=3,
            ).pack(side="left", padx=(0, 4))
            for m_key, m_lbl in custom_mode_defs:
                app.make_button(
                    btn_col,
                    m_lbl,
                    lambda b_id=bid, b_name=name, mk=m_key, ig=is_game: _on_select_bundle_mode(app, b_id, b_name, mk, ig),
                    "pill_active" if m_key == mode else "neutral",
                    font=FONT_MICRO,
                    padx=7,
                    pady=3,
                ).pack(side="left", padx=2)
            app.make_button(
                btn_col,
                "📌" if not pinned else "✕ 📌",
                lambda b_id=bid, target=(not pinned): app.on_toggle_bundle_pin(b_id, target),
                "warn" if pinned else "ghost",
                font=FONT_MICRO,
                padx=6,
                pady=3,
            ).pack(side="left", padx=(4, 0))
            app.make_button(
                btn_col,
                "✕",
                lambda b_id=bid: app.on_remove_custom_bundle(b_id),
                "ghost",
                font=FONT_MICRO,
                padx=6,
                pady=3,
                tooltip="Удалить свой профиль",
            ).pack(side="left", padx=(2, 0))

    if hidden_groups_count > 0:
        footer = tk.Frame(app.apps_list_frame, bg=BG)
        footer.pack(fill="x", padx=8, pady=(6, 10))
        if running_only:
            app.make_button(
                footer,
                f"Показать историю (+{hidden_groups_count})",
                lambda: app.apps_running_only_var.set(False),
                "neutral",
                font=FONT_SMALL_B,
                padx=10,
                pady=3,
            ).pack(side="left")
        else:
            tk.Label(
                footer,
                f"Показаны первые {len(groups)} из {len(groups_matched)} — используйте поиск",
                bg=BG,
                fg=MUTED,
                font=FONT_SMALL,
                anchor="w",
            ).pack(side="left")

    _sync_apps_scrollregion(app)
    app.after_idle(lambda y=prev_y: _sync_apps_scrollregion(app, restore_y=y))


def _on_select_bundle_mode(app: Any, bundle_id: str, bundle_name: str, mode: str, is_game: bool) -> None:
    if mode == "vpn" and is_game and hasattr(app, "backend") and hasattr(app.backend, "check_vpn_udp_reachability"):
        def _apply_checked(chk: dict[str, Any]) -> None:
            if not chk.get("ok"):
                reason = str(chk.get("reason") or "Нет активного UDP-маршрута VPN")
                proceed = messagebox.askyesno(
                    "Предупреждение VPN для игры",
                    f"{reason}\n\nВсё равно перевести и закрепить «{bundle_name}» через VPN?",
                )
                if not proceed:
                    return
            app.on_set_bundle_mode(bundle_id, mode, pinned=True)

        def _worker() -> None:
            try:
                chk = app.backend.check_vpn_udp_reachability()
            except Exception:
                chk = {"ok": True}
            if hasattr(app, "_post"):
                app._post(_apply_checked, chk)
            else:
                app.after(0, lambda c=chk: _apply_checked(c))

        threading.Thread(target=_worker, name="gui-vpn-udp-chk", daemon=True).start()
        return
    app.on_set_bundle_mode(bundle_id, mode, pinned=True)


def open_add_bundle_dialog(app: Any) -> None:
    """Open modal dialog to add a custom application/game bundle."""
    dlg = tk.Toplevel(app)
    dlg.title("Добавить программу или игру")
    dlg.configure(bg=BG)
    dlg.geometry("460x260")
    dlg.transient(app)
    dlg.grab_set()

    tk.Label(dlg, text="Название программы или игры:", bg=BG, fg=FG_SOFT, font=FONT_SMALL_B, anchor="w").pack(
        fill="x", padx=16, pady=(14, 3)
    )
    name_var = tk.StringVar()
    app.make_entry(dlg, name_var, 40).pack(fill="x", padx=16, ipady=3)

    tk.Label(dlg, text=".exe процессы (через запятую, например game.exe, launcher.exe):", bg=BG, fg=FG_SOFT, font=FONT_SMALL_B, anchor="w").pack(
        fill="x", padx=16, pady=(10, 3)
    )
    procs_var = tk.StringVar()
    app.make_entry(dlg, procs_var, 40).pack(fill="x", padx=16, ipady=3)

    tk.Label(dlg, text="Начальный режим (по умолчанию подберётся автоматически):", bg=BG, fg=FG_SOFT, font=FONT_SMALL_B, anchor="w").pack(
        fill="x", padx=16, pady=(10, 3)
    )
    mode_var = tk.StringVar(value="direct_clean")
    ttk.Combobox(dlg, textvariable=mode_var, values=("direct_clean", "direct_dpi", "tcp_vpn_udp_direct", "vpn"), state="readonly").pack(
        fill="x", padx=16
    )

    btn_row = tk.Frame(dlg, bg=BG)
    btn_row.pack(fill="x", padx=16, pady=16)

    def _save() -> None:
        nm = name_var.get().strip()
        pr = procs_var.get().strip()
        if not nm or not pr:
            messagebox.showwarning("Недостаточно данных", "Укажите название и хотя бы один .exe процесс.", parent=dlg)
            return
        dlg.destroy()
        app.on_add_custom_bundle(nm, pr, mode_var.get())

    app.make_button(btn_row, "Добавить", _save, "hero", font=FONT_SMALL_B, padx=14, pady=5).pack(side="right", padx=(6, 0))
    app.make_button(btn_row, "Отмена", dlg.destroy, "neutral", font=FONT_SMALL, padx=10, pady=5).pack(side="right")
