"""DNS & SmartDNS pool tab (`DNS`) for netdoctor v2."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any

from netdoctor.ui.theme import (
    ACCENT,
    BG,
    BORDER,
    CARD,
    CARD_ALT,
    FG,
    FONT_H2,
    FONT_HERO,
    FONT_MICRO,
    FONT_SMALL,
    FONT_SMALL_B,
    FONT_UI_B,
    INFO_BG,
    LAVENDER,
    MUTED,
)
from netdoctor.ui.widgets import AnimatedToggle


def build_dns_tab(app: Any) -> None:
    """Build two-section DNS tab: Section 1 (DoH for DPI bypass) and Section 2 (SmartDNS pool)."""
    tab = app.tab_dns
    hdr = tk.Frame(tab, bg=BG)
    hdr.pack(fill="x", pady=(2, 8))

    app._dns_hdr_right = tk.Frame(hdr, bg=BG)
    app._dns_hdr_right.pack(side="right", anchor="n", padx=(10, 0), pady=(2, 0))
    app.active_dns_pill = tk.Label(
        app._dns_hdr_right,
        text="DoH: Авто",
        bg=INFO_BG,
        fg=ACCENT,
        font=FONT_SMALL_B,
        padx=9,
        pady=4,
    )
    app.active_dns_pill.pack(side="left")

    hdr_left = tk.Frame(hdr, bg=BG)
    hdr_left.pack(side="left", fill="x", expand=True)
    tk.Label(hdr_left, text="DNS и SmartDNS", bg=BG, fg=FG, font=FONT_HERO, anchor="w").pack(anchor="w")
    sub_lbl = tk.Label(
        hdr_left,
        text="Защищённый DoH для обхода подмены DNS и пул SmartDNS-прокси для геоблокированных сервисов.",
        bg=BG,
        fg=MUTED,
        font=FONT_SMALL,
        anchor="w",
        justify="left",
    )
    sub_lbl.pack(fill="x", anchor="w", pady=(2, 0))
    app._bind_responsive_wrap(sub_lbl, min_wrap=220, pad=16)

    wrap = tk.Frame(tab, bg=BG, highlightthickness=1, highlightbackground=BORDER)
    wrap.pack(fill="both", expand=True)

    app.dns_canvas = tk.Canvas(wrap, bg=BG, highlightthickness=0)
    dns_vsb = ttk.Scrollbar(wrap, orient="vertical", command=app.dns_canvas.yview)
    app.dns_canvas.configure(yscrollcommand=dns_vsb.set)
    dns_vsb.pack(side="right", fill="y")
    app.dns_canvas.pack(side="left", fill="both", expand=True)

    app.dns_grid_frame = tk.Frame(app.dns_canvas, bg=BG)
    app._dns_window_id = app.dns_canvas.create_window((0, 0), window=app.dns_grid_frame, anchor="nw")
    app.dns_grid_frame.bind(
        "<Configure>",
        lambda _e: app.dns_canvas.configure(scrollregion=app.dns_canvas.bbox("all")),
    )
    app.dns_canvas.bind(
        "<Configure>",
        lambda e: app.dns_canvas.itemconfigure(app._dns_window_id, width=e.width),
    )
    app.dns_canvas.bind("<MouseWheel>", app._on_dns_mousewheel)
    app.dns_grid_frame.bind("<MouseWheel>", app._on_dns_mousewheel)
    app.dns_canvas.bind("<Enter>", lambda _e: app.dns_canvas.bind_all("<MouseWheel>", app._on_dns_mousewheel))
    app.dns_canvas.bind("<Leave>", lambda _e: app.dns_canvas.unbind_all("<MouseWheel>"))

    # ---------------- Section 1: Protected DoH (DPI bypass) ----------------
    sec1 = tk.Frame(app.dns_grid_frame, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    sec1.pack(fill="x", padx=8, pady=(8, 8))

    s1_hdr = tk.Frame(sec1, bg=CARD)
    s1_hdr.pack(fill="x", padx=12, pady=(10, 4))
    tk.Label(s1_hdr, text="Секция 1 — Защищённый DoH (для DPI-обхода)", bg=CARD, fg=ACCENT, font=FONT_H2, anchor="w").pack(
        side="left"
    )
    app.roll_base_dns_btn = app.make_button(
        s1_hdr, "Перепроверить DoH", app.on_roll_base_dns, "cyan_ghost", font=FONT_SMALL_B, padx=10, pady=4
    )
    app.roll_base_dns_btn.pack(side="right")

    s1_mode = tk.Frame(sec1, bg=CARD)
    s1_mode.pack(fill="x", padx=12, pady=(2, 6))
    app.dns_mode_auto_btn = app.make_button(
        s1_mode,
        "Авто (чистые без фильтрации)",
        lambda: app.on_set_dns_mode("auto"),
        "pill_active",
        font=FONT_SMALL_B,
        padx=9,
        pady=3,
    )
    app.dns_mode_auto_btn.pack(side="left", padx=(0, 6))
    app.dns_mode_manual_btn = app.make_button(
        s1_mode,
        "Ручной выбор",
        lambda: app.on_set_dns_mode("manual"),
        "neutral",
        font=FONT_SMALL_B,
        padx=9,
        pady=3,
    )
    app.dns_mode_manual_btn.pack(side="left", padx=(0, 10))
    app.doh_status_lbl = tk.Label(sec1, text="Активный DoH: —", bg=CARD, fg=FG, font=FONT_SMALL_B, anchor="w")
    app.doh_status_lbl.pack(fill="x", padx=12, pady=(0, 6))
    app._bind_responsive_wrap(app.doh_status_lbl, min_wrap=220, pad=24)

    custom_row = tk.Frame(sec1, bg=CARD_ALT, highlightthickness=1, highlightbackground=BORDER)
    custom_row.pack(fill="x", padx=12, pady=(0, 8))
    c_row1 = tk.Frame(custom_row, bg=CARD_ALT)
    c_row1.pack(fill="x", padx=8, pady=(5, 2))
    tk.Label(c_row1, text="Свой DNS:", bg=CARD_ALT, fg=MUTED, font=FONT_MICRO).pack(side="left", padx=(0, 6))
    tk.Label(c_row1, text="Имя", bg=CARD_ALT, fg=MUTED, font=FONT_MICRO).pack(side="left", padx=(0, 3))
    app.custom_dns_name_var = tk.StringVar()
    app.make_entry(c_row1, app.custom_dns_name_var, 10).pack(side="left", fill="x", expand=True, padx=(0, 8), ipady=2)
    tk.Label(c_row1, text="IP", bg=CARD_ALT, fg=MUTED, font=FONT_MICRO).pack(side="left", padx=(0, 3))
    app.custom_dns_ip_var = tk.StringVar()
    app.make_entry(c_row1, app.custom_dns_ip_var, 11).pack(side="left", fill="x", expand=True, ipady=2)

    c_row2 = tk.Frame(custom_row, bg=CARD_ALT)
    c_row2.pack(fill="x", padx=8, pady=(2, 5))
    app.make_button(
        c_row2, "+ Добавить DNS", app.on_add_custom_dns, "primary", font=FONT_MICRO, padx=8, pady=3
    ).pack(side="right", padx=(6, 0))
    tk.Label(c_row2, text="DoH URL", bg=CARD_ALT, fg=MUTED, font=FONT_MICRO).pack(side="left", padx=(0, 4))
    app.custom_dns_desc_var = tk.StringVar()
    app.make_entry(c_row2, app.custom_dns_desc_var, 12).pack(side="left", fill="x", expand=True, ipady=2)

    app.doh_grid_frame = tk.Frame(sec1, bg=CARD)
    app.doh_grid_frame.pack(fill="x", padx=8, pady=(0, 10))

    # ---------------- Section 2: SmartDNS Proxy Pool (Geoblocks) ----------------
    sec2 = tk.Frame(app.dns_grid_frame, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    sec2.pack(fill="x", padx=8, pady=(0, 10))

    s2_hdr = tk.Frame(sec2, bg=CARD)
    s2_hdr.pack(fill="x", padx=12, pady=(10, 4))
    tk.Label(
        s2_hdr,
        text="Пул SmartDNS-прокси (геоблоки: ИИ, Spotify и др.)",
        bg=CARD,
        fg=LAVENDER,
        font=FONT_H2,
        anchor="w",
    ).pack(side="left")
    app.recheck_smartdns_btn = app.make_button(
        s2_hdr, "Перепроверить пул SmartDNS", app.on_recheck_smartdns_pool, "primary", font=FONT_SMALL_B, padx=10, pady=4
    )
    app.recheck_smartdns_btn.pack(side="right")

    s2_ctrl = tk.Frame(sec2, bg=CARD)
    s2_ctrl.pack(fill="x", padx=12, pady=(2, 6))
    app.smartdns_enabled_var = tk.BooleanVar(value=True)
    app.smartdns_enabled_toggle = AnimatedToggle(
        s2_ctrl, variable=app.smartdns_enabled_var, command=app.on_toggle_smartdns_enabled, bg=CARD, width=38, height=18
    )
    app.smartdns_enabled_toggle.pack(side="left", padx=(0, 8))
    tk.Label(s2_ctrl, text="Использовать SmartDNS перед VPN", bg=CARD, fg=FG, font=FONT_UI_B).pack(side="left")
    app.smartdns_status_lbl = tk.Label(s2_ctrl, text="", bg=CARD, fg=MUTED, font=FONT_SMALL, anchor="e")
    app.smartdns_status_lbl.pack(side="right", fill="x", expand=True)

    app.smartdns_pool_frame = tk.Frame(sec2, bg=CARD)
    app.smartdns_pool_frame.pack(fill="x", padx=8, pady=(0, 10))
