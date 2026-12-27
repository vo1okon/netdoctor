# Third-Party Notices

Tako (package `netdoctor`) is licensed under the [MIT License](LICENSE). It orchestrates external upstream binaries, kernel drivers, and community lists as separate executables/assets without embedding copyleft source code in the Python library.

## External Binaries, Drivers & Lists

| Component | Upstream / Version | License | Role in Tako |
|---|---|---|---|
| `sing-box` (`sing-box.exe`) | `SagerNet/sing-box` `v1.14.4` | GPL-3.0-or-later (with non-endorsement / naming restriction) | External TUN, DNS, and multi-VPN proxy process invoked via `configs/sing-box.json` |
| `Xray-core` (`xray.exe`) | `XTLS/Xray-core` `v26.11.9` | MPL-2.0 | External local SOCKS5 Reality/XHTTP bridge process invoked via `configs/xray.json` |
| `zapret2` / `winws2` & `blockcheck2` | `bol-van/zapret-win-bundle` (`6b4375fa04f6`) | MIT (`zapret2`); Cygwin runtime (`cygwin1.dll`, `bash.exe`, `cygpath.exe`) under LGPL-3.0+ / GPL-3.0+ with Cygwin linking exception | External DPI desync engine (`bin/winws2.exe`) and analyzer scripts (`bin/blockcheck/`) |
| `WinDivert` (`WinDivert.dll`, `WinDivert64.sys`) | `basil00/Divert` (via `zapret-win-bundle`) | Dual-licensed LGPL-3.0-or-later / GPL-2.0-or-later | Windows packet capture/diversion driver used by `winws2.exe` |
| `Wintun` | WireGuard / Jason A. Donenfeld (embedded/loaded by `sing-box` TUN) | GPL-2.0 | Virtual Layer-3 TUN network adapter driver on Windows |
| `tg-ws-proxy` | `Flowseal/tg-ws-proxy` `v1.11.4` | MIT (`bin/tg-ws-proxy/LICENSE`) | External local Telegram MTProto WebSocket proxy subprocess |
| Seed lists, payload blobs & presets | `Flowseal/zapret-discord-youtube` `1.10.4` | MIT | Domain lists (`lists/*.txt`), fake payload blobs (`bin/files/*.bin`), reference presets (`presets/`) |
| `byedpi` (`ciadpi.exe`, optional legacy fallback) | `hufrea/byedpi` `v0.17.3` | MIT | Legacy optional fallback SOCKS5 DPI bypass utility (not bundled by default) |

### Additional Notes
- All pinned binary downloads and SHA-256 digests are recorded in `bin/manifest.json` and validated via `netdoctor fetch-bins --verify-only`.
- Corresponding source code for GPL/LGPL/MPL components is available from their respective upstream repositories listed above.

## Key Python Dependencies (`pyproject.toml`)

| Package | License |
|---|---|
| `fastapi` | MIT |
| `uvicorn` | BSD-3-Clause |
| `starlette` (transitive via `fastapi`) | BSD-3-Clause |
| `pydantic` | MIT |
| `httpx` | BSD-3-Clause |
| `h2` (optional extra `httpx[http2]`) | MIT |
| `socksio` (optional extra `httpx[socks]`) | BSD-3-Clause |
| `dnspython` | ISC |
| `pyyaml` | MIT |
| `typer` | MIT |
| `rich` | MIT |
| `psutil` | BSD-3-Clause |
| `cryptography` | Apache-2.0 OR BSD-3-Clause |
| `websockets` | BSD-3-Clause |
| `pywebview` | BSD-3-Clause |

## Key Frontend / JS Dependencies (`frontend/package.json`)

| Package | License |
|---|---|
| `react` | MIT |
| `react-dom` | MIT |
| `lucide-react` | ISC |
| `tailwindcss` | MIT |
| `vite` | MIT |
| `typescript` | Apache-2.0 |
