"""Safe Windows helpers for extracting 32x32 PNG app icons and human-readable names from executables."""

from __future__ import annotations

import ctypes
import os
import re
import struct
import sys
import threading
import zlib
from ctypes import wintypes
from pathlib import Path

from netdoctor.core.app_graph import SYSTEM_SHELL_PROCESSES

KNOWN_APP_NAMES: dict[str, str] = {
    "upc.exe": "Ubisoft Connect",
    "msedge.exe": "Microsoft Edge",
    "cs2.exe": "Counter-Strike 2",
    "pathofexilesteam.exe": "Path of Exile",
    "discord.exe": "Discord",
    "telegram.exe": "Telegram",
    "steam.exe": "Steam",
    "qbittorrent.exe": "qBittorrent",
    "chrome.exe": "Google Chrome",
    "firefox.exe": "Mozilla Firefox",
    "brave.exe": "Brave",
    "opera.exe": "Opera",
    "browser.exe": "Яндекс Браузер",
    "code.exe": "VS Code",
    "spotify.exe": "Spotify",
    "obs64.exe": "OBS Studio",
    "epicgameslauncher.exe": "Epic Games Launcher",
    "battle.net.exe": "Battle.net",
    "dota2.exe": "Dota 2",
    "valorant.exe": "VALORANT",
    "whatsapp.exe": "WhatsApp",
    "viber.exe": "Viber",
}

_EXTRA_SYSTEM_PROCESSES: frozenset[str] = frozenset(
    {
        "searchhost.exe",
        "widgets.exe",
        "widgetservice.exe",
        "backgroundtaskhost.exe",
        "smartscreen.exe",
        "msmpeng.exe",
        "ctfmon.exe",
        "dwm.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "textinputhost.exe",
        "systemsettings.exe",
        "securityhealthsystray.exe",
        "securityhealthservice.exe",
        "applicationframehost.exe",
        "fontdrvhost.exe",
        "lsass.exe",
        "searchindexer.exe",
        "compattelrunner.exe",
        "musnotification.exe",
        "microsoftedgeupdate.exe",
        "usocoreworker.exe",
        "sihclient.exe",
        "devicecensus.exe",
    }
)

_GENERIC_NAMES: frozenset[str] = frozenset(
    {
        "application",
        "client",
        "bootstrap",
        "bootstrapper",
        "launcher",
        "setup",
        "installer",
        "updater",
        "update",
        "app",
        "main",
    }
)

_CLEAN_SUFFIX_RE = re.compile(
    r"\s+(?:update|updater|bootstrap|bootstrapper|installer)\b\.?$",
    re.IGNORECASE,
)

_CACHE_LOCK = threading.Lock()
_ICON_CACHE: dict[tuple[str, int], bytes | None] = {}
_NAME_CACHE: dict[tuple[str, int], str] = {}

_BI_RGB = 0
_DIB_RGB_COLORS = 0


def _encode_rgba_png(width: int, height: int, rgba: bytes) -> bytes:
    """Minimal stdlib RGBA -> PNG encoder (no Pillow dependency)."""
    stride = width * 4
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        dst_off = y * (stride + 1)
        raw[dst_off] = 0  # filter type None
        src_off = y * stride
        raw[dst_off + 1 : dst_off + 1 + stride] = rgba[src_off : src_off + stride]

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype)
        crc = zlib.crc32(data, crc) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _file_cache_key(exe_path: str) -> tuple[str, int] | None:
    raw = str(exe_path or "").strip()
    if not raw:
        return None
    try:
        st = os.stat(raw)
    except OSError:
        return None
    return (os.path.normcase(os.path.abspath(raw)), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))


class _ICONINFO(ctypes.Structure):
    _fields_ = [
        ("fIcon", wintypes.BOOL),
        ("xHotspot", wintypes.DWORD),
        ("yHotspot", wintypes.DWORD),
        ("hbmMask", wintypes.HBITMAP),
        ("hbmColor", wintypes.HBITMAP),
    ]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


def _extract_icon_png_win32(exe_path: str, size: int = 32) -> bytes | None:
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32
    gdi32 = ctypes.windll.gdi32

    user32.PrivateExtractIconsW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HICON),
        ctypes.POINTER(wintypes.UINT),
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.PrivateExtractIconsW.restype = wintypes.UINT
    shell32.ExtractIconExW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HICON),
        ctypes.POINTER(wintypes.HICON),
        wintypes.UINT,
    ]
    shell32.ExtractIconExW.restype = wintypes.UINT
    user32.GetIconInfo.argtypes = [wintypes.HICON, ctypes.POINTER(_ICONINFO)]
    user32.GetIconInfo.restype = wintypes.BOOL
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.GetDIBits.argtypes = [
        wintypes.HDC,
        wintypes.HBITMAP,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(_BITMAPINFO),
        wintypes.UINT,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int

    hicon = wintypes.HICON()
    icon_id = wintypes.UINT(0)
    extracted = user32.PrivateExtractIconsW(
        exe_path, 0, size, size, ctypes.byref(hicon), ctypes.byref(icon_id), 1, 0
    )
    if not extracted or not hicon.value:
        h_large = wintypes.HICON()
        h_small = wintypes.HICON()
        cnt = shell32.ExtractIconExW(exe_path, 0, ctypes.byref(h_large), ctypes.byref(h_small), 1)
        if cnt > 0 and h_large.value:
            hicon = h_large
            if h_small.value:
                user32.DestroyIcon(h_small)
        elif cnt > 0 and h_small.value:
            hicon = h_small
        else:
            return None

    icon_info = _ICONINFO()
    hdc = None
    try:
        if not user32.GetIconInfo(hicon, ctypes.byref(icon_info)):
            return None
        hdc = user32.GetDC(None)
        if not hdc:
            return None

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = size
        bmi.bmiHeader.biHeight = -size  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = _BI_RGB

        buf_size = size * size * 4
        color_buf = (ctypes.c_ubyte * buf_size)()
        if icon_info.hbmColor:
            rows = gdi32.GetDIBits(hdc, icon_info.hbmColor, 0, size, color_buf, ctypes.byref(bmi), _DIB_RGB_COLORS)
            if rows != size:
                return None
        else:
            return None

        bgra = bytearray(color_buf)
        has_alpha = any(bgra[i] != 0 for i in range(3, buf_size, 4))
        if not has_alpha and icon_info.hbmMask:
            mask_buf = (ctypes.c_ubyte * buf_size)()
            mask_rows = gdi32.GetDIBits(hdc, icon_info.hbmMask, 0, size, mask_buf, ctypes.byref(bmi), _DIB_RGB_COLORS)
            if mask_rows == size:
                for i in range(0, buf_size, 4):
                    bgra[i + 3] = 0 if mask_buf[i] != 0 else 255
            else:
                for i in range(3, buf_size, 4):
                    bgra[i] = 255

        rgba = bytearray(buf_size)
        for i in range(0, buf_size, 4):
            rgba[i] = bgra[i + 2]
            rgba[i + 1] = bgra[i + 1]
            rgba[i + 2] = bgra[i]
            rgba[i + 3] = bgra[i + 3]
        return _encode_rgba_png(size, size, bytes(rgba))
    except Exception:  # noqa: BLE001
        return None
    finally:
        if icon_info.hbmColor:
            gdi32.DeleteObject(icon_info.hbmColor)
        if icon_info.hbmMask:
            gdi32.DeleteObject(icon_info.hbmMask)
        if hdc:
            user32.ReleaseDC(None, hdc)
        if hicon.value:
            user32.DestroyIcon(hicon)


def has_exe_icon_fast(exe_path: str) -> bool:
    """Fast check without GDI icon extraction: False if missing or cached negative, True otherwise."""
    if sys.platform != "win32":
        return False
    key = _file_cache_key(exe_path)
    if key is None:
        return False
    with _CACHE_LOCK:
        if key in _ICON_CACHE:
            return _ICON_CACHE[key] is not None
    return True


def extract_exe_icon_png(exe_path: str, size: int = 32) -> bytes | None:
    """Extract a 32x32 RGBA PNG icon from a Windows executable with in-memory (path, mtime) caching."""
    if sys.platform != "win32":
        return None
    key = _file_cache_key(exe_path)
    if key is None:
        return None
    with _CACHE_LOCK:
        if key in _ICON_CACHE:
            return _ICON_CACHE[key]
    png = _extract_icon_png_win32(key[0], size=size)
    with _CACHE_LOCK:
        _ICON_CACHE[key] = png
    return png


def _clean_display_name(raw: str) -> str:
    s = str(raw or "").replace("\u00ae", "").replace("\u2122", "").strip()
    if s.lower().endswith(".exe"):
        s = s[:-4].strip()
    s = _CLEAN_SUFFIX_RE.sub("", s).strip()
    s = re.sub(r"\s+", " ", s).strip(" -_")
    return s


def _read_pe_version_name(exe_path: str) -> str:
    if sys.platform != "win32":
        return ""
    try:
        version_dll = ctypes.windll.version
        version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        version_dll.GetFileVersionInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        version_dll.GetFileVersionInfoW.restype = wintypes.BOOL
        version_dll.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT),
        ]
        version_dll.VerQueryValueW.restype = wintypes.BOOL

        handle = wintypes.DWORD(0)
        info_size = version_dll.GetFileVersionInfoSizeW(exe_path, ctypes.byref(handle))
        if not info_size:
            return ""
        buf = ctypes.create_string_buffer(info_size)
        if not version_dll.GetFileVersionInfoW(exe_path, 0, info_size, buf):
            return ""

        lang_pairs: list[tuple[int, int]] = []
        ptr = ctypes.c_void_p()
        length = wintypes.UINT(0)
        if version_dll.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(ptr), ctypes.byref(length)):
            raw_len = int(length.value)
            if ptr.value and raw_len >= 4:
                raw_bytes = ctypes.string_at(ptr.value, raw_len)
                for off in range(0, raw_len - 3, 4):
                    lang, cp = struct.unpack_from("<HH", raw_bytes, off)
                    lang_pairs.append((lang, cp))
        for fallback_pair in ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0419, 0x04B0), (0x0000, 0x04B0)):
            if fallback_pair not in lang_pairs:
                lang_pairs.append(fallback_pair)

        for field in ("ProductName", "FileDescription"):
            for lang, cp in lang_pairs:
                sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}"
                v_ptr = ctypes.c_void_p()
                v_len = wintypes.UINT(0)
                if version_dll.VerQueryValueW(buf, sub, ctypes.byref(v_ptr), ctypes.byref(v_len)):
                    if v_ptr.value and v_len.value > 0:
                        raw_val = ctypes.wstring_at(v_ptr.value, int(v_len.value)).rstrip("\x00")
                        cleaned = _clean_display_name(raw_val)
                        if cleaned and len(cleaned) >= 2 and cleaned.lower() not in _GENERIC_NAMES:
                            return cleaned
    except Exception:  # noqa: BLE001
        return ""
    return ""


def get_exe_display_name(exe_path: str, root_name: str = "") -> str:
    """Resolve a human-readable application name via fallback dictionary or PE Version Info."""
    base = (Path(root_name or exe_path).name or "").strip()
    low_base = base.lower()
    if low_base in KNOWN_APP_NAMES:
        return KNOWN_APP_NAMES[low_base]

    key = _file_cache_key(exe_path)
    if key is not None:
        with _CACHE_LOCK:
            if key in _NAME_CACHE:
                return _NAME_CACHE[key]
        pe_name = _read_pe_version_name(key[0])
        if pe_name:
            with _CACHE_LOCK:
                _NAME_CACHE[key] = pe_name
            return pe_name

    fallback = _clean_display_name(Path(base or exe_path).stem or base or exe_path)
    if key is not None and fallback:
        with _CACHE_LOCK:
            _NAME_CACHE[key] = fallback
    return fallback or base


def is_system_app(root_name: str, root_exe: str, publisher: str = "") -> bool:
    """Return True for obvious Windows system/background processes."""
    name_low = (Path(root_name or root_exe).name or "").strip().lower()
    if name_low in SYSTEM_SHELL_PROCESSES or name_low in _EXTRA_SYSTEM_PROCESSES:
        return True
    exe_norm = str(root_exe or "").strip().lower().replace("/", "\\")
    if exe_norm and (
        "\\windows\\system32\\" in exe_norm
        or "\\windows\\syswow64\\" in exe_norm
        or "\\windows\\systemapps\\" in exe_norm
        or "\\windows\\winsxs\\" in exe_norm
    ):
        return True
    return False
