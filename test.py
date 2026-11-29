#!/usr/bin/env python3
"""
Port Scanner Pro v4 — اسکنر پورت حرفه‌ای
=========================================
CustomTkinter | Multi-Host | History | Tools | HTML Report

فقط روی شبکه‌های مجاز استفاده کنید.
"""

from __future__ import annotations

import csv
import json
import platform
import queue
import re
import socket
import ssl
import subprocess
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import customtkinter as ctk
except ImportError:
    raise SystemExit("pip install customtkinter")

# ── تم ──────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

C = {
    "accent": "#7c3aed", "accent_h": "#8b5cf6", "accent_d": "#6d28d9",
    "bg": "#08080d", "panel": "#0f0f18", "panel2": "#161622", "panel3": "#1c1c2e",
    "border": "#2d2d44", "text": "#f8fafc", "muted": "#94a3b8", "dim": "#64748b",
    "green": "#10b981", "red": "#f43f5e", "yellow": "#fbbf24", "cyan": "#22d3ee",
    "orange": "#fb923c", "pink": "#f472b6",
}

APP_DIR = Path(__file__).parent
SETTINGS_FILE = APP_DIR / "scanner_settings.json"
HISTORY_FILE = APP_DIR / "scan_history.json"
REPORTS_DIR = APP_DIR / "reports"

DEFAULT_TIMEOUT = 0.5
DEFAULT_THREADS = 150
MAX_PORT = 65535
VERSION = "4.0"

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 139, 143, 161, 443, 445,
    465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080,
    8443, 8888, 9090, 9200, 27017,
]
WEB_PORTS = [80, 443, 8000, 8080, 8443, 8888, 9000, 9090]
DB_PORTS = [1433, 1521, 3306, 5432, 6379, 27017, 9200, 11211]
REMOTE_PORTS = [22, 23, 3389, 5900, 5985, 5986]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

RISK_MAP = {
    21: "متوسط", 22: "بالا", 23: "بالا", 25: "متوسط", 53: "پایین",
    80: "پایین", 135: "بالا", 139: "بالا", 445: "بالا", 1433: "بالا",
    3306: "بالا", 3389: "بالا", 5432: "بالا", 5900: "بالا", 6379: "بالا",
    8080: "متوسط", 27017: "بالا",
}

PRESETS = {
    "پورت‌های رایج": ("list", TOP_PORTS),
    "وب": ("list", WEB_PORTS),
    "پایگاه‌داده": ("list", DB_PORTS),
    "دسترسی از راه دور": ("list", REMOTE_PORTS),
    "شناخته‌شده (1-1024)": ("range", (1, 1024)),
    "کامل (1-65535)": ("range", (1, 65535)),
    "لیست دستی": ("manual", None),
    "محدوده سفارشی": ("custom", None),
}


# ── ویجت‌ها ─────────────────────────────────────────────────────
class StatCard(ctk.CTkFrame):
    def __init__(self, master, icon: str, title: str, accent: str, **kw):
        super().__init__(master, fg_color=C["panel2"], corner_radius=12,
                         border_width=1, border_color=C["border"], **kw)
        ctk.CTkFrame(self, fg_color=accent, height=3, corner_radius=0).pack(fill="x")
        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=12, pady=10)
        top = ctk.CTkFrame(inner, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=icon, font=ctk.CTkFont(size=16)).pack(side="left")
        self._val = ctk.CTkLabel(top, text="—", font=ctk.CTkFont(size=20, weight="bold"))
        self._val.pack(side="right")
        ctk.CTkLabel(inner, text=title, font=ctk.CTkFont(size=10), text_color=C["muted"]).pack(anchor="w")

    def set(self, v: Any):
        self._val.configure(text=str(v))


class StatusPill(ctk.CTkFrame):
    STATES = {
        "idle": ("● آماده", C["dim"]),
        "scanning": ("● در حال اسکن", C["green"]),
        "paused": ("● مکث", C["yellow"]),
        "stopping": ("● توقف...", C["orange"]),
    }

    def __init__(self, master, **kw):
        super().__init__(master, fg_color=C["panel2"], corner_radius=20, **kw)
        self._dot = ctk.CTkLabel(self, text="●", font=ctk.CTkFont(size=10), text_color=C["dim"])
        self._dot.pack(side="left", padx=(10, 2), pady=4)
        self._lbl = ctk.CTkLabel(self, text="آماده", font=ctk.CTkFont(size=11), text_color=C["muted"])
        self._lbl.pack(side="left", padx=(0, 10), pady=4)

    def set_state(self, state: str):
        text, color = self.STATES.get(state, self.STATES["idle"])
        self._dot.configure(text_color=color)
        self._lbl.configure(text=text.replace("● ", ""))


# ── موتور اسکن ──────────────────────────────────────────────────
class ScanEngine:
    @staticmethod
    def resolve(host: str) -> str:
        return socket.gethostbyname(host.strip())

    @staticmethod
    def service(port: int) -> str:
        try:
            n = socket.getservbyport(port, "tcp")
            if n:
                return n
        except OSError:
            pass
        return SERVICE_MAP.get(port, "نامشخص")

    @staticmethod
    def risk(port: int) -> str:
        return RISK_MAP.get(port, "پایین")

    @staticmethod
    def grab_banner(sock: socket.socket, port: int) -> str:
        try:
            if port in (80, 8080, 8000, 8888, 8008):
                sock.send(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            elif port in (443, 8443):
                return ScanEngine._ssl_info(sock)
            else:
                sock.send(b"\r\n")
            sock.settimeout(0.8)
            data = sock.recv(256)
            txt = data.decode("utf-8", errors="replace").strip().replace("\r\n", " | ")
            return txt[:140] + ("..." if len(txt) > 140 else "")
        except OSError:
            return ""

    @staticmethod
    def _ssl_info(sock: socket.socket) -> str:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ss = ctx.wrap_socket(sock, server_hostname="localhost")
            ss.settimeout(1.0)
            cert = ss.getpeercert()
            if cert:
                subj = dict(x[0] for x in cert.get("subject", ()))
                return f"SSL: {subj.get('commonName', '—')}"
            ver = ss.version() or "TLS"
            return f"SSL: {ver}"
        except Exception:
            return "SSL: فعال"

    @staticmethod
    def reverse_dns(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, OSError):
            return "—"

    @staticmethod
    def ping(host: str, t: float = 1.5) -> bool:
        win = platform.system().lower() == "windows"
        try:
            r = subprocess.run(
                ["ping", "-n" if win else "-c", "1", "-w" if win else "-W",
                 str(int(t * 1000)) if win else str(int(t)), host],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=t + 2,
            )
            return r.returncode == 0
        except Exception:
            return False

    @staticmethod
    def local_ip() -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "127.0.0.1"

    @staticmethod
    def subnet_base(ip: str) -> str:
        parts = ip.split(".")
        return ".".join(parts[:3]) if len(parts) == 4 else "192.168.1"


# ── برنامه اصلی ─────────────────────────────────────────────────
class PortScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"Port Scanner Pro v{VERSION}")
        self.geometry("1180x860")
        self.minsize(1000, 740)
        self.configure(fg_color=C["bg"])

        # state
        self.scanning = False
        self.paused = False
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()
        self.pause_event.set()
        self.result_queue: queue.Queue = queue.Queue()

        self.total_ports = 0
        self.scanned_ports = 0
        self.open_count = 0
        self.closed_count = 0
        self.start_time = 0.0
        self.resolved_ip = ""
        self.target_host = ""
        self.host_queue: list[str] = []
        self.current_host_idx = 0

        self.results: list[dict] = []
        self.sort_state: dict = {}
        self.host_history: list[str] = []
        self.scan_history: list[dict] = []
        self.profiles: dict[str, dict] = {}

        self._load_data()
        REPORTS_DIR.mkdir(exist_ok=True)
        self._build_ui()
        self._bind_keys()
        self.after(50, self._poll_queue)
        self.after(1000, self._tick_clock)
        self._log("برنامه آماده است")

    # ══════════════════════════════════════════════════════════════
    # UI
    # ══════════════════════════════════════════════════════════════
    def _build_ui(self):
        self._build_header()
        self.tabs = ctk.CTkTabview(self, fg_color=C["panel"], segmented_button_fg_color=C["panel2"],
                                    segmented_button_selected_color=C["accent"],
                                    segmented_button_unselected_color=C["panel3"],
                                    text_color=C["text"])
        self.tabs.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        self.tabs.add("🔍  اسکن")
        self.tabs.add("📁  تاریخچه")
        self.tabs.add("🛠  ابزارها")
        self.tabs.add("ℹ  درباره")

        self._build_scan_tab(self.tabs.tab("🔍  اسکن"))
        self._build_history_tab(self.tabs.tab("📁  تاریخچه"))
        self._build_tools_tab(self.tabs.tab("🛠  ابزارها"))
        self._build_about_tab(self.tabs.tab("ℹ  درباره"))

    def _build_header(self):
        hdr = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=0, height=72)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        accent_line = ctk.CTkFrame(hdr, fg_color=C["accent"], height=2, corner_radius=0)
        accent_line.pack(fill="x", side="bottom")

        left = ctk.CTkFrame(hdr, fg_color="transparent")
        left.pack(side="left", padx=20, pady=10)
        ctk.CTkLabel(left, text="⚡ Port Scanner Pro", font=ctk.CTkFont(size=24, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(left, text="اسکن TCP  •  Multi-Host  •  Banner  •  SSL  •  Report",
                     font=ctk.CTkFont(size=11), text_color=C["muted"]).pack(anchor="w")

        right = ctk.CTkFrame(hdr, fg_color="transparent")
        right.pack(side="right", padx=16, pady=10)
        self.status_pill = StatusPill(right)
        self.status_pill.pack(side="right", padx=8)
        self.ip_lbl = ctk.CTkLabel(right, text="", font=ctk.CTkFont(size=11), text_color=C["cyan"])
        self.ip_lbl.pack(side="right", padx=8)
        self.clock_lbl = ctk.CTkLabel(right, text="", font=ctk.CTkFont(family="Consolas", size=11), text_color=C["dim"])
        self.clock_lbl.pack(side="right", padx=8)
        ctk.CTkButton(right, text="☀", width=34, height=34, corner_radius=8,
                      fg_color=C["panel2"], hover_color=C["border"], command=self._toggle_theme).pack(side="right", padx=4)

    def _build_scan_tab(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)

        # stats
        sr = ctk.CTkFrame(tab, fg_color="transparent")
        sr.grid(row=0, column=0, sticky="ew", pady=(8, 8))
        for i in range(6):
            sr.grid_columnconfigure(i, weight=1, uniform="s")
        self.cards = {
            "open": StatCard(sr, "🟢", "باز", C["green"]),
            "closed": StatCard(sr, "⚫", "بسته", C["dim"]),
            "progress": StatCard(sr, "📊", "پیشرفت", C["accent"]),
            "speed": StatCard(sr, "⚡", "پورت/ث", C["yellow"]),
            "eta": StatCard(sr, "⏱", "ETA", C["cyan"]),
            "host": StatCard(sr, "🎯", "میزبان", C["pink"]),
        }
        for i, card in enumerate(self.cards.values()):
            card.grid(row=0, column=i, sticky="nsew", padx=3)

        # settings panel
        sp = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        sp.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        sp.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(sp, text="تنظیمات اسکن", font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, columnspan=4, sticky="w", padx=16, pady=(12, 6))

        # hosts (multi-line)
        ctk.CTkLabel(sp, text="میزبان(ها):", text_color=C["muted"]).grid(row=1, column=0, sticky="nw", padx=(16, 8), pady=4)
        host_box = ctk.CTkFrame(sp, fg_color="transparent")
        host_box.grid(row=1, column=1, columnspan=3, sticky="ew", padx=(0, 16), pady=4)
        host_box.grid_columnconfigure(0, weight=1)
        self.host_text = ctk.CTkTextbox(host_box, height=52, fg_color=C["panel3"], border_color=C["border"],
                                         font=ctk.CTkFont(size=12))
        self.host_text.grid(row=0, column=0, sticky="ew")
        init_host = self.host_history[0] if self.host_history else "127.0.0.1"
        self.host_text.insert("1.0", init_host)
        hb = ctk.CTkFrame(host_box, fg_color="transparent")
        hb.grid(row=0, column=1, padx=(6, 0))
        for txt, cmd in [("local", lambda: self._set_host("127.0.0.1")),
                         ("LAN IP", self._set_lan_ip), ("Resolve", self._resolve_hosts),
                         ("Import", self._import_hosts)]:
            ctk.CTkButton(hb, text=txt, width=68, height=24, font=ctk.CTkFont(size=10),
                          fg_color=C["panel"], hover_color=C["border"], command=cmd).pack(pady=1)

        # row 2: preset + profile
        ctk.CTkLabel(sp, text="محدوده:", text_color=C["muted"]).grid(row=2, column=0, sticky="e", padx=(16, 8), pady=4)
        self.preset_var = tk.StringVar(value=list(PRESETS.keys())[0])
        ctk.CTkOptionMenu(sp, variable=self.preset_var, values=list(PRESETS.keys()), command=self._on_preset,
                          fg_color=C["panel3"], button_color=C["accent"], button_hover_color=C["accent_h"]).grid(
            row=2, column=1, sticky="ew", padx=4, pady=4)

        ctk.CTkLabel(sp, text="پروفایل:", text_color=C["muted"]).grid(row=2, column=2, sticky="e", padx=8, pady=4)
        prof_row = ctk.CTkFrame(sp, fg_color="transparent")
        prof_row.grid(row=2, column=3, sticky="ew", padx=(0, 16), pady=4)
        prof_row.grid_columnconfigure(0, weight=1)
        self.profile_var = tk.StringVar(value="—")
        self.profile_menu = ctk.CTkOptionMenu(prof_row, variable=self.profile_var,
                                               values=["—"] + list(self.profiles.keys()) or ["—"],
                                               fg_color=C["panel3"], button_color=C["accent"])
        self.profile_menu.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(prof_row, text="💾", width=32, height=28, fg_color=C["panel"], hover_color=C["border"],
                      command=self._save_profile).grid(row=0, column=1, padx=2)
        ctk.CTkButton(prof_row, text="📂", width=32, height=28, fg_color=C["panel"], hover_color=C["border"],
                      command=self._load_profile).grid(row=0, column=2)

        # row 3: ports
        port_row = ctk.CTkFrame(sp, fg_color="transparent")
        port_row.grid(row=3, column=0, columnspan=4, sticky="ew", padx=16, pady=4)
        ctk.CTkLabel(port_row, text="شروع:", text_color=C["muted"]).pack(side="left", padx=(0, 4))
        self.start_var = tk.StringVar(value="1")
        self.start_entry = ctk.CTkEntry(port_row, textvariable=self.start_var, width=70, fg_color=C["panel3"])
        self.start_entry.pack(side="left", padx=4)
        ctk.CTkLabel(port_row, text="پایان:", text_color=C["muted"]).pack(side="left", padx=(12, 4))
        self.end_var = tk.StringVar(value="1024")
        self.end_entry = ctk.CTkEntry(port_row, textvariable=self.end_var, width=70, fg_color=C["panel3"])
        self.end_entry.pack(side="left", padx=4)
        ctk.CTkLabel(port_row, text="لیست:", text_color=C["muted"]).pack(side="left", padx=(12, 4))
        self.manual_var = tk.StringVar(value="80,443,8080")
        self.manual_entry = ctk.CTkEntry(port_row, textvariable=self.manual_var, width=180,
                                          fg_color=C["panel3"], state="disabled")
        self.manual_entry.pack(side="left", padx=4)

        # row 4: perf + options
        opt_row = ctk.CTkFrame(sp, fg_color="transparent")
        opt_row.grid(row=4, column=0, columnspan=4, sticky="ew", padx=16, pady=(4, 12))
        ctk.CTkLabel(opt_row, text="Timeout:", text_color=C["muted"]).pack(side="left")
        self.timeout_var = tk.StringVar(value=str(DEFAULT_TIMEOUT))
        ctk.CTkEntry(opt_row, textvariable=self.timeout_var, width=60, fg_color=C["panel3"]).pack(side="left", padx=4)
        ctk.CTkLabel(opt_row, text="نخ‌ها:", text_color=C["muted"]).pack(side="left", padx=(12, 0))
        self.threads_var = tk.StringVar(value=str(DEFAULT_THREADS))
        ctk.CTkEntry(opt_row, textvariable=self.threads_var, width=60, fg_color=C["panel3"]).pack(side="left", padx=4)

        self.opt_ping = tk.BooleanVar(value=False)
        self.opt_banner = tk.BooleanVar(value=True)
        self.opt_rdns = tk.BooleanVar(value=False)
        self.opt_sound = tk.BooleanVar(value=True)
        self.opt_auto_html = tk.BooleanVar(value=False)
        for txt, var in [("Ping", self.opt_ping), ("Banner", self.opt_banner), ("Reverse DNS", self.opt_rdns),
                         ("صدای پایان", self.opt_sound), ("گزارش HTML خودکار", self.opt_auto_html)]:
            ctk.CTkCheckBox(opt_row, text=txt, variable=var, fg_color=C["accent"],
                            hover_color=C["accent_h"], font=ctk.CTkFont(size=11)).pack(side="left", padx=8)

        self._on_preset(self.preset_var.get())

        # controls
        ctrl = ctk.CTkFrame(tab, fg_color="transparent")
        ctrl.grid(row=2, column=0, sticky="ew", pady=(0, 4))

        left_btns = ctk.CTkFrame(ctrl, fg_color="transparent")
        left_btns.pack(side="left")
        for txt, cmd in [("🗑 پاک", self.clear_results), ("📋 کپی", self.copy_all),
                         ("CSV", lambda: self.export("csv")), ("JSON", lambda: self.export("json")),
                         ("TXT", lambda: self.export("txt")), ("HTML", lambda: self.export("html"))]:
            ctk.CTkButton(left_btns, text=txt, width=74, height=34, fg_color=C["panel2"],
                          hover_color=C["border"], command=cmd).pack(side="left", padx=2)

        right_btns = ctk.CTkFrame(ctrl, fg_color="transparent")
        right_btns.pack(side="right")
        self.scan_btn = ctk.CTkButton(right_btns, text="▶  شروع اسکن", width=130, height=40,
                                       fg_color=C["accent"], hover_color=C["accent_h"],
                                       font=ctk.CTkFont(size=13, weight="bold"), command=self.start_scan)
        self.scan_btn.pack(side="right", padx=3)
        self.pause_btn = ctk.CTkButton(right_btns, text="⏸ مکث", width=90, height=40, state="disabled",
                                        fg_color=C["panel2"], hover_color=C["border"], command=self.toggle_pause)
        self.pause_btn.pack(side="right", padx=3)
        self.stop_btn = ctk.CTkButton(right_btns, text="■ توقف", width=90, height=40, state="disabled",
                                       fg_color=C["red"], hover_color="#be123c", command=self.stop_scan)
        self.stop_btn.pack(side="right", padx=3)

        prog = ctk.CTkFrame(tab, fg_color="transparent")
        prog.grid(row=2, column=0, sticky="ew", pady=(46, 0))
        self.progress = ctk.CTkProgressBar(prog, height=12, progress_color=C["accent"], fg_color=C["panel2"])
        self.progress.set(0)
        self.progress.pack(fill="x", side="left", expand=True)
        self.progress_lbl = ctk.CTkLabel(prog, text="0%", width=44, font=ctk.CTkFont(family="Consolas", size=11), text_color=C["muted"])
        self.progress_lbl.pack(side="right", padx=(8, 0))
        self.status_var = tk.StringVar(value="آماده")
        ctk.CTkLabel(tab, textvariable=self.status_var, text_color=C["muted"]).grid(row=2, column=0, sticky="e", pady=(58, 0))

        # results + log split
        bottom = ctk.CTkFrame(tab, fg_color="transparent")
        bottom.grid(row=3, column=0, sticky="nsew", pady=(4, 8))
        bottom.grid_columnconfigure(0, weight=3)
        bottom.grid_columnconfigure(1, weight=1)
        bottom.grid_rowconfigure(0, weight=1)

        self._build_results_panel(bottom)
        self._build_log_panel(bottom)

    def _build_results_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        panel.grid_rowconfigure(1, weight=1)
        panel.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(panel, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))
        ctk.CTkLabel(top, text="📋 نتایج", font=ctk.CTkFont(size=13, weight="bold")).pack(side="left")
        self.count_lbl = ctk.CTkLabel(top, text="0", text_color=C["muted"])
        self.count_lbl.pack(side="left", padx=8)

        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._apply_filter())
        ctk.CTkEntry(top, textvariable=self.filter_var, width=180, placeholder_text="🔍 جستجو",
                     fg_color=C["panel3"]).pack(side="right", padx=4)
        self.show_mode = tk.StringVar(value="open")
        ctk.CTkSegmentedButton(top, values=["فقط باز", "همه"], variable=self.show_mode,
                                command=lambda _: self._apply_filter(),
                                fg_color=C["panel3"], selected_color=C["accent"]).pack(side="right")

        tf = ctk.CTkFrame(panel, fg_color="transparent")
        tf.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("PS.Treeview", background=C["panel3"], fieldbackground=C["panel3"],
                        foreground=C["text"], rowheight=28, font=("Consolas", 10))
        style.configure("PS.Treeview.Heading", background=C["panel"], foreground=C["muted"],
                        font=("Segoe UI", 9, "bold"))
        style.map("PS.Treeview", background=[("selected", C["accent_d"])])

        cols = ("host", "port", "service", "risk", "latency", "banner")
        self.tree = ttk.Treeview(tf, columns=cols, show="headings", style="PS.Treeview")
        heads = {"host": ("میزبان", 110), "port": ("پورت", 60), "service": ("سرویس", 100),
                 "risk": ("ریسک", 65), "latency": ("ms", 55), "banner": ("Banner / SSL", 280)}
        for col, (t, w) in heads.items():
            self.tree.heading(col, text=t, command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=w, anchor="center" if col != "banner" else "w")
        self.tree.tag_configure("high", foreground=C["red"])
        self.tree.tag_configure("med", foreground=C["yellow"])
        self.tree.tag_configure("low", foreground=C["green"])

        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self.tree.bind("<Double-1>", self._show_port_detail)
        self.tree.bind("<Button-3>", self._ctx_menu)
        self._ctx = tk.Menu(self, tearoff=0, bg=C["panel2"], fg=C["text"], activebackground=C["accent"])
        self._ctx.add_command(label="جزئیات پورت", command=self._show_port_detail)
        self._ctx.add_command(label="کپی", command=self._copy_selected)
        self._ctx.add_command(label="کپی همه", command=self.copy_all)
        self._ctx.add_separator()
        self._ctx.add_command(label="حذف", command=self._delete_selected)

    def _build_log_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        panel.grid(row=0, column=1, sticky="nsew")
        ctk.CTkLabel(panel, text="📜 لاگ", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=12, pady=(10, 4))
        self.log_box = ctk.CTkTextbox(panel, fg_color=C["panel3"], text_color=C["muted"],
                                       font=ctk.CTkFont(family="Consolas", size=10))
        self.log_box.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.log_box.configure(state="disabled")
        ctk.CTkButton(panel, text="پاک کردن لاگ", height=28, fg_color=C["panel"], hover_color=C["border"],
                      command=self._clear_log).pack(padx=10, pady=(0, 10))

    def _build_history_tab(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=8)
        ctk.CTkLabel(top, text="تاریخچه اسکن‌ها", font=ctk.CTkFont(size=16, weight="bold")).pack(side="left")
        ctk.CTkButton(top, text="🗑 پاک تاریخچه", fg_color=C["red"], hover_color="#be123c",
                      command=self._clear_history).pack(side="right", padx=4)
        ctk.CTkButton(top, text="🔄 بروزرسانی", fg_color=C["panel2"], hover_color=C["border"],
                      command=self._refresh_history_list).pack(side="right", padx=4)

        hf = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=12)
        hf.grid(row=1, column=0, sticky="nsew", pady=(0, 8))
        hf.grid_rowconfigure(0, weight=1)
        hf.grid_columnconfigure(0, weight=1)

        self.hist_tree = ttk.Treeview(hf, columns=("date", "host", "open", "ports", "duration"),
                                       show="headings", style="PS.Treeview", height=12)
        for col, t, w in [("date", "تاریخ", 140), ("host", "میزبان", 160), ("open", "باز", 60),
                          ("ports", "کل پورت", 80), ("duration", "مدت", 80)]:
            self.hist_tree.heading(col, text=t)
            self.hist_tree.column(col, width=w, anchor="center")
        self.hist_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self.hist_tree.bind("<Double-1>", self._load_history_item)

        btns = ctk.CTkFrame(tab, fg_color="transparent")
        btns.grid(row=2, column=0, sticky="ew")
        ctk.CTkButton(btns, text="📂 بارگذاری نتایج", fg_color=C["accent"], hover_color=C["accent_h"],
                      command=self._load_history_item).pack(side="left", padx=4)
        ctk.CTkButton(btns, text="📄 گزارش HTML", fg_color=C["panel2"], hover_color=C["border"],
                      command=lambda: self._history_export("html")).pack(side="left", padx=4)
        ctk.CTkButton(btns, text="🗑 حذف مورد", fg_color=C["panel2"], hover_color=C["border"],
                      command=self._delete_history_item).pack(side="left", padx=4)
        self._refresh_history_list()

    def _build_tools_tab(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_columnconfigure(1, weight=1)

        # Quick port check
        qf = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        qf.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=8)
        ctk.CTkLabel(qf, text="🔌 بررسی سریع پورت", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=16, pady=(14, 8))
        qr = ctk.CTkFrame(qf, fg_color="transparent")
        qr.pack(fill="x", padx=16, pady=4)
        ctk.CTkLabel(qr, text="میزبان:").pack(side="left")
        self.quick_host = ctk.CTkEntry(qr, width=140, fg_color=C["panel3"])
        self.quick_host.pack(side="left", padx=6)
        self.quick_host.insert(0, "127.0.0.1")
        ctk.CTkLabel(qr, text="پورت:").pack(side="left", padx=(8, 0))
        self.quick_port = ctk.CTkEntry(qr, width=60, fg_color=C["panel3"])
        self.quick_port.pack(side="left", padx=6)
        self.quick_port.insert(0, "80")
        ctk.CTkButton(qr, text="بررسی", width=80, fg_color=C["accent"], hover_color=C["accent_h"],
                      command=self._quick_check).pack(side="left", padx=8)
        self.quick_result = ctk.CTkTextbox(qf, height=100, fg_color=C["panel3"], font=ctk.CTkFont(family="Consolas", size=11))
        self.quick_result.pack(fill="x", padx=16, pady=(8, 16))

        # Network info
        nf = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        nf.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=8)
        ctk.CTkLabel(nf, text="🌐 اطلاعات شبکه", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=16, pady=(14, 8))
        self.net_info = ctk.CTkTextbox(nf, height=140, fg_color=C["panel3"], font=ctk.CTkFont(family="Consolas", size=11))
        self.net_info.pack(fill="x", padx=16, pady=4)
        ctk.CTkButton(nf, text="بروزرسانی", fg_color=C["accent"], hover_color=C["accent_h"],
                      command=self._refresh_net_info).pack(padx=16, pady=(4, 16))
        self._refresh_net_info()

        # Subnet discovery
        sf = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=14, border_width=1, border_color=C["border"])
        sf.grid(row=1, column=0, columnspan=2, sticky="ew", pady=8)
        ctk.CTkLabel(sf, text="📡 کشف میزبان‌های فعال (Ping Sweep)", font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, columnspan=4, sticky="w", padx=16, pady=(14, 8))
        sr = ctk.CTkFrame(sf, fg_color="transparent")
        sr.grid(row=1, column=0, columnspan=4, sticky="ew", padx=16)
        ctk.CTkLabel(sr, text="Subnet:").pack(side="left")
        base = ScanEngine.subnet_base(ScanEngine.local_ip())
        self.subnet_var = tk.StringVar(value=f"{base}.")
        ctk.CTkEntry(sr, textvariable=self.subnet_var, width=120, fg_color=C["panel3"]).pack(side="left", padx=6)
        ctk.CTkLabel(sr, text="از").pack(side="left")
        self.sub_start = ctk.CTkEntry(sr, width=50, fg_color=C["panel3"])
        self.sub_start.pack(side="left", padx=4)
        self.sub_start.insert(0, "1")
        ctk.CTkLabel(sr, text="تا").pack(side="left")
        self.sub_end = ctk.CTkEntry(sr, width=50, fg_color=C["panel3"])
        self.sub_end.pack(side="left", padx=4)
        self.sub_end.insert(0, "50")
        self.discover_btn = ctk.CTkButton(sr, text="▶ شروع کشف", fg_color=C["accent"], hover_color=C["accent_h"],
                                             command=self._start_discovery)
        self.discover_btn.pack(side="left", padx=12)
        self.discover_progress = ctk.CTkProgressBar(sf, height=8, progress_color=C["cyan"])
        self.discover_progress.set(0)
        self.discover_progress.grid(row=2, column=0, columnspan=4, sticky="ew", padx=16, pady=8)
        self.discover_result = ctk.CTkTextbox(sf, height=120, fg_color=C["panel3"], font=ctk.CTkFont(family="Consolas", size=11))
        self.discover_result.grid(row=3, column=0, columnspan=4, sticky="ew", padx=16, pady=(0, 14))
        ctk.CTkButton(sf, text="افزودن یافت‌شده‌ها به لیست اسکن", fg_color=C["panel"], hover_color=C["border"],
                      command=self._add_discovered).grid(row=4, column=0, columnspan=4, pady=(0, 14))

        self._discovered_hosts: list[str] = []

    def _build_about_tab(self, tab):
        info = ctk.CTkFrame(tab, fg_color=C["panel2"], corner_radius=16, border_width=1, border_color=C["border"])
        info.pack(fill="both", expand=True, padx=20, pady=20)
        ctk.CTkLabel(info, text="⚡ Port Scanner Pro", font=ctk.CTkFont(size=28, weight="bold")).pack(pady=(30, 4))
        ctk.CTkLabel(info, text=f"نسخه {VERSION}", font=ctk.CTkFont(size=14), text_color=C["accent"]).pack()
        about_text = (
            "ابزار حرفه‌ای اسکن پورت TCP با رابط گرافیکی مدرن.\n\n"
            "امکانات:\n"
            "  • اسکن تک‌ یا چندمیزبان\n"
            "  • Banner Grabbing و تشخیص SSL\n"
            "  • سطح ریسک پورت‌ها\n"
            "  • تاریخچه و پروفایل اسکن\n"
            "  • گزارش HTML\n"
            "  • کشف میزبان (Ping Sweep)\n"
            "  • ابزار بررسی سریع پورت\n\n"
            "میانبرها:  Ctrl+S شروع  |  Esc توقف  |  Ctrl+E خروجی HTML\n\n"
            "⚠ فقط روی شبکه‌های مجاز استفاده کنید."
        )
        ctk.CTkLabel(info, text=about_text, font=ctk.CTkFont(size=12), text_color=C["muted"],
                     justify="left").pack(padx=40, pady=20)
        ctk.CTkButton(info, text="📂 پوشه گزارش‌ها", fg_color=C["accent"], hover_color=C["accent_h"],
                      command=lambda: subprocess.Popen(f'explorer "{REPORTS_DIR}"')).pack(pady=(0, 30))

    # ══════════════════════════════════════════════════════════════
    # Helpers
    # ══════════════════════════════════════════════════════════════
    def _bind_keys(self):
        self.bind("<Control-s>", lambda e: self.start_scan())
        self.bind("<Control-e>", lambda e: self.export("html"))
        self.bind("<Escape>", lambda e: self.stop_scan() if self.scanning else None)

    def _log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{ts}] {msg}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _tick_clock(self):
        self.clock_lbl.configure(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self.after(1000, self._tick_clock)

    def _toggle_theme(self):
        ctk.set_appearance_mode("light" if ctk.get_appearance_mode() == "Dark" else "dark")

    def _set_host(self, h: str):
        self.host_text.delete("1.0", "end")
        self.host_text.insert("1.0", h)

    def _set_lan_ip(self):
        self._set_host(ScanEngine.local_ip())

    def _get_hosts(self) -> list[str]:
        raw = self.host_text.get("1.0", "end").strip()
        hosts = []
        for line in re.split(r"[\n,;]+", raw):
            h = line.strip()
            if h:
                hosts.append(h)
        return hosts or ["127.0.0.1"]

    def _resolve_hosts(self):
        lines = []
        for h in self._get_hosts():
            try:
                ip = ScanEngine.resolve(h)
                lines.append(f"{h}  →  {ip}")
            except socket.gaierror:
                lines.append(f"{h}  →  ❌ خطا")
        self.ip_lbl.configure(text=lines[0].split("→")[-1].strip() if lines else "")
        messagebox.showinfo("Resolve", "\n".join(lines))
        self._log(f"Resolve: {len(lines)} میزبان")

    def _import_hosts(self):
        path = filedialog.askopenfilename(filetypes=[("Text", "*.txt"), ("All", "*.*")])
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8")
            self.host_text.delete("1.0", "end")
            self.host_text.insert("1.0", text.strip())
            self._log(f"Import: {Path(path).name}")
        except OSError as e:
            messagebox.showerror("خطا", str(e))

    def _on_preset(self, _=None):
        kind, _ = PRESETS[self.preset_var.get()]
        self.start_entry.configure(state="normal" if kind == "custom" else "disabled")
        self.end_entry.configure(state="normal" if kind == "custom" else "disabled")
        self.manual_entry.configure(state="normal" if kind == "manual" else "disabled")

    def _resolve_ports(self) -> list[int]:
        kind, payload = PRESETS[self.preset_var.get()]
        if kind == "list":
            return sorted(payload)
        if kind == "range":
            return list(range(payload[0], payload[1] + 1))
        if kind == "manual":
            raw = self.manual_var.get().strip()
            if not raw:
                raise ValueError("لیست پورت خالی است")
            ports = []
            for p in raw.replace(" ", "").split(","):
                if p:
                    n = int(p)
                    if not 0 < n <= MAX_PORT:
                        raise ValueError(f"پورت {n} نامعتبر")
                    ports.append(n)
            return sorted(set(ports))
        s, e = int(self.start_var.get()), int(self.end_var.get())
        if not (0 < s <= MAX_PORT and 0 < e <= MAX_PORT):
            raise ValueError(f"پورت باید 1-{MAX_PORT} باشد")
        if s > e:
            raise ValueError("شروع > پایان")
        return list(range(s, e + 1))

    def _validate(self):
        hosts = self._get_hosts()
        resolved = []
        for h in hosts:
            try:
                resolved.append((h, ScanEngine.resolve(h)))
            except socket.gaierror:
                raise ValueError(f"resolve نشد: {h}")
        timeout = float(self.timeout_var.get())
        threads = int(self.threads_var.get())
        if timeout <= 0 or threads <= 0:
            raise ValueError("Timeout/Threads نامعتبر")
        return resolved, self._resolve_ports(), timeout, threads

    def _risk_tag(self, risk: str) -> tuple[str, ...]:
        if risk == "بالا":
            return ("high",)
        if risk == "متوسط":
            return ("med",)
        return ("low",)

    # ══════════════════════════════════════════════════════════════
    # Profiles
    # ══════════════════════════════════════════════════════════════
    def _save_profile(self):
        name = ctk.CTkInputDialog(text="نام پروفایل:", title="ذخیره پروفایل").get_input()
        if not name:
            return
        self.profiles[name] = {
            "preset": self.preset_var.get(),
            "start": self.start_var.get(), "end": self.end_var.get(),
            "manual": self.manual_var.get(), "timeout": self.timeout_var.get(),
            "threads": self.threads_var.get(),
            "ping": self.opt_ping.get(), "banner": self.opt_banner.get(),
            "rdns": self.opt_rdns.get(),
        }
        self.profile_menu.configure(values=["—"] + list(self.profiles.keys()))
        self.profile_var.set(name)
        self._persist()
        self._log(f"پروفایل ذخیره: {name}")

    def _load_profile(self):
        name = self.profile_var.get()
        if name == "—" or name not in self.profiles:
            return
        p = self.profiles[name]
        self.preset_var.set(p.get("preset", list(PRESETS.keys())[0]))
        self.start_var.set(p.get("start", "1"))
        self.end_var.set(p.get("end", "1024"))
        self.manual_var.set(p.get("manual", "80,443"))
        self.timeout_var.set(p.get("timeout", str(DEFAULT_TIMEOUT)))
        self.threads_var.set(p.get("threads", str(DEFAULT_THREADS)))
        self.opt_ping.set(p.get("ping", False))
        self.opt_banner.set(p.get("banner", True))
        self.opt_rdns.set(p.get("rdns", False))
        self._on_preset()
        self._log(f"پروفایل بارگذاری: {name}")

    # ══════════════════════════════════════════════════════════════
    # Scan
    # ══════════════════════════════════════════════════════════════
    def start_scan(self):
        if self.scanning:
            return
        try:
            resolved_hosts, ports, timeout, threads = self._validate()
        except ValueError as e:
            messagebox.showerror("خطا", str(e))
            return

        if self.opt_ping.get():
            self.status_var.set("Ping...")
            self.update_idletasks()
            for _, ip in resolved_hosts:
                if not ScanEngine.ping(ip):
                    if not messagebox.askyesno("Ping", f"{ip} پاسخ نداد. ادامه؟"):
                        return

        self.clear_results(confirm=False)
        self.host_queue = [ip for _, ip in resolved_hosts]
        self.host_names = {ip: host for host, ip in resolved_hosts}
        self.current_host_idx = 0
        self.ports_to_scan = ports
        self.scan_timeout = timeout
        self.scan_threads = threads

        self.total_ports = len(ports) * len(resolved_hosts)
        self.scanned_ports = self.open_count = self.closed_count = 0
        self.progress.set(0)
        self.progress_lbl.configure(text="0%")
        self.stop_event.clear()
        self.pause_event.set()
        self.paused = False
        self.scanning = True
        self.start_time = time.time()
        self.target_host = ", ".join(h for h, _ in resolved_hosts)
        self.resolved_ip = self.host_queue[0]

        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.pause_btn.configure(state="normal")
        self.status_pill.set_state("scanning")
        self.status_var.set(f"اسکن {len(resolved_hosts)} میزبان")
        self._log(f"شروع — {len(resolved_hosts)} میزبان × {len(ports)} پورت")

        for h, _ in resolved_hosts:
            self._add_host_history(h)
        threading.Thread(target=self._run_multi_scan, daemon=True).start()

    def _run_multi_scan(self):
        for idx, ip in enumerate(self.host_queue):
            if self.stop_event.is_set():
                break
            self.current_host_idx = idx
            self.resolved_ip = ip
            self.result_queue.put(("host", ip))
            self._run_scan(ip, self.ports_to_scan, self.scan_timeout, self.scan_threads, self.opt_banner.get())
        elapsed = time.time() - self.start_time
        self.result_queue.put(("done", elapsed))

    def _run_scan(self, host, ports, timeout, threads, grab_banner):
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futs = {ex.submit(self._scan_port, host, p, timeout, grab_banner): p for p in ports}
            for fut in as_completed(futs):
                if self.stop_event.is_set():
                    ex.shutdown(wait=False, cancel_futures=True)
                    break
                try:
                    fut.result()
                except Exception:
                    pass

    def _scan_port(self, host, port, timeout, grab_banner):
        self.pause_event.wait()
        if self.stop_event.is_set():
            return
        t0 = time.perf_counter()
        is_open, banner = False, ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((host, port)) == 0:
                    is_open = True
                    if grab_banner:
                        banner = ScanEngine.grab_banner(sock, port)
        except (socket.timeout, OSError):
            pass
        lat = round((time.perf_counter() - t0) * 1000, 1)
        if is_open:
            svc = ScanEngine.service(port)
            risk = ScanEngine.risk(port)
            self.result_queue.put(("open", host, port, svc, risk, lat, banner))
        else:
            self.result_queue.put(("closed",))
        self.result_queue.put(("progress",))

    def toggle_pause(self):
        if not self.scanning:
            return
        self.paused = not self.paused
        if self.paused:
            self.pause_event.clear()
            self.pause_btn.configure(text="▶ ادامه")
            self.status_pill.set_state("paused")
            self._log("مکث")
        else:
            self.pause_event.set()
            self.pause_btn.configure(text="⏸ مکث")
            self.status_pill.set_state("scanning")
            self._log("ادامه")

    def stop_scan(self):
        if not self.scanning:
            return
        self.stop_event.set()
        self.pause_event.set()
        self.status_pill.set_state("stopping")
        self.stop_btn.configure(state="disabled")
        self.pause_btn.configure(state="disabled")
        self._log("توقف...")

    def _poll_queue(self):
        try:
            while True:
                item = self.result_queue.get_nowait()
                k = item[0]
                if k == "open":
                    _, host, port, svc, risk, lat, banner = item
                    self.open_count += 1
                    display_host = self.host_names.get(host, host)
                    row = {"host": display_host, "ip": host, "port": port, "status": "باز",
                           "service": svc, "risk": risk, "latency": lat, "banner": banner or "—"}
                    self.results.append(row)
                    iid = f"{host}:{port}"
                    self.tree.insert("", "end", iid=iid,
                                     values=(display_host, port, svc, risk, f"{lat}", row["banner"]),
                                     tags=self._risk_tag(risk))
                    self.count_lbl.configure(text=str(self.open_count))
                elif k == "closed":
                    self.closed_count += 1
                elif k == "progress":
                    self.scanned_ports += 1
                    self._refresh_stats()
                elif k == "host":
                    self.ip_lbl.configure(text=f"→ {item[1]}")
                    self.cards["host"].set(f"{self.current_host_idx + 1}/{len(self.host_queue)}")
                elif k == "done":
                    self._finish(item[1])
        except queue.Empty:
            pass
        self.after(50, self._poll_queue)

    def _refresh_stats(self):
        if not self.total_ports:
            return
        frac = self.scanned_ports / self.total_ports
        self.progress.set(frac)
        self.progress_lbl.configure(text=f"{frac * 100:.0f}%")
        elapsed = max(time.time() - self.start_time, 0.001)
        rate = self.scanned_ports / elapsed
        eta = (self.total_ports - self.scanned_ports) / rate if rate else 0
        self.cards["open"].set(self.open_count)
        self.cards["closed"].set(self.closed_count)
        self.cards["progress"].set(f"{frac * 100:.0f}%")
        self.cards["speed"].set(f"{rate:.0f}")
        self.cards["eta"].set(f"{eta:.0f}s" if eta else "—")

    def _finish(self, elapsed):
        self.scanning = False
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.pause_btn.configure(state="disabled", text="⏸ مکث")
        self.status_pill.set_state("idle")
        self._refresh_stats()

        stopped = self.stop_event.is_set()
        if not stopped:
            self.progress.set(1)
            self.progress_lbl.configure(text="100%")
            if self.opt_sound.get():
                self.bell()

        msg = f"{'متوقف' if stopped else 'تمام'} — {self.open_count} باز — {elapsed:.1f}s"
        self.status_var.set(msg)
        self._log(msg)
        self._save_to_history(elapsed)
        if self.opt_auto_html.get() and self.results:
            path = self._generate_html(auto=True)
            if path:
                self._log(f"HTML: {path.name}")

    def _save_to_history(self, elapsed):
        entry = {
            "id": datetime.now().strftime("%Y%m%d_%H%M%S"),
            "date": datetime.now().isoformat(),
            "host": self.target_host,
            "ip": self.resolved_ip,
            "open_count": self.open_count,
            "total_ports": self.total_ports,
            "duration": round(elapsed, 2),
            "results": self.results.copy(),
        }
        self.scan_history.insert(0, entry)
        self.scan_history = self.scan_history[:50]
        self._persist()
        self._refresh_history_list()

    # ══════════════════════════════════════════════════════════════
    # Results
    # ══════════════════════════════════════════════════════════════
    def clear_results(self, confirm=True):
        if confirm and self.results and not messagebox.askyesno("پاک", "نتایج پاک شوند؟"):
            return
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.results.clear()
        self.open_count = self.closed_count = self.scanned_ports = 0
        self.count_lbl.configure(text="0")
        self._refresh_stats()

    def _apply_filter(self):
        q = self.filter_var.get().strip().lower()
        only_open = self.show_mode.get() == "فقط باز"
        for i in self.tree.get_children():
            self.tree.delete(i)
        for r in self.results:
            if only_open and r.get("status") != "باز":
                continue
            hay = f"{r['host']} {r['port']} {r['service']} {r['banner']} {r['risk']}".lower()
            if q in hay:
                self.tree.insert("", "end", iid=f"{r.get('ip', r['host'])}:{r['port']}",
                                 values=(r["host"], r["port"], r["service"], r["risk"],
                                         f"{r['latency']}", r["banner"]),
                                 tags=self._risk_tag(r["risk"]))

    def _sort_by(self, col):
        key_map = {"port": "port", "latency": "latency", "host": "host", "service": "service", "risk": "risk", "banner": "banner"}
        c = key_map.get(col, col)
        asc = self.sort_state.get(col, True)
        if c in ("port", "latency"):
            self.results.sort(key=lambda r: r[c], reverse=not asc)
        else:
            self.results.sort(key=lambda r: str(r.get(c, "")).lower(), reverse=not asc)
        self.sort_state[col] = not asc
        self._apply_filter()

    def _show_port_detail(self, _=None):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        port = int(vals[1])
        row = next((r for r in self.results if r["port"] == port and r["host"] == vals[0]), None)
        if not row:
            return
        ip = row.get("ip", row["host"])
        rdns = ScanEngine.reverse_dns(ip) if self.opt_rdns.get() or True else "—"

        win = ctk.CTkToplevel(self)
        win.title(f"پورت {port}")
        win.geometry("480x360")
        win.configure(fg_color=C["panel"])
        win.grab_set()
        txt = ctk.CTkTextbox(win, fg_color=C["panel3"], font=ctk.CTkFont(family="Consolas", size=12))
        txt.pack(fill="both", expand=True, padx=16, pady=16)
        detail = (
            f"میزبان:     {row['host']}\n"
            f"IP:         {ip}\n"
            f"Reverse DNS:{rdns}\n"
            f"پورت:       {port}\n"
            f"سرویس:      {row['service']}\n"
            f"ریسک:       {row['risk']}\n"
            f"تأخیر:      {row['latency']} ms\n"
            f"وضعیت:      {row['status']}\n"
            f"{'─' * 40}\n"
            f"Banner:\n{row['banner']}\n"
        )
        txt.insert("1.0", detail)
        txt.configure(state="disabled")

    def _copy_selected(self):
        sel = self.tree.selection()
        if sel:
            v = self.tree.item(sel[0], "values")
            self.clipboard_clear()
            self.clipboard_append(f"{v[0]}:{v[1]}")

    def copy_all(self):
        if not self.results:
            return
        lines = [f"{r['host']}\t{r['port']}\t{r['service']}\t{r['banner']}" for r in self.results]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))

    def _delete_selected(self):
        for sel in self.tree.selection():
            v = self.tree.item(sel, "values")
            self.results = [r for r in self.results if not (r["host"] == v[0] and r["port"] == int(v[1]))]
            self.tree.delete(sel)
        self.open_count = len(self.results)
        self.count_lbl.configure(text=str(self.open_count))

    def _ctx_menu(self, e):
        row = self.tree.identify_row(e.y)
        if row:
            self.tree.selection_set(row)
            self._ctx.tk_popup(e.x_root, e.y_root)

    # ══════════════════════════════════════════════════════════════
    # Export
    # ══════════════════════════════════════════════════════════════
    def export(self, fmt: str):
        if not self.results and fmt != "html":
            messagebox.showinfo("خروجی", "نتیجه‌ای نیست.")
            return
        if fmt == "html":
            path = self._generate_html(auto=False)
            if path:
                if messagebox.askyesno("HTML", f"ذخیره شد:\n{path}\n\nباز شود؟"):
                    webbrowser.open(path.as_uri())
            return
        name = f"scan_{datetime.now():%Y%m%d_%H%M%S}.{fmt}"
        path = filedialog.asksaveasfilename(defaultextension=f".{fmt}", initialfile=name)
        if not path:
            return
        try:
            if fmt == "csv":
                with open(path, "w", newline="", encoding="utf-8-sig") as f:
                    w = csv.DictWriter(f, fieldnames=["host", "port", "service", "risk", "latency", "banner"])
                    w.writeheader()
                    for r in self.results:
                        w.writerow({k: r.get(k, "") for k in w.fieldnames})
            elif fmt == "json":
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"host": self.target_host, "results": self.results,
                               "date": datetime.now().isoformat()}, f, ensure_ascii=False, indent=2)
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"Scan Report — {self.target_host}\n{'=' * 50}\n")
                    for r in self.results:
                        f.write(f"{r['host']:20} {r['port']:>5} {r['service']:12} {r['risk']:8} {r['latency']:>6}ms  {r['banner']}\n")
            self._log(f"Export: {Path(path).name}")
            messagebox.showinfo("خروجی", f"ذخیره شد:\n{path}")
        except OSError as e:
            messagebox.showerror("خطا", str(e))

    def _generate_html(self, auto=False) -> Path | None:
        if not self.results:
            return None
        fname = f"report_{datetime.now():%Y%m%d_%H%M%S}.html"
        path = REPORTS_DIR / fname
        risk_color = {"بالا": "#ef4444", "متوسط": "#eab308", "پایین": "#22c55e"}
        rows_html = ""
        for r in self.results:
            rc = risk_color.get(r["risk"], "#94a3b8")
            rows_html += (
                f"<tr><td>{r['host']}</td><td>{r['port']}</td><td>{r['service']}</td>"
                f"<td style='color:{rc}'>{r['risk']}</td><td>{r['latency']}</td>"
                f"<td style='font-size:12px'>{r['banner']}</td></tr>\n"
            )
        html = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<title>Port Scan Report</title>
<style>
body{{font-family:Segoe UI,Tahoma;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}}
h1{{color:#8b5cf6}} .meta{{color:#94a3b8;margin-bottom:20px}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}}
th{{background:#334155;padding:12px;text-align:right}} td{{padding:10px;border-top:1px solid #334155}}
tr:hover{{background:#273549}} .badge{{background:#8b5cf6;color:white;padding:4px 12px;border-radius:12px;font-size:13px}}
</style></head><body>
<h1>⚡ Port Scanner Pro — گزارش</h1>
<div class="meta">
<span class="badge">{len(self.results)} پورت باز</span><br><br>
میزبان: <b>{self.target_host}</b><br>
تاریخ: {datetime.now():%Y-%m-%d %H:%M:%S}<br>
</div>
<table><thead><tr><th>میزبان</th><th>پورت</th><th>سرویس</th><th>ریسک</th><th>ms</th><th>Banner</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<p style="color:#64748b;margin-top:24px;font-size:12px">Generated by Port Scanner Pro v{VERSION}</p>
</body></html>"""
        path.write_text(html, encoding="utf-8")
        if not auto:
            self._log(f"HTML: {path.name}")
        return path

    # ══════════════════════════════════════════════════════════════
    # History
    # ══════════════════════════════════════════════════════════════
    def _refresh_history_list(self):
        for i in self.hist_tree.get_children():
            self.hist_tree.delete(i)
        for e in self.scan_history:
            dt = e.get("date", "")[:19].replace("T", " ")
            self.hist_tree.insert("", "end", iid=e["id"],
                                  values=(dt, e.get("host", ""), e.get("open_count", 0),
                                          e.get("total_ports", 0), f"{e.get('duration', 0)}s"))

    def _load_history_item(self, _=None):
        sel = self.hist_tree.selection()
        if not sel:
            return
        eid = sel[0]
        entry = next((e for e in self.scan_history if e["id"] == eid), None)
        if not entry:
            return
        self.clear_results(confirm=False)
        self.results = entry.get("results", []).copy()
        self.target_host = entry.get("host", "")
        self.open_count = len(self.results)
        self._apply_filter()
        self.count_lbl.configure(text=str(self.open_count))
        self.tabs.set("🔍  اسکن")
        self._log(f"بارگذاری تاریخچه: {entry.get('host')}")

    def _delete_history_item(self):
        sel = self.hist_tree.selection()
        if not sel:
            return
        eid = sel[0]
        self.scan_history = [e for e in self.scan_history if e["id"] != eid]
        self._persist()
        self._refresh_history_list()

    def _clear_history(self):
        if messagebox.askyesno("پاک", "کل تاریخچه پاک شود؟"):
            self.scan_history.clear()
            self._persist()
            self._refresh_history_list()

    def _history_export(self, fmt):
        sel = self.hist_tree.selection()
        if not sel:
            return
        entry = next((e for e in self.scan_history if e["id"] == sel[0]), None)
        if not entry:
            return
        self.results = entry.get("results", [])
        self.target_host = entry.get("host", "")
        self.export(fmt)

    # ══════════════════════════════════════════════════════════════
    # Tools
    # ══════════════════════════════════════════════════════════════
    def _quick_check(self):
        host = self.quick_host.get().strip()
        try:
            port = int(self.quick_port.get())
            ip = ScanEngine.resolve(host)
        except (ValueError, socket.gaierror) as e:
            self.quick_result.delete("1.0", "end")
            self.quick_result.insert("1.0", f"خطا: {e}")
            return

        self.quick_result.delete("1.0", "end")
        self.quick_result.insert("1.0", "در حال بررسی...\n")
        self.update_idletasks()

        def work():
            t0 = time.perf_counter()
            open_p, banner = False, ""
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(2)
                    if s.connect_ex((ip, port)) == 0:
                        open_p = True
                        banner = ScanEngine.grab_banner(s, port)
            except OSError:
                pass
            lat = round((time.perf_counter() - t0) * 1000, 1)
            svc = ScanEngine.service(port)
            risk = ScanEngine.risk(port)
            rdns = ScanEngine.reverse_dns(ip)
            status = "✅ باز" if open_p else "❌ بسته"
            txt = (
                f"میزبان:  {host} ({ip})\n"
                f"Reverse: {rdns}\n"
                f"پورت:    {port}\n"
                f"وضعیت:   {status}\n"
                f"سرویس:   {svc}\n"
                f"ریسک:    {risk}\n"
                f"تأخیر:   {lat} ms\n"
                f"Banner:  {banner or '—'}\n"
            )
            self.after(0, lambda: (self.quick_result.delete("1.0", "end"), self.quick_result.insert("1.0", txt)))

        threading.Thread(target=work, daemon=True).start()

    def _refresh_net_info(self):
        ip = ScanEngine.local_ip()
        hostname = socket.gethostname()
        try:
            fqdn = socket.getfqdn()
        except OSError:
            fqdn = hostname
        info = (
            f"Hostname:   {hostname}\n"
            f"FQDN:       {fqdn}\n"
            f"Local IP:   {ip}\n"
            f"Subnet:     {ScanEngine.subnet_base(ip)}.0/24\n"
            f"Platform:   {platform.system()} {platform.release()}\n"
            f"Python:     {platform.python_version()}\n"
        )
        self.net_info.delete("1.0", "end")
        self.net_info.insert("1.0", info)

    def _start_discovery(self):
        if getattr(self, "_discovering", False):
            return
        try:
            base = self.subnet_var.get().strip()
            start, end = int(self.sub_start.get()), int(self.sub_end.get())
        except ValueError:
            messagebox.showerror("خطا", "مقادیر نامعتبر")
            return
        self._discovering = True
        self._discovered_hosts.clear()
        self.discover_btn.configure(state="disabled")
        self.discover_result.delete("1.0", "end")
        self.discover_result.insert("1.0", "در حال کشف...\n")
        total = end - start + 1

        def work():
            found = []
            for i, n in enumerate(range(start, end + 1)):
                ip = f"{base}{n}"
                if ScanEngine.ping(ip, 0.8):
                    found.append(ip)
                    self.after(0, lambda ip=ip: self.discover_result.insert("end", f"✅ {ip}\n"))
                self.after(0, lambda v=(i + 1) / total: self.discover_progress.set(v))
            self._discovered_hosts = found
            self.after(0, lambda: (
                self.discover_result.insert("end", f"\n── {len(found)} میزبان فعال ──\n"),
                self.discover_btn.configure(state="normal"),
                setattr(self, "_discovering", False),
            ))

        threading.Thread(target=work, daemon=True).start()

    def _add_discovered(self):
        if not self._discovered_hosts:
            messagebox.showinfo("کشف", "میزبانی یافت نشد.")
            return
        current = self.host_text.get("1.0", "end").strip()
        new = current + "\n" + "\n".join(self._discovered_hosts) if current else "\n".join(self._discovered_hosts)
        self.host_text.delete("1.0", "end")
        self.host_text.insert("1.0", new.strip())
        self.tabs.set("🔍  اسکن")
        self._log(f"افزودن {len(self._discovered_hosts)} میزبان")

    def _add_host_history(self, host):
        if host in self.host_history:
            self.host_history.remove(host)
        self.host_history.insert(0, host)
        self.host_history = self.host_history[:15]
        self._persist()

    # ══════════════════════════════════════════════════════════════
    # Persistence
    # ══════════════════════════════════════════════════════════════
    def _load_data(self):
        self.host_history = ["127.0.0.1"]
        self.scan_history = []
        self.profiles = {}
        for fp, key, default in [(SETTINGS_FILE, "settings", {}), (HISTORY_FILE, "history", [])]:
            if fp.exists():
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                    if key == "settings":
                        self.host_history = data.get("host_history", self.host_history)
                        self.profiles = data.get("profiles", {})
                    else:
                        self.scan_history = data if isinstance(data, list) else data.get("history", [])
                except (json.JSONDecodeError, OSError):
                    pass

    def _persist(self):
        try:
            SETTINGS_FILE.write_text(json.dumps({
                "host_history": self.host_history, "profiles": self.profiles,
            }, ensure_ascii=False, indent=2), encoding="utf-8")
            HISTORY_FILE.write_text(json.dumps(self.scan_history, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass


def main():
    PortScannerApp().mainloop()


if __name__ == "__main__":
    main()
