#!/usr/bin/env python3
"""
Port Scanner PRO — اسکنر پورت حرفه‌ای
============================================================
یک برنامه‌ی کامل، چند-بخشی و آموزشی برای اسکن پورت و کشف میزبان‌های
فعال در شبکه، با رابط کاربری مدرن CustomTkinter.

بخش‌های برنامه (از طریق نوار کناری):
  🛰️  اسکنر پورت        : اسکن پورت‌های TCP یک میزبان با گزینه‌های کامل
  🌐  کشف شبکه          : یافتن میزبان‌های فعال (Live Hosts) در یک بازه CIDR
  📊  داشبورد            : نمودار توزیع نتایج و آمار تجمعی از تاریخچه
  🕓  تاریخچه            : مرور، بازخوانی و حذف اسکن‌های پیشین
  ⚙️  تنظیمات            : مقادیر پیش‌فرض، ظاهر برنامه و اعلان صوتی

نکته اخلاقی/قانونی: این ابزار صرفاً برای اهداف آموزشی و مدیریت
شبکه‌ها/سامانه‌های تحت مالکیت یا با مجوز صریح شما طراحی شده است.
"""

import os
import json
import csv
import time
import queue
import socket
import platform
import threading
import subprocess
import ipaddress
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    import customtkinter as ctk
except ImportError:
    raise SystemExit(
        "کتابخانه customtkinter نصب نیست.\n"
        "لطفاً با دستور زیر نصب کنید:\n\n    pip install customtkinter\n"
    )

try:
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    MATPLOTLIB_OK = True
except ImportError:
    MATPLOTLIB_OK = False

# ------------------------------------------------------------------
# مسیرهای ذخیره‌سازی محلی (تنظیمات و تاریخچه)
# ------------------------------------------------------------------
APP_DIR = Path.home() / ".port_scanner_pro"
APP_DIR.mkdir(exist_ok=True)
SETTINGS_FILE = APP_DIR / "settings.json"
HISTORY_FILE = APP_DIR / "history.json"
MAX_HISTORY_ENTRIES = 60

# ------------------------------------------------------------------
# رنگ‌بندی و ثابت‌های ظاهری
# ------------------------------------------------------------------
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
BG_DARK = "#0d0f14"
BG_SIDEBAR = "#12141c"
BG_PANEL = "#171a23"
BG_PANEL_2 = "#1e222d"
FG_MUTED = "#9aa3b2"
GREEN = "#22c55e"
RED = "#ef4444"
YELLOW = "#eab308"

DEFAULT_SETTINGS = {
    "timeout": 0.5,
    "threads": 150,
    "grab_banner": True,
    "sound_alert": True,
    "appearance": "dark",
}

MAX_PORT = 65535

TOP_PORTS = [
    21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 179, 194, 389, 443, 445, 465, 500, 514, 515, 587, 631,
    636, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2082, 2083, 2222,
    3128, 3306, 3389, 3690, 5060, 5432, 5601, 5900, 5985, 6379, 6667, 8000,
    8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017, 27018,
]

SERVICE_FALLBACK = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 123: "NTP", 135: "MSRPC",
    137: "NetBIOS-NS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP",
    161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP-Submission", 631: "IPP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle-DB",
    1723: "PPTP", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    6667: "IRC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch",
    27017: "MongoDB",
}

# یادداشت‌های امنیتیِ آموزشیِ عمومی (صرفاً جنبه‌ی آگاهی‌بخشی دارند)
RISK_NOTES = {
    21: "FTP معمولاً داده و رمز عبور را بدون رمزنگاری منتقل می‌کند؛ در صورت امکان از SFTP/FTPS استفاده کنید.",
    23: "Telnet ترافیک را رمزگذاری نمی‌کند؛ جایگزینی با SSH توصیه می‌شود.",
    25: "SMTP باز بدون احراز هویت مناسب می‌تواند مسیر سوءاستفاده برای ارسال هرزنامه باشد.",
    139: "NetBIOS/SMB قدیمی از نقاط ورود شناخته‌شده در حملات داخل‌شبکه‌ای است.",
    445: "SMB هدف چندین آسیب‌پذیری تاریخی بوده؛ به‌روزرسانی و محدودسازی دسترسی ضروری است.",
    1433: "پایگاه‌داده MSSQL نباید مستقیماً روی اینترنت در دسترس باشد.",
    3306: "پایگاه‌داده MySQL بهتر است فقط از شبکه داخلی قابل دسترس باشد.",
    3389: "RDP هدف رایج حملات Brute-force است؛ محدودسازی IP و احراز هویت دومرحله‌ای توصیه می‌شود.",
    5432: "PostgreSQL نباید بدون فایروال مناسب در معرض اینترنت باشد.",
    5900: "VNC بدون رمزنگاری قوی، دسترسی از راه دور را ناامن می‌کند.",
    6379: "Redis به‌صورت پیش‌فرض بدون رمز عبور اجرا می‌شود؛ حتماً authentication تنظیم شود.",
    9200: "Elasticsearch بدون احراز هویت هدف رایج اسکن‌های خودکار مخرب است.",
    27017: "MongoDB بدون auth پیش‌فرض یکی از پرتکرارترین اهداف اسکن‌های اینترنتی است.",
}

PRESETS = {
    "پورت‌های رایج (~65 پورت)": ("list", TOP_PORTS),
    "شناخته‌شده (1 - 1024)": ("range", (1, 1024)),
    "همه پورت‌ها (1 - 65535)": ("range", (1, 65535)),
    "سفارشی": ("custom", None),
}


# ====================================================================
# توابع کمکی ذخیره‌سازی
# ====================================================================
def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path: Path, data):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ====================================================================
# برنامه اصلی
# ====================================================================
class PortScannerApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.settings = {**DEFAULT_SETTINGS, **load_json(SETTINGS_FILE, {})}
        self.history = load_json(HISTORY_FILE, [])

        ctk.set_appearance_mode(self.settings.get("appearance", "dark"))
        ctk.set_default_color_theme("blue")

        self.title("Port Scanner PRO — اسکنر پورت حرفه‌ای")
        self.geometry("1180x780")
        self.minsize(1000, 660)
        self.configure(fg_color=BG_DARK)

        # --- وضعیت اسکن پورت ---
        self.scanning = False
        self.paused = False
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()
        self.pause_event.set()
        self.result_queue: "queue.Queue[tuple]" = queue.Queue()
        self.total_ports = 0
        self.scanned_ports = 0
        self.open_count = 0
        self.closed_count = 0
        self.start_time = 0.0
        self.current_host = ""
        self.results = []
        self.sort_state = {}

        # --- وضعیت کشف شبکه ---
        self.discovering = False
        self.discovery_stop_event = threading.Event()
        self.discovery_queue: "queue.Queue[tuple]" = queue.Queue()
        self.discovery_total = 0
        self.discovery_scanned = 0
        self.discovery_results = []

        self.pages = {}
        self.nav_buttons = {}

        self._build_shell()
        self.show_page("scanner")

        self.after(100, self._poll_queue)
        self.after(100, self._poll_discovery_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ================================================================
    # اسکلت کلی برنامه: نوار کناری + ناحیه محتوا
    # ================================================================
    def _build_shell(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, fg_color=BG_SIDEBAR, corner_radius=0, width=220)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)

        logo_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        logo_frame.pack(fill="x", pady=(26, 20), padx=18)
        ctk.CTkLabel(
            logo_frame, text="🛰️ Port Scanner", font=ctk.CTkFont(size=19, weight="bold")
        ).pack(anchor="e")
        ctk.CTkLabel(
            logo_frame, text="PRO Edition", font=ctk.CTkFont(size=12), text_color=ACCENT
        ).pack(anchor="e")

        nav_items = [
            ("scanner", "🛰️  اسکنر پورت"),
            ("discovery", "🌐  کشف شبکه"),
            ("dashboard", "📊  داشبورد"),
            ("history", "🕓  تاریخچه"),
            ("settings", "⚙️  تنظیمات"),
        ]
        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar, text=label, anchor="e", height=42, corner_radius=10,
                fg_color="transparent", hover_color=BG_PANEL_2,
                font=ctk.CTkFont(size=14),
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=3)
            self.nav_buttons[key] = btn

        bottom = ctk.CTkFrame(sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=14, pady=18)
        ctk.CTkButton(
            bottom, text="ℹ️  درباره برنامه", anchor="e", fg_color="transparent",
            hover_color=BG_PANEL_2, command=self._show_about,
        ).pack(fill="x")

        # --- ناحیه محتوا ---
        content = ctk.CTkFrame(self, fg_color=BG_DARK, corner_radius=0)
        content.grid(row=0, column=1, sticky="nsew")
        content.grid_rowconfigure(0, weight=1)
        content.grid_columnconfigure(0, weight=1)
        self.content_container = content

        self.pages["scanner"] = self._build_scanner_page(content)
        self.pages["discovery"] = self._build_discovery_page(content)
        self.pages["dashboard"] = self._build_dashboard_page(content)
        self.pages["history"] = self._build_history_page(content)
        self.pages["settings"] = self._build_settings_page(content)

        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")

    def show_page(self, key):
        self.pages[key].tkraise()
        for k, btn in self.nav_buttons.items():
            btn.configure(fg_color=(ACCENT if k == key else "transparent"))
        if key == "dashboard":
            self._refresh_dashboard()
        if key == "history":
            self._refresh_history_table()

    def _show_about(self):
        messagebox.showinfo(
            "درباره برنامه",
            "Port Scanner PRO\n\n"
            "ابزاری آموزشی برای اسکن پورت TCP و کشف میزبان‌های فعال شبکه.\n"
            "این برنامه فقط باید روی شبکه‌ها و سامانه‌هایی استفاده شود که "
            "اجازه‌ی اسکن آن‌ها را دارید.",
        )

    def _on_close(self):
        self.stop_event.set()
        self.discovery_stop_event.set()
        save_json(SETTINGS_FILE, self.settings)
        save_json(HISTORY_FILE, self.history)
        self.destroy()

    # ================================================================
    # صفحه ۱ — اسکنر پورت
    # ================================================================
    def _build_scanner_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color=BG_DARK)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(3, weight=1)

        self._page_title(page, "اسکنر پورت", "اسکن پورت‌های TCP یک میزبان با تنظیمات کامل").grid(
            row=0, column=0, sticky="ew", padx=24, pady=(22, 10)
        )

        settings_panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        settings_panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 12))
        for c in range(6):
            settings_panel.grid_columnconfigure(c, weight=1)

        ctk.CTkLabel(settings_panel, text="آدرس IP / نام میزبان:").grid(
            row=0, column=5, sticky="e", padx=10, pady=(16, 6)
        )
        self.host_var = tk.StringVar(value="127.0.0.1")
        ctk.CTkEntry(settings_panel, textvariable=self.host_var, placeholder_text="مثلاً example.com").grid(
            row=0, column=2, columnspan=3, sticky="ew", padx=10, pady=(16, 6)
        )
        self.ping_check_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(settings_panel, text="بررسی Ping قبل از اسکن", variable=self.ping_check_var).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=10, pady=(16, 6)
        )

        ctk.CTkLabel(settings_panel, text="محدوده پورت:").grid(row=1, column=5, sticky="e", padx=10, pady=6)
        self.preset_var = tk.StringVar(value=list(PRESETS.keys())[0])
        ctk.CTkOptionMenu(
            settings_panel, variable=self.preset_var, values=list(PRESETS.keys()),
            command=self._on_preset_change, fg_color=BG_PANEL_2,
            button_color=ACCENT, button_hover_color=ACCENT_HOVER,
        ).grid(row=1, column=2, columnspan=3, sticky="ew", padx=10, pady=6)

        ctk.CTkLabel(settings_panel, text="پورت پایان:").grid(row=2, column=5, sticky="e", padx=10, pady=6)
        self.end_port_var = tk.StringVar(value="1024")
        self.end_port_entry = ctk.CTkEntry(settings_panel, textvariable=self.end_port_var, width=90)
        self.end_port_entry.grid(row=2, column=4, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(settings_panel, text="پورت شروع:").grid(row=2, column=3, sticky="e", padx=10, pady=6)
        self.start_port_var = tk.StringVar(value="1")
        self.start_port_entry = ctk.CTkEntry(settings_panel, textvariable=self.start_port_var, width=90)
        self.start_port_entry.grid(row=2, column=2, sticky="w", padx=10, pady=6)

        self.banner_var = tk.BooleanVar(value=self.settings["grab_banner"])
        ctk.CTkCheckBox(settings_panel, text="دریافت بنر سرویس", variable=self.banner_var).grid(
            row=2, column=0, columnspan=2, sticky="w", padx=10, pady=6
        )

        ctk.CTkLabel(settings_panel, text="Timeout (ثانیه):").grid(row=3, column=5, sticky="e", padx=10, pady=(6, 16))
        self.timeout_var = tk.StringVar(value=str(self.settings["timeout"]))
        ctk.CTkEntry(settings_panel, textvariable=self.timeout_var, width=90).grid(
            row=3, column=4, sticky="w", padx=10, pady=(6, 16)
        )

        ctk.CTkLabel(settings_panel, text="تعداد نخ‌ها:").grid(row=3, column=3, sticky="e", padx=10, pady=(6, 16))
        self.threads_var = tk.StringVar(value=str(self.settings["threads"]))
        ctk.CTkEntry(settings_panel, textvariable=self.threads_var, width=90).grid(
            row=3, column=2, sticky="w", padx=10, pady=(6, 16)
        )
        self._toggle_custom_entries(enabled=False)

        # --- کنترل‌ها ---
        control = ctk.CTkFrame(page, fg_color="transparent")
        control.grid(row=2, column=0, sticky="ew", padx=24, pady=(0, 10))

        self.scan_btn = ctk.CTkButton(
            control, text="▶  شروع اسکن", command=self.start_scan, fg_color=ACCENT,
            hover_color=ACCENT_HOVER, width=140, height=38, font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.scan_btn.pack(side="right", padx=(0, 8))

        self.pause_btn = ctk.CTkButton(
            control, text="⏸  توقف موقت", command=self.toggle_pause, width=130, height=38,
            fg_color=BG_PANEL_2, hover_color="#2a2f3c", state="disabled",
        )
        self.pause_btn.pack(side="right", padx=8)

        self.stop_btn = ctk.CTkButton(
            control, text="⏹  توقف کامل", command=self.stop_scan, width=130, height=38,
            fg_color=RED, hover_color="#b91c1c", state="disabled",
        )
        self.stop_btn.pack(side="right", padx=8)

        export_frame = ctk.CTkFrame(control, fg_color="transparent")
        export_frame.pack(side="left")
        for label, fmt in (("خروجی CSV", "csv"), ("خروجی JSON", "json"), ("خروجی TXT", "txt")):
            ctk.CTkButton(
                export_frame, text=label, width=100, height=38, fg_color=BG_PANEL_2,
                hover_color="#2a2f3c", command=lambda f=fmt: self.export_results(f),
            ).pack(side="left", padx=4)

        self.progress_bar = ctk.CTkProgressBar(page, height=12, progress_color=ACCENT)
        self.progress_bar.set(0)
        self.progress_bar.grid(row=2, column=0, sticky="ew", padx=24, pady=(44, 0))

        # --- نتایج ---
        results_panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        results_panel.grid(row=3, column=0, sticky="nsew", padx=24, pady=(4, 8))
        results_panel.grid_rowconfigure(1, weight=1)
        results_panel.grid_columnconfigure(0, weight=1)

        top_row = ctk.CTkFrame(results_panel, fg_color="transparent")
        top_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 6))
        top_row.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(top_row, text="نتایج اسکن", font=ctk.CTkFont(size=14, weight="bold")).pack(side="right")

        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *a: self._apply_filter())
        ctk.CTkEntry(
            top_row, textvariable=self.filter_var, width=260,
            placeholder_text="جستجو در پورت / سرویس / بنر ...",
        ).pack(side="left")

        self._style_treeview()

        table_frame = ctk.CTkFrame(results_panel, fg_color="transparent")
        table_frame.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 6))
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        columns = ("port", "status", "service", "risk", "banner")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", style="Dark.Treeview")
        headings = {"port": "پورت", "status": "وضعیت", "service": "سرویس", "risk": "نکته امنیتی", "banner": "بنر"}
        widths = {"port": 70, "status": 80, "service": 130, "risk": 300, "banner": 220}
        for col in columns:
            self.tree.heading(col, text=headings[col], command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=widths[col], anchor="center" if col in ("port", "status", "service") else "w")
        self.tree.tag_configure("open", foreground=GREEN)
        self.tree.tag_configure("risk", foreground=YELLOW)

        vscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vscroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        self._add_copy_context_menu(self.tree, ("port", "status", "service", "risk", "banner"))

        status_bar = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14, height=44)
        status_bar.grid(row=4, column=0, sticky="ew", padx=24, pady=(0, 20))
        status_bar.grid_propagate(False)
        self.status_var = tk.StringVar(value="آماده برای اسکن")
        ctk.CTkLabel(status_bar, textvariable=self.status_var, text_color=FG_MUTED).pack(side="right", padx=16)
        self.stats_var = tk.StringVar(value="باز: 0   |   بسته: 0   |   پیشرفت: 0%   |   ETA: --")
        ctk.CTkLabel(status_bar, textvariable=self.stats_var, text_color=FG_MUTED).pack(side="left", padx=16)

        return page

    def _page_title(self, parent, title, subtitle):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=22, weight="bold")).pack(anchor="e")
        ctk.CTkLabel(frame, text=subtitle, font=ctk.CTkFont(size=12), text_color=FG_MUTED).pack(anchor="e")
        return frame

    def _style_treeview(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Dark.Treeview", background=BG_PANEL_2, fieldbackground=BG_PANEL_2,
            foreground="#e5e7eb", rowheight=28, borderwidth=0, font=("Segoe UI", 10),
        )
        style.configure(
            "Dark.Treeview.Heading", background="#242938", foreground="#cbd5e1",
            font=("Segoe UI", 10, "bold"), relief="flat",
        )
        style.map("Dark.Treeview.Heading", background=[("active", "#2f3547")])
        style.map("Dark.Treeview", background=[("selected", ACCENT)], foreground=[("selected", "white")])

    def _add_copy_context_menu(self, tree, columns):
        menu = tk.Menu(self, tearoff=0, bg=BG_PANEL_2, fg="white", activebackground=ACCENT)

        def copy_row():
            sel = tree.selection()
            if not sel:
                return
            values = tree.item(sel[0], "values")
            self.clipboard_clear()
            self.clipboard_append("  |  ".join(str(v) for v in values))

        menu.add_command(label="کپی سطر", command=copy_row)

        def on_right_click(event):
            row = tree.identify_row(event.y)
            if row:
                tree.selection_set(row)
                menu.tk_popup(event.x_root, event.y_root)

        tree.bind("<Button-3>", on_right_click)

    def _on_preset_change(self, choice):
        kind, _ = PRESETS[choice]
        self._toggle_custom_entries(enabled=(kind == "custom"))

    def _toggle_custom_entries(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        self.start_port_entry.configure(state=state)
        self.end_port_entry.configure(state=state)

    # ---- اعتبارسنجی و آماده‌سازی ----
    def _resolve_ports_to_scan(self):
        choice = self.preset_var.get()
        kind, payload = PRESETS[choice]
        if kind == "list":
            return sorted(payload)
        if kind == "range":
            start, end = payload
            return list(range(start, end + 1))
        try:
            start_port = int(self.start_port_var.get())
            end_port = int(self.end_port_var.get())
        except ValueError:
            raise ValueError("پورت شروع و پایان باید عدد صحیح باشند.")
        if not (0 < start_port <= MAX_PORT) or not (0 < end_port <= MAX_PORT):
            raise ValueError(f"شماره پورت باید بین 1 و {MAX_PORT} باشد.")
        if start_port > end_port:
            raise ValueError("پورت شروع نمی‌تواند بزرگ‌تر از پورت پایان باشد.")
        return list(range(start_port, end_port + 1))

    def _validate_inputs(self):
        host = self.host_var.get().strip()
        if not host:
            raise ValueError("آدرس IP یا نام میزبان نمی‌تواند خالی باشد.")
        try:
            resolved_ip = socket.gethostbyname(host)
        except socket.gaierror:
            raise ValueError(f"امکان resolve کردن نام میزبان '{host}' وجود ندارد.")
        ports = self._resolve_ports_to_scan()
        try:
            timeout = float(self.timeout_var.get())
            if timeout <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("Timeout باید یک عدد اعشاری مثبت باشد (مثلاً 0.5).")
        try:
            thread_count = int(self.threads_var.get())
            if thread_count <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("تعداد نخ‌ها باید یک عدد صحیح مثبت باشد.")
        return resolved_ip, ports, timeout, thread_count

    @staticmethod
    def _ping_host(host: str, timeout_s: float = 1.5) -> bool:
        is_windows = platform.system().lower() == "windows"
        flag = "-n" if is_windows else "-c"
        timeout_flag = "-w" if is_windows else "-W"
        timeout_val = str(int(timeout_s * 1000)) if is_windows else str(int(timeout_s) or 1)
        try:
            result = subprocess.run(
                ["ping", flag, "1", timeout_flag, timeout_val, host],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s + 2,
            )
            return result.returncode == 0
        except Exception:
            return False

    # ---- کنترل اسکن ----
    def start_scan(self):
        if self.scanning:
            return
        try:
            resolved_ip, ports, timeout, thread_count = self._validate_inputs()
        except ValueError as e:
            messagebox.showerror("خطای ورودی", str(e))
            return

        if self.ping_check_var.get():
            self.status_var.set("در حال بررسی Ping ...")
            self.update_idletasks()
            if not self._ping_host(resolved_ip):
                if not messagebox.askyesno(
                    "میزبان به Ping پاسخ نداد",
                    "میزبان به درخواست Ping پاسخ نداد (ممکن است ICMP مسدود باشد).\n"
                    "آیا مایلید اسکن پورت همچنان انجام شود؟",
                ):
                    self.status_var.set("اسکن لغو شد")
                    return

        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results.clear()

        self.current_host = self.host_var.get().strip()
        self.total_ports = len(ports)
        self.scanned_ports = 0
        self.open_count = 0
        self.closed_count = 0
        self.progress_bar.set(0)
        self.stop_event.clear()
        self.pause_event.set()
        self.paused = False
        self.scanning = True
        self.start_time = time.time()

        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.pause_btn.configure(state="normal", text="⏸  توقف موقت")
        self.status_var.set(f"در حال اسکن {resolved_ip}  ({self.total_ports} پورت)")

        threading.Thread(
            target=self._run_scan,
            args=(resolved_ip, ports, timeout, thread_count, self.banner_var.get()),
            daemon=True,
        ).start()

    def toggle_pause(self):
        if not self.scanning:
            return
        self.paused = not self.paused
        if self.paused:
            self.pause_event.clear()
            self.pause_btn.configure(text="▶  ادامه اسکن")
            self.status_var.set("اسکن موقتاً متوقف شد")
        else:
            self.pause_event.set()
            self.pause_btn.configure(text="⏸  توقف موقت")
            self.status_var.set("ادامه اسکن ...")

    def stop_scan(self):
        self.stop_event.set()
        self.pause_event.set()
        self.status_var.set("در حال توقف ...")
        self.stop_btn.configure(state="disabled")
        self.pause_btn.configure(state="disabled")

    def _run_scan(self, host, ports, timeout, thread_count, grab_banner):
        with ThreadPoolExecutor(max_workers=thread_count) as executor:
            futures = []
            for port in ports:
                if self.stop_event.is_set():
                    break
                futures.append(executor.submit(self._scan_port, host, port, timeout, grab_banner))
            for future in futures:
                if self.stop_event.is_set():
                    break
                future.result()
        elapsed = time.time() - self.start_time
        self.result_queue.put(("done", elapsed))

    def _scan_port(self, host, port, timeout, grab_banner):
        self.pause_event.wait()
        if self.stop_event.is_set():
            return
        is_open = False
        banner = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                is_open = sock.connect_ex((host, port)) == 0
                if is_open and grab_banner:
                    try:
                        sock.settimeout(0.6)
                        data = sock.recv(128)
                        banner = data.decode(errors="ignore").strip().replace("\r", " ").replace("\n", " ")
                    except Exception:
                        banner = ""
        except (socket.timeout, OSError):
            is_open = False

        if is_open:
            service = self._guess_service(port)
            risk = RISK_NOTES.get(port, "")
            self.result_queue.put(("open", port, service, risk, banner))
        else:
            self.result_queue.put(("closed",))
        self.result_queue.put(("progress", 1))

    @staticmethod
    def _guess_service(port):
        try:
            name = socket.getservbyport(port, "tcp")
            if name:
                return name
        except OSError:
            pass
        return SERVICE_FALLBACK.get(port, "نامشخص")

    def _poll_queue(self):
        try:
            while True:
                item = self.result_queue.get_nowait()
                kind = item[0]
                if kind == "open":
                    _, port, service, risk, banner = item
                    self.open_count += 1
                    row = {
                        "port": port, "status": "باز", "service": service,
                        "risk": risk or "-", "banner": banner or "-",
                    }
                    self.results.append(row)
                    tags = ("risk",) if risk else ("open",)
                    self.tree.insert(
                        "", "end", iid=str(port),
                        values=(row["port"], row["status"], row["service"], row["risk"], row["banner"]),
                        tags=tags,
                    )
                elif kind == "closed":
                    self.closed_count += 1
                elif kind == "progress":
                    self.scanned_ports += 1
                    self._update_progress()
                elif kind == "done":
                    self._finish_scan(item[1])
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _update_progress(self):
        if not self.total_ports:
            return
        fraction = self.scanned_ports / self.total_ports
        self.progress_bar.set(fraction)
        elapsed = time.time() - self.start_time
        rate = self.scanned_ports / elapsed if elapsed > 0 else 0
        remaining = (self.total_ports - self.scanned_ports) / rate if rate > 0 else 0
        eta = f"{remaining:.0f} ثانیه" if rate > 0 else "--"
        self.stats_var.set(
            f"باز: {self.open_count}   |   بسته: {self.closed_count}   |   "
            f"پیشرفت: {fraction * 100:.1f}%   |   ETA: {eta}"
        )

    def _finish_scan(self, elapsed):
        self.scanning = False
        self.paused = False
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.pause_btn.configure(state="disabled", text="⏸  توقف موقت")

        stopped = self.stop_event.is_set()
        if stopped:
            self.status_var.set(f"متوقف شد  |  {self.open_count} پورت باز یافت شد  |  {elapsed:.2f} ثانیه")
        else:
            self.progress_bar.set(1)
            self.status_var.set(f"اسکن کامل شد  |  {self.open_count} پورت باز یافت شد  |  {elapsed:.2f} ثانیه")
            if self.settings.get("sound_alert", True):
                self.bell()

        entry = {
            "host": self.current_host,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration": round(elapsed, 2),
            "total_ports": self.total_ports,
            "open_count": self.open_count,
            "stopped_early": stopped,
            "open_ports": [
                {"port": r["port"], "service": r["service"], "banner": r["banner"], "risk": r["risk"]}
                for r in self.results
            ],
        }
        self.history.insert(0, entry)
        self.history = self.history[:MAX_HISTORY_ENTRIES]
        save_json(HISTORY_FILE, self.history)

    def _apply_filter(self):
        query = self.filter_var.get().strip().lower()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for row in self.results:
            haystack = f"{row['port']} {row['status']} {row['service']} {row['risk']} {row['banner']}".lower()
            if query in haystack:
                tags = ("risk",) if row["risk"] not in ("", "-") else ("open",)
                self.tree.insert(
                    "", "end", iid=str(row["port"]),
                    values=(row["port"], row["status"], row["service"], row["risk"], row["banner"]),
                    tags=tags,
                )

    def _sort_by(self, col):
        ascending = self.sort_state.get(col, True)
        self.results.sort(key=lambda r: r[col] if col == "port" else str(r[col]).lower(), reverse=not ascending)
        self.sort_state[col] = not ascending
        self._apply_filter()

    def export_results(self, fmt: str):
        if not self.results:
            messagebox.showinfo("خروجی نتایج", "هیچ پورت باز یافت‌شده‌ای برای خروجی گرفتن وجود ندارد.")
            return
        default_name = f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        filetypes = {"csv": [("CSV files", "*.csv")], "json": [("JSON files", "*.json")], "txt": [("Text files", "*.txt")]}[fmt]
        path = filedialog.asksaveasfilename(defaultextension=f".{fmt}", initialfile=default_name, filetypes=filetypes)
        if not path:
            return
        try:
            if fmt == "csv":
                with open(path, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.DictWriter(f, fieldnames=["port", "status", "service", "risk", "banner"])
                    writer.writeheader()
                    writer.writerows(self.results)
            elif fmt == "json":
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(self.results, f, ensure_ascii=False, indent=2)
            elif fmt == "txt":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"نتایج اسکن  -  میزبان: {self.host_var.get()}\n")
                    f.write(f"تاریخ: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n" + "-" * 50 + "\n")
                    for row in self.results:
                        f.write(f"پورت {row['port']:<6} {row['status']:<8} {row['service']:<16} {row['banner']}\n")
            messagebox.showinfo("خروجی نتایج", f"فایل با موفقیت ذخیره شد:\n{path}")
        except Exception as e:
            messagebox.showerror("خطا در ذخیره‌سازی", str(e))

    # ================================================================
    # صفحه ۲ — کشف شبکه (Host Discovery)
    # ================================================================
    def _build_discovery_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color=BG_DARK)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(3, weight=1)

        self._page_title(page, "کشف شبکه", "یافتن میزبان‌های فعال در یک بازه IP یا CIDR").grid(
            row=0, column=0, sticky="ew", padx=24, pady=(22, 10)
        )

        panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 12))
        for c in range(4):
            panel.grid_columnconfigure(c, weight=1)

        ctk.CTkLabel(panel, text="بازه شبکه (CIDR):").grid(row=0, column=3, sticky="e", padx=10, pady=16)
        self.cidr_var = tk.StringVar(value="192.168.1.0/24")
        ctk.CTkEntry(panel, textvariable=self.cidr_var, placeholder_text="مثلاً 192.168.1.0/24").grid(
            row=0, column=1, columnspan=2, sticky="ew", padx=10, pady=16
        )

        ctk.CTkLabel(panel, text="روش تشخیص:").grid(row=0, column=0, sticky="e", padx=10, pady=16)
        self.discovery_method_var = tk.StringVar(value="TCP سریع (پورت‌های رایج)")
        ctk.CTkOptionMenu(
            panel, variable=self.discovery_method_var,
            values=["TCP سریع (پورت‌های رایج)", "Ping (ICMP)"],
            fg_color=BG_PANEL_2, button_color=ACCENT, button_hover_color=ACCENT_HOVER,
        ).grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 16))

        self.discovery_start_btn = ctk.CTkButton(
            panel, text="🔍  شروع کشف", command=self.start_discovery,
            fg_color=ACCENT, hover_color=ACCENT_HOVER, height=38,
        )
        self.discovery_start_btn.grid(row=1, column=2, sticky="w", padx=10, pady=(0, 16))

        self.discovery_stop_btn = ctk.CTkButton(
            panel, text="⏹  توقف", command=self.stop_discovery,
            fg_color=RED, hover_color="#b91c1c", height=38, state="disabled",
        )
        self.discovery_stop_btn.grid(row=1, column=3, sticky="w", padx=10, pady=(0, 16))

        self.discovery_progress = ctk.CTkProgressBar(page, height=12, progress_color=ACCENT)
        self.discovery_progress.set(0)
        self.discovery_progress.grid(row=2, column=0, sticky="ew", padx=24, pady=(0, 10))

        results_panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        results_panel.grid(row=3, column=0, sticky="nsew", padx=24, pady=(0, 12))
        results_panel.grid_rowconfigure(1, weight=1)
        results_panel.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(results_panel, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 6))
        ctk.CTkLabel(top, text="میزبان‌های فعال یافت‌شده", font=ctk.CTkFont(size=14, weight="bold")).pack(side="right")
        ctk.CTkButton(
            top, text="استفاده در اسکنر پورت →", fg_color=BG_PANEL_2, hover_color="#2a2f3c",
            command=self._use_selected_host_in_scanner,
        ).pack(side="left")

        table_frame = ctk.CTkFrame(results_panel, fg_color="transparent")
        table_frame.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        self.discovery_tree = ttk.Treeview(
            table_frame, columns=("ip", "status", "latency"), show="headings", style="Dark.Treeview"
        )
        for col, text, width in (("ip", "آدرس IP", 180), ("status", "وضعیت", 100), ("latency", "زمان پاسخ", 140)):
            self.discovery_tree.heading(col, text=text)
            self.discovery_tree.column(col, width=width, anchor="center")
        self.discovery_tree.tag_configure("alive", foreground=GREEN)

        vs = ttk.Scrollbar(table_frame, orient="vertical", command=self.discovery_tree.yview)
        self.discovery_tree.configure(yscrollcommand=vs.set)
        self.discovery_tree.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")

        self.discovery_status_var = tk.StringVar(value="آماده برای کشف شبکه")
        ctk.CTkLabel(page, textvariable=self.discovery_status_var, text_color=FG_MUTED).grid(
            row=4, column=0, sticky="e", padx=28, pady=(0, 18)
        )

        return page

    def start_discovery(self):
        if self.discovering:
            return
        cidr = self.cidr_var.get().strip()
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            messagebox.showerror("خطای ورودی", "فرمت CIDR نامعتبر است. مثال صحیح: 192.168.1.0/24")
            return

        hosts = list(network.hosts())
        if not hosts:
            messagebox.showerror("خطای ورودی", "این بازه شبکه هیچ میزبان قابل‌اسکنی ندارد.")
            return
        if len(hosts) > 4096:
            if not messagebox.askyesno(
                "بازه بزرگ", f"این بازه شامل {len(hosts)} آدرس است و ممکن است زمان زیادی ببرد. ادامه می‌دهید؟"
            ):
                return

        for item in self.discovery_tree.get_children():
            self.discovery_tree.delete(item)
        self.discovery_results.clear()

        self.discovery_total = len(hosts)
        self.discovery_scanned = 0
        self.discovery_progress.set(0)
        self.discovery_stop_event.clear()
        self.discovering = True
        self.discovery_start_btn.configure(state="disabled")
        self.discovery_stop_btn.configure(state="normal")
        self.discovery_status_var.set(f"در حال کشف {self.discovery_total} آدرس در {cidr} ...")

        method = self.discovery_method_var.get()
        threading.Thread(target=self._run_discovery, args=(hosts, method), daemon=True).start()

    def stop_discovery(self):
        self.discovery_stop_event.set()
        self.discovery_status_var.set("در حال توقف ...")
        self.discovery_stop_btn.configure(state="disabled")

    def _run_discovery(self, hosts, method):
        start = time.time()
        with ThreadPoolExecutor(max_workers=200) as executor:
            futures = []
            for ip in hosts:
                if self.discovery_stop_event.is_set():
                    break
                futures.append(executor.submit(self._probe_host, str(ip), method))
            for f in futures:
                if self.discovery_stop_event.is_set():
                    break
                f.result()
        elapsed = time.time() - start
        self.discovery_queue.put(("done", elapsed))

    def _probe_host(self, ip, method):
        if self.discovery_stop_event.is_set():
            return
        t0 = time.time()
        alive = False
        if method.startswith("Ping"):
            alive = self._ping_host(ip, timeout_s=1.0)
        else:
            for port in (80, 443, 22, 445, 3389):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.3)
                        if s.connect_ex((ip, port)) == 0:
                            alive = True
                            break
                except OSError:
                    continue
        latency_ms = (time.time() - t0) * 1000
        if alive:
            self.discovery_queue.put(("alive", ip, latency_ms))
        self.discovery_queue.put(("progress", 1))

    def _poll_discovery_queue(self):
        try:
            while True:
                item = self.discovery_queue.get_nowait()
                kind = item[0]
                if kind == "alive":
                    _, ip, latency_ms = item
                    self.discovery_results.append({"ip": ip, "latency": round(latency_ms, 1)})
                    self.discovery_tree.insert(
                        "", "end", values=(ip, "فعال", f"{latency_ms:.0f} ms"), tags=("alive",)
                    )
                elif kind == "progress":
                    self.discovery_scanned += 1
                    if self.discovery_total:
                        self.discovery_progress.set(self.discovery_scanned / self.discovery_total)
                elif kind == "done":
                    self._finish_discovery(item[1])
        except queue.Empty:
            pass
        self.after(100, self._poll_discovery_queue)

    def _finish_discovery(self, elapsed):
        self.discovering = False
        self.discovery_start_btn.configure(state="normal")
        self.discovery_stop_btn.configure(state="disabled")
        self.discovery_progress.set(1)
        self.discovery_status_var.set(
            f"کشف کامل شد  |  {len(self.discovery_results)} میزبان فعال از {self.discovery_total}  |  {elapsed:.2f} ثانیه"
        )

    def _use_selected_host_in_scanner(self):
        sel = self.discovery_tree.selection()
        if not sel:
            messagebox.showinfo("انتخاب میزبان", "لطفاً ابتدا یک میزبان را از جدول انتخاب کنید.")
            return
        ip = self.discovery_tree.item(sel[0], "values")[0]
        self.host_var.set(ip)
        self.show_page("scanner")

    # ================================================================
    # صفحه ۳ — داشبورد (نمودارها)
    # ================================================================
    def _build_dashboard_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color=BG_DARK)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)

        self._page_title(page, "داشبورد", "نمای کلی از آخرین اسکن و آمار تجمعی تاریخچه").grid(
            row=0, column=0, sticky="ew", padx=24, pady=(22, 10)
        )

        self.dashboard_cards_frame = ctk.CTkFrame(page, fg_color="transparent")
        self.dashboard_cards_frame.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))

        chart_panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        chart_panel.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 20))
        chart_panel.grid_rowconfigure(0, weight=1)
        chart_panel.grid_columnconfigure(0, weight=1)
        self.dashboard_chart_holder = chart_panel

        if MATPLOTLIB_OK:
            self.fig = Figure(figsize=(8, 4), dpi=100)
            self.fig.patch.set_facecolor(BG_PANEL)
            self.ax_pie = self.fig.add_subplot(1, 2, 1)
            self.ax_bar = self.fig.add_subplot(1, 2, 2)
            self.dashboard_canvas = FigureCanvasTkAgg(self.fig, master=chart_panel)
            self.dashboard_canvas.get_tk_widget().pack(fill="both", expand=True, padx=14, pady=14)
        else:
            ctk.CTkLabel(
                chart_panel,
                text="برای مشاهده نمودارها، ابتدا matplotlib را نصب کنید:\npip install matplotlib",
                text_color=FG_MUTED, justify="center",
            ).pack(expand=True)

        return page

    def _make_stat_card(self, parent, title, value, color):
        card = ctk.CTkFrame(parent, fg_color=BG_PANEL, corner_radius=12)
        ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=22, weight="bold"), text_color=color).pack(
            pady=(14, 0)
        )
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=12), text_color=FG_MUTED).pack(pady=(0, 14))
        return card

    def _refresh_dashboard(self):
        for w in self.dashboard_cards_frame.winfo_children():
            w.destroy()

        total_scans = len(self.history)
        last = self.history[0] if self.history else None
        last_open = last["open_count"] if last else 0
        total_open_all_time = sum(h["open_count"] for h in self.history)
        avg_duration = (sum(h["duration"] for h in self.history) / total_scans) if total_scans else 0

        cards = [
            ("تعداد کل اسکن‌ها", str(total_scans), ACCENT),
            ("پورت باز در آخرین اسکن", str(last_open), GREEN if last_open else FG_MUTED),
            ("مجموع پورت باز یافت‌شده", str(total_open_all_time), YELLOW),
            ("میانگین مدت‌زمان اسکن", f"{avg_duration:.1f} ثانیه", ACCENT),
        ]
        for i, (title, value, color) in enumerate(cards):
            card = self._make_stat_card(self.dashboard_cards_frame, title, value, color)
            card.grid(row=0, column=i, sticky="ew", padx=6)
            self.dashboard_cards_frame.grid_columnconfigure(i, weight=1)

        if not MATPLOTLIB_OK:
            return

        self.ax_pie.clear()
        self.ax_bar.clear()

        for ax in (self.ax_pie, self.ax_bar):
            ax.set_facecolor(BG_PANEL_2)

        if last and (last["open_count"] or last["total_ports"]):
            closed = max(last["total_ports"] - last["open_count"], 0)
            values = [last["open_count"], closed]
            labels = ["باز", "بسته/فیلترشده"]
            colors = [GREEN, "#374151"]
            if sum(values) > 0:
                self.ax_pie.pie(
                    values, labels=labels, colors=colors, autopct="%1.0f%%",
                    textprops={"color": "white", "fontsize": 9},
                )
        self.ax_pie.set_title("نتایج آخرین اسکن", color="white", fontsize=11)

        port_counter = {}
        for h in self.history:
            for op in h.get("open_ports", []):
                p = op["port"]
                port_counter[p] = port_counter.get(p, 0) + 1
        top_items = sorted(port_counter.items(), key=lambda x: x[1], reverse=True)[:8]

        if top_items:
            ports_lbl = [str(p) for p, _ in top_items]
            counts = [c for _, c in top_items]
            bars = self.ax_bar.bar(ports_lbl, counts, color=ACCENT)
            for b in bars:
                b.set_edgecolor(ACCENT_HOVER)
            self.ax_bar.tick_params(colors="white", labelsize=9)
            for spine in self.ax_bar.spines.values():
                spine.set_color("#374151")
        self.ax_bar.set_title("پرتکرارترین پورت‌های باز (تاریخچه)", color="white", fontsize=11)

        self.fig.tight_layout()
        self.dashboard_canvas.draw_idle()

    # ================================================================
    # صفحه ۴ — تاریخچه
    # ================================================================
    def _build_history_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color=BG_DARK)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)

        self._page_title(page, "تاریخچه اسکن‌ها", "مرور، بازخوانی یا حذف اسکن‌های پیشین").grid(
            row=0, column=0, sticky="ew", padx=24, pady=(22, 10)
        )

        toolbar = ctk.CTkFrame(page, fg_color="transparent")
        toolbar.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        ctk.CTkButton(
            toolbar, text="بارگذاری در جدول نتایج →", fg_color=ACCENT, hover_color=ACCENT_HOVER,
            command=self._load_history_entry,
        ).pack(side="right", padx=(8, 0))
        ctk.CTkButton(
            toolbar, text="حذف مورد انتخابی", fg_color=BG_PANEL_2, hover_color="#2a2f3c",
            command=self._delete_history_entry,
        ).pack(side="right", padx=8)
        ctk.CTkButton(
            toolbar, text="پاک‌کردن کل تاریخچه", fg_color=RED, hover_color="#b91c1c",
            command=self._clear_history,
        ).pack(side="left")

        panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        panel.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 20))
        panel.grid_rowconfigure(0, weight=1)
        panel.grid_columnconfigure(0, weight=1)

        self.history_tree = ttk.Treeview(
            panel, columns=("host", "timestamp", "duration", "open_count", "status"),
            show="headings", style="Dark.Treeview",
        )
        headings = {
            "host": "میزبان", "timestamp": "تاریخ و زمان", "duration": "مدت (ثانیه)",
            "open_count": "پورت باز", "status": "وضعیت",
        }
        widths = {"host": 200, "timestamp": 200, "duration": 130, "open_count": 110, "status": 120}
        for col in ("host", "timestamp", "duration", "open_count", "status"):
            self.history_tree.heading(col, text=headings[col])
            self.history_tree.column(col, width=widths[col], anchor="center")
        self.history_tree.tag_configure("stopped", foreground=YELLOW)

        vs = ttk.Scrollbar(panel, orient="vertical", command=self.history_tree.yview)
        self.history_tree.configure(yscrollcommand=vs.set)
        self.history_tree.grid(row=0, column=0, sticky="nsew", padx=(14, 0), pady=14)
        vs.grid(row=0, column=1, sticky="ns", pady=14)

        return page

    def _refresh_history_table(self):
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        for idx, entry in enumerate(self.history):
            status = "ناقص (متوقف‌شده)" if entry.get("stopped_early") else "کامل"
            tags = ("stopped",) if entry.get("stopped_early") else ()
            self.history_tree.insert(
                "", "end", iid=str(idx),
                values=(entry["host"], entry["timestamp"], entry["duration"], entry["open_count"], status),
                tags=tags,
            )

    def _selected_history_index(self):
        sel = self.history_tree.selection()
        if not sel:
            messagebox.showinfo("انتخاب مورد", "لطفاً ابتدا یک مورد از تاریخچه را انتخاب کنید.")
            return None
        return int(sel[0])

    def _load_history_entry(self):
        idx = self._selected_history_index()
        if idx is None:
            return
        entry = self.history[idx]

        self.host_var.set(entry["host"])
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results.clear()

        for op in entry.get("open_ports", []):
            row = {
                "port": op["port"], "status": "باز", "service": op["service"],
                "risk": op.get("risk") or "-", "banner": op.get("banner") or "-",
            }
            self.results.append(row)
            tags = ("risk",) if row["risk"] not in ("", "-") else ("open",)
            self.tree.insert(
                "", "end", iid=str(row["port"]),
                values=(row["port"], row["status"], row["service"], row["risk"], row["banner"]),
                tags=tags,
            )

        self.open_count = entry["open_count"]
        self.total_ports = entry["total_ports"]
        self.status_var.set(
            f"بارگذاری‌شده از تاریخچه  |  {entry['timestamp']}  |  {entry['open_count']} پورت باز"
        )
        self.show_page("scanner")

    def _delete_history_entry(self):
        idx = self._selected_history_index()
        if idx is None:
            return
        del self.history[idx]
        save_json(HISTORY_FILE, self.history)
        self._refresh_history_table()

    def _clear_history(self):
        if not self.history:
            return
        if messagebox.askyesno("پاک‌کردن تاریخچه", "آیا از پاک‌کردن کامل تاریخچه اسکن‌ها مطمئن هستید؟"):
            self.history.clear()
            save_json(HISTORY_FILE, self.history)
            self._refresh_history_table()

    # ================================================================
    # صفحه ۵ — تنظیمات
    # ================================================================
    def _build_settings_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color=BG_DARK)
        page.grid_columnconfigure(0, weight=1)

        self._page_title(page, "تنظیمات", "مقادیر پیش‌فرض اسکن و ظاهر برنامه").grid(
            row=0, column=0, sticky="ew", padx=24, pady=(22, 10)
        )

        panel = ctk.CTkFrame(page, fg_color=BG_PANEL, corner_radius=14)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 12))
        for c in range(2):
            panel.grid_columnconfigure(c, weight=1)

        ctk.CTkLabel(panel, text="Timeout پیش‌فرض (ثانیه):").grid(row=0, column=1, sticky="e", padx=14, pady=(18, 8))
        self.set_timeout_var = tk.StringVar(value=str(self.settings["timeout"]))
        ctk.CTkEntry(panel, textvariable=self.set_timeout_var, width=120).grid(
            row=0, column=0, sticky="w", padx=14, pady=(18, 8)
        )

        ctk.CTkLabel(panel, text="تعداد نخ‌های پیش‌فرض:").grid(row=1, column=1, sticky="e", padx=14, pady=8)
        self.set_threads_var = tk.StringVar(value=str(self.settings["threads"]))
        ctk.CTkEntry(panel, textvariable=self.set_threads_var, width=120).grid(
            row=1, column=0, sticky="w", padx=14, pady=8
        )

        self.set_banner_var = tk.BooleanVar(value=self.settings["grab_banner"])
        ctk.CTkCheckBox(panel, text="دریافت بنر سرویس به‌صورت پیش‌فرض فعال باشد", variable=self.set_banner_var).grid(
            row=2, column=0, columnspan=2, sticky="e", padx=14, pady=8
        )

        self.set_sound_var = tk.BooleanVar(value=self.settings["sound_alert"])
        ctk.CTkCheckBox(panel, text="پخش صدا هنگام پایان اسکن", variable=self.set_sound_var).grid(
            row=3, column=0, columnspan=2, sticky="e", padx=14, pady=8
        )

        ctk.CTkLabel(panel, text="ظاهر برنامه:").grid(row=4, column=1, sticky="e", padx=14, pady=(8, 18))
        self.set_appearance_var = tk.StringVar(value=self.settings.get("appearance", "dark"))
        ctk.CTkSegmentedButton(
            panel, values=["dark", "light"], variable=self.set_appearance_var,
        ).grid(row=4, column=0, sticky="w", padx=14, pady=(8, 18))

        ctk.CTkButton(
            page, text="💾  ذخیره تنظیمات", command=self._save_settings_page,
            fg_color=ACCENT, hover_color=ACCENT_HOVER, height=38, width=160,
        ).grid(row=2, column=0, sticky="e", padx=24, pady=(0, 20))

        return page

    def _save_settings_page(self):
        try:
            timeout = float(self.set_timeout_var.get())
            threads = int(self.set_threads_var.get())
            if timeout <= 0 or threads <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("خطای ورودی", "مقادیر Timeout و تعداد نخ باید عدد مثبت معتبر باشند.")
            return

        self.settings["timeout"] = timeout
        self.settings["threads"] = threads
        self.settings["grab_banner"] = self.set_banner_var.get()
        self.settings["sound_alert"] = self.set_sound_var.get()
        self.settings["appearance"] = self.set_appearance_var.get()
        save_json(SETTINGS_FILE, self.settings)

        ctk.set_appearance_mode(self.settings["appearance"])
        self.timeout_var.set(str(timeout))
        self.threads_var.set(str(threads))
        self.banner_var.set(self.settings["grab_banner"])

        messagebox.showinfo("تنظیمات", "تنظیمات با موفقیت ذخیره شد.")


def main():
    app = PortScannerApp()
    app.mainloop()


if __name__ == "__main__":
    main()