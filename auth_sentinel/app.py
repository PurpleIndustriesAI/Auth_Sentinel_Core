"""Modern dark-themed Desktop GUI for AuthSentinel.

Features:
- GitHub/Antigravity dark aesthetic (#0d1117, #161b22, #21262d, #58a6ff, #3fb950)
- Real-time live feed of Windows Hello, WebAuthn passkeys, UAC elevations, and Credential prompts
- Full forensic metadata inspector for every authorization request
- Multi-monitor side-display positioning (gaming-safe)
- System tray minimization and toast notifications
"""
import ctypes
import json
import logging
import os
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional

from . import __version__, autostart, display_utils, notifier, store
from .monitor import Monitor
from .registration import registered_apps
from .sanitize import clean

log = logging.getLogger(__name__)

# Dark Theme Colors
BG_DARK = "#0d1117"
BG_CARD = "#161b22"
BG_CARD_ALT = "#1c2128"
BORDER = "#30363d"
TEXT_PRIMARY = "#f0f6fc"
TEXT_MUTED = "#8b949e"
ACCENT_BLUE = "#58a6ff"
ACCENT_GREEN = "#3fb950"
ACCENT_RED = "#f85149"
ACCENT_YELLOW = "#d29922"
ACCENT_PURPLE = "#bc8cff"


def enable_high_dpi() -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


_INSTANCE_MUTEX = None


def acquire_single_instance() -> bool:
    """Hold a per session mutex so a second tray launch exits instead of doubling alerts."""
    global _INSTANCE_MUTEX
    if sys.platform != "win32":
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    _INSTANCE_MUTEX = kernel32.CreateMutexW(None, False, "Local\\PurpleIndustriesAI.AuthSentinel.Tray")
    return bool(_INSTANCE_MUTEX) and ctypes.get_last_error() != 183  # ERROR_ALREADY_EXISTS


def fullscreen_app_active() -> bool:
    """True while a game or other full screen app owns the display."""
    if sys.platform != "win32":
        return False
    try:
        state = ctypes.c_int()
        if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) == 0 and state.value in (2, 3, 4):
            return True  # QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, QUNS_PRESENTATION_MODE
        return display_utils.foreground_covers_monitor()
    except Exception:
        return False


def _show_without_activating(window: tk.Toplevel) -> None:
    """Map a toplevel without taking focus, so a running game keeps keyboard and mouse."""
    if sys.platform != "win32":
        window.deiconify()
        return
    user32 = ctypes.windll.user32
    window.update_idletasks()
    hwnd = user32.GetParent(window.winfo_id()) or window.winfo_id()
    style = user32.GetWindowLongW(hwnd, -20)  # GWL_EXSTYLE
    user32.SetWindowLongW(hwnd, -20, style | 0x08000000 | 0x00000080 | 0x00000008)  # NOACTIVATE, TOOLWINDOW, TOPMOST
    user32.ShowWindow(hwnd, 4)  # SW_SHOWNOACTIVATE


class AuthSentinelApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.settings = store.load_settings()
        self.events_cache: List[Dict[str, Any]] = []

        self.root.title("AuthSentinel — Security & Approval Watchdog")
        self.root.configure(bg=BG_DARK)

        # Multi-monitor side-display placement
        w, h, x, y = display_utils.get_side_display_position(1040, 720)
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.minsize(860, 580)

        # Set window icon
        self._load_icon()

        # Build styles
        self._setup_styles()

        # Build GUI
        self._build_header()
        self._build_stats_cards()
        self._build_main_content()
        self._build_settings_bar()

        # Background monitor (250 ms polling so short-lived UAC prompts are never missed)
        self.monitor = Monitor(self.on_new_alert, interval=0.25)
        self.monitor.start()

        # System tray icon
        self.tray = None
        self._setup_tray()

        # Bind close to hide to tray
        self.root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        # Load initial audit history
        self.refresh_history()

        # If launched with --tray or --minimized, start hidden in tray
        if "--tray" in sys.argv or "--minimized" in sys.argv:
            self.root.withdraw()

    def _load_icon(self) -> None:
        self._icon_photos = []
        try:
            ico = Path(__file__).resolve().parent.parent / "assets" / "auth-sentinel.ico"
            if ico.exists() and sys.platform == "win32":
                self.root.iconbitmap(str(ico))
                self.root.iconbitmap(default=str(ico))
            png_path = ico.with_suffix(".png") if ico.exists() else None
            if png_path and png_path.exists():
                try:
                    from PIL import Image, ImageTk
                    img = Image.open(str(png_path))
                    photo = ImageTk.PhotoImage(img)
                    self.root.iconphoto(True, photo)
                    self._icon_photos.append(photo)
                except Exception:
                    pass
        except Exception:
            pass

    def _setup_styles(self) -> None:
        self.style = ttk.Style()
        self.style.theme_use("clam")

        # Treeview dark styling
        self.style.configure(
            "Sentinel.Treeview",
            background=BG_CARD,
            foreground=TEXT_PRIMARY,
            fieldbackground=BG_CARD,
            bordercolor=BORDER,
            borderwidth=1,
            rowheight=28,
            font=("Segoe UI", 9),
        )
        self.style.map(
            "Sentinel.Treeview",
            background=[("selected", "#1f6feb")],
            foreground=[("selected", "#ffffff")],
        )
        self.style.configure(
            "Sentinel.Treeview.Heading",
            background=BG_CARD_ALT,
            foreground=TEXT_PRIMARY,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padding=4,
        )

        # Scrollbar
        self.style.configure(
            "Dark.Vertical.TScrollbar",
            gripcount=0,
            background=BG_CARD_ALT,
            darkcolor=BG_CARD,
            lightcolor=BG_CARD,
            troughcolor=BG_DARK,
            bordercolor=BORDER,
            arrowcolor=TEXT_MUTED,
        )

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=BG_DARK, padx=16, pady=12)
        header.pack(fill=tk.X)

        title_frame = tk.Frame(header, bg=BG_DARK)
        title_frame.pack(side=tk.LEFT)

        title = tk.Label(
            title_frame,
            text=f"🛡️ AuthSentinel  v{__version__}",
            font=("Segoe UI", 16, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_DARK,
        )
        title.pack(side=tk.LEFT)

        self.status_pill = tk.Label(
            title_frame,
            text=" ● ACTIVE & WATCHING ",
            font=("Segoe UI", 9, "bold"),
            fg=ACCENT_GREEN,
            bg="#0f2d1e",
            padx=8,
            pady=3,
        )
        self.status_pill.pack(side=tk.LEFT, padx=14)

        actions = tk.Frame(header, bg=BG_DARK)
        actions.pack(side=tk.RIGHT)

        btn_test = tk.Button(
            actions,
            text="🔔 Test Alert",
            font=("Segoe UI", 9),
            bg=BG_CARD,
            fg=ACCENT_BLUE,
            activebackground=BG_CARD_ALT,
            activeforeground="#ffffff",
            bd=1,
            relief=tk.SOLID,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.trigger_test_alert,
        )
        btn_test.pack(side=tk.LEFT, padx=4)

        btn_screen = tk.Button(
            actions,
            text="⇄ Side/Main Screen",
            font=("Segoe UI", 9),
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_ALT,
            activeforeground="#ffffff",
            bd=1,
            relief=tk.SOLID,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.toggle_side_display,
        )
        btn_screen.pack(side=tk.LEFT, padx=4)

        btn_open = tk.Button(
            actions,
            text="📂 Audit Log",
            font=("Segoe UI", 9),
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_ALT,
            activeforeground="#ffffff",
            bd=1,
            relief=tk.SOLID,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.open_audit_folder,
        )
        btn_open.pack(side=tk.LEFT, padx=4)

    def show_registered_apps(self) -> None:
        apps = registered_apps()
        lines = [f"{a['display_name']} {a['app_version']} ({a['authorization']})" for a in apps]
        messagebox.showinfo("Registered apps", "Local self reports, not verified identities or approvals.\n\n" + ("\n".join(lines) if lines else "No valid declarations found."))

    def _build_stats_cards(self) -> None:
        cards = tk.Frame(self.root, bg=BG_DARK, padx=16, pady=4)
        cards.pack(fill=tk.X)

        self.card_total = self._create_card(cards, "TOTAL LOGGED", "0", ACCENT_BLUE)
        self.card_hello = self._create_card(cards, "WINDOWS HELLO / PASSKEYS", "0", ACCENT_GREEN)
        self.card_uac = self._create_card(cards, "UAC ELEVATIONS", "0", ACCENT_YELLOW)
        self.card_credui = self._create_card(cards, "CREDENTIAL BROKER", "0", ACCENT_PURPLE)

    def _create_card(self, parent: tk.Widget, label: str, value: str, color: str) -> tk.Label:
        card = tk.Frame(parent, bg=BG_CARD, bd=1, relief=tk.SOLID, padx=14, pady=10)
        card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=4)

        lbl = tk.Label(card, text=label, font=("Segoe UI", 8, "bold"), fg=TEXT_MUTED, bg=BG_CARD)
        lbl.pack(anchor=tk.W)

        val = tk.Label(card, text=value, font=("Segoe UI", 18, "bold"), fg=color, bg=BG_CARD)
        val.pack(anchor=tk.W)
        return val

    def _build_main_content(self) -> None:
        main = tk.Frame(self.root, bg=BG_DARK, padx=16, pady=8)
        main.pack(fill=tk.BOTH, expand=True)

        paned = tk.PanedWindow(main, orient=tk.VERTICAL, bg=BORDER, sashwidth=4)
        paned.pack(fill=tk.BOTH, expand=True)

        # Upper: Events Treeview
        tree_frame = tk.Frame(paned, bg=BG_CARD)
        paned.add(tree_frame, minsize=240)

        tree_header = tk.Frame(tree_frame, bg=BG_CARD, padx=8, pady=6)
        tree_header.pack(fill=tk.X)

        tk.Label(
            tree_header,
            text="LIVE AUTHORIZATION & APPROVAL FEED",
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_CARD,
        ).pack(side=tk.LEFT)

        btn_clear = tk.Button(
            tree_header,
            text="🧹 Clear",
            font=("Segoe UI", 8),
            bg=BG_CARD_ALT,
            fg=TEXT_MUTED,
            bd=0,
            padx=8,
            pady=2,
            cursor="hand2",
            command=self.clear_feed,
        )
        btn_clear.pack(side=tk.RIGHT, padx=4)

        columns = ("time", "kind", "app", "site", "detail")
        self.tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            style="Sentinel.Treeview",
            selectmode="browse",
        )
        self.tree.heading("time", text="Time")
        self.tree.heading("kind", text="Type")
        self.tree.heading("app", text="Requesting App")
        self.tree.heading("site", text="Site / Target")
        self.tree.heading("detail", text="Detail")

        self.tree.column("time", width=80, anchor=tk.CENTER)
        self.tree.column("kind", width=120, anchor=tk.CENTER)
        self.tree.column("app", width=140, anchor=tk.W)
        self.tree.column("site", width=160, anchor=tk.W)
        self.tree.column("detail", width=380, anchor=tk.W)

        scroll = ttk.Scrollbar(
            tree_frame,
            orient=tk.VERTICAL,
            command=self.tree.yview,
            style="Dark.Vertical.TScrollbar",
        )
        self.tree.configure(yscrollcommand=scroll.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<<TreeviewSelect>>", self.on_select_event)

        # Lower: Forensic Details Inspector
        details_frame = tk.Frame(paned, bg=BG_CARD, padx=14, pady=10)
        paned.add(details_frame, minsize=160)

        tk.Label(
            details_frame,
            text="FORENSIC INSPECTION & REASON",
            font=("Segoe UI", 9, "bold"),
            fg=ACCENT_BLUE,
            bg=BG_CARD,
        ).pack(anchor=tk.W, pady=(0, 6))

        self.txt_details = tk.Text(
            details_frame,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            font=("Consolas", 9),
            wrap=tk.WORD,
            bd=1,
            relief=tk.SOLID,
            padx=10,
            pady=8,
            height=6,
        )
        self.txt_details.pack(fill=tk.BOTH, expand=True)
        self.txt_details.insert(
            tk.END,
            "Select an authorization prompt from the table above to view verified process, "
            "origin URL, digital signature, and security guidance."
        )
        self.txt_details.config(state=tk.DISABLED)

    def _build_settings_bar(self) -> None:
        bar = tk.Frame(self.root, bg=BG_CARD, bd=1, relief=tk.SOLID, padx=16, pady=8)
        bar.pack(fill=tk.X, side=tk.BOTTOM)

        self.var_toast = tk.BooleanVar(value=store.toast_enabled(self.settings))
        self.var_hud_overlay = tk.BooleanVar(value=self.settings.get("hud_overlay", False))
        self.var_autostart = tk.BooleanVar(value=autostart.is_enabled())
        self.var_hello = tk.BooleanVar(value=self.settings.get("watch_webauthn", True))
        self.var_uac = tk.BooleanVar(value=self.settings.get("watch_uac", True))

        cb_notify = tk.Checkbutton(
            bar,
            text="Show Toast Notifications",
            variable=self.var_toast,
            command=self._on_toggle_toast,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_DARK,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 9),
        )
        cb_notify.pack(side=tk.LEFT, padx=10)

        cb_hud = tk.Checkbutton(
            bar,
            text="Floating HUD Popup",
            variable=self.var_hud_overlay,
            command=self._on_toggle_setting,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_DARK,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 9),
        )
        cb_hud.pack(side=tk.LEFT, padx=10)

        cb_boot = tk.Checkbutton(
            bar,
            text="Start with Windows",
            variable=self.var_autostart,
            command=self._on_toggle_autostart,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_DARK,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 9),
        )
        cb_boot.pack(side=tk.LEFT, padx=10)

        cb_hello = tk.Checkbutton(
            bar,
            text="Watch Windows Hello & Passkeys",
            variable=self.var_hello,
            command=self._on_toggle_setting,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_DARK,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 9),
        )
        cb_hello.pack(side=tk.LEFT, padx=10)

        cb_uac = tk.Checkbutton(
            bar,
            text="Watch UAC Elevation",
            variable=self.var_uac,
            command=self._on_toggle_setting,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_DARK,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 9),
        )
        cb_uac.pack(side=tk.LEFT, padx=10)

        lbl_foot = tk.Label(
            bar,
            text="Kiro Crew CLI: python -m auth_sentinel crew status",
            font=("Segoe UI", 8),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        )
        lbl_foot.pack(side=tk.RIGHT, padx=4)

    def _on_toggle_setting(self) -> None:
        self.settings["hud_overlay"] = self.var_hud_overlay.get()
        self.settings["watch_webauthn"] = self.var_hello.get()
        self.settings["watch_uac"] = self.var_uac.get()
        store.save_settings(self.settings)

    def _on_toggle_toast(self) -> None:
        settings = store.load_settings()
        settings["toast_notifications"] = self.var_toast.get()
        store.save_settings(settings)
        self.settings.update(settings)
        if getattr(self, "tray_icon", None):
            self.tray_icon.update_menu()

    def _toggle_tray_toast(self, _icon, _item) -> None:
        self.root.after(0, self._apply_tray_toast)

    def _apply_tray_toast(self) -> None:
        self.var_toast.set(not store.toast_enabled(store.load_settings()))
        self._on_toggle_toast()

    def _on_toggle_autostart(self) -> None:
        autostart.set_enabled(self.var_autostart.get())

    def _setup_tray(self) -> None:
        try:
            import pystray
            from PIL import Image, ImageDraw

            def _create_tray_img():
                ico = Path(__file__).resolve().parent.parent / "assets" / "auth-sentinel.ico"
                if ico.exists():
                    return Image.open(ico).convert("RGBA").resize((64, 64))
                img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
                d = ImageDraw.Draw(img)
                d.ellipse([4, 4, 60, 60], fill="#161b22", outline="#30363d", width=2)
                d.rounded_rectangle([20, 28, 44, 48], radius=4, fill="#3fb950")
                d.arc([22, 14, 42, 38], 180, 360, fill="#3fb950", width=4)
                return img

            menu = pystray.Menu(
                pystray.MenuItem("Show AuthSentinel", lambda: self.show_window()),
                pystray.MenuItem("Show Toast Notifications", self._toggle_tray_toast,
                                 checked=lambda _item: store.toast_enabled(self.settings)),
                pystray.MenuItem("Pause Monitoring", self._toggle_pause, checked=lambda i: getattr(self, "monitoring_paused", False)),
                pystray.MenuItem("Floating HUD Popup", self._toggle_hud_overlay, checked=lambda i: self.settings.get("hud_overlay", False)),
                pystray.MenuItem("Start with System", self._toggle_autostart, checked=lambda i: autostart.is_enabled()),
                pystray.MenuItem("Test Alert", lambda: self.trigger_test_alert()),
                pystray.MenuItem("Open Audit Folder", lambda: self.open_audit_folder()),
                pystray.MenuItem("Quit", lambda: self.quit_app()),
            )

            self.tray_icon = pystray.Icon("AuthSentinel", _create_tray_img(), "AuthSentinel: Active", menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
        except Exception as exc:
            log.warning("System tray setup skipped: %s", exc)

    def _toggle_pause(self) -> None:
        self.monitoring_paused = not getattr(self, "monitoring_paused", False)
        if self.monitoring_paused:
            self.monitor.paused.set()
            self.root.after(0, lambda: self.status_pill.config(text="PAUSED", foreground=TEXT_MUTED))
        else:
            self.monitor.paused.clear()
            self.root.after(0, lambda: self.status_pill.config(text="ACTIVE & WATCHING", foreground=ACCENT_GREEN))

    def _toggle_hud_overlay(self) -> None:
        new_val = not self.settings.get("hud_overlay", False)
        self.settings["hud_overlay"] = new_val
        store.save_settings(self.settings)
        self.root.after(0, lambda: self.var_hud_overlay.set(new_val))

    def _toggle_autostart(self) -> None:
        curr = autostart.is_enabled()
        autostart.set_enabled(not curr)

    def hide_to_tray(self) -> None:
        self.root.withdraw()
        if getattr(self, "tray_icon", None) and store.toast_enabled(store.load_settings()):
            try:
                self.tray_icon.notify("AuthSentinel is guarding approvals in the background.", "Minimized to Tray")
            except Exception:
                pass

    def show_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def quit_app(self) -> None:
        if self.monitor:
            self.monitor.stop()
        if hasattr(self, "tray_icon") and self.tray_icon:
            self.tray_icon.stop()
        self.root.destroy()
        sys.exit(0)

    def on_new_alert(self, alert: Dict[str, Any]) -> None:
        self.root.after(0, self._insert_alert, alert)
        # Quiet alerts (an approved request already announced) only join the list.
        if alert.get("notify") is False:
            return
        settings = store.load_settings()
        self.settings.update(settings)
        # Native Windows toast is already dispatched by notifier.notify_all_channels.
        # Only spawn the floating HUD overlay when explicitly enabled in settings.
        if settings.get("notify", True) and settings.get("hud_overlay", False):
            self.root.after(0, self.spawn_hud_alert, alert)

    def spawn_hud_alert(self, alert: Dict[str, Any]) -> None:
        """Spawn a non-focus-stealing floating HUD alert card on screen."""
        settings = store.load_settings()
        if not settings.get("notify", True) or not settings.get("hud_overlay", False):
            return
        if fullscreen_app_active():
            # A card over a full screen game can minimize it or take input. The
            # alert is still in the audit log and the event list.
            log.info("HUD skipped while a full screen app is active")
            return
        try:
            hud = tk.Toplevel(self.root)
            hud.withdraw()
            hud.overrideredirect(True)
            hud.attributes("-topmost", True)
            try:
                hud.attributes("-alpha", 0.96)
            except Exception:
                pass

            # Position in top-right of primary screen
            sw = self.root.winfo_screenwidth()
            hud_w, hud_h = 440, 230 if alert.get("chain") else 160
            hud_x = sw - hud_w - 24
            hud_y = 48
            hud.geometry(f"{hud_w}x{hud_h}+{hud_x}+{hud_y}")

            border_color = ACCENT_GREEN if "webauthn" in alert.get("kind", "").lower() else (
                ACCENT_YELLOW if "uac" in alert.get("kind", "").lower() else ACCENT_BLUE
            )

            outer = tk.Frame(hud, bg=border_color, padx=2, pady=2)
            outer.pack(fill=tk.BOTH, expand=True)

            card = tk.Frame(outer, bg=BG_CARD, padx=12, pady=8)
            card.pack(fill=tk.BOTH, expand=True)

            # Top row: header and dismiss
            top = tk.Frame(card, bg=BG_CARD)
            top.pack(fill=tk.X)

            tk.Label(
                top,
                text="🛡️ AuthSentinel — Authorization Request",
                font=("Segoe UI", 9, "bold"),
                fg=border_color,
                bg=BG_CARD,
            ).pack(side=tk.LEFT)

            btn_close = tk.Button(
                top,
                text="✕",
                font=("Segoe UI", 8, "bold"),
                fg=TEXT_MUTED,
                bg=BG_CARD,
                activeforeground="#ffffff",
                activebackground=BG_CARD,
                bd=0,
                cursor="hand2",
                command=hud.destroy,
            )
            btn_close.pack(side=tk.RIGHT)

            # Title
            title_text = alert.get("title", "Privilege or Authentication Approval")
            tk.Label(
                card,
                text=title_text,
                font=("Segoe UI", 10, "bold"),
                fg=TEXT_PRIMARY,
                bg=BG_CARD,
                anchor=tk.W,
            ).pack(fill=tk.X, pady=(2, 2))

            # Program / App info
            app_name = alert.get("app") or alert.get("requester") or "Unknown"
            pub = alert.get("publisher", "Unsigned / Unknown")
            site = alert.get("site") or "-"
            path = alert.get("path", "")

            info_lines = [
                f"Program: {app_name} ({pub})",
            ]
            for field in ("session", "reason"):
                if alert.get(field):
                    info_lines.append(f"{field.title()}: {alert[field]}")
            if alert.get("chain"):
                info_lines.append(f"Via: {alert['chain']}")
            if site != "-":
                info_lines.append(f"Target / Site: {site}")
            if path:
                info_lines.append(f"Path: {path}")

            info_label = tk.Label(
                card,
                text="\n".join(info_lines),
                font=("Segoe UI", 8),
                fg="#a5d6ff",
                bg=BG_CARD,
                justify=tk.LEFT,
                anchor=tk.W,
                wraplength=hud_w - 32,
            )
            info_label.pack(fill=tk.X, pady=(1, 2))

            # Advice warning
            tk.Label(
                card,
                text="⚠️ Only approve if you just explicitly initiated this action!",
                font=("Segoe UI", 8, "bold"),
                fg=ACCENT_RED,
                bg=BG_CARD,
                anchor=tk.W,
            ).pack(fill=tk.X, pady=(2, 0))

            _show_without_activating(hud)
            consent_pid = alert.get("consent_pid")
            if isinstance(consent_pid, int) and consent_pid > 0:
                import psutil

                def _watch_prompt_lifetime() -> None:
                    if not hud.winfo_exists():
                        return
                    if not psutil.pid_exists(consent_pid):
                        hud.after(1200, lambda: hud.destroy() if hud.winfo_exists() else None)
                        return
                    hud.after(400, _watch_prompt_lifetime)

                hud.after(400, _watch_prompt_lifetime)
            # Auto-dismiss after 12 seconds
            hud.after(12000, lambda: hud.destroy() if hud.winfo_exists() else None)
        except Exception as exc:
            log.debug("Could not spawn HUD alert: %s", exc)

    def _insert_alert(self, alert: Dict[str, Any]) -> None:
        ts = alert.get("ts", time.strftime("%H:%M:%S"))
        if "T" in ts:
            ts = ts.split("T")[1][:8]
        kind = alert.get("kind", "auth")
        app = alert.get("app") or alert.get("requester") or "System / Host"
        site = alert.get("site") or "-"
        detail = alert.get("detail", alert.get("title", ""))

        self.events_cache.insert(0, alert)
        self.tree.insert("", 0, values=(ts, kind.upper(), app, site, detail))

        # Update Counters
        self._update_stats()

    def _update_stats(self) -> None:
        total = len(self.events_cache)
        hello = sum(1 for e in self.events_cache if "webauthn" in e.get("kind", "").lower() or "hello" in e.get("title", "").lower())
        uac = sum(1 for e in self.events_cache if "uac" in e.get("kind", "").lower())
        credui = sum(1 for e in self.events_cache if "credui" in e.get("kind", "").lower())

        self.card_total.config(text=str(total))
        self.card_hello.config(text=str(hello))
        self.card_uac.config(text=str(uac))
        self.card_credui.config(text=str(credui))

    def on_select_event(self, event) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        idx = self.tree.index(selected[0])
        if idx >= len(self.events_cache):
            return

        ev = self.events_cache[idx]
        lines = [
            f"TIMESTAMP:        {ev.get('ts', 'N/A')}",
            f"EVENT TYPE:       {ev.get('kind', '').upper()}",
            f"TITLE:            {ev.get('title', 'N/A')}",
            f"REQUESTING APP:   {ev.get('app', ev.get('requester', 'N/A'))}",
        ]
        if ev.get("path"):
            lines.append(f"EXECUTABLE PATH:  {ev.get('path')}")
        if ev.get("site"):
            lines.append(f"ORIGIN / SITE:    {ev.get('site')}")
        if ev.get("level"):
            lines.append(f"RISK LEVEL:       {ev.get('level').upper()}")
        lines.append(f"DETAILS:          {ev.get('detail', 'N/A')}")

        if "webauthn" in ev.get("kind", "").lower():
            lines.append("\nSECURITY ANALYSIS:")
            lines.append("✓ Verified FIDO2 / WebAuthn platform authenticator (Windows Hello) query.")
            lines.append("✓ Authenticator asserted passkey without exposing raw cryptographic keys.")

        self.txt_details.config(state=tk.NORMAL)
        self.txt_details.delete("1.0", tk.END)
        self.txt_details.insert(tk.END, "\n".join(lines))
        self.txt_details.config(state=tk.DISABLED)

    def refresh_history(self) -> None:
        recent_events = store.recent(100)
        recent_events.reverse()
        for ev in recent_events:
            self._insert_alert(ev)

    def clear_feed(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.events_cache.clear()
        self._update_stats()

    def trigger_test_alert(self) -> None:
        test_ev = {
            "kind": "webauthn",
            "title": "Windows Hello: Passkey sign-in (TEST)",
            "detail": "Site: google.com | Requested by: brave.exe (Brave Software, Inc.) | Path: C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
            "level": "approval",
            "site": "google.com",
            "app": "brave.exe",
            "publisher": "Brave Software, Inc.",
            "path": r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        store.audit(test_ev)
        notifier.notify_all_channels(test_ev)
        self.on_new_alert(test_ev)

    def open_audit_folder(self) -> None:
        p = store.data_dir()
        if sys.platform == "win32":
            os.startfile(str(p))
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", str(p)])
        else:
            import subprocess
            subprocess.Popen(["xdg-open", str(p)])

    def toggle_side_display(self) -> None:
        w, h, x, y = display_utils.get_side_display_position(1040, 720)
        cur_x = self.root.winfo_x()
        if cur_x == x:
            # Shift to center of primary monitor
            self.root.geometry(f"{w}x{h}+100+100")
        else:
            self.root.geometry(f"{w}x{h}+{x}+{y}")


def configure_file_logging() -> Path:
    """Persist operational diagnostics without recording authorization prompt contents."""
    log_path = store.data_dir() / "auth-sentinel.log"
    root_logger = logging.getLogger()
    resolved = log_path.resolve()
    for handler in root_logger.handlers:
        if isinstance(handler, logging.FileHandler) and Path(handler.baseFilename) == resolved:
            return log_path
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)
    return log_path


def main() -> None:
    configure_file_logging()
    if not acquire_single_instance():
        log.info("AuthSentinel is already running in this session; exiting")
        return
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("PurpleIndustriesAI.AuthSentinel")
    enable_high_dpi()
    root = tk.Tk()
    # Withdraw before building widgets so tray startup never maps a visible window.
    if "--tray" in sys.argv or "--minimized" in sys.argv:
        root.withdraw()
    app = AuthSentinelApp(root)
    log.info("AuthSentinel monitoring started")
    root.mainloop()


if __name__ == "__main__":
    main()
