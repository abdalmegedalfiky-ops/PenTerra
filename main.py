#!/usr/bin/env python3
"""
PenTerra - Cybersecurity Monitoring & Penetration Testing Tool
Tanta University - Faculty of Computers & Information - 2023
Team: Seif Abu-Alyazed, Abdelmageed Elfiky, Mahmoud Rakha,
      Eslam Elfiky, Ahmed Rehab, Ahmed Dahma
Supervisor: Prof. Dr. Aida Nasr
"""

import sys
import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.keylogger import KeyloggerModule
from modules.screenshot import ScreenshotModule
from modules.traffic    import TrafficModule
from modules.network    import NetworkModule
from modules.portscanner import PortScannerModule


class PenTerraApp(tk.Tk):
    """Main PenTerra Application Window"""

    BG        = "#1a1a2e"
    PANEL     = "#16213e"
    ACCENT    = "#0f3460"
    HIGHLIGHT = "#e94560"
    TEXT      = "#eaeaea"
    GREEN     = "#00b894"
    ORANGE    = "#fdcb6e"

    def __init__(self):
        super().__init__()
        self.title("PenTerra — Cybersecurity Platform")
        self.geometry("1100x700")
        self.minsize(900, 600)
        self.configure(bg=self.BG)
        self._build_ui()

    # ------------------------------------------------------------------ #
    #  UI                                                                  #
    # ------------------------------------------------------------------ #
    def _build_ui(self):
        self._header()
        self._sidebar()
        self._content_area()
        self._status_bar()
        # Show dashboard by default
        self._show_dashboard()

    def _header(self):
        hdr = tk.Frame(self, bg=self.ACCENT, height=55)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        tk.Label(hdr, text="🛡  PenTerra", font=("Consolas", 20, "bold"),
                 bg=self.ACCENT, fg=self.HIGHLIGHT).pack(side="left", padx=20, pady=10)
        tk.Label(hdr, text="Tanta University — Cybersecurity Platform",
                 font=("Consolas", 10), bg=self.ACCENT, fg=self.TEXT).pack(side="left")

    def _sidebar(self):
        self.sidebar = tk.Frame(self, bg=self.PANEL, width=190)
        self.sidebar.pack(fill="y", side="left")
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="MODULES", font=("Consolas", 9, "bold"),
                 bg=self.PANEL, fg=self.ORANGE).pack(pady=(20, 5))

        self._btn_refs = {}
        items = [
            ("🏠  Dashboard",     "dashboard",    self._show_dashboard),
            ("⌨️  Keylogger",      "keylogger",    self._show_keylogger),
            ("📸  Screenshot",     "screenshot",   self._show_screenshot),
            ("📡  Traffic Analyzer","traffic",     self._show_traffic),
            ("🔍  Network Scanner","network",      self._show_network),
            ("🚪  Port Scanner",   "portscan",     self._show_portscan),
        ]
        for label, key, cmd in items:
            btn = tk.Button(self.sidebar, text=label, anchor="w",
                            font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                            activebackground=self.HIGHLIGHT, activeforeground="white",
                            relief="flat", cursor="hand2", padx=15, pady=8,
                            command=cmd)
            btn.pack(fill="x", pady=1)
            self._btn_refs[key] = btn

        # Footer info
        tk.Label(self.sidebar, text="\nv1.0.0  |  2023",
                 font=("Consolas", 8), bg=self.PANEL, fg="#555").pack(side="bottom", pady=10)

    def _content_area(self):
        self.content = tk.Frame(self, bg=self.BG)
        self.content.pack(fill="both", expand=True, side="left")

    def _status_bar(self):
        self.status_var = tk.StringVar(value="Ready")
        bar = tk.Frame(self, bg=self.ACCENT, height=24)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Label(bar, textvariable=self.status_var, font=("Consolas", 9),
                 bg=self.ACCENT, fg=self.GREEN).pack(side="left", padx=10)

    # ------------------------------------------------------------------ #
    #  Frame helpers                                                        #
    # ------------------------------------------------------------------ #
    def _clear_content(self):
        for w in self.content.winfo_children():
            w.destroy()

    def set_status(self, msg, color=None):
        self.status_var.set(f"  {msg}")

    # ------------------------------------------------------------------ #
    #  Page loaders                                                         #
    # ------------------------------------------------------------------ #
    def _show_dashboard(self):
        self._clear_content()
        self._highlight_btn("dashboard")
        DashboardPage(self.content, self).pack(fill="both", expand=True)
        self.set_status("Dashboard")

    def _show_keylogger(self):
        self._clear_content()
        self._highlight_btn("keylogger")
        KeyloggerModule(self.content, self).pack(fill="both", expand=True)
        self.set_status("Keylogger Module")

    def _show_screenshot(self):
        self._clear_content()
        self._highlight_btn("screenshot")
        ScreenshotModule(self.content, self).pack(fill="both", expand=True)
        self.set_status("Screenshot & URL Scanner")

    def _show_traffic(self):
        self._clear_content()
        self._highlight_btn("traffic")
        TrafficModule(self.content, self).pack(fill="both", expand=True)
        self.set_status("Traffic Analyzer")

    def _show_network(self):
        self._clear_content()
        self._highlight_btn("network")
        NetworkModule(self.content, self).pack(fill="both", expand=True)
        self.set_status("Network Scanner (ARP)")

    def _show_portscan(self):
        self._clear_content()
        self._highlight_btn("portscan")
        PortScannerModule(self.content, self).pack(fill="both", expand=True)
        self.set_status("Port Scanner")

    def _highlight_btn(self, key):
        for k, btn in self._btn_refs.items():
            btn.configure(bg=self.PANEL, fg=self.TEXT)
        if key in self._btn_refs:
            self._btn_refs[key].configure(bg=self.HIGHLIGHT, fg="white")


# ====================================================================== #
#  Dashboard Page                                                          #
# ====================================================================== #
class DashboardPage(tk.Frame):
    BG        = "#1a1a2e"
    PANEL     = "#16213e"
    HIGHLIGHT = "#e94560"
    TEXT      = "#eaeaea"
    GREEN     = "#00b894"
    ORANGE    = "#fdcb6e"

    def __init__(self, parent, app):
        super().__init__(parent, bg=self.BG)
        self.app = app
        self._build()

    def _build(self):
        tk.Label(self, text="Welcome to PenTerra", font=("Consolas", 22, "bold"),
                 bg=self.BG, fg=self.HIGHLIGHT).pack(pady=(40, 5))
        tk.Label(self, text="Tanta University · Faculty of Computers & Information · 2023",
                 font=("Consolas", 11), bg=self.BG, fg=self.ORANGE).pack()

        desc = ("PenTerra is a multi-module cybersecurity platform designed for\n"
                "network monitoring, threat detection, and penetration testing.\n"
                "Select a module from the sidebar to begin.")
        tk.Label(self, text=desc, font=("Consolas", 10), bg=self.BG,
                 fg=self.TEXT, justify="center").pack(pady=20)

        grid = tk.Frame(self, bg=self.BG)
        grid.pack(pady=10)

        cards = [
            ("⌨️", "Keylogger",       "Capture & log keystrokes\nwith timestamps",        self.app._show_keylogger),
            ("📸", "Screenshot",      "Capture screen & scan\nURLs via VirusTotal",        self.app._show_screenshot),
            ("📡", "Traffic Analyzer","Analyze live packets\n& detect threats",            self.app._show_traffic),
            ("🔍", "Network Scanner", "ARP scan — discover\nhosts & vendors",              self.app._show_network),
            ("🚪", "Port Scanner",    "Probe open ports\n& identify services",             self.app._show_portscan),
        ]
        for i, (icon, title, desc, cmd) in enumerate(cards):
            col, row = i % 3, i // 3
            self._card(grid, icon, title, desc, cmd).grid(row=row, column=col, padx=15, pady=15)

    def _card(self, parent, icon, title, desc, cmd):
        f = tk.Frame(parent, bg=self.PANEL, width=200, height=150,
                     relief="flat", cursor="hand2")
        f.pack_propagate(False)
        tk.Label(f, text=icon, font=("Segoe UI Emoji", 26),
                 bg=self.PANEL, fg=self.HIGHLIGHT).pack(pady=(18, 2))
        tk.Label(f, text=title, font=("Consolas", 11, "bold"),
                 bg=self.PANEL, fg=self.TEXT).pack()
        tk.Label(f, text=desc, font=("Consolas", 8),
                 bg=self.PANEL, fg="#888", justify="center").pack()
        f.bind("<Button-1>", lambda e: cmd())
        for child in f.winfo_children():
            child.bind("<Button-1>", lambda e: cmd())
        return f


# ====================================================================== #
#  Entry                                                                   #
# ====================================================================== #
if __name__ == "__main__":
    app = PenTerraApp()
    app.mainloop()
