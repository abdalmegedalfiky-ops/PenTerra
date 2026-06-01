"""
PenTerra — Network Scanner Module
ARP scan to discover hosts: IP, MAC, Vendor via macvendors.com API
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import datetime
import os

try:
    from scapy.all import ARP, Ether, srp
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False


class NetworkModule(tk.Frame):
    BG        = "#1a1a2e"
    PANEL     = "#16213e"
    HIGHLIGHT = "#e94560"
    TEXT      = "#eaeaea"
    GREEN     = "#00b894"
    ORANGE    = "#fdcb6e"
    RED       = "#e74c3c"

    def __init__(self, parent, app):
        super().__init__(parent, bg=self.BG)
        self.app      = app
        self._running  = False
        self._results  = []
        self._build()

    # ------------------------------------------------------------------ #
    #  UI                                                                  #
    # ------------------------------------------------------------------ #
    def _build(self):
        tk.Label(self, text="🔍  Network Scanner (ARP)",
                 font=("Consolas", 16, "bold"), bg=self.BG, fg=self.HIGHLIGHT).pack(pady=(20, 4))
        tk.Label(self, text="Sends ARP broadcasts to discover hosts on the local network.",
                 font=("Consolas", 9), bg=self.BG, fg="#aaa").pack()

        # Options
        opt = tk.Frame(self, bg=self.BG)
        opt.pack(pady=10)

        tk.Label(opt, text="Target (CIDR):", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=0, padx=6)
        self.target_var = tk.StringVar(value="192.168.1.1/24")
        tk.Entry(opt, textvariable=self.target_var, width=18,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=1, padx=4, ipady=4)

        tk.Label(opt, text="Timeout (s):", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=2, padx=6)
        self.timeout_var = tk.StringVar(value="2")
        tk.Entry(opt, textvariable=self.timeout_var, width=5,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=3, padx=4, ipady=4)

        tk.Label(opt, text="Retries:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=4, padx=6)
        self.retry_var = tk.StringVar(value="2")
        tk.Entry(opt, textvariable=self.retry_var, width=4,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=5, padx=4, ipady=4)

        # Buttons
        ctrl = tk.Frame(self, bg=self.BG)
        ctrl.pack(pady=4)

        self.btn_scan = tk.Button(ctrl, text="🔍  Start ARP Scan",
                                  font=("Consolas", 10, "bold"),
                                  bg=self.GREEN, fg="#000", relief="flat",
                                  padx=16, pady=6, cursor="hand2",
                                  command=self._start_scan)
        self.btn_scan.grid(row=0, column=0, padx=8)

        tk.Button(ctrl, text="🗑  Clear",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._clear).grid(row=0, column=1, padx=8)

        tk.Button(ctrl, text="💾  Export CSV",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._export_csv).grid(row=0, column=2, padx=8)

        # Status
        self.status_var = tk.StringVar(value="● Ready")
        tk.Label(self, textvariable=self.status_var,
                 font=("Consolas", 9, "bold"), bg=self.BG, fg=self.ORANGE).pack()

        # Results table
        tbl_frame = tk.Frame(self, bg=self.PANEL)
        tbl_frame.pack(fill="both", expand=True, padx=20, pady=(6, 20))

        cols = ("#", "IP Address", "MAC Address", "Vendor")
        self.tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=16)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                        background="#0d0d1a", foreground=self.TEXT,
                        fieldbackground="#0d0d1a", font=("Consolas", 10),
                        rowheight=26)
        style.configure("Treeview.Heading",
                        background=self.ACCENT if hasattr(self, 'ACCENT') else self.PANEL,
                        foreground=self.ORANGE, font=("Consolas", 10, "bold"))
        style.map("Treeview", background=[("selected", self.HIGHLIGHT)])

        widths = [40, 150, 180, 300]
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w, anchor="center" if col == "#" else "w")

        sb = ttk.Scrollbar(tbl_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        if not SCAPY_OK:
            self._set_status("⚠  scapy not installed: pip install scapy", error=True)

    # ------------------------------------------------------------------ #
    #  Scan                                                                 #
    # ------------------------------------------------------------------ #
    def _start_scan(self):
        if not SCAPY_OK:
            messagebox.showerror("Missing Library", "Install scapy:\npip install scapy")
            return
        self.btn_scan.configure(state="disabled")
        self._set_status("● Scanning…")
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        target  = self.target_var.get().strip()
        try:
            timeout = int(self.timeout_var.get())
            retries = int(self.retry_var.get())
        except ValueError:
            timeout, retries = 2, 2

        try:
            arp   = ARP(pdst=target)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            pkt   = ether / arp
            ans, _ = srp(pkt, timeout=timeout, retry=retries, verbose=False)

            self._results.clear()
            self.after(0, self._clear_table)

            for i, (sent, rcvd) in enumerate(ans, 1):
                ip     = rcvd.psrc
                mac    = rcvd.hwsrc
                vendor = self._get_vendor(mac)
                self._results.append((i, ip, mac, vendor))
                self.after(0, lambda row=(i, ip, mac, vendor): self.tree.insert("", "end", values=row))

            count = len(ans)
            self.after(0, lambda: self._set_status(f"✅ Scan complete — {count} host(s) found"))
        except PermissionError:
            self.after(0, lambda: self._set_status("❌ Permission denied — run as root/sudo", error=True))
        except Exception as e:
            self.after(0, lambda: self._set_status(f"❌ Error: {e}", error=True))
        finally:
            self.after(0, lambda: self.btn_scan.configure(state="normal"))

    def _get_vendor(self, mac):
        if not REQUESTS_OK:
            return "Unknown (requests missing)"
        try:
            r = requests.get(f"https://api.macvendors.com/{mac}", timeout=4)
            if r.status_code == 200:
                return r.text.strip()
        except Exception:
            pass
        return "Unknown"

    # ------------------------------------------------------------------ #
    #  Helpers                                                              #
    # ------------------------------------------------------------------ #
    def _clear(self):
        self._results.clear()
        self._clear_table()
        self._set_status("● Ready")

    def _clear_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

    def _export_csv(self):
        if not self._results:
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        import csv
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "output", f"network_scan_{ts}.csv")
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["#", "IP Address", "MAC Address", "Vendor"])
            w.writerows(self._results)
        messagebox.showinfo("Exported", f"Saved to:\n{path}")

    def _set_status(self, msg, error=False):
        self.status_var.set(msg)
