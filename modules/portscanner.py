"""
PenTerra — Port Scanner Module
Scans TCP ports on a target IP, identifies open ports and service names.
Results can be exported to CSV.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import socket
import datetime
import csv
import os
import ipaddress


OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389,
    5900, 8080, 8443, 8888
]


class PortScannerModule(tk.Frame):
    BG        = "#1a1a2e"
    PANEL     = "#16213e"
    HIGHLIGHT = "#e94560"
    TEXT      = "#eaeaea"
    GREEN     = "#00b894"
    ORANGE    = "#fdcb6e"
    RED       = "#e74c3c"
    YELLOW    = "#f9ca24"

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
        tk.Label(self, text="🚪  Port Scanner",
                 font=("Consolas", 16, "bold"), bg=self.BG, fg=self.HIGHLIGHT).pack(pady=(20, 4))
        tk.Label(self, text="TCP connect scan — identify open ports and running services.",
                 font=("Consolas", 9), bg=self.BG, fg="#aaa").pack()

        # Options
        opt = tk.Frame(self, bg=self.BG)
        opt.pack(pady=10)

        tk.Label(opt, text="Target IP:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=0, padx=6)
        self.ip_var = tk.StringVar(value="192.168.1.1")
        tk.Entry(opt, textvariable=self.ip_var, width=16,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=1, padx=4, ipady=4)

        tk.Label(opt, text="Ports (e.g. 80,443 or 1-1024):",
                 font=("Consolas", 9), bg=self.BG, fg=self.ORANGE).grid(row=0, column=2, padx=6)
        self.ports_var = tk.StringVar(value="1-1024")
        tk.Entry(opt, textvariable=self.ports_var, width=18,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=3, padx=4, ipady=4)

        tk.Label(opt, text="Timeout (s):", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=4, padx=6)
        self.timeout_var = tk.StringVar(value="0.5")
        tk.Entry(opt, textvariable=self.timeout_var, width=5,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=5, padx=4, ipady=4)

        # Threads row
        opt2 = tk.Frame(self, bg=self.BG)
        opt2.pack(pady=2)
        tk.Label(opt2, text="Threads:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).pack(side="left", padx=6)
        self.threads_var = tk.StringVar(value="50")
        tk.Entry(opt2, textvariable=self.threads_var, width=6,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").pack(side="left", padx=4, ipady=4)
        self.common_var = tk.BooleanVar(value=False)
        tk.Checkbutton(opt2, text="Common ports only",
                       variable=self.common_var,
                       font=("Consolas", 9), bg=self.BG, fg=self.TEXT,
                       selectcolor=self.PANEL, activebackground=self.BG).pack(side="left", padx=10)

        # Buttons
        ctrl = tk.Frame(self, bg=self.BG)
        ctrl.pack(pady=4)

        self.btn_scan = tk.Button(ctrl, text="🚪  Start Scan",
                                  font=("Consolas", 10, "bold"),
                                  bg=self.GREEN, fg="#000", relief="flat",
                                  padx=16, pady=6, cursor="hand2",
                                  command=self._start_scan)
        self.btn_scan.grid(row=0, column=0, padx=8)

        self.btn_stop = tk.Button(ctrl, text="■  Stop",
                                  font=("Consolas", 10, "bold"),
                                  bg=self.RED, fg="white", relief="flat",
                                  padx=16, pady=6, cursor="hand2",
                                  state="disabled", command=self._stop_scan)
        self.btn_stop.grid(row=0, column=1, padx=8)

        tk.Button(ctrl, text="🗑  Clear",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._clear).grid(row=0, column=2, padx=8)

        tk.Button(ctrl, text="💾  Export CSV",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._export_csv).grid(row=0, column=3, padx=8)

        # Progress + status
        prog_frame = tk.Frame(self, bg=self.BG)
        prog_frame.pack(fill="x", padx=20, pady=2)
        self.progress = ttk.Progressbar(prog_frame, orient="horizontal",
                                        mode="determinate", length=400)
        self.progress.pack(side="left", padx=(0, 10))
        self.status_var = tk.StringVar(value="● Ready")
        tk.Label(prog_frame, textvariable=self.status_var,
                 font=("Consolas", 9), bg=self.BG, fg=self.ORANGE).pack(side="left")

        # Results table
        tbl = tk.Frame(self, bg=self.PANEL)
        tbl.pack(fill="both", expand=True, padx=20, pady=(4, 20))

        cols = ("Port", "State", "Service", "Banner")
        self.tree = ttk.Treeview(tbl, columns=cols, show="headings", height=15)
        style = ttk.Style()
        style.configure("Treeview",
                        background="#0d0d1a", foreground=self.TEXT,
                        fieldbackground="#0d0d1a", font=("Consolas", 10), rowheight=26)
        style.configure("Treeview.Heading",
                        background=self.PANEL, foreground=self.ORANGE,
                        font=("Consolas", 10, "bold"))
        style.map("Treeview", background=[("selected", self.HIGHLIGHT)])
        self.tree.tag_configure("open",   foreground=self.GREEN)
        self.tree.tag_configure("closed", foreground="#555")

        widths = [80, 80, 160, 350]
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w, anchor="center" if col in ("Port", "State") else "w")

        sb = ttk.Scrollbar(tbl, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    # ------------------------------------------------------------------ #
    #  Scan logic                                                           #
    # ------------------------------------------------------------------ #
    def _start_scan(self):
        self._running = True
        self._results.clear()
        self._clear_table()
        self.btn_scan.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _stop_scan(self):
        self._running = False
        self.status_var.set("● Stopped")
        self.btn_scan.configure(state="normal")
        self.btn_stop.configure(state="disabled")

    def _do_scan(self):
        target  = self.ip_var.get().strip()
        try:
            timeout = float(self.timeout_var.get())
        except ValueError:
            timeout = 0.5
        try:
            max_threads = int(self.threads_var.get())
        except ValueError:
            max_threads = 50

        # Build port list
        if self.common_var.get():
            ports = COMMON_PORTS
        else:
            ports = self._parse_ports(self.ports_var.get())

        if not ports:
            self.after(0, lambda: messagebox.showerror("Invalid", "No valid ports specified."))
            self.after(0, lambda: self.btn_scan.configure(state="normal"))
            return

        total = len(ports)
        self.after(0, lambda: self.progress.configure(maximum=total, value=0))
        self.after(0, lambda: self.status_var.set(f"Scanning {target} — {total} ports…"))

        scanned = [0]
        sem     = threading.Semaphore(max_threads)
        threads = []

        for port in ports:
            if not self._running:
                break
            t = threading.Thread(target=self._scan_port,
                                 args=(target, port, timeout, sem, scanned, total),
                                 daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        if self._running:
            open_count = sum(1 for r in self._results if r[1] == "open")
            self.after(0, lambda: self.status_var.set(
                f"✅ Done — {open_count} open port(s) / {total} scanned"))
        self.after(0, lambda: self.btn_scan.configure(state="normal"))
        self.after(0, lambda: self.btn_stop.configure(state="disabled"))

    def _scan_port(self, ip, port, timeout, sem, scanned, total):
        with sem:
            if not self._running:
                return
            state   = "closed"
            service = ""
            banner  = ""
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                if result == 0:
                    state = "open"
                    try:
                        service = socket.getservbyport(port, "tcp")
                    except Exception:
                        service = "unknown"
                    # Grab banner
                    try:
                        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = s.recv(256).decode("utf-8", errors="ignore").split("\n")[0].strip()
                    except Exception:
                        pass
                s.close()
            except Exception:
                pass

            scanned[0] += 1
            prog = scanned[0]
            row  = (port, state, service, banner)
            if state == "open":
                self._results.append(row)
                self.after(0, lambda r=row: self.tree.insert(
                    "", "end", values=r, tags=("open",)))
            self.after(0, lambda p=prog: self.progress.configure(value=p))

    # ------------------------------------------------------------------ #
    #  Helpers                                                              #
    # ------------------------------------------------------------------ #
    def _parse_ports(self, raw):
        ports = []
        for part in raw.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    a, b = part.split("-")
                    ports.extend(range(int(a), int(b) + 1))
                except ValueError:
                    pass
            else:
                try:
                    ports.append(int(part))
                except ValueError:
                    pass
        return [p for p in ports if 1 <= p <= 65535]

    def _clear(self):
        self._results.clear()
        self._clear_table()
        self.progress.configure(value=0)
        self.status_var.set("● Ready")

    def _clear_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

    def _export_csv(self):
        if not self._results:
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(OUTPUT_DIR, f"portscan_{ts}.csv")
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Port", "State", "Service", "Banner"])
            w.writerows(self._results)
        messagebox.showinfo("Exported", f"Saved to:\n{path}")
