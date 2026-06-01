"""
PenTerra — Traffic Analyzer Module
Live packet capture with threat detection (DDoS, ARP spoofing, port scan, SQLi, XSS)
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import datetime
import os
import re

try:
    import pyshark
    PYSHARK_OK = True
except ImportError:
    PYSHARK_OK = False

try:
    from scapy.all import wrpcap, Packet
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Threat detection patterns
DDOS_WORDS   = re.compile(r'(ddos|flood|botnet|amplification)', re.I)
SQLI_WORDS   = re.compile(r"(union\s+select|1=1|or\s+'1'|drop\s+table|insert\s+into|--\s)", re.I)
XSS_WORDS    = re.compile(r'(<script|javascript:|onerror=|onload=|alert\()', re.I)
DNS_WORDS    = re.compile(r'(dns\s+flood|nxdomain)', re.I)

MAX_PACKETS  = 200        # live display cap


class TrafficModule(tk.Frame):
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
        self._thread   = None
        self._packets  = []
        self._count    = 0
        self._threats  = 0
        self._build()

    # ------------------------------------------------------------------ #
    #  UI                                                                  #
    # ------------------------------------------------------------------ #
    def _build(self):
        tk.Label(self, text="📡  Traffic Analyzer",
                 font=("Consolas", 16, "bold"), bg=self.BG, fg=self.HIGHLIGHT).pack(pady=(20, 4))
        tk.Label(self, text="Live packet capture with automated threat detection.",
                 font=("Consolas", 9), bg=self.BG, fg="#aaa").pack()

        # Options row
        opt = tk.Frame(self, bg=self.BG)
        opt.pack(pady=8)

        tk.Label(opt, text="Interface:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=0, padx=6)
        self.iface_var = tk.StringVar(value="any")
        tk.Entry(opt, textvariable=self.iface_var, width=10,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=1, padx=4, ipady=4)

        tk.Label(opt, text="BPF Filter:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=2, padx=6)
        self.filter_var = tk.StringVar(value="tcp or udp or arp")
        tk.Entry(opt, textvariable=self.filter_var, width=22,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=3, padx=4, ipady=4)

        tk.Label(opt, text="Max Packets:", font=("Consolas", 9),
                 bg=self.BG, fg=self.ORANGE).grid(row=0, column=4, padx=6)
        self.maxpkt_var = tk.StringVar(value="100")
        tk.Entry(opt, textvariable=self.maxpkt_var, width=6,
                 font=("Consolas", 9), bg=self.PANEL, fg=self.TEXT,
                 insertbackground=self.TEXT, relief="flat").grid(row=0, column=5, padx=4, ipady=4)

        # Buttons
        ctrl = tk.Frame(self, bg=self.BG)
        ctrl.pack(pady=4)

        self.btn_start = tk.Button(ctrl, text="▶  Start Capture",
                                   font=("Consolas", 10, "bold"),
                                   bg=self.GREEN, fg="#000", relief="flat",
                                   padx=16, pady=6, cursor="hand2",
                                   command=self._start)
        self.btn_start.grid(row=0, column=0, padx=8)

        self.btn_stop = tk.Button(ctrl, text="■  Stop",
                                  font=("Consolas", 10, "bold"),
                                  bg=self.RED, fg="white", relief="flat",
                                  padx=16, pady=6, cursor="hand2",
                                  state="disabled", command=self._stop)
        self.btn_stop.grid(row=0, column=1, padx=8)

        tk.Button(ctrl, text="🗑  Clear",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._clear).grid(row=0, column=2, padx=8)

        # Stats bar
        stats = tk.Frame(self, bg=self.PANEL)
        stats.pack(fill="x", padx=20, pady=4)
        self.pkt_var  = tk.StringVar(value="Packets: 0")
        self.thr_var  = tk.StringVar(value="Threats: 0")
        self.stat_var = tk.StringVar(value="● Idle")
        for v, c in [(self.pkt_var, self.TEXT), (self.thr_var, self.RED), (self.stat_var, self.GREEN)]:
            tk.Label(stats, textvariable=v, font=("Consolas", 9, "bold"),
                     bg=self.PANEL, fg=c).pack(side="left", padx=15, pady=4)

        # Packet log
        out = tk.Frame(self, bg=self.PANEL)
        out.pack(fill="both", expand=True, padx=20, pady=(2, 20))
        tk.Label(out, text="Packet Log  (⚠ = Threat Detected)",
                 font=("Consolas", 9, "bold"), bg=self.PANEL, fg=self.ORANGE).pack(anchor="w", padx=10, pady=(8, 2))
        self.log_box = scrolledtext.ScrolledText(
            out, font=("Consolas", 9), bg="#0d0d1a", fg=self.GREEN,
            insertbackground=self.TEXT, relief="flat", state="disabled")
        self.log_box.tag_configure("threat", foreground=self.RED)
        self.log_box.tag_configure("warn",   foreground=self.YELLOW)
        self.log_box.tag_configure("info",   foreground=self.GREEN)
        self.log_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        if not PYSHARK_OK:
            self._log("⚠  pyshark not installed: pip install pyshark  (also needs Wireshark/tshark)", tag="threat")

    # ------------------------------------------------------------------ #
    #  Capture control                                                      #
    # ------------------------------------------------------------------ #
    def _start(self):
        if not PYSHARK_OK:
            messagebox.showerror("Missing Library",
                                 "Install pyshark:\npip install pyshark\n"
                                 "Also ensure tshark is installed:\napt install tshark")
            return
        self._running = True
        self._count   = 0
        self._threats = 0
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.stat_var.set("● Capturing…")
        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()

    def _stop(self):
        self._running = False
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.stat_var.set("● Stopped")

    def _clear(self):
        self._count   = 0
        self._threats = 0
        self.pkt_var.set("Packets: 0")
        self.thr_var.set("Threats: 0")
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    # ------------------------------------------------------------------ #
    #  Capture loop                                                         #
    # ------------------------------------------------------------------ #
    def _capture_loop(self):
        iface  = self.iface_var.get().strip() or "any"
        bpf    = self.filter_var.get().strip()
        try:
            max_p = int(self.maxpkt_var.get())
        except ValueError:
            max_p = 100

        try:
            cap = pyshark.LiveCapture(interface=iface, bpf_filter=bpf)
            for pkt in cap.sniff_continuously():
                if not self._running or self._count >= max_p:
                    break
                self._count += 1
                self.after(0, lambda c=self._count: self.pkt_var.set(f"Packets: {c}"))
                self._analyze(pkt)
        except Exception as e:
            self.after(0, lambda: self._log(f"❌ Capture error: {e}", tag="threat"))
        finally:
            self.after(0, self._stop)

    # ------------------------------------------------------------------ #
    #  Threat analysis                                                      #
    # ------------------------------------------------------------------ #
    def _analyze(self, pkt):
        try:
            ts       = datetime.datetime.now().strftime("%H:%M:%S")
            src_mac  = getattr(getattr(pkt, 'eth', None), 'src', '??')
            dst_mac  = getattr(getattr(pkt, 'eth', None), 'dst', '??')
            src_ip   = getattr(getattr(pkt, 'ip',  None), 'src', '??')
            dst_ip   = getattr(getattr(pkt, 'ip',  None), 'dst', '??')
            proto    = pkt.highest_layer
            length   = int(pkt.length) if hasattr(pkt, 'length') else 0

            line  = f"[{ts}] {src_ip} → {dst_ip}  {proto}  {length}B"
            tag   = "info"
            warnings = []

            # ---- Threat checks ----
            # Large packet (possible DDoS)
            if length > 1500:
                warnings.append("⚠ Large packet (possible DDoS/flood)")

            # ARP spoofing
            if proto == "ARP":
                arp_op = getattr(getattr(pkt, 'arp', None), 'opcode', '')
                if str(arp_op) == "2":   # is-at
                    warnings.append("⚠ ARP Reply (possible ARP Spoofing)")

            # Port scan: TCP SYN without ACK
            if proto == "TCP":
                flags = getattr(getattr(pkt, 'tcp', None), 'flags', '')
                if str(flags) == "0x0002":
                    warnings.append("⚠ TCP SYN (possible Port Scan)")

            # HTTP payload inspection
            if hasattr(pkt, 'http'):
                payload = str(pkt)
                if SQLI_WORDS.search(payload):
                    warnings.append("⚠ SQL Injection pattern detected")
                if XSS_WORDS.search(payload):
                    warnings.append("⚠ XSS pattern detected")
                if DDOS_WORDS.search(payload):
                    warnings.append("⚠ DDoS keyword in HTTP")

            if warnings:
                tag = "threat"
                self._threats += 1
                self.after(0, lambda t=self._threats: self.thr_var.set(f"Threats: {t}"))

            self.after(0, lambda l=line, w=warnings, tg=tag: self._log_packet(l, w, tg))

        except Exception:
            pass

    # ------------------------------------------------------------------ #
    #  Helpers                                                              #
    # ------------------------------------------------------------------ #
    def _log_packet(self, line, warnings, tag):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line + "\n", tag)
        for w in warnings:
            self.log_box.insert("end", f"      {w}\n", "warn")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _log(self, msg, tag="info"):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", msg + "\n", tag)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")
