"""
PenTerra — Screenshot & URL Scanner Module
Takes a screenshot, extracts URLs via OCR, scans them with VirusTotal API
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import datetime
import os
import json

try:
    from PIL import ImageGrab, Image
    PIL_OK = True
except ImportError:
    PIL_OK = False

try:
    import pytesseract
    TESS_OK = True
except ImportError:
    TESS_OK = False

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Public test key (rate-limited). Replace with your own key.
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
VT_URL_SCAN  = "https://www.virustotal.com/vtapi/v2/url/scan"
VT_URL_REPORT= "https://www.virustotal.com/vtapi/v2/url/report"


class ScreenshotModule(tk.Frame):
    BG        = "#1a1a2e"
    PANEL     = "#16213e"
    HIGHLIGHT = "#e94560"
    TEXT      = "#eaeaea"
    GREEN     = "#00b894"
    ORANGE    = "#fdcb6e"
    RED       = "#e74c3c"

    def __init__(self, parent, app):
        super().__init__(parent, bg=self.BG)
        self.app = app
        self._last_img_path = None
        self._build()

    # ------------------------------------------------------------------ #
    #  UI                                                                  #
    # ------------------------------------------------------------------ #
    def _build(self):
        tk.Label(self, text="📸  Screenshot & URL Scanner",
                 font=("Consolas", 16, "bold"), bg=self.BG, fg=self.HIGHLIGHT).pack(pady=(20, 4))
        tk.Label(self, text="Capture the screen, extract URLs via OCR, scan with VirusTotal.",
                 font=("Consolas", 9), bg=self.BG, fg="#aaa").pack()

        # API Key row
        apirow = tk.Frame(self, bg=self.BG)
        apirow.pack(pady=8)
        tk.Label(apirow, text="VirusTotal API Key:",
                 font=("Consolas", 9), bg=self.BG, fg=self.ORANGE).pack(side="left", padx=6)
        self.api_entry = tk.Entry(apirow, width=50, font=("Consolas", 9),
                                  bg=self.PANEL, fg=self.TEXT,
                                  insertbackground=self.TEXT, relief="flat",
                                  show="*")
        self.api_entry.insert(0, VT_API_KEY)
        self.api_entry.pack(side="left", padx=4, ipady=4)

        # Buttons
        ctrl = tk.Frame(self, bg=self.BG)
        ctrl.pack(pady=8)

        tk.Button(ctrl, text="📷  Take Screenshot",
                  font=("Consolas", 10, "bold"), bg=self.GREEN, fg="#000",
                  relief="flat", padx=16, pady=6, cursor="hand2",
                  command=self._take_screenshot).grid(row=0, column=0, padx=8)

        tk.Button(ctrl, text="🔍  Extract & Scan URLs",
                  font=("Consolas", 10, "bold"), bg=self.ORANGE, fg="#000",
                  relief="flat", padx=16, pady=6, cursor="hand2",
                  command=self._extract_scan).grid(row=0, column=1, padx=8)

        tk.Button(ctrl, text="🗑  Clear",
                  font=("Consolas", 10), bg=self.PANEL, fg=self.TEXT,
                  relief="flat", padx=14, pady=6, cursor="hand2",
                  command=self._clear).grid(row=0, column=2, padx=8)

        # URL manual input
        manual = tk.Frame(self, bg=self.BG)
        manual.pack(pady=4)
        tk.Label(manual, text="Or enter URL manually:",
                 font=("Consolas", 9), bg=self.BG, fg=self.ORANGE).pack(side="left", padx=6)
        self.url_entry = tk.Entry(manual, width=45, font=("Consolas", 9),
                                  bg=self.PANEL, fg=self.TEXT,
                                  insertbackground=self.TEXT, relief="flat")
        self.url_entry.pack(side="left", padx=4, ipady=4)
        tk.Button(manual, text="Scan",
                  font=("Consolas", 9), bg=self.HIGHLIGHT, fg="white",
                  relief="flat", padx=10, pady=3, cursor="hand2",
                  command=self._scan_manual).pack(side="left", padx=4)

        # Output
        out = tk.Frame(self, bg=self.PANEL)
        out.pack(fill="both", expand=True, padx=20, pady=(6, 20))
        tk.Label(out, text="Results", font=("Consolas", 9, "bold"),
                 bg=self.PANEL, fg=self.ORANGE).pack(anchor="w", padx=10, pady=(8, 2))
        self.out_box = scrolledtext.ScrolledText(
            out, font=("Consolas", 10), bg="#0d0d1a", fg=self.GREEN,
            insertbackground=self.TEXT, relief="flat", state="disabled")
        self.out_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        if not PIL_OK:
            self._log("⚠  PIL/Pillow not installed: pip install Pillow", color="red")
        if not TESS_OK:
            self._log("⚠  pytesseract not installed: pip install pytesseract", color="red")
        if not REQUESTS_OK:
            self._log("⚠  requests not installed: pip install requests", color="red")

    # ------------------------------------------------------------------ #
    #  Actions                                                             #
    # ------------------------------------------------------------------ #
    def _take_screenshot(self):
        if not PIL_OK:
            messagebox.showerror("Missing Library", "Install Pillow:\npip install Pillow")
            return
        threading.Thread(target=self._do_screenshot, daemon=True).start()

    def _do_screenshot(self):
        self._log("📷 Taking screenshot…")
        try:
            img = ImageGrab.grab()
            ts  = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            path = os.path.join(OUTPUT_DIR, f"screenshot_{ts}.png")
            img.save(path)
            self._last_img_path = path
            self._log(f"✅ Saved: {path}")
        except Exception as e:
            self._log(f"❌ Screenshot failed: {e}", color="red")

    def _extract_scan(self):
        if not self._last_img_path:
            messagebox.showwarning("No Screenshot", "Take a screenshot first.")
            return
        if not TESS_OK:
            messagebox.showerror("Missing Library",
                                 "Install pytesseract:\npip install pytesseract\n"
                                 "Also install tesseract-ocr system package.")
            return
        threading.Thread(target=self._do_extract, daemon=True).start()

    def _do_extract(self):
        self._log("🔤 Extracting text via OCR…")
        try:
            img  = Image.open(self._last_img_path)
            text = pytesseract.image_to_string(img)
            # Find URL-like strings
            import re
            urls = re.findall(r'https?://[^\s\'"<>]+', text)
            if not urls:
                self._log("ℹ  No URLs found in screenshot.")
                return
            self._log(f"🔗 Found {len(urls)} URL(s):")
            for url in urls:
                self._log(f"   {url}")
                self._scan_url(url)
        except Exception as e:
            self._log(f"❌ OCR error: {e}", color="red")

    def _scan_manual(self):
        url = self.url_entry.get().strip()
        if not url:
            return
        threading.Thread(target=self._scan_url, args=(url,), daemon=True).start()

    def _scan_url(self, url):
        api_key = self.api_entry.get().strip()
        if not REQUESTS_OK:
            self._log("❌ requests not installed.", color="red")
            return
        if api_key == "YOUR_VIRUSTOTAL_API_KEY" or not api_key:
            self._log(f"⚠  No API key set. Skipping VT scan for: {url}", color="orange")
            return
        self._log(f"🔍 Scanning: {url}")
        try:
            r = requests.post(VT_URL_SCAN,
                              data={"apikey": api_key, "url": url},
                              timeout=10)
            data = r.json()
            scan_id = data.get("scan_id", "")
            self._log(f"   Submitted. Scan ID: {scan_id}")
            # Fetch report
            import time; time.sleep(3)
            r2 = requests.get(VT_URL_REPORT,
                              params={"apikey": api_key, "resource": url},
                              timeout=10)
            rep = r2.json()
            positives = rep.get("positives", "?")
            total     = rep.get("total", "?")
            permalink = rep.get("permalink", "")
            color = "red" if isinstance(positives, int) and positives > 0 else "green"
            self._log(f"   ✅ {positives}/{total} vendors flagged this URL", color=color)
            if permalink:
                self._log(f"   🔗 {permalink}")
        except Exception as e:
            self._log(f"   ❌ VT error: {e}", color="red")

    def _clear(self):
        self.out_box.configure(state="normal")
        self.out_box.delete("1.0", "end")
        self.out_box.configure(state="disabled")

    # ------------------------------------------------------------------ #
    #  Helpers                                                              #
    # ------------------------------------------------------------------ #
    def _log(self, msg, color=None):
        color_map = {"red": "#e74c3c", "green": "#00b894", "orange": "#fdcb6e"}
        fg = color_map.get(color, self.GREEN)
        def _do():
            self.out_box.configure(state="normal")
            self.out_box.insert("end", msg + "\n", "c")
            self.out_box.tag_configure("c", foreground=fg)
            # re-tag last line properly
            idx = self.out_box.index("end-2l linestart")
            self.out_box.tag_add(color or "default", idx, "end-1c")
            self.out_box.tag_configure(color or "default", foreground=fg)
            self.out_box.see("end")
            self.out_box.configure(state="disabled")
        self.after(0, _do)
