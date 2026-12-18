"""GuardLite - background PC protection for Windows.

Runs in the system tray, starts with Windows, watches your download folders,
USB drives and other risky locations, checks every new file (Windows Defender
engine + malware-hash blocklist + optional VirusTotal + heuristics) and asks
you to Block or Allow anything suspicious.
"""
import os, sys, glob, json, time, queue, string, ctypes, hashlib, shutil, subprocess, threading
import urllib.request, urllib.error
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    Observer = None
    FileSystemEventHandler = object
try:
    import pystray
    from PIL import Image
except ImportError:
    pystray = None

APP_NAME = "GuardLite"
APP_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / APP_NAME
QUAR = APP_DIR / "quarantine"
CONFIG = APP_DIR / "config.json"
BLOCKLIST = APP_DIR / "blocklist.txt"          # one SHA-256 per line
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
for d in (APP_DIR, QUAR):
    d.mkdir(parents=True, exist_ok=True)
BLOCKLIST.touch(exist_ok=True)

EXEC_EXT = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
            ".jar", ".msi", ".dll", ".com", ".lnk", ".cpl", ".reg", ".iso", ".img"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png",
           ".gif", ".txt", ".mp3", ".mp4", ".zip", ".rar"}
SKIP_EXT = {".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload", ".quarantined"}
MAX_HASH = 300 * 1024 * 1024
HOME = Path.home()
_vt_last = 0.0


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


DEFAULTS = {"vt_api_key": "", "autostart": True, "protection": True, "allowed": [], "extra_dirs": []}


def load_config():
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(CONFIG.read_text()))
    except Exception:
        pass
    return cfg


# ---------------------------------------------------------------- Windows helpers
def single_instance():
    if os.name != "nt":
        return True
    global _mutex
    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "GuardLiteSingleInstance")
    return ctypes.windll.kernel32.GetLastError() != 183


def autostart_cmd():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --background'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}" --background'


def set_autostart(on):
    if os.name != "nt":
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, autostart_cmd())
        else:
            try:
                winreg.DeleteValue(k, APP_NAME)
            except FileNotFoundError:
                pass


def removable_drives():
    if os.name != "nt":
        return []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    out = []
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i) and ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\") == 2:
            out.append(f"{letter}:\\")
    return out


def find_mpcmdrun():
    c = sorted(glob.glob(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"), reverse=True)
    c.append(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    return next((p for p in c if os.path.exists(p)), None)


def defender_scan(path, remediate=False):
    """True = threat found, False = clean, None = engine unavailable."""
    exe = find_mpcmdrun()
    if not exe:
        return None
    cmd = [exe, "-Scan", "-ScanType", "3", "-File", str(path)]
    if not remediate:
        cmd.append("-DisableRemediation")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=1800,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode == 2
    except Exception:
        return None


# ---------------------------------------------------------------- detection
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def vt_lookup(digest, key):
    global _vt_last
    wait = 16 - (time.time() - _vt_last)      # free API: 4 requests / minute
    if wait > 0:
        time.sleep(wait)
    _vt_last = time.time()
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{digest}", headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["data"]["attributes"]["last_analysis_stats"].get("malicious", 0)
    except Exception:
        return 0


def heuristics(path: Path):
    s = [x.lower() for x in path.suffixes]
    if len(s) >= 2 and s[-1] in EXEC_EXT and s[-2] in DOC_EXT:
        return "Double extension - looks like a document but is really a program"
    return None


def analyze(path, use_defender=True, vt_key=""):
    """Returns (reasons, sha256_or_None, removed_by_defender)."""
    p = Path(path)
    reasons, digest = [], None
    h = heuristics(p)
    if h:
        reasons.append(h)
    ext = p.suffix.lower()
    if ext in EXEC_EXT and os.path.getsize(path) <= MAX_HASH:
        digest = sha256(path)
        if digest in set(BLOCKLIST.read_text().split()):
            reasons.append("Matches a known malware hash")
        elif vt_key:
            n = vt_lookup(digest, vt_key)
            if n >= 3:
                reasons.append(f"VirusTotal: flagged by {n} antivirus engines")
    if use_defender and not any("known malware" in r for r in reasons):
        if defender_scan(path):
            if not os.path.exists(path):
                return reasons, digest, True
            reasons.append("Windows Defender detected a threat")
    return reasons, digest, False


def quarantine(path, reason="", digest=None):
    name = f"{int(time.time() * 1000)}_{Path(path).name}.quarantined"
    dest = QUAR / name
    shutil.move(str(path), str(dest))
    Path(str(dest) + ".json").write_text(json.dumps(
        {"original": str(path), "reason": reason, "sha256": digest, "time": time.time()}))
    return dest


def restore_file(qpath):
    meta_file = Path(str(qpath) + ".json")
    meta = json.loads(meta_file.read_text())
    orig = Path(meta["original"])
    orig.parent.mkdir(parents=True, exist_ok=True)
    target, i = orig, 1
    while target.exists():
        target = orig.with_name(f"{orig.stem} ({i}){orig.suffix}")
        i += 1
    shutil.move(str(qpath), str(target))
    meta_file.unlink(missing_ok=True)
    return meta


def wait_stable(path, timeout=900):
    """Wait until a download has finished writing."""
    last, stable, t0 = -1, 0, time.time()
    while time.time() - t0 < timeout:
        try:
            size = os.path.getsize(path)
        except OSError:
            return False
        if size == last:
            stable += 1
            if stable >= 2:
                try:
                    with open(path, "rb"):
                        return True
                except OSError:
                    pass
        else:
            stable, last = 0, size
        time.sleep(1.5)
    return False


def watch_dirs(extra):
    startup = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup"
    dirs = [(HOME / "Downloads", False), (HOME / "Desktop", False), (HOME / "Documents", True), (startup, False)]
    od = os.environ.get("OneDrive")
    if od:
        dirs += [(Path(od) / "Desktop", False), (Path(od) / "Documents", True), (Path(od) / "Downloads", False)]
    if os.environ.get("TEMP"):
        dirs.append((Path(os.environ["TEMP"]), True))      # Temp: only programs/scripts (too noisy otherwise)
    dirs += [(Path(e), False) for e in extra]
    return [(d, x) for d, x in dirs if d.exists()]


class Handler(FileSystemEventHandler):
    def __init__(self, cb, exec_only=False):
        super().__init__()
        self.cb, self.exec_only = cb, exec_only

    def on_created(self, e):
        if not e.is_directory:
            self.cb(e.src_path, self.exec_only)

    def on_moved(self, e):
        if not e.is_directory:
            self.cb(e.dest_path, self.exec_only)


# ---------------------------------------------------------------- app
class App(tk.Tk):
    def __init__(self, background):
        super().__init__()
        self.title("GuardLite - PC Protection")
        self.geometry("780x560")
        try:
            self.iconbitmap(resource_path("icon.ico"))
        except Exception:
            pass
        self.cfg = load_config()
        self.q = queue.Queue()
        self.scan_q = queue.Queue()
        self.pending, self.recent = set(), {}
        self.observer, self.drive_watches = None, {}
        self.protect_on = bool(self.cfg["protection"])
        self.running, self.busy, self.tray, self.told_tray = True, False, None, False
        self.build_ui()
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        self.start_tray()
        try:
            set_autostart(bool(self.cfg["autostart"]))
        except Exception as e:
            self.log(f"Could not change startup setting: {e}")
        if self.protect_on:
            self.start_protection()
        threading.Thread(target=self.scan_worker, daemon=True).start()
        threading.Thread(target=self.drive_loop, daemon=True).start()
        self.after(500, self.poll)
        if background:
            self.withdraw()
            self.after(2500, lambda: self.notify("GuardLite is running", "Real-time protection is active."))

    # ---- UI
    def build_ui(self):
        top = ttk.Frame(self); top.pack(fill="x", padx=10, pady=(10, 2))
        self.status_lbl = ttk.Label(top, font=("Segoe UI", 12, "bold")); self.status_lbl.pack(side="left")
        self.v_protect = tk.BooleanVar(value=self.protect_on)
        self.v_start = tk.BooleanVar(value=bool(self.cfg["autostart"]))
        ttk.Checkbutton(top, text="Run at startup", variable=self.v_start,
                        command=lambda: self.q.put(("set_start", self.v_start.get()))).pack(side="right", padx=6)
        ttk.Checkbutton(top, text="Real-time protection", variable=self.v_protect,
                        command=lambda: self.q.put(("set_protect", self.v_protect.get()))).pack(side="right", padx=6)
        bar = ttk.Frame(self); bar.pack(fill="x", padx=10, pady=6)
        ttk.Button(bar, text="Quick Scan", command=self.quick).pack(side="left", padx=3)
        ttk.Button(bar, text="Scan Folder...", command=self.custom).pack(side="left", padx=3)
        ttk.Button(bar, text="Quarantine", command=self.quarantine_window).pack(side="left", padx=3)
        ttk.Button(bar, text="Settings", command=self.settings).pack(side="left", padx=3)
        ttk.Button(bar, text="Quarantine selected", command=self.quar_sel).pack(side="right", padx=3)
        self.tree = ttk.Treeview(self, columns=("file", "reason"), show="headings", height=10)
        self.tree.heading("file", text="Manual scan results"); self.tree.heading("reason", text="Reason")
        self.tree.column("file", width=440); self.tree.column("reason", width=300)
        self.tree.pack(fill="both", expand=True, padx=10)
        ttk.Label(self, text="Activity").pack(anchor="w", padx=10, pady=(8, 0))
        self.activity = tk.Listbox(self, height=7); self.activity.pack(fill="x", padx=10)
        self.status = tk.StringVar(value="Ready.")
        ttk.Label(self, textvariable=self.status).pack(fill="x", padx=10, pady=6)
        self.refresh_status()

    def refresh_status(self):
        self.status_lbl.config(text="Protection: ON" if self.protect_on else "Protection: OFF",
                               foreground="#1a7f37" if self.protect_on else "#cf222e")

    def log(self, text):
        self.activity.insert(0, time.strftime("%H:%M  ") + text)

    def notify(self, title, msg):
        self.log(f"{title}: {msg}")
        if self.tray:
            try:
                self.tray.notify(msg, title)
            except Exception:
                pass

    def hide_to_tray(self):
        self.withdraw()
        if self.tray and not self.told_tray:
            self.told_tray = True
            self.notify("Still protecting you", "GuardLite keeps running in the system tray.")

    # ---- tray
    def start_tray(self):
        if not pystray:
            return
        try:
            img = Image.open(resource_path("icon.png"))
        except Exception:
            img = Image.new("RGB", (64, 64), "#1f2a37")
        put = lambda *a: (lambda i, t=None: self.q.put(a))
        menu = pystray.Menu(
            pystray.MenuItem("Open GuardLite", put("open"), default=True),
            pystray.MenuItem("Real-time protection", put("toggle_protect"), checked=lambda t: self.protect_on),
            pystray.MenuItem("Run at startup", put("toggle_start"), checked=lambda t: bool(self.cfg["autostart"])),
            pystray.MenuItem("Quarantine", put("quarantine")),
            pystray.MenuItem("Exit GuardLite", put("exit")))
        self.tray = pystray.Icon(APP_NAME, img, "GuardLite - protecting your PC", menu)
        self.tray.run_detached()

    # ---- protection
    def start_protection(self):
        if not Observer or self.observer:
            return
        self.observer = Observer()
        self.drive_watches = {}
        for d, exec_only in watch_dirs(self.cfg["extra_dirs"]):
            try:
                self.observer.schedule(Handler(self.enqueue, exec_only), str(d), recursive=True)
            except Exception as e:
                self.log(f"Cannot watch {d}: {e}")
        self.observer.start()

    def stop_protection(self):
        if self.observer:
            try:
                self.observer.stop(); self.observer.join(timeout=3)
            except Exception:
                pass
            self.observer = None

    def set_protection(self, on):
        self.protect_on = on
        self.cfg["protection"] = on
        self.v_protect.set(on)
        self.save()
        self.start_protection() if on else self.stop_protection()
        self.refresh_status()
        self.log("Real-time protection " + ("enabled" if on else "DISABLED"))

    def save(self):
        CONFIG.write_text(json.dumps(self.cfg))

    def enqueue(self, path, exec_only=False):
        p = Path(path)
        ext = p.suffix.lower()
        if ext in SKIP_EXT or p.name.startswith("~$") or APP_DIR in p.parents or path in self.pending:
            return
        if exec_only and ext not in EXEC_EXT:
            return
        self.pending.add(path)
        self.scan_q.put(path)

    def scan_worker(self):
        while self.running:
            path = self.scan_q.get()
            try:
                self.process(path)
            except Exception as e:
                self.q.put(("log", f"Scan error: {e}"))
            finally:
                self.pending.discard(path)

    def process(self, path):
        if not self.protect_on or not wait_stable(path):
            return
        st = os.stat(path)
        key = (st.st_mtime, st.st_size)
        if self.recent.get(path) == key:
            return
        if len(self.recent) > 5000:
            self.recent.clear()
        self.recent[path] = key
        self.q.put(("status", f"Checking {os.path.basename(path)}"))
        try:
            reasons, digest, removed = analyze(path, True, self.cfg.get("vt_api_key", ""))
        except FileNotFoundError:
            return
        if removed:
            self.q.put(("info", "Threat removed", f"Windows Defender removed a threat: {os.path.basename(path)}"))
            return
        if not reasons:
            self.q.put(("status", "Ready. Last file checked: " + os.path.basename(path)))
            return
        if digest is None and st.st_size <= MAX_HASH:
            digest = sha256(path)
        if digest and digest in self.cfg["allowed"]:
            return
        reason = "; ".join(reasons)
        try:
            qpath = quarantine(path, reason, digest)      # hold it immediately, then ask
        except Exception:
            qpath = None
        self.q.put(("threat", {"original": path, "qpath": qpath, "reason": reason, "digest": digest}))

    def drive_loop(self):
        known = set()
        while self.running:
            time.sleep(8)
            if not self.protect_on or not self.observer:
                known = set()
                continue
            cur = set(removable_drives())
            for d in cur - known:
                try:
                    self.drive_watches[d] = self.observer.schedule(Handler(self.enqueue), d, recursive=True)
                except Exception:
                    pass
                self.q.put(("info", "USB drive detected", f"Scanning programs on {d}"))
                threading.Thread(target=self.scan_drive, args=(d,), daemon=True).start()
            for d in known - cur:
                w = self.drive_watches.pop(d, None)
                try:
                    self.observer.unschedule(w)
                except Exception:
                    pass
            known = cur

    def scan_drive(self, drive):
        n = 0
        for root, _, files in os.walk(drive):
            for name in files:
                if Path(name).suffix.lower() in EXEC_EXT:
                    self.enqueue(os.path.join(root, name))
                    n += 1
                    if n > 3000:
                        return

    # ---- event loop on the UI thread
    def poll(self):
        self.after(500, self.poll)
        if self.busy:
            return
        self.busy = True
        try:
            while True:
                self.handle(self.q.get_nowait())
        except queue.Empty:
            pass
        finally:
            self.busy = False

    def allow(self, digest):
        if digest and digest not in self.cfg["allowed"]:
            self.cfg["allowed"].append(digest)
            self.save()

    def handle(self, item):
        k = item[0]
        if k == "threat":
            self.on_threat(item[1])
        elif k == "info":
            self.notify(item[1], item[2])
        elif k == "log":
            self.log(item[1])
        elif k == "status":
            self.status.set(item[1])
        elif k == "row":
            self.tree.insert("", "end", values=(item[1], item[2]))
        elif k == "clear":
            self.tree.delete(*self.tree.get_children())
        elif k == "open":
            self.deiconify(); self.lift(); self.focus_force()
        elif k == "toggle_protect":
            self.set_protection(not self.protect_on)
        elif k == "set_protect":
            self.set_protection(item[1])
        elif k in ("toggle_start", "set_start"):
            on = (not self.cfg["autostart"]) if k == "toggle_start" else item[1]
            self.cfg["autostart"] = on; self.v_start.set(on); self.save()
            try:
                set_autostart(on)
            except Exception as e:
                self.log(f"Startup setting failed: {e}")
        elif k == "quarantine":
            self.quarantine_window()
        elif k == "exit":
            self.running = False
            self.stop_protection()
            if self.tray:
                self.tray.stop()
            self.destroy()

    def on_threat(self, info):
        self.deiconify(); self.lift()
        held = info["qpath"] is not None
        win = tk.Toplevel(self)
        win.title("GuardLite - Threat detected"); win.attributes("-topmost", True); win.resizable(False, False)
        ttk.Label(win, text="A suspicious file was blocked" if held else "A suspicious file was found",
                  font=("Segoe UI", 13, "bold")).pack(padx=16, pady=(14, 4))
        ttk.Label(win, justify="left", wraplength=470,
                  text=f"{Path(info['original']).name}\n{info['original']}\n\nReason: {info['reason']}").pack(padx=16)
        ttk.Label(win, text=("It is held safely in quarantine." if held else "It is still in its folder.")
                  + "\nWhat do you want to do?").pack(padx=16, pady=8)
        result = {"v": "block"}

        def pick(v):
            result["v"] = v; win.destroy()
        row = ttk.Frame(win); row.pack(pady=(4, 14))
        ttk.Button(row, text="Block (keep quarantined)", command=lambda: pick("block")).pack(side="left", padx=6)
        ttk.Button(row, text="Allow (restore file)", command=lambda: pick("allow")).pack(side="left", padx=6)
        win.protocol("WM_DELETE_WINDOW", lambda: pick("block"))
        win.lift(); win.focus_force()
        self.wait_window(win)
        name = Path(info["original"]).name
        if result["v"] == "allow":
            self.allow(info["digest"])
            if held:
                try:
                    restore_file(info["qpath"])
                except Exception as e:
                    messagebox.showerror("Restore failed", str(e))
            self.log(f"ALLOWED {name}")
        else:
            if not held:
                try:
                    quarantine(info["original"], info["reason"], info["digest"])
                except Exception as e:
                    messagebox.showerror("Could not quarantine", str(e))
            self.log(f"BLOCKED {name}")
        if not self.winfo_viewable():
            pass
        self.hide_to_tray()

    # ---- manual scans
    def quick(self):
        dirs = [d for d, _ in watch_dirs(self.cfg["extra_dirs"])]
        threading.Thread(target=self.manual_scan, args=(dirs,), daemon=True).start()

    def custom(self):
        d = filedialog.askdirectory()
        if d:
            threading.Thread(target=self.manual_scan, args=([Path(d)],), daemon=True).start()

    def manual_scan(self, folders):
        key = self.cfg.get("vt_api_key", "")
        self.q.put(("clear",))
        for f in folders:
            self.q.put(("status", f"Windows Defender scanning {f} ..."))
            if defender_scan(f, remediate=True):
                self.q.put(("row", str(f), "Defender found threats here and handled them - see Windows Security > Protection history"))
            for root, _, files in os.walk(f):
                for name in files:
                    fp = os.path.join(root, name)
                    self.q.put(("status", f"Checking {name}"))
                    try:
                        reasons, _, _ = analyze(fp, use_defender=False, vt_key=key)
                    except Exception:
                        continue
                    for r in reasons:
                        self.q.put(("row", fp, r))
        self.q.put(("status", "Scan finished."))

    def quar_sel(self):
        for item in self.tree.selection():
            path = self.tree.item(item)["values"][0]
            if os.path.isfile(path):
                try:
                    quarantine(path, "manual"); self.tree.delete(item)
                except Exception as e:
                    messagebox.showerror("Error", str(e))

    # ---- quarantine manager & settings
    def quarantine_window(self):
        w = tk.Toplevel(self); w.title("Quarantine"); w.geometry("700x320")
        tree = ttk.Treeview(w, columns=("orig", "reason"), show="headings")
        tree.heading("orig", text="Original location"); tree.heading("reason", text="Reason")
        tree.column("orig", width=380); tree.column("reason", width=280)
        tree.pack(fill="both", expand=True, padx=8, pady=8)

        def refresh():
            tree.delete(*tree.get_children())
            for j in sorted(QUAR.glob("*.json")):
                try:
                    meta = json.loads(j.read_text())
                    tree.insert("", "end", iid=str(j)[:-5], values=(meta["original"], meta["reason"]))
                except Exception:
                    pass

        def restore():
            for iid in tree.selection():
                try:
                    meta = restore_file(Path(iid)); self.allow(meta.get("sha256"))
                except Exception as e:
                    messagebox.showerror("Restore failed", str(e))
            refresh()

        def delete():
            if tree.selection() and messagebox.askyesno("Delete", "Permanently delete the selected files?"):
                for iid in tree.selection():
                    Path(iid).unlink(missing_ok=True); Path(iid + ".json").unlink(missing_ok=True)
                refresh()
        b = ttk.Frame(w); b.pack(pady=(0, 8))
        ttk.Button(b, text="Restore (allow)", command=restore).pack(side="left", padx=6)
        ttk.Button(b, text="Delete permanently", command=delete).pack(side="left", padx=6)
        refresh()

    def settings(self):
        w = tk.Toplevel(self); w.title("Settings")
        ttk.Label(w, text="VirusTotal API key (optional, free at virustotal.com):").pack(padx=10, pady=6)
        e = ttk.Entry(w, width=64); e.insert(0, self.cfg.get("vt_api_key", "")); e.pack(padx=10)
        extra = tk.StringVar(value="Extra watched folders: " + (", ".join(self.cfg["extra_dirs"]) or "none"))
        ttk.Label(w, textvariable=extra, wraplength=480).pack(padx=10, pady=6)

        def add_dir():
            d = filedialog.askdirectory()
            if d and d not in self.cfg["extra_dirs"]:
                self.cfg["extra_dirs"].append(d); self.save()
                extra.set("Extra watched folders: " + ", ".join(self.cfg["extra_dirs"]))
                if self.protect_on:
                    self.stop_protection(); self.start_protection()

        def save():
            self.cfg["vt_api_key"] = e.get().strip(); self.save(); w.destroy()
        ttk.Button(w, text="Add folder to watch...", command=add_dir).pack(pady=2)
        ttk.Button(w, text="Save", command=save).pack(pady=8)
        ttk.Label(w, text=f"Add malware SHA-256 hashes (one per line) to:\n{BLOCKLIST}").pack(pady=4)


if __name__ == "__main__":
    if not single_instance():
        messagebox.showinfo("GuardLite", "GuardLite is already running - look for its icon in the system tray.")
        sys.exit(0)
    App("--background" in sys.argv).mainloop()
