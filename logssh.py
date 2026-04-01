import tkinter as tk
from tkinter import scrolledtext, ttk, filedialog, messagebox
import threading
import time
import subprocess
import re
import datetime
import os

# ============================================================
#  COLOR SCHEME — Cyberpunk Terminal
# ============================================================
BG_DARK    = "#0a0e1a"
BG_MID     = "#0f1628"
BG_PANEL   = "#131a2e"
BORDER     = "#1e2d50"
CYAN       = "#00e5ff"
GREEN      = "#00ff9f"
YELLOW     = "#ffd600"
RED        = "#ff3b5c"
ORANGE     = "#ff6b2b"
PURPLE     = "#b565ff"
WHITE      = "#e8eaf6"
MUTED      = "#546e7a"
HEADER_BG  = "#0d1526"

# Log level → (tag_name, fg_color)
LOG_RULES = [
    # Critical / danger
    (re.compile(r"(FAILED|failure|invalid user|Invalid|attack|injection|breach)", re.I),
     "DANGER",  RED),
    # Warnings
    (re.compile(r"(warn|disconnect|refused|timeout|reset|break|error)", re.I),
     "WARN",    ORANGE),
    # Success / accepted
    (re.compile(r"(Accepted|success|opened|session opened|New session)", re.I),
     "SUCCESS", GREEN),
    # Info / sudo
    (re.compile(r"(sudo|su:|session closed|TTY|PAM)", re.I),
     "INFO",    CYAN),
    # User / system events
    (re.compile(r"(useradd|userdel|groupadd|passwd|chsh|chfn)", re.I),
     "USER",    PURPLE),
]

LOG_FILES = {
    "Auth Log"  : "/var/log/auth.log",
    "Syslog"    : "/var/log/syslog",
    "Kern Log"  : "/var/log/kern.log",
    "Messages"  : "/var/log/messages",
    "Boot Log"  : "/var/log/boot.log",
}

FONT_MONO   = ("Consolas", 10)
FONT_SMALL  = ("Consolas", 9)
FONT_BOLD   = ("Consolas", 10, "bold")
FONT_HEADER = ("Consolas", 13, "bold")


class StatBox(tk.Frame):
    """Small counter badge in the top bar."""
    def __init__(self, parent, label, color, **kw):
        super().__init__(parent, bg=BG_PANEL, bd=0, **kw)
        self._color = color
        tk.Label(self, text=label, font=("Consolas", 8), bg=BG_PANEL,
                 fg=MUTED).pack(anchor="w", padx=6, pady=(4, 0))
        self._var = tk.StringVar(value="0")
        tk.Label(self, textvariable=self._var, font=("Consolas", 18, "bold"),
                 bg=BG_PANEL, fg=color).pack(anchor="w", padx=6, pady=(0, 4))
        self._count = 0

    def increment(self):
        self._count += 1
        self._var.set(str(self._count))

    def reset(self):
        self._count = 0
        self._var.set("0")


class AuthLogMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title("⚡ AUTH LOG MONITOR")
        self.root.configure(bg=BG_DARK)
        self.root.geometry("1100x700")
        self.root.minsize(800, 500)

        # State
        self._process    = None
        self._stop       = False
        self._paused     = False
        self._thread     = None
        self._filter_kw  = tk.StringVar()
        self._log_choice = tk.StringVar(value="Auth Log")
        self._log_lines  = []          # full buffer for filter re-apply
        self._autoscroll = tk.BooleanVar(value=True)
        self._show_ts    = tk.BooleanVar(value=True)

        self._build_ui()
        self._start_stream()

    # ----------------------------------------------------------
    #  UI construction
    # ----------------------------------------------------------
    def _build_ui(self):
        # ── Title bar ──────────────────────────────────────────
        hdr = tk.Frame(self.root, bg=HEADER_BG, height=48)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        tk.Label(hdr, text="⚡ LINUX AUTH LOG MONITOR",
                 font=FONT_HEADER, bg=HEADER_BG, fg=CYAN).pack(side="left", padx=16, pady=8)

        self._status_dot = tk.Label(hdr, text="●", font=("Consolas", 14),
                                     bg=HEADER_BG, fg=GREEN)
        self._status_dot.pack(side="left")
        self._status_lbl = tk.Label(hdr, text=" LIVE",
                                     font=FONT_SMALL, bg=HEADER_BG, fg=GREEN)
        self._status_lbl.pack(side="left")

        # clock
        self._clock_var = tk.StringVar()
        tk.Label(hdr, textvariable=self._clock_var, font=FONT_SMALL,
                 bg=HEADER_BG, fg=MUTED).pack(side="right", padx=16)
        self._tick_clock()

        # ── Stat row ───────────────────────────────────────────
        stat_row = tk.Frame(self.root, bg=BG_DARK)
        stat_row.pack(fill="x", padx=10, pady=(8, 0))

        self._stat_total   = StatBox(stat_row, "TOTAL EVENTS",  WHITE)
        self._stat_danger  = StatBox(stat_row, "DANGER",         RED)
        self._stat_warn    = StatBox(stat_row, "WARNINGS",       ORANGE)
        self._stat_success = StatBox(stat_row, "ACCEPTED",       GREEN)
        self._stat_user    = StatBox(stat_row, "USER CHANGES",   PURPLE)

        for w in (self._stat_total, self._stat_danger,
                  self._stat_warn,  self._stat_success, self._stat_user):
            w.pack(side="left", padx=4, ipadx=6, ipady=2,
                   expand=True, fill="x")
            tk.Frame(self.root, bg=BORDER, width=1).pack(  # thin divider
                side="left", fill="y") if False else None

        # ── Toolbar ────────────────────────────────────────────
        bar = tk.Frame(self.root, bg=BG_MID, pady=6)
        bar.pack(fill="x", padx=10, pady=(6, 0))

        # Log file chooser
        tk.Label(bar, text="LOG:", font=FONT_SMALL, bg=BG_MID, fg=MUTED).pack(side="left", padx=(8, 2))
        log_menu = tk.OptionMenu(bar, self._log_choice, *LOG_FILES.keys(),
                                 command=self._on_log_change)
        log_menu.config(font=FONT_SMALL, bg=BG_PANEL, fg=CYAN,
                        activebackground=BORDER, activeforeground=WHITE,
                        relief="flat", bd=0, highlightthickness=0)
        log_menu["menu"].config(bg=BG_PANEL, fg=WHITE, activebackground=BORDER,
                                font=FONT_SMALL)
        log_menu.pack(side="left", padx=4)

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)

        # Search / filter
        tk.Label(bar, text="FILTER:", font=FONT_SMALL, bg=BG_MID, fg=MUTED).pack(side="left", padx=(0, 2))
        filter_entry = tk.Entry(bar, textvariable=self._filter_kw,
                                font=FONT_SMALL, bg=BG_PANEL, fg=CYAN,
                                insertbackground=CYAN, relief="flat",
                                highlightthickness=1, highlightcolor=CYAN,
                                highlightbackground=BORDER, width=22)
        filter_entry.pack(side="left", padx=4, ipady=3)
        self._filter_kw.trace_add("write", lambda *_: self._apply_filter())

        self._btn_clear_filter = self._tb_btn(bar, "✕ CLEAR", self._clear_filter, fg=MUTED)

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)

        # Control buttons
        self._btn_pause = self._tb_btn(bar, "⏸  PAUSE", self._toggle_pause, fg=YELLOW)
        self._tb_btn(bar, "🗑  CLEAR LOG",  self._clear_log,  fg=ORANGE)
        self._tb_btn(bar, "💾  EXPORT",     self._export_log,  fg=GREEN)

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)

        tk.Checkbutton(bar, text="Auto-scroll", variable=self._autoscroll,
                       font=FONT_SMALL, bg=BG_MID, fg=WHITE,
                       selectcolor=BG_DARK, activebackground=BG_MID,
                       activeforeground=CYAN).pack(side="left", padx=4)
        tk.Checkbutton(bar, text="Timestamps", variable=self._show_ts,
                       font=FONT_SMALL, bg=BG_MID, fg=WHITE,
                       selectcolor=BG_DARK, activebackground=BG_MID,
                       activeforeground=CYAN,
                       command=self._apply_filter).pack(side="left", padx=4)

        # ── Main log area ──────────────────────────────────────
        log_frame = tk.Frame(self.root, bg=BG_DARK)
        log_frame.pack(fill="both", expand=True, padx=10, pady=8)

        # Line numbers column
        self._ln_text = tk.Text(log_frame, width=5, state="disabled",
                                 bg=BG_PANEL, fg=MUTED, font=FONT_MONO,
                                 relief="flat", bd=0, wrap="none",
                                 padx=4, pady=4, cursor="arrow")
        self._ln_text.pack(side="left", fill="y")

        # Scrollbar
        vsb = tk.Scrollbar(log_frame, orient="vertical", bg=BG_PANEL,
                           troughcolor=BG_DARK, activebackground=CYAN)
        vsb.pack(side="right", fill="y")

        self._text = tk.Text(log_frame, state="disabled",
                              bg=BG_DARK, fg=WHITE,
                              font=FONT_MONO, relief="flat", bd=0,
                              wrap="none", padx=8, pady=4,
                              yscrollcommand=self._on_yscroll,
                              insertbackground=CYAN, cursor="xterm")
        self._text.pack(side="left", fill="both", expand=True)
        vsb.config(command=self._text.yview)

        # Configure text tags
        self._text.tag_config("DANGER",  foreground=RED,    font=FONT_BOLD)
        self._text.tag_config("WARN",    foreground=ORANGE)
        self._text.tag_config("SUCCESS", foreground=GREEN)
        self._text.tag_config("INFO",    foreground=CYAN)
        self._text.tag_config("USER",    foreground=PURPLE)
        self._text.tag_config("TS",      foreground=MUTED)
        self._text.tag_config("NORMAL",  foreground=WHITE)
        self._text.tag_config("SEARCH",  background=YELLOW, foreground=BG_DARK)

        # Horizontal scrollbar
        hsb = tk.Scrollbar(self.root, orient="horizontal", bg=BG_PANEL,
                           troughcolor=BG_DARK, activebackground=CYAN,
                           command=self._text.xconfig if False else self._text.xview)
        hsb.pack(fill="x", padx=10)
        self._text.config(xscrollcommand=hsb.set)

        # ── Status bar ─────────────────────────────────────────
        sb = tk.Frame(self.root, bg=BG_PANEL, height=22)
        sb.pack(fill="x")
        sb.pack_propagate(False)
        self._sb_var = tk.StringVar(value="Ready.")
        tk.Label(sb, textvariable=self._sb_var, font=("Consolas", 8),
                 bg=BG_PANEL, fg=MUTED, anchor="w").pack(side="left", padx=10)

    # ----------------------------------------------------------
    #  Helpers
    # ----------------------------------------------------------
    def _tb_btn(self, parent, label, cmd, fg=WHITE):
        btn = tk.Button(parent, text=label, command=cmd,
                        font=FONT_SMALL, bg=BG_PANEL, fg=fg,
                        activebackground=BORDER, activeforeground=WHITE,
                        relief="flat", bd=0, padx=10, pady=3,
                        cursor="hand2")
        btn.pack(side="left", padx=2)
        return btn

    def _on_yscroll(self, *args):
        # Link text + line-number pane
        self._text.configure(yscrollcommand=lambda *a: (
            self._ln_text.yview_moveto(a[0]) if a else None
        ))
        # default
        pass

    def _tick_clock(self):
        self._clock_var.set(datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.root.after(1000, self._tick_clock)

    def _set_status(self, msg, color=MUTED):
        self._sb_var.set(msg)

    # ----------------------------------------------------------
    #  Streaming
    # ----------------------------------------------------------
    def _start_stream(self):
        self._stop   = False
        self._paused = False
        log_path = LOG_FILES.get(self._log_choice.get(), "/var/log/auth.log")
        self._set_status(f"Streaming: {log_path}")
        self._thread = threading.Thread(target=self._stream_worker,
                                        args=(log_path,), daemon=True)
        self._thread.start()

    def _stop_stream(self):
        self._stop = True
        if self._process:
            try:
                self._process.terminate()
            except Exception:
                pass

    def _stream_worker(self, path):
        cmd = ["sudo", "tail", "-n", "50", "-f", path]
        try:
            self._process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except Exception as e:
            self.root.after(0, self._set_status, f"Error: {e}", RED)
            return

        while not self._stop:
            line = self._process.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            if not self._paused:
                self.root.after(0, self._ingest_line, line.rstrip())
            time.sleep(0.02)

    # ----------------------------------------------------------
    #  Line ingestion & display
    # ----------------------------------------------------------
    def _classify(self, line):
        for pattern, tag, _ in LOG_RULES:
            if pattern.search(line):
                return tag
        return "NORMAL"

    def _ingest_line(self, raw):
        tag = self._classify(raw)
        ts  = datetime.datetime.now().strftime("[%H:%M:%S] ") if self._show_ts.get() else ""
        self._log_lines.append((ts, raw, tag))
        self._stat_total.increment()
        if tag == "DANGER":
            self._stat_danger.increment()
        elif tag == "WARN":
            self._stat_warn.increment()
        elif tag == "SUCCESS":
            self._stat_success.increment()
        elif tag == "USER":
            self._stat_user.increment()

        kw = self._filter_kw.get().strip().lower()
        if not kw or kw in raw.lower():
            self._append_line(ts, raw, tag, kw)

    def _append_line(self, ts, raw, tag, highlight_kw=""):
        self._text.config(state="normal")
        # Line number in side pane
        lineno = int(self._text.index("end-1c").split(".")[0])
        self._ln_text.config(state="normal")
        self._ln_text.insert("end", f"{lineno:>4}\n")
        self._ln_text.config(state="disabled")

        # Timestamp
        if ts:
            self._text.insert("end", ts, "TS")
        # Content with optional search highlight
        if highlight_kw:
            lo = raw.lower()
            i  = lo.find(highlight_kw)
            if i >= 0:
                self._text.insert("end", raw[:i], tag)
                self._text.insert("end", raw[i:i+len(highlight_kw)], "SEARCH")
                self._text.insert("end", raw[i+len(highlight_kw):] + "\n", tag)
            else:
                self._text.insert("end", raw + "\n", tag)
        else:
            self._text.insert("end", raw + "\n", tag)

        if self._autoscroll.get():
            self._text.see("end")
        self._text.config(state="disabled")

    # ----------------------------------------------------------
    #  Filter / display rebuild
    # ----------------------------------------------------------
    def _apply_filter(self):
        kw = self._filter_kw.get().strip().lower()
        self._text.config(state="normal")
        self._text.delete("1.0", "end")
        self._ln_text.config(state="normal")
        self._ln_text.delete("1.0", "end")
        self._text.config(state="disabled")
        self._ln_text.config(state="disabled")

        ts_on = self._show_ts.get()
        n = 0
        for (ts, raw, tag) in self._log_lines:
            ts_str = ts if ts_on else ""
            if not kw or kw in raw.lower():
                self._append_line(ts_str, raw, tag, kw)
                n += 1
        self._set_status(f"Showing {n} / {len(self._log_lines)} lines  |  filter: '{kw}'")

    def _clear_filter(self):
        self._filter_kw.set("")

    # ----------------------------------------------------------
    #  Button actions
    # ----------------------------------------------------------
    def _toggle_pause(self):
        self._paused = not self._paused
        if self._paused:
            self._btn_pause.config(text="▶  RESUME", fg=GREEN)
            self._status_dot.config(fg=YELLOW)
            self._status_lbl.config(text=" PAUSED", fg=YELLOW)
            self._set_status("Stream paused.")
        else:
            self._btn_pause.config(text="⏸  PAUSE",  fg=YELLOW)
            self._status_dot.config(fg=GREEN)
            self._status_lbl.config(text=" LIVE",    fg=GREEN)
            self._set_status("Stream resumed.")

    def _clear_log(self):
        if messagebox.askyesno("Clear Log", "Clear all displayed log entries?"):
            self._log_lines.clear()
            self._text.config(state="normal")
            self._text.delete("1.0", "end")
            self._text.config(state="disabled")
            self._ln_text.config(state="normal")
            self._ln_text.delete("1.0", "end")
            self._ln_text.config(state="disabled")
            for sb in (self._stat_total, self._stat_danger,
                       self._stat_warn, self._stat_success, self._stat_user):
                sb.reset()
            self._set_status("Log cleared.")

    def _export_log(self):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"auth_log_{ts}.txt",
            filetypes=[("Text files", "*.txt"), ("All", "*.*")])
        if path:
            try:
                with open(path, "w") as f:
                    for (ts_str, raw, _) in self._log_lines:
                        f.write(ts_str + raw + "\n")
                self._set_status(f"Exported {len(self._log_lines)} lines → {path}")
                messagebox.showinfo("Exported", f"Saved {len(self._log_lines)} lines to:\n{path}")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))

    def _on_log_change(self, _=None):
        self._stop_stream()
        time.sleep(0.3)
        self._clear_log()
        self._start_stream()

    def on_close(self):
        self._stop_stream()
        self.root.destroy()


# ============================================================
if __name__ == "__main__":
    root = tk.Tk()
    app  = AuthLogMonitor(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()