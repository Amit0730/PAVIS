"""PAVIS desktop and command-line entry points."""
import argparse
import pavis_antivirus as antivirus
from concurrent.futures import ThreadPoolExecutor
import ctypes
from datetime import datetime
import json
from pathlib import Path
from struct import error as StructError, unpack_from
import subprocess
from threading import Event

from pavis_core import quick_check, DEFAULT_ROOT, ScanBusy, explain, history, scan, settings
from pavis_guidance import troubleshooting
from pavis_probes import POWERSHELL, command


def icon_frame(path, size):
    data = path.read_bytes()
    _, _, count = unpack_from("<HHH", data)
    frames = {}
    for pos in range(6, 6 + 16 * count, 16):
        width, height, length, offset = unpack_from("<BB6xII", data, pos)
        frame = data[offset:offset + length]
        if width == height and frame.startswith(b"\x89PNG\r\n\x1a\n"):
            frames[width or 256] = frame
    return frames[min(frames, key=lambda width: abs(width - size))]


def desktop(root, login=False):
    import tkinter as tk
    from tkinter import ttk

    app_id = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
    app_id.argtypes = [ctypes.c_wchar_p]
    app_id("PAVIS.WindowsHealth")
    window = tk.Tk()
    icon = Path(__file__).with_name("pavis.ico")
    if icon.is_file():
        try:
            window.iconbitmap(default=str(icon))
        except tk.TclError:
            if (logo := icon.with_name("pavis_logo.png")).is_file():
                window.iconphoto(True, tk.PhotoImage(file=logo))
    window.title("PAVIS | Windows Health")
    window.geometry("1060x720")
    window.minsize(760, 500)
    style = ttk.Style(window)
    style.theme_use("clam")
    style.configure(".", font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 24, "bold"))
    style.configure("Treeview", rowheight=30)
    style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"), padding=(6, 7))
    style.configure("TButton", padding=(12, 7))
    style.configure("Scan.TButton", foreground="white", background="#116653")
    style.map("Scan.TButton", background=[("disabled", "#526663"), ("active", "#187562")])
    style.configure("TNotebook.Tab", padding=(15, 7))
    pool = ThreadPoolExecutor(max_workers=2)
    cancelled = Event()
    config = {}
    rows = {}
    busy = False

    header = ttk.Frame(window, padding=(18, 12))
    header.pack(fill="x")
    if icon.is_file():
        try:
            size = round(48 * window.winfo_fpixels("1i") / 96)
            window.pavis_badge = tk.PhotoImage(data=icon_frame(icon, size), format="png")
            ttk.Label(header, image=window.pavis_badge).pack(side="left", padx=(0, 10))
        except (OSError, StructError, ValueError, tk.TclError):
            pass
    ttk.Label(header, text="PAVIS", style="Title.TLabel").pack(side="left")
    status = tk.StringVar(value="Ready")
    coverage = tk.StringVar(value="")
    ttk.Label(header, textvariable=coverage).pack(side="right")
    ttk.Label(header, textvariable=status, padding=(20, 0)).pack(side="left")
    controls = ttk.Frame(window, padding=(18, 0, 18, 10))
    controls.pack(fill="x")
    pages = ttk.Notebook(window)
    pages.pack(fill="both", expand=True, padx=18, pady=(0, 16))
    dashboard, pipeline, timeline, preferences = (ttk.Frame(pages, padding=12) for _ in range(4))
    for page, label in ((dashboard, "Diagnostics"), (pipeline, "Investigation"), (timeline, "History"), (preferences, "Settings")):
        pages.add(page, text=label)
    av_page = ttk.Frame(pages, padding=12)
    pages.insert(1, av_page, text="Antivirus")
    stage_strip = ttk.Frame(pipeline)
    stage_strip.pack(fill="x", pady=(0, 12))
    stage_labels = {}
    for column, name in enumerate(("Collect", "Learn", "Investigate", "Verify")):
        stage_strip.columnconfigure(column, weight=1, uniform="stage")
        card = ttk.Frame(stage_strip, style="Card.TFrame", padding=(10, 8))
        card.grid(row=0, column=column, sticky="nsew", padx=(0, 5))
        ttk.Label(card, text=name, style="CardTitle.TLabel").pack(anchor="w")
        stage_labels[name] = tk.StringVar(value="Awaiting scan")
        ttk.Label(card, textvariable=stage_labels[name], style="Card.TLabel").pack(anchor="w")
    pipeline_body = tk.Text(pipeline, wrap="word", height=16, padx=18, pady=14,
                            font=("Segoe UI", 11), state="disabled", relief="flat")
    pipeline_scroll = ttk.Scrollbar(pipeline, command=pipeline_body.yview)
    pipeline_body.configure(yscrollcommand=pipeline_scroll.set)
    pipeline_scroll.pack(side="right", fill="y")
    pipeline_body.pack(fill="both", expand=True)

    def pipeline_text(content):
        pipeline_body.configure(state="normal")
        pipeline_body.delete("1.0", "end")
        pipeline_body.insert("1.0", content)
        pipeline_body.configure(state="disabled")

    strip = ttk.Frame(dashboard)
    strip.pack(fill="x", pady=(0, 12))
    metrics = {}
    for index, (key, label) in enumerate((("CPU", "CPU load"), ("RAM", "RAM used"),
                                          ("Storage", "Least free space"), ("Battery", "Battery"))):
        strip.columnconfigure(index, weight=1, uniform="metric")
        card = ttk.Frame(strip, style="Card.TFrame", padding=(12, 8))
        card.grid(row=0, column=index, sticky="nsew", padx=3)
        ttk.Label(card, text=label, style="Card.TLabel").pack(anchor="w")
        metrics[key] = tk.StringVar(value="Sampling")
        ttk.Label(card, textvariable=metrics[key], style="Metric.TLabel").pack(anchor="w")
    summary = tk.StringVar(value="Checking load, free space and battery. Health scan includes Windows events and hardware health.")
    ttk.Label(dashboard, textvariable=summary, wraplength=690).pack(anchor="w", pady=(0,8))
    split = ttk.Panedwindow(dashboard, orient="horizontal")
    split.pack(fill="both", expand=True)
    modules = ttk.Treeview(split, columns=("status", "seconds"), height=15)
    modules.heading("#0", text="Module")
    for key, heading in (("status", "Status"), ("seconds", "Seconds")):
        modules.heading(key, text=heading)
        modules.column(key, width=110, stretch=False)
    modules.column("#0", width=130)
    details_pane = ttk.Frame(split)
    detail_controls = ttk.Frame(details_pane)
    detail_controls.pack(fill="x", pady=(0, 6))
    technical = tk.BooleanVar(value=False)
    details = tk.Text(details_pane, wrap="word", font=("Segoe UI", 10), padx=12, pady=10, state="disabled")
    scrollbar = ttk.Scrollbar(details_pane, command=details.yview)
    details.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    details.pack(side="left", fill="both", expand=True)
    modules.configure(height=10)
    split.add(modules, weight=1)
    split.add(details_pane, weight=3)
    past = tk.Listbox(timeline, font=("Segoe UI", 11))
    past.pack(fill="both", expand=True)
    trend = tk.Canvas(timeline, height=125, highlightthickness=0)
    trend.pack(fill="x")
    dates = []

    def draw_trend(_event=None):
        trend.delete("all")
        trend.create_text(14, 12, anchor="w", fill="#26875d", text="Scan duration (seconds), oldest to newest")
        if not dates:
            return
        values = [item["seconds"] for item in reversed(dates)]
        maximum = max(1, max(values))
        width = max(80, trend.winfo_width() - 80)
        points = [(20 + width * i / max(1, len(values) - 1), 104 - 71 * value / maximum)
                  for i, value in enumerate(values)]
        if len(points) > 1:
            trend.create_line(*[coordinate for point in points for coordinate in point], fill="#26875d", width=2)
        for x, y in points:
            trend.create_oval(x-3, y-3, x+3, y+3, fill="#26875d", outline="")
        x, y = points[-1]
        trend.create_text(x + 8, y, anchor="w", fill="#26875d", text=f"{values[-1]:.1f} s")

    trend.bind("<Configure>", draw_trend)

    def detail(text):
        details.configure(state="normal")
        details.delete("1.0", "end")
        details.insert("1.0", text)
        details.configure(state="disabled")

    def render_selection():
        selected = modules.selection()
        row = rows.get(selected[0]) if selected else None
        if row is None:
            return
        if technical.get():
            detail(json.dumps({"findings": row["findings"], "data": row["data"]},
                              indent=2, ensure_ascii=False))
        else:
            detail(troubleshooting(row))

    def select(_event=None):
        technical.set(False)
        render_selection()

    ttk.Checkbutton(detail_controls, text="Technical details", variable=technical,
                    command=render_selection).pack(side="left")

    current_report = None

    def display(result):
        nonlocal current_report
        current_report = result
        if not asking:
            ai_button.state(["!disabled"])
        quick = result.get("mode") == "quick"
        show_investigation(result)
        stamp = datetime.fromisoformat(result["started"]).astimezone().strftime("%d %b %H:%M")
        summary.set(f"{stamp}   /   " + ("Quick check covers load, free space and charge only. Use Antivirus for malware scans." if quick else "Health scan results. Select a check for evidence and next steps."))
        for variable in metrics.values():
            variable.set("Unavailable")
        for row in result["results"]:
            name, data = row["module"], row["data"]
            if name in ("CPU","RAM") and (samples := data.get("load_samples_percent")):
                metrics[name].set(f"{samples[-1]:g}%")
            if name == "Storage":
                drives = [(v["FreeSpace"], v["DeviceID"]) for v in data.get("volumes", []) if v.get("FreeSpace") is not None]
                if drives:
                    free, drive = min(drives)
                    metrics[name].set(f"{drive.rstrip(chr(92))} {free/2**30:.1f} GiB")
            if name == "Battery":
                for battery in data.get("batteries", []):
                    if (pct := battery.get("EstimatedChargeRemaining")) is not None:
                        metrics[name].set(f"{pct}%")
                if row["status"] == "NOT_APPLICABLE":
                    metrics[name].set("No battery")
        verdict = {"UNKNOWN": "Incomplete coverage", "WARNING": "Review findings",
                   "CRITICAL": "Critical finding", "HEALTHY": "No issues found"}
        findings = sum(len(row["findings"]) for row in result["results"])
        limited = sum(row["status"] in {"UNKNOWN", "TIMEOUT"} for row in result["results"])
        status.set(f"{verdict[result['verdict']]}   |   {result['seconds']:.1f} s")
        coverage.set(f"{findings} findings   /   {limited} checks incomplete")
        modules.delete(*modules.get_children())
        rows.clear()
        priority = {"CRITICAL":0, "WARNING":1, "TIMEOUT":2, "UNKNOWN":3, "HEALTHY":4}
        for row in sorted(result["results"], key=lambda r: priority.get(r["status"], 5)):
            name = row["module"]
            rows[name] = row
            modules.insert("", "end", iid=name, text=name, tags=(row["status"],), values=(row["status"].replace("_", " ").title(), row["seconds"] or "-"))
        if result["results"]:
            modules.selection_set(next(iter(rows)))
            select()

    def refresh_history(records=None):
        try:
            dates[:] = history(root) if records is None else records
        except Exception as error:
            status.set(f"History unavailable: {error}")
            dates.clear()
        last.set("Last health scan  /  " + dates[0]["verdict"].title() if dates else "History")
        draw_trend()
        past.delete(0, "end")
        for result in dates:
            stamp = datetime.fromisoformat(result["started"]).astimezone().strftime("%d %b %Y %H:%M:%S")
            past.insert("end", f"{stamp}   |   {result['verdict']}   |   {result['seconds']} s")

    def open_history(_event):
        if past.curselection():
            display(dates[past.curselection()[0]])
            pages.select(dashboard)

    def run_work(task, completed, final=lambda: None):
        job = pool.submit(task)

        def poll():
            if not job.done():
                window.after(175, poll)
                return
            try:
                completed(job.result())
            except Exception as error:
                status.set(str(error).splitlines()[0])
            finally:
                final()

        window.after(100, poll)

    def start_scan(quick=False):
        nonlocal busy
        if busy:
            return
        busy = True
        cancelled.clear()
        status.set("Checking four essentials..." if quick else "Running health scan...")
        coverage.set("")
        quick_button.state(["disabled"])
        scan_button.state(["disabled"])

        def finished():
            nonlocal busy
            busy = False
            quick_button.state(["!disabled"])
            scan_button.state(["!disabled"])

        def completed(result):
            if quick:
                display(result)
                return
            refresh_history()
            display(result)
            if result["cancelled"]:
                status.set("Scan cancelled (partial results)")
            elif result["results"][-1]["data"]["database_error"] is not None:
                status.set("Scan complete (history could not be saved)")

        run_work(lambda: quick_check(config.get("thresholds")) if quick else scan(root, cancelled=cancelled), completed, finished)

    def show_investigation(report):
        startup = report.get("startup", {})
        stages = {
            "Collect": "Partial scan" if report.get("cancelled") else f"{len(report['results'])} check results",
            "Learn": "Learning" if any(x["state"] == "learning" for x in report.get("baselines", {}).values())
                     else "Compared" if report.get("baselines") else "No baseline",
            "Investigate": "Follow-up ran" if report.get("resource_followup") or startup.get("related_events") is not None
                           else "Boot reviewed" if startup.get("status") == "available" else "Limited evidence",
            "Verify": "Compared boots" if startup.get("verification") else "Awaiting evidence",
        }
        for name, state in stages.items():
            stage_labels[name].set(state)
        lines = ["STARTUP INVESTIGATION"]
        if startup.get("status") != "available":
            lines.append(startup.get("reason", "Run a manual scan to collect startup evidence."))
        else:
            boot = startup["boot"]
            lines.append(f"Windows measured {boot['seconds']} s for the latest recorded boot ({boot['time']}).")
            if startup["state"] == "learning":
                lines.append(f"Learning startup baseline ({startup['samples']} of 5 comparable prior boots).")
            else:
                lines.append(f"Typical boot: {startup['median']} s. Result: {startup['state'].replace('-', ' ')}.")
            if verification := startup.get("verification"):
                lines.append(f"Compared with three prior boots: {verification['change_seconds']:+g} s. "
                             + verification["note"])
            if "related_events" in startup:
                events = startup["related_events"]
                if events:
                    lines.append("Windows flagged these apps near the boot. Timing is evidence for investigation.")
                    lines.extend(f"{event['app'] or 'Unknown app'} (record {event['id']})" for event in events)
                    lines.append("Review the apps in Task Manager > Startup apps. Compare again after your next restart.")
                else:
                    lines.append("No related app event was available to identify a contributor.")
        lines.append("CPU and RAM baselines")
        for name, value in report.get("baselines", {}).items():
            if value["state"] == "learning":
                lines.append(f"{name}: learning ({value['samples']} comparable scans); a valid current sample is required.")
            else:
                lines.append(f"{name}: {value['observed']:g}% observed, {value['median']:g}% typical "
                             f"({value['state'].replace('-', ' ')}).")
        if "resource_followup" in report:
            lines.append("RESOURCE FOLLOW-UP")
            for name, processes in (report["resource_followup"] or {}).items():
                lines.extend(f"{name} sample: {item['ProcessName']} — "
                             + (f"{item['MiB']} MiB working set" if name == "RAM"
                                else f"{item['CpuSeconds']} CPU seconds during the sample")
                             for item in processes)
                if not processes:
                    lines.append(f"{name}: no process measurements were returned.")
            if report["resource_followup"] is None:
                lines.append("The process snapshot was unavailable.")
        pipeline_text("\n\n".join(lines))
    quick_button = ttk.Button(controls, text="Quick check", command=lambda: start_scan(True))
    quick_button.pack(side="left", padx=(0,8))
    scan_button = ttk.Button(controls, text="Health scan", command=start_scan, style="Scan.TButton")
    scan_button.pack(side="left")
    asking = False

    def ask_qwen():
        nonlocal asking
        if asking or busy or not current_report:
            return
        from shared_qwen import scan_advice
        report = current_report
        asking = True
        ai_button.state(["disabled"])
        pages.select(pipeline)
        show_investigation(report)
        original = pipeline_body.get("1.0", "end").strip()
        pipeline_text("Waiting for local Qwen...\n\n" + original)

        def task():
            try:
                return scan_advice(report)
            except Exception as error:
                return f"Qwen unavailable. Local diagnostics still work.\n{error}"

        def done(answer):
            if current_report is report:
                pipeline_text("QWEN  /  Advice only\n" + answer + "\n\n" + original)

        def finished():
            nonlocal asking
            asking = False
            ai_button.state(["!disabled"])

        run_work(task, done, finished)

    ai_button = ttk.Button(controls, text="Ask Qwen", command=ask_qwen, state="disabled")
    ai_button.pack(side="left", padx=(8,0))
    last = tk.StringVar(value="Loading scan history...")
    ttk.Button(controls, textvariable=last, command=lambda: display(dates[0]) if dates and not busy else pages.select(timeline)).pack(side="left", padx=10)
    modules.bind("<<TreeviewSelect>>", select)
    past.bind("<Double-1>", open_history)

    retained = tk.StringVar(value=str(config.get("retention", 100)))
    ttk.Label(preferences, text="PAVIS opens at Windows sign-in and displays your PC health scan.",
              wraplength=450).pack(anchor="w")
    ttk.Label(preferences, text="Number of scans to retain").pack(anchor="w", pady=(14, 2))
    ttk.Entry(preferences, textvariable=retained, width=12).pack(anchor="w")

    def save():
        try:
            count = int(retained.get())
            if not 1 <= count <= 10000:
                raise ValueError("Retention must be between 1 and 10,000 scans.")
            config.update(settings(root, {"retention": count, "dark": dark.get()}))
            status.set("Settings saved")
        except Exception as error:
            status.set(str(error))

    def startup(action):
        script = Path(__file__).with_name("PavisStartup.ps1")
        args = [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-File", str(script),
                "-Action", action, "-Method", "StartupFolder", "-Launcher"]

        def task():
            try:
                return command(args, 12)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(next((line.strip() for line in error.stderr.splitlines() if line.strip()),
                                        "Task Scheduler command failed.")) from error

        run_work(task, lambda _: status.set(f"Startup {action.lower()} completed"))

    dark = tk.BooleanVar(value=config.get("dark", True))

    av_box = antivirus.panel(window, av_page, root, login)

    def apply_theme():
        background, foreground, field, surface, accent = (
            ("#0B101A", "#e7eef9", "#101c30", "#1B2B42", "#63E2CE") if dark.get() else
            ("#edf4fb", "#17304e", "#ffffff", "#dbe9f7", "#075a80"))
        window.configure(background=background)
        style.configure(".", background=background, foreground=foreground, bordercolor=surface,
                        lightcolor=surface, darkcolor=surface, troughcolor=surface, fieldbackground=field)
        style.configure("Title.TLabel", foreground=accent)
        style.configure("Metric.TLabel", background=surface, foreground=accent, font=("Segoe UI", 16, "bold"))
        style.configure("TNotebook", borderwidth=0)
        style.configure("Treeview", borderwidth=0)
        style.configure("Card.TFrame", background=surface)
        style.configure("Card.TLabel", background=surface)
        style.configure("CardTitle.TLabel", background=surface, foreground=accent, font=("Segoe UI", 11, "bold"))
        style.configure("TButton", background=surface)
        style.map("TButton", background=[("active", field)], foreground=[("disabled", "#8495aa")])
        style.configure("Scan.TButton", background="#007366", foreground="#ffffff")
        style.map("Scan.TButton", background=[("disabled", surface), ("active", "#096485")])
        style.configure("TNotebook.Tab", background=surface, foreground=foreground)
        style.map("TNotebook.Tab", background=[("selected", field)], foreground=[("selected", accent)])
        style.configure("Treeview", background=field, fieldbackground=field, foreground=foreground)
        style.configure("Treeview.Heading", background=surface, foreground=foreground)
        style.map("Treeview", background=[("selected", "#245172")], foreground=[("selected", "#ffffff")])
        for widget in (past, details, trend, pipeline_body):
            widget.configure(background=field)
        av_box.configure(background=field, foreground=foreground)
        pipeline_body.configure(foreground=foreground)
        for severity, color in {
            "HEALTHY": "#72d8ab" if dark.get() else "#146246",
            "WARNING": "#ffc879" if dark.get() else "#8c4a00",
            "CRITICAL": "#ff9da3" if dark.get() else "#ad2031",
            "UNKNOWN": "#c0cad4" if dark.get() else "#46596b",
        }.items():
            modules.tag_configure(severity, foreground=color)
        past.configure(foreground=foreground)
        details.configure(foreground=foreground)

    ttk.Checkbutton(preferences, text="Dark theme", variable=dark, command=apply_theme).pack(anchor="w")
    apply_theme()
    ttk.Button(preferences, text="Save settings", command=save).pack(anchor="w", pady=8)
    ttk.Button(preferences, text="Enable login scans", command=lambda: startup("Install")).pack(anchor="w")
    ttk.Button(preferences, text="Disable login scans", command=lambda: startup("Remove")).pack(anchor="w", pady=5)

    def close():
        cancelled.set()
        pool.shutdown(wait=False, cancel_futures=True)
        window.destroy()

    window.protocol("WM_DELETE_WINDOW", close)
    def initialize(saved):
        try:
            config.update(saved)
            dark.set(config.get("dark", True))
            retained.set(str(config.get("retention", 100)))
            apply_theme()
        except Exception:
            last.set("Settings unavailable")
        if not dates:
            run_work(lambda: history(root), refresh_history, history_loaded)

    def history_loaded():
        if last.get() == "Loading scan history...":
            last.set("History unavailable")

    def load_settings():
        try:
            return settings(root)
        except Exception:
            return {}

    window.lift()
    window.after(100, lambda: run_work(load_settings, initialize))
    window.after(250, lambda: start_scan(True) if not busy and not rows else None)
    window.mainloop()


def launch_dashboard(root, login):
    # Serialize simultaneous launches before Tk creates its top-level window.
    import hashlib
    import time
    kernel = ctypes.windll.kernel32
    user = ctypes.windll.user32
    kernel.CreateMutexW.restype = ctypes.c_void_p
    user.FindWindowW.restype = ctypes.c_void_p
    key = hashlib.sha256(str(root.resolve()).casefold().encode()).hexdigest()[:24]
    handle = kernel.CreateMutexW(None, False, "Local\\PavisDashboard" + key)
    duplicate = handle and kernel.GetLastError() == 183
    if duplicate:
        kernel.CloseHandle(ctypes.c_void_p(handle))
        for _ in range(40):
            hwnd = user.FindWindowW("TkTopLevel", "PAVIS | Windows Health")
            if hwnd:
                target = ctypes.c_void_p(hwnd)
                user.ShowWindowAsync(target, 9)
                user.SetForegroundWindow(target)
                return
            time.sleep(.075)
        # An earlier process may have closed while a full scan was winding down.
        return desktop(root, login)
    try:
        desktop(root, login)
    finally:
        if handle:
            kernel.CloseHandle(ctypes.c_void_p(handle))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", action="store_true")
    parser.add_argument("--explain", action="store_true", help="Include a local Qwen explanation in CLI output.")
    parser.add_argument("--login", action="store_true")
    parser.add_argument("--login-dashboard", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--av-worker", choices=["Sign-in","Manual"])
    args = parser.parse_args()
    if args.av_worker:
        return antivirus.run(args.data_dir, args.av_worker)
    if args.explain and (not args.cli or args.login or args.login_dashboard):
        parser.error("--explain requires --cli and is available for manual scans.")
    if args.login:
        antivirus.launch(args.data_dir, "Sign-in")
        # Lower this process's CPU, I/O and memory scheduling priority during sign-in.
        dll = ctypes.windll.kernel32
        dll.GetCurrentProcess.restype = ctypes.c_void_p
        process = ctypes.c_void_p(dll.GetCurrentProcess())
        if not dll.SetPriorityClass(process, 0x00100000):
            dll.SetPriorityClass(process, subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        try:
            report = scan(args.data_dir, quiet=True)
            history_error = report["results"][-1]["data"]["database_error"]
            if history_error is not None:
                raise RuntimeError(f"Could not save the sign-in report: {history_error}")
        except ScanBusy:
            return 3
        except Exception as error:
            args.data_dir.mkdir(parents=True, exist_ok=True)
            (args.data_dir / "login-error.txt").write_text(str(error), encoding="utf-8")
            raise
        else:
            (args.data_dir / "login-error.txt").unlink(missing_ok=True)
    elif args.cli:
        report = scan(args.data_dir)
        if args.explain:
            try:
                from shared_qwen import scan_advice
                report["ai_explanation"] = scan_advice(report)
            except (OSError, RuntimeError, ValueError, KeyError, IndexError, TypeError) as error:
                report["ai_error"] = str(error)
        print(json.dumps(report, indent=2))
    else:
        try:
            launch_dashboard(args.data_dir, args.login_dashboard)
        except Exception:
            import traceback
            try:
                args.data_dir.mkdir(parents=True, exist_ok=True)
                (args.data_dir / "dashboard-error.txt").write_text(
                    datetime.now().isoformat() + "\n" + traceback.format_exc(), encoding="utf-8")
            except OSError:
                pass
            raise


if __name__ == "__main__":
    raise SystemExit(main())
