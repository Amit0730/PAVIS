"""Run Microsoft Defender separately from the dashboard. Never classify files ourselves."""
from datetime import datetime
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import time


SHELL = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
COMMON = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module (Join-Path $PSHOME 'Modules\Defender\Defender.psd1') -ErrorAction SilentlyContinue
"""
STATUS = r"""
$s = Get-MpComputerStatus
@{enabled=[bool]$s.AntivirusEnabled; realtime=[bool]$s.RealTimeProtectionEnabled;
version=$s.AntivirusSignatureVersion; age=$s.AntivirusSignatureAge;
start=if($s.FullScanStartTime){$s.FullScanStartTime.ToUniversalTime().ToString('o')};
end=if($s.FullScanEndTime){$s.FullScanEndTime.ToUniversalTime().ToString('o')}
} | ConvertTo-Json -Compress
"""
DETECTIONS = r"""
$items = @(Get-MpThreatDetection | Where-Object {$_.InitialDetectionTime -ge $since})
$names = @{}
if ($items.Count) {Get-MpThreat | ForEach-Object {$names[[string]$_.ThreatID]=$_.ThreatName}}
@{count=$items.Count; records=@($items | Select-Object -First 100 | ForEach-Object {
    @{name=$names[[string]$_.ThreatID]; id=[string]$_.ThreatID;
      action_success=$_.ActionSuccess; resources=@($_.Resources | Select-Object -First 5)}
})} | ConvertTo-Json -Depth 5 -Compress
"""


def ps(script, timeout=40):
    result = subprocess.run([str(SHELL), "-NoProfile", "-NonInteractive", "-Command", COMMON + script],
                            encoding="utf-8", errors="replace", capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS,
                            timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr.strip() or "Defender command failed").splitlines()[0][:350])
    return json.loads(result.stdout) if result.stdout.strip() else {}


def stamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def reports(root):
    return root / "Antivirus"


def launch(root, source):
    args = [sys.executable]
    if not getattr(sys, "frozen", False):
        args.append(str(Path(__file__).resolve().with_name("pavis_desktop.py")))
    return subprocess.Popen(args + ["--av-worker", source, "--data-dir", str(root)],
                            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def confirmed(before, after, requested):
    if not after.get("start") or not after.get("end") or after["end"] == before.get("end"):
        return False
    start, end = [datetime.fromisoformat(after[k]) for k in ("start", "end")]
    return datetime.fromisoformat(requested) <= start <= end


def render(r):
    lines = ["PAVIS   /   Microsoft Defender full scan", "", r["state"],
             f"Source   {r['source']}      Requested   {r['requested']}"]
    if r.get("finished"):
        lines.append("Report updated   " + r["finished"])
    if s := r.get("engine"):
        lines += [f"Signatures   {s.get('version')}     Age   {s.get('age')} days",
                  "Real-time protection   " + ("On" if s.get("realtime") else "Off")]
    if r.get("verified"):
        lines += ["Full scan started   " + r["engine"]["start"], "Full scan ended   " + r["engine"]["end"]]
    if d := r.get("detections"):
        lines += ["", f"Defender detections since request   {d['count']}   (first 100 shown)",
                  "Includes real-time detections. Review Windows Security > Protection history."]
        for item in d["records"]:
            lines += ["", str(item.get("name") or item["id"]), "Action successful   " + str(item["action_success"])]
            lines.extend(str(x) for x in item["resources"])
    if r.get("error"):
        lines += ["", r["error"], "Check Windows Security > Virus & threat protection. Verify the scan there."]
    lines += ["", "Scope follows Defender settings. Excluded, offline or inaccessible files may be missed.",
              "Defender does not provide a per-file inventory here. No files are sent to Qwen."]
    return "\n".join(lines)


def run(root, source):
    folder = reports(root)
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "scan.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return 3
        target = folder / (datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".txt")
        r = dict(source=source, requested=stamp(), state="Checking Microsoft Defender")

        def save():
            temp = target.with_suffix(".tmp")
            temp.write_text(render(r), encoding="utf-8")
            temp.replace(target)

        try:
            (folder / "start-now").unlink(missing_ok=True)
            if source == "Sign-in":
                r["state"] = "Scheduled to start 90 seconds after sign-in launch"
                save()
                for _ in range(90):
                    if (folder / "start-now").exists():
                        break
                    time.sleep(1)
            (folder / "start-now").unlink(missing_ok=True)
            r.update(requested=stamp(), state="Checking Microsoft Defender")
            save()
            before = r["engine"] = ps(STATUS)
            if not before.get("enabled"):
                raise RuntimeError("Microsoft Defender Antivirus is unavailable or disabled.")
            r["state"] = "Full scan requested. Waiting for Defender confirmation."
            save()
            ps("Start-MpScan -ScanType FullScan -ErrorAction Stop", timeout=7*86400)
            # Some providers return after dispatch instead of waiting for completion.
            for attempt in range(6 + 7*24*12):
                after = ps(STATUS)
                if confirmed(before, after, r["requested"]):
                    break
                if attempt >= 5:
                    if not after.get("start") or after.get("start") == before.get("start"):
                        break
                    if datetime.fromisoformat(after["start"]) < datetime.fromisoformat(r["requested"]):
                        break
                    if after.get("end") and datetime.fromisoformat(after["end"]) >= datetime.fromisoformat(after["start"]):
                        break
                    time.sleep(300)
                else:
                    time.sleep(3)
            if not confirmed(before, after, r["requested"]):
                raise RuntimeError("Defender did not confirm a new full scan completion. Scan may still be active.")
            r.update(verified=True, engine=after, state="Full scan completed. Reading detection history.")
            save()
            ticks = int(datetime.fromisoformat(r["requested"]).timestamp())
            r["detections"] = ps(f"$since=[DateTimeOffset]::FromUnixTimeSeconds({ticks}).LocalDateTime\n" + DETECTIONS)
            if "count" not in r["detections"]:
                raise RuntimeError("Detection history unavailable.")
            r["state"] = "Full scan completed" + (" / Review detections" if r["detections"]["count"] else " / No new detections reported")
        except Exception as exc:
            r.update(state="Full scan completed / Detection history unavailable" if r.get("verified")
                     else "Scan incomplete or unverified", error=str(exc)[:500])
            r.pop("detections", None)
        r["finished"] = stamp()
        save()
        return 1 if "error" in r else 0
def active(root):
    folder = reports(root)
    if not folder.exists():
        return False
    with (folder / "scan.lock").open("a+b") as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return True
        return False


def panel(window, page, root, login):
    import tkinter as tk
    from tkinter import ttk
    folder = reports(root)
    title = tk.StringVar(value="Microsoft Defender")
    ttk.Label(page, text="Virus & threat scan", style="Title.TLabel").pack(anchor="w")
    ttk.Label(page, text="Full scan at sign-in after 90 seconds. Scanning can take hours and use disk and CPU. "
              "Defender handles threats according to Windows settings.", wraplength=670).pack(anchor="w", pady=(0,10))
    actions = ttk.Frame(page)
    actions.pack(fill="x")
    ttk.Label(page, textvariable=title, wraplength=660).pack(anchor="w", pady=8)
    box = tk.Text(page, wrap="word", height=10, font=("Segoe UI",10), padx=14, pady=10, state="disabled")
    bar = ttk.Scrollbar(page, command=box.yview)
    bar.pack(side="right",fill="y")
    box.configure(yscrollcommand=bar.set)
    box.pack(fill="both",expand=True)
    process = None
    previous = None
    timer = None

    def refresh():
        nonlocal previous, timer, process
        if timer:
            window.after_cancel(timer)
            timer = None
        try:
            latest = max(folder.glob("*.txt"), default=None)
            running = active(root)
            pending = process is not None and process.poll() is None
            key = (latest, latest.stat().st_mtime_ns if latest else None, running)
            if key != previous:
                content = latest.read_text(encoding="utf-8") if latest else "No antivirus reports yet."
                if latest and not running and "Report updated   " not in content:
                    content = "Interrupted / completion unverified\n\n" + content
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.insert("end",content)
                box.configure(state="disabled")
                previous = key
            waiting = running and "Scheduled to start" in box.get("1.0","5.0")
            button.configure(text="Start now" if waiting else "Run full antivirus scan",
                             state="disabled" if (pending or running) and not waiting else "normal")
            title.set("Waiting for sign-in delay" if waiting else "Scan worker active" if running or pending else
                      "Latest report" if latest else "Ready for a full scan")
            if process is not None and not pending and process.returncode not in (0,3):
                title.set("Scan could not be fully verified. Check the report and Windows Security.")
            if running or pending:
                timer = window.after(3000 if waiting or not running else 15000, refresh)
        except OSError as exc:
            title.set("Report unavailable: " + str(exc))

    def start(source):
        nonlocal process
        try:
            if source == "Manual" and active(root):
                (folder / "start-now").touch()
            else:
                process = launch(root,source)
            refresh()
        except OSError as exc:
            title.set("Cannot start antivirus check: " + str(exc))

    def show_folder():
        try:
            folder.mkdir(parents=True, exist_ok=True)
            os.startfile(folder)
        except OSError as exc:
            title.set(str(exc))

    button = ttk.Button(actions,text="Run full antivirus scan",style="Scan.TButton",command=lambda:start("Manual"))
    button.pack(side="left")
    ttk.Button(actions,text="Reports",command=show_folder).pack(side="left",padx=8)
    ttk.Button(actions,text="Windows Security",command=lambda:os.startfile("windowsdefender://threat")).pack(side="left")
    ttk.Button(actions,text="Refresh",command=refresh).pack(side="left",padx=8)
    refresh()
    if login:
        start("Sign-in")
    return box
