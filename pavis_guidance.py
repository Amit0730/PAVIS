"""Plain-language troubleshooting for current and saved scan findings."""

GUIDANCE = {
    "windows-crashes": ("Apps have crashed", (
        "Search Start for View reliability history. Match a red X to the time the app stopped working and note the app name.",
        "Update that app from its original source. If it keeps crashing, use Repair if its Installed apps options offer it.",
        "Open the app again to check whether the crash returns. Old crash entries may still appear on the next scan.",
    )),
    "windows-auto_services": ("Background services stopped with errors", (
        "Search Start for Services. Match the listed service names to their display names and identify the related app or feature.",
        "If that app or feature is failing, update or repair it through Settings > Apps > Installed apps or its original installer.",
        "Restart Windows and try the affected feature. Leave unfamiliar service settings alone while you identify what uses them.",
    )),
    "windows-critical": ("Windows recorded a critical event", (
        "Open View reliability history and match the event time to a freeze, restart, or failed app.",
        "If it recurs, open Event Viewer > Windows Logs > System and use the matching event's General tab to identify the component.",
    )),
    "windows-shutdown": ("Windows recorded an unexpected shutdown", (
        "Check whether power was interrupted or the laptop was forced off around the event time.",
        "If it shuts down again during normal use, check that the charger is secure and compare the event with View reliability history.",
    )),
    "windows-update_errors": ("A Windows update failed", (
        "Open Settings > Windows Update > Update history and identify the failed update.",
        "Save your work, restart Windows, then select Check for updates to retry.",
    )),
    "pending-restart": ("Windows is waiting for a restart", (
        "Save your work and choose Start > Power > Restart.",
        "Check Windows Update afterwards for any remaining actions.",
    )),
    "drivers-problems": ("Windows reported a device problem", (
        "Open Device Manager, find the named device, and read Device status in its Properties.",
        "Check Windows Update > Advanced options > Optional updates for a matching driver. If none is listed, get the driver from your PC or device maker.",
        "Restart if prompted, then verify the device works and scan again.",
    )),
    "drivers-events": ("Windows logged a driver event", (
        "Open Event Viewer > Windows Logs > System and match the time shown under technical details.",
        "If the affected device is malfunctioning, check Device Manager and install its matching driver from Windows Update or the device maker.",
    )),
    "gpu-events": ("Windows logged a display driver event", (
        "If the screen flickered or an app froze around that time, check for the correct graphics driver update from your PC or GPU maker.",
        "Restart if prompted and try the affected app again.",
    )),
    "cpu-load": ("CPU use stayed high during the scan", (
        "Open Task Manager with Ctrl+Shift+Esc and sort Processes by CPU.",
        "Let updates finish, or close an app you recognize and no longer need. Scan again after the PC settles.",
    )),
    "ram-pressure": ("Available memory was low", (
        "Open Task Manager and sort Processes by Memory.",
        "Save your work and close unused apps or browser tabs, then scan again.",
    )),
    "cpu-whea": ("Windows logged a hardware error", (
        "Open Event Viewer > Windows Logs > System and inspect the matching WHEA-Logger entry for the affected component.",
        "If the error repeats, use the PC manufacturer's diagnostics for that component.",
    )),
    "disk-space": ("A drive is low on free space", (
        "Open Settings > System > Storage and review the affected drive.",
        "Move large personal files you want to keep or uninstall apps you no longer use. Check anything listed for deletion before confirming.",
        "Scan again to confirm that free space increased.",
    )),
    "disk-health": ("A drive reported a health problem", (
        "Back up important files from the affected drive while they are accessible.",
        "Check the drive with the manufacturer's diagnostic utility. If it confirms failure, arrange a replacement.",
    )),
    "disk-events": ("Windows recorded disk errors", (
        "Back up important files and use Event Viewer > Windows Logs > System to identify the drive from the matching event.",
        "If errors recur, run the manufacturer's diagnostics for that drive.",
    )),
    "battery-low": ("Battery charge is low", (
        "Connect the charger and confirm Windows shows the battery charging.",
    )),
    "defender-off": ("Defender real-time protection is off", (
        "Open Windows Security > Virus & threat protection and check which provider is active.",
        "If Defender is your intended provider, use Manage settings to review real-time protection. For managed devices, ask your administrator.",
    )),
    "firewall-off": ("A Windows firewall profile is off", (
        "Open Windows Security > Firewall & network protection and review the affected profile.",
        "If the profile should be protected and is yours to manage, turn Microsoft Defender Firewall on there.",
    )),
    "defender-detections": ("Windows Security logged detections", (
        "Open Windows Security > Virus & threat protection > Protection history and review the latest status.",
        "Follow the action recommended by Windows Security for any unresolved item.",
    )),
    "no-gateway": ("No network gateway was found", (
        "If you expect internet access, reconnect to the intended Wi-Fi network or check the Ethernet cable.",
        "Open Settings > Network & internet to verify the connection, then scan again.",
    )),
}


def thermal_readings(data):
    lines = []
    for key, label, unit in (("cpu", "CPU package", "°C"), ("fan", "System fan speed", "RPM")):
        sensor = data.get(key, {})
        rows = sensor.get("data") or []
        if rows:
            lines.extend(f"{row['name']}: {row['value']:g} {unit} ({sensor['source']})" for row in rows)
        else:
            lines.append(f"{label}: unavailable")

    gpu = data.get("nvidia", {}).get("data") or []
    temperatures = []
    for row in gpu:
        try:
            value = float(row.get("temperature.gpu"))
        except (TypeError, ValueError):
            continue
        if -40 <= value <= 150:
            temperatures.append(f"{row.get('name', 'NVIDIA GPU')}: {value:g} °C (NVIDIA)")
    lines.extend(temperatures or ["NVIDIA GPU temperature: unavailable"])

    disks = data.get("storage", {}).get("data") or []
    if isinstance(disks, dict):
        disks = [disks]
    temperatures = [f"Drive {row.get('DeviceId', '?')}: {row['Temperature']:g} °C (Windows Storage)" for row in disks
                    if type(row.get("Temperature")) in (int, float) and 0 < row["Temperature"] <= 150]
    lines.extend(temperatures or ["Storage temperature: unavailable"])
    return "\n".join(lines)


def troubleshooting(row):
    sections = [f"{row['module']} / {row['status'].replace('_', ' ').title()}"]
    data = row["data"]
    if samples := data.get("load_samples_percent"):
        sections.append("Load samples  /  " + "  then  ".join(f"{v:g}%" for v in samples))
    if data.get("free_kib") is not None and data.get("total_kib"):
        sections.append(f"{data['free_kib']/1048576:.1f} GiB available of {data['total_kib']/1048576:.1f} GiB")
    for drive in data.get("volumes") or []:
        if drive.get("Size") and drive.get("FreeSpace") is not None:
            sections.append(f"{drive['DeviceID']}   {drive['FreeSpace']/2**30:.1f} GiB free of {drive['Size']/2**30:.1f} GiB")
    if data.get("ac"):
        sections.append(f"AC power  /  {data['ac']}")
    missing = [key.replace("_", " ") for key, value in data.items()
               if isinstance(value, dict) and value.get("status") in {"TIMEOUT", "UNAVAILABLE", "ERROR", "DENIED"}]
    if missing:
        sections.append("Could not verify  /  " + ", ".join(missing))
    if row["module"] == "Temperature":
        sections.append(thermal_readings(row["data"]))
    for item in sorted(row["findings"], key=lambda value: value["severity"] != "CRITICAL"):
        code = item["code"]
        if code.startswith("disk-space-"):
            code = "disk-space"
        title, steps = GUIDANCE.get(code, ("Review this finding", (item["recommendation"],)))
        evidence = item["evidence"]
        records = evidence if isinstance(evidence, list) else [evidence]
        names = list(dict.fromkeys(
            str(record[key]) for record in records if isinstance(record, dict)
            for key in ("Name", "DeviceID", "FriendlyName") if record.get(key)
        ))
        context = f"\nAffected: {', '.join(names[:5])}" if names else ""
        if len(names) > 5:
            context += f" and {len(names) - 5} more"
        sections.append(f"{title}{context}\n\nWhat to do\n" + "\n".join(
            f"{number}. {step}" for number, step in enumerate(steps, 1)
        ))
    if not row["findings"]:
        sections.append({
            "HEALTHY": "No issues detected by this check.",
            "UNKNOWN": "Some information was unavailable. Scan again to retry. Open Technical details for the collection result.",
            "TIMEOUT": "This check did not finish in time. Scan again after Windows has settled.",
            "NOT_APPLICABLE": "This check does not apply to your PC.",
        }.get(row["status"], "No repair steps are available for this result."))
    return "\n\n".join(sections)
