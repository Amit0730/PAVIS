<div align="center">

<img src="assets/pavis_logo.png" alt="PAVIS Logo" width="148" />

# PAVIS

### **Intelligent Windows Security & System Health Monitor**

<p>
  <img src="https://img.shields.io/badge/Platform-Windows_10_%2F_11_(x64)-0B101A?style=for-the-badge&logo=windows&logoColor=38BDF8&labelColor=0F172A" alt="Platform Windows" />
  <img src="https://img.shields.io/badge/Python-3.12%2B-0B101A?style=for-the-badge&logo=python&logoColor=06B6D4&labelColor=0F172A" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/Security-Microsoft_Defender-0B101A?style=for-the-badge&logo=microsoft&logoColor=3B82F6&labelColor=0F172A" alt="Microsoft Defender" />
  <img src="https://img.shields.io/badge/Local_AI-Qwen3_(Optional)-0B101A?style=for-the-badge&logoColor=63E2CE&labelColor=0F172A" alt="Optional Local AI" />
  <img src="https://img.shields.io/badge/Tests-18_%2F_18_Passing-0B101A?style=for-the-badge&logoColor=22C55E&labelColor=0F172A" alt="Tests 18/18 Passing" />
  <img src="https://img.shields.io/badge/Status-Active_Development-0B101A?style=for-the-badge&logoColor=38BDF8&labelColor=0F172A" alt="Status Active Development" />
</p>

<p>
  <a href="https://github.com/Amit0730/PAVIS/releases/download/v1.0.0/PAVIS-v1.0.0-win64.exe">
    <img src="https://img.shields.io/badge/Download-v1.0.0_(Windows_x64)-0284C7?style=for-the-badge&logo=windows&logoColor=white" alt="Download PAVIS v1.0.0 for Windows" />
  </a>
  <a href="https://github.com/Amit0730/PAVIS/releases/tag/v1.0.0">
    <img src="https://img.shields.io/badge/Release_Notes-%26_SHA--256-0F172A?style=for-the-badge&logo=github&logoColor=38BDF8" alt="Release Notes and Checksum" />
  </a>
  <a href="https://amit0730.github.io/amit-cv/project/pavis">
    <img src="https://img.shields.io/badge/Portfolio-Case_Study-1E3A8A?style=for-the-badge&logo=googlechrome&logoColor=67E8F9" alt="Portfolio Case Study" />
  </a>
</p>

<sub><b>Full Source Repository</b> &mdash; Windows source code, unit tests, build scripts, architecture, branding, and verified screenshots of PAVIS.</sub>

</div>

---

## 🛡️ Overview

**PAVIS** is a local-first Windows desktop application for **system health diagnostics, Microsoft Defender antivirus orchestration, startup anomaly investigation, and optional offline AI troubleshooting**.

Built around honest evidence rather than black-box scores, PAVIS collects telemetry through read-only PowerShell/CIM queries with native Win32 API fallbacks, separates incomplete/permission-limited checks from healthy checks, stores historical scans in local SQLite, and surfaces plain-language next steps right inside a dark cybersecurity dashboard.

> **Privacy-First Design:** All diagnostics, scan history, settings, and optional AI inference stay strictly on the local machine (`127.0.0.1`). No files or scan logs are sent to cloud services.

---

## ✨ Verified Key Capabilities

### 1. System Health Diagnostics (12 Modules)
Runs both an instant **Quick check** (`CPU`, `RAM`, `Storage`, `Battery` via native Win32 APIs) on launch and a full **Health scan** across **12 modules** using a bounded 2-worker pool, per-module timeouts (`14 s`), an overall scan deadline (`48 s`), and file-lock protection against duplicate scans:

| Module | What It Checks | Fallback / Source |
| :--- | :--- | :--- |
| **CPU** | Two-sample load %, core/clock metadata, top processes, WHEA hardware events | `GetSystemTimes` Win32 fallback |
| **RAM** | Two-sample memory pressure %, commit limits, page file usage, top working sets | `GlobalMemoryStatusEx` Win32 fallback |
| **Storage** | Fixed volume capacity/free space, physical disk health, reliability counters, disk System events | `GetDriveTypeW` + `shutil.disk_usage` fallback |
| **GPU** | Display adapters, driver versions, Display event `4101`, optional NVIDIA metrics | `nvidia-smi.exe` (temp, util, VRAM, fan) |
| **Battery** | Charge %, AC power status, design vs. full-charged wear estimate | `GetSystemPowerStatus` Win32 fallback |
| **Temperature** | NVIDIA GPU temp, Windows storage temp, optional CPU Package °C & fan RPM | Local `LibreHardwareMonitor` WMI provider |
| **Windows** | Edition, build, uptime, pending restart flags, crashes, unexpected shutdowns, update errors, stopped auto-services | `GetTickCount64` uptime fallback |
| **Drivers** | Devices with non-zero `ConfigManagerErrorCode` (excluding disabled devices) & Kernel-PnP `219` events | Read-only CIM / Event Log |
| **Security** | Microsoft Defender status, SecurityCenter2 AV providers, firewall profiles, detection events (`1116`/`1117`) | Read-only Defender / Firewall cmdlets |
| **Network** | Active non-loopback/non-tunnel interfaces with IP, gateway, and DNS configuration | Offline only (no external probes) |
| **Startup** | `HKCU`/`HKLM` `Run` entries, Startup folders, and logon-triggered scheduled tasks | Read-only registry / task inspection |
| **History** | SQLite persistence, retention (`1–10,000` scans), repeat-finding tracking across last 7 reports | `%LOCALAPPDATA%\PAVIS\pavis.sqlite` |

Each result is classified transparently as **`HEALTHY`**, **`WARNING`**, **`CRITICAL`**, **`UNKNOWN`**, **`TIMEOUT`**, or **`NOT_APPLICABLE`** — incomplete coverage is never disguised as a healthy system.

---

### 2. Microsoft Defender Full-Scan Orchestration
- Runs as a dedicated background worker process (`--av-worker`) at **below-normal CPU priority**, isolated from the dashboard UI with lock-file concurrency control.
- Supports **manual scans** and **delayed sign-in scans** (`90 s` post-login delay with a **Start now** override).
- Verifies completion by comparing Defender's `FullScanStartTime` and `FullScanEndTime` timestamps against the request time, then summarizes up to 100 recent `Get-MpThreatDetection` records.
- Relies strictly on Windows Defender for threat classification and handling — never uploads files to an LLM or invents custom malware claims.

---

### 3. Startup & Resource Baseline Investigation
- Reads Windows `Diagnostics-Performance/Operational` boot-duration events (ID `100`), deduplicating by event record ID.
- Computes a robust **median + MAD (Median Absolute Deviation)** baseline once at least 5 prior comparable boots exist, and compares the latest boot against the 3 preceding comparable boots.
- Triggers bounded, read-only follow-up queries for startup app events (ID `101`) when a boot exceeds baseline, and snapshots top CPU/RAM processes when resource baselines spike.
- Visualized in the **Investigation** tab as a 4-stage pipeline: **Collect → Learn → Investigate → Verify**.

---

### 4. Optional Local AI Advice & Security Agent
- **Dashboard Advisor (`Ask Qwen`):** Connects strictly to loopback (`127.0.0.1`) — checking `llama.cpp` on port `8080` first, then `Ollama` on port `11434` (redirects and proxies disabled). Sends compact scan summaries only, enforces an untrusted-evidence prompt boundary, and never executes model output. Core diagnostics run completely independently when no model server is active.
- **Standalone Security Agent Module:** Implements an `Observe → Understand → Reason → Plan → Act → Verify → Learn → Complete` workflow backed by deterministic security tools:
  - File inspection with **SHA-256 hashing**, **Shannon entropy** checks (capped at 2 MiB), **EICAR test signature** detection, and heuristic patterns (encoded PowerShell, `IEX`, `certutil -urlcache`, WSH invocation, destructive commands, pipe-to-shell patterns).
  - Process enumeration (`tasklist`), directory scanning, reversible file quarantine, and auditable SQLite incident/lesson memory with one-step **lesson rollback**.
  - **HMAC-SHA256 Loopback Inter-Agent Mesh:** Authenticated local HTTP messaging with nonce replay protection, `60 s` timestamp skew checks, hop limits (`MAX_HOPS = 3`), sender ACL enforcement, and JSONL audit logging.

---

### 5. Desktop Dashboard, System Tray & Windows Integration
- **Dark & Light Themes:** Default dark cybersecurity theme (`#0B101A` background, `#1B2B42` surfaces, `#63E2CE` cyan/teal accents) with a live toggle in Settings.
- **Plain-Language Guidance + Technical Toggle:** Actionable troubleshooting steps for each finding, plus one-click toggle to inspect raw JSON evidence.
- **Scan History & Duration Trend:** Interactive report list and live canvas chart plotting scan durations from oldest to newest.
- **Native Windows Launcher & System Tray:** 64-bit C#/.NET Framework launcher (`PAVIS.exe`) with single-instance mutex guarding, notification-area icon (`Open PAVIS` / `Close PAVIS`), and sign-in alert balloon tips.
- **Per-User Installer & Sign-In Startup:** `PAVIS-Setup.exe` installs for the current Windows account with Desktop and Start Menu shortcuts. Automatic sign-in launch via the Windows Startup folder (and Task Scheduler helper script) can be toggled directly in **Settings**.

---

## 📸 Application Screenshots

All screenshots below were captured directly from the live PAVIS desktop application running on Windows:

### Diagnostics Dashboard (All 12 Modules)
![PAVIS Diagnostics Dashboard](assets/screenshots/diagnostics.png)

### Virus & Threat Scan (Microsoft Defender Integration)
![PAVIS Antivirus Panel](assets/screenshots/antivirus.png)

### Investigation Pipeline & Baselines
![PAVIS Investigation Pipeline](assets/screenshots/investigation.png)

### Scan History & Duration Trend
![PAVIS Scan History](assets/screenshots/history.png)

### Settings & Sign-In Automation
![PAVIS Settings](assets/screenshots/settings.png)

---

## 🏗️ Architecture Overview

```mermaid
flowchart LR
    subgraph Win["Windows Desktop Layer"]
        L["PAVIS.exe Launcher (C# / WinForms)<br/>Single-Instance Mutex + System Tray"]
        S["Startup Automation<br/>Startup Folder / Task Scheduler"]
    end

    subgraph UI["Tkinter Desktop UI"]
        D["Diagnostics (12 Modules)"]
        AV["Antivirus (Defender Panel)"]
        INV["Investigation Pipeline"]
        HIS["History & Trend Chart"]
        SET["Settings & Theme"]
    end

    subgraph Core["Local Python 3.12+ Engine"]
        ENG["Bounded Scan Engine<br/>2 Workers · Timeouts · Lock Guard"]
        PR["PowerShell / CIM Probes<br/>+ Win32 ctypes Fallbacks"]
        BL["Baseline & Boot Analyzer<br/>Median + MAD"]
        AVW["Defender Worker (--av-worker)<br/>Below-Normal Priority"]
        AG["Security Agent & Heuristics<br/>SHA-256 · Entropy · Quarantine"]
        DB[("SQLite Storage<br/>Scans · Settings · Memory")]
    end

    subgraph Opt["Optional Loopback-Only Services (127.0.0.1)"]
        AI["Local Qwen3 / Ollama<br/>Ports 8080 / 11434"]
        MESH["HMAC-SHA256 Agent Mesh<br/>Replay Guard · Sender ACLs"]
    end

    S --> L --> UI
    D --> ENG --> PR
    ENG --> BL --> INV
    ENG --> DB --> HIS
    SET --> DB
    AV --> AVW
    UI -. "Ask Qwen (optional)" .-> AI
    AG -. "Loopback only" .-> AI
    AG -. "Authenticated alerts" .-> MESH
    AG --> DB
```

---

## 🧰 Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Desktop UI** | Python 3.12+, Tkinter / `ttk` (`clam` theme), custom ICO/PNG emblem |
| **Launcher & Installer** | C# / .NET Framework 4.x (`System.Windows.Forms`, `System.Drawing`, `System.IO.Compression`) |
| **Windows Telemetry** | PowerShell, CIM/WMI, Event Log (`Get-WinEvent`), Win32 APIs via `ctypes` (`kernel32`, `user32`, `shell32`) |
| **Antivirus Integration** | Microsoft Defender PowerShell module (`Get-MpComputerStatus`, `Start-MpScan`, `Get-MpThreatDetection`) |
| **Hardware Sensors** | `nvidia-smi.exe` (NVIDIA GPU), optional `LibreHardwareMonitor` WMI namespace |
| **Storage & Persistence** | SQLite 3 (scan history, preferences, incident & reversible lesson memory), JSONL audit log |
| **Local AI (Optional)** | Loopback HTTP client for `llama.cpp` (`Qwen3-8B` GGUF) and `Ollama` |
| **Inter-Agent Security** | `HMAC-SHA256` message signing, nonce deduplication, timestamp skew window, sender ACLs |
| **Testing** | Python `unittest` (`18/18` passing unit tests) |

---

## 📂 Repository Structure

| File | Purpose |
| :--- | :--- |
| `pavis_desktop.py` | Tkinter desktop dashboard, CLI entry point (`--cli`, `--explain`), single-instance mutex, and settings |
| `pavis_core.py` | Bounded 2-worker scan engine, analysis rules, duplicate-scan lock, SQLite history & retention |
| `pavis_probes.py` | Read-only PowerShell / CIM / Event Log probes, NVIDIA & LibreHardwareMonitor telemetry |
| `pavis_native.py` | Native Win32 `ctypes` fallbacks (`GetSystemTimes`, `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `GetTickCount64`) |
| `pavis_antivirus.py` | Isolated Microsoft Defender full-scan worker (`--av-worker`) and dashboard panel |
| `pavis_investigation.py` | Boot-duration & CPU/RAM median + MAD baseline analyzer |
| `pavis_guidance.py` | Plain-language troubleshooting guidance and thermal reading formatter |
| `pavis_agent.py` | Deterministic file/process security agent (SHA-256, entropy, EICAR & script heuristics, quarantine, reversible lessons) |
| `pavis_mesh.py` | HMAC-SHA256 authenticated loopback inter-agent mesh with replay protection & sender ACLs |
| `shared_qwen.py` | Loopback-only (`127.0.0.1`) Qwen3-8B / Ollama client with context isolation & zero remote fallback |
| `PavisLauncher.cs` / `PavisSetup.cs` | 64-bit C#/.NET Framework launcher (system tray icon, login balloon notice) and per-user installer |
| `Build-PavisIcon.ps1` / `Build-PavisSetup.ps1` | Builds multi-size `pavis.ico`, `PAVIS.exe`, and `PAVIS-Setup.exe` |
| `PavisStartup.ps1` / `Enable-PAVIS-Startup.cmd` | Current-user Startup folder and Task Scheduler sign-in automation |
| `test_pavis_*.py` | Automated `unittest` suites (`18/18` passing) |

## 🚀 Run from Source & Tests

Requires **Windows 10 / 11 (64-bit)** and **Python 3.12+** with Tcl/Tk:

```powershell
# Launch desktop dashboard
python .\pavis_desktop.py

# Run full CLI scan (JSON output)
python .\pavis_desktop.py --cli

# Run CLI scan with optional local Qwen explanation
python .\pavis_desktop.py --cli --explain

# Run automated unit tests (18 tests)
python -m unittest -v test_pavis_desktop test_pavis_antivirus test_pavis_agent

# Rebuild C# launcher, icon, and installer (.NET Framework 4.x)
.\Build-PavisSetup.ps1
```

## ✅ Verification & Testing

- **Automated Test Suite:** `18 / 18` unit tests passing (`2.2 s`) across three suites:
  - `test_pavis_desktop` (8 tests): CPU spike/sustained pressure, storage/sensor status, thermal source separation, optional single-object probe handling, partial scans & retention, duplicate scan lock, database failure/cancellation, and local AI failure preserving rule-based reports.
  - `test_pavis_antivirus` (7 tests): Detection reporting, duplicate lock guard, sign-in scheduling, missing history handling, disabled/missing engine, permission errors, and stale scan verification.
  - `test_pavis_agent` (3 tests): EICAR detection & verified quarantine, reversible learned lessons, and HMAC-SHA256 + ACL enforcement on the loopback mesh.
- **Live Desktop Capture:** Verified end-to-end on Windows 11 with a full 12-module health scan (`20.4 s`, `5 findings`, `4 checks incomplete` accurately surfaced as `Unknown` rather than masked as healthy).

---

## 📦 Downloads & Availability

> **Local-First Design:** All diagnostics, scan history, settings, and optional AI inference stay strictly on the local machine (`127.0.0.1`). No files or scan logs are sent to cloud services.

- **Latest Release (Windows x64):** **[Download `PAVIS-v1.0.0-win64.exe` (11.04 MB)](https://github.com/Amit0730/PAVIS/releases/download/v1.0.0/PAVIS-v1.0.0-win64.exe)** · [Release Notes & Checksum](https://github.com/Amit0730/PAVIS/releases/tag/v1.0.0)
- **SHA-256:** `7F29F0B9AD4214F510FD0CC9244E5C66C9E3D80F53E243CACD7FF466AA792643`
- **Packaging:** Standalone native executable compiled with **Nuitka 4.4.4** + **MinGW64 GCC 15.2.0** — **no Python installation required**.
- **Source Code:** Full source code, build scripts, and unit tests are available right in this repository.
- **System Requirements (Windows Build):**
  - Windows 10 / 11 (64-bit)
  - Optional: NVIDIA driver (`nvidia-smi.exe`) for GPU telemetry
  - Optional: Libre Hardware Monitor running locally for CPU package temperature and fan RPM
  - Optional: Local Qwen3-8B (`llama.cpp` on `127.0.0.1:8080`) or Ollama (`127.0.0.1:11434`) for AI explanations

---

## 🚧 Current Development Status & Known Limitations

- **Active Development:** Core desktop diagnostics, Defender full-scan orchestration, startup investigation, SQLite history, system tray launcher, and unit tests are implemented and working.
- **Known Limitations:**
  - Windows-only (`Python 3.12+` / Win32 / Microsoft Defender).
  - AMD and Intel GPU telemetry are not yet implemented (NVIDIA telemetry via `nvidia-smi.exe` only).
  - CPU package temperature and fan RPM require Libre Hardware Monitor as an external local sensor provider.
  - Certain Windows CIM and Event Log checks depend on user session permissions and report `UNKNOWN` when blocked.
  - No custom kernel-mode antivirus driver or real-time filesystem minifilter — threat detection relies on Microsoft Defender plus the standalone deterministic file-heuristic agent module.
  - Public native Windows binary (`v1.0.0`) is available on [GitHub Releases](https://github.com/Amit0730/PAVIS/releases/tag/v1.0.0) (unsigned personal build — verify SHA-256 if Windows SmartScreen prompts).

---

<div align="center">

<sub>Built & Engineered by <b>Amit Kumar Singh</b> &middot; <a href="https://github.com/Amit0730">GitHub</a> &middot; <a href="https://amit0730.github.io/amit-cv/">Portfolio</a></sub>

</div>
