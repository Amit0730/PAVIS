# PAVIS desktop reality audit

**Result** — The Python desktop and CLI run on the available Windows host. A desktop smoke test opened the actual dashboard, waited for a real scan, confirmed 12 result rows, and reopened the resulting SQLite record. Six automated tests passed. This is a working desktop build with partial diagnostic coverage.

Three manual scans took **7.441 s, 7.499 s, and 6.505 s** from entry into the scan engine through SQLite persistence. This excludes Windows sign-in, desktop launch, and rendering. The dashboard smoke test was independent of the benchmark. All three reports had an **UNKNOWN** overall verdict because multiple Windows probes lacked access in this session.

## Diagnostic evidence

Module times below are ranges across the three live Windows runs. Windows probes reside in `pavis_probes.py`, native fallbacks in `pavis_native.py`, and status and finding rules in `pavis_core.py`.

| Module | Status on this host | Actual check and limitation | Module time |
|---|---|---|---:|
| CPU | Partially implemented | Live native load samples and logical processor count. CIM identity, frequency, process attribution and WHEA collection could not be verified. Two-sample threshold tested with fixtures. | 2.58–3.30 s |
| RAM | Partially implemented | Live native memory availability and commit limits. CIM page file and per-process observations could not be verified. High pressure tested with fixtures. | 1.75–2.22 s |
| Storage | Partially implemented | Native fixed-volume capacity and free-space fallback ran. Low capacity rule tested with fixtures. CIM physical health and event coverage unavailable. | 0.97–1.42 s |
| GPU | Partially implemented | NVIDIA utility returned live telemetry. CIM adapter inventory was blocked. AMD and Intel vendor telemetry and a multi-GPU machine remain unverified. | 0.97–1.42 s |
| Battery | Partially implemented | Native power state and available charge queried. Capacity-based wear depends on accessible WMI data. No-battery classification tested with a fixture. | 0.97–1.25 s |
| Temperature | Partially implemented | NVIDIA sample obtained. Storage temperature remained inaccessible. CPU package and general fan adapters are unsupported. | 5.48–6.50 s |
| Windows health | Environment limited | Windows release, uptime, and restart markers collected. Some event and service queries were inaccessible. Critical-event detection needs validation in an unrestricted session. | 1.25–2.16 s |
| Drivers | Environment limited | Device status query returned unavailable under the current session permissions. | 0.91–0.95 s |
| Security | Environment limited | Defender, firewall and detection queries were unavailable in this session. | 4.61–5.61 s |
| Network | Verified for local interface inventory | Enumerated active interfaces and their IP, gateway, and DNS configuration. Active DNS resolution, connectivity probes and event analysis remain incomplete. | 0.78–0.97 s |
| Startup applications | Partially implemented | Registry and Startup folder inventory ran. Scheduled-task enumeration was blocked. Process attribution and startup events are incomplete. | 3.78–4.38 s |
| History | Verified end-to-end | Repeated live scans persisted in SQLite. Desktop smoke test and fixtures exercised history retrieval, repeated findings, retention and database failure. | Included in scan total |

## Release acceptance

| Feature | Status | Evidence |
|---|---|---|
| Manual scan and dashboard | Verified end-to-end | Actual dashboard rendered 12 live module rows and saved the report. |
| Severity and partial reports | Verified for tested paths | Live partial reports and fixtures for CPU spikes, high RAM use, low disk space, unsupported sensors and timeout. Thresholds are short sampling windows. |
| Bounded workers and duplicate scan guard | Verified for tested paths | Live scans used bounded workers. Fixtures covered timeout, cancellation, and duplicate scan attempts. Running subprocesses can take their remaining probe timeout to exit. |
| SQLite history and trends | Implemented | Persistence and retrieval verified. Duration trend, theme, settings, and JSON export controls were built. Their manual interaction paths were not acceptance-tested. |
| Local Qwen | Environment limited | Neither loopback model endpoint returned a compatible model. Adapter unavailable and timeout paths were tested. Successful generation remains unverified. |
| Login task and report alert | Environment limited | Task Scheduler discovery failed in this session. The desktop supports a visible window and sound after login scans. Registration, real sign-in, and alert behavior remain unverified. |
| System tray | Not implemented | Desktop windows and report-ready alert are available. |
| Executable and installer | Not implemented | PySide6 and PyInstaller were unavailable. The deliverable contains Python source and installation steps. |
| 60 seconds from sign-in | Not verified | Manual benchmark measurements cannot establish sign-in-to-visible-report timing. |

Run `python -m unittest -v test_pavis_desktop` after extracting the source. To validate login behavior on a regular interactive Windows account, enable login scans from Settings, verify the task in Task Scheduler, and time the interval from sign-in to the populated desktop report. Repeat with the laptop unplugged, without network access, and after a cold login. Review the module coverage before assigning a system-wide healthy verdict.
