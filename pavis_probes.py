"""Read-only Windows probes. PowerShell expressions are fixed at build time."""
import csv
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import time

from pavis_native import collect_native

POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"

COMMON = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Cim($name) { Get-CimInstance -ClassName $name -OperationTimeoutSec 6 }
function Events($log, $provider, $ids, $level) {
    $filter = @{ LogName = $log; StartTime = (Get-Date).AddDays(-7) }
    if ($provider) { $filter.ProviderName = $provider }
    if ($ids) { $filter.Id = $ids }
    if ($level) { $filter.Level = $level }
    try { Get-WinEvent -FilterHashtable $filter -MaxEvents 12 |
        Select-Object Id, ProviderName, @{n='Time';e={$_.TimeCreated.ToString('o')}} }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
}
function Optional([scriptblock]$query) {
    try { @{ status = 'AVAILABLE'; data = (& $query) } }
    catch {
        $status = if ($_ -is [System.UnauthorizedAccessException] -or
            $_.CategoryInfo.Category -eq 'PermissionDenied') { 'PERMISSION_DENIED' } else { 'UNAVAILABLE' }
        @{ status = $status; detail = $_.Exception.Message }
    }
}
"""

PROBES = {
    "CPU": r"""
        $cpu = @(Cim Win32_Processor | Select-Object Name,Manufacturer,NumberOfCores,
            NumberOfLogicalProcessors,CurrentClockSpeed,LoadPercentage)
        Start-Sleep -Seconds 2
        $second = @(Cim Win32_Processor | Select-Object LoadPercentage)
        @{ processors=$cpu; samples=@(@($cpu.LoadPercentage), @($second.LoadPercentage));
           processes=(Optional { Cim Win32_PerfFormattedData_PerfProc_Process |
               Where-Object Name -notin '_Total','Idle' | Sort-Object PercentProcessorTime -Descending |
               Select-Object -First 5 Name,IDProcess,PercentProcessorTime });
           hardware_events=(Optional { @(Events System 'Microsoft-Windows-WHEA-Logger' $null @(1,2,3)) }) }
    """,
    "RAM": r"""
        $first = Cim Win32_OperatingSystem
        Start-Sleep -Seconds 2
        $second = Cim Win32_OperatingSystem
        @{ total_kib=$second.TotalVisibleMemorySize; free_kib=$second.FreePhysicalMemory;
           previous_free_kib=$first.FreePhysicalMemory;
           page_file=(Optional { @(Cim Win32_PageFileUsage | Select-Object AllocatedBaseSize,CurrentUsage,PeakUsage) });
           processes=@(Get-Process | Sort-Object WorkingSet64 -Descending |
               Select-Object -First 5 ProcessName,Id,WorkingSet64) }
    """,
    "Storage": r"""
        @{ volumes=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' -OperationTimeoutSec 6 |
               Select-Object DeviceID,Size,FreeSpace);
           devices=(Optional { @(Get-PhysicalDisk | Select-Object FriendlyName,MediaType,BusType,HealthStatus,Size) });
           reliability=(Optional { @(Get-PhysicalDisk | ForEach-Object {
               Get-StorageReliabilityCounter -PhysicalDisk $_ |
                   Select-Object DeviceId,Temperature,Wear,ReadErrorsUncorrected,WriteErrorsUncorrected }) });
           events=(Optional { @(Events System 'disk' @(7,11,51,153,157) $null) }) }
    """,
    "GPU": r"""
        @{ devices=@(Cim Win32_VideoController | Select-Object Name,AdapterCompatibility,DriverVersion,Status);
           events=(Optional { @(Events System 'Display' @(4101) $null) }) }
    """,
    "Battery": r"""
        $batteries = @(Cim Win32_Battery | Select-Object Name,EstimatedChargeRemaining,BatteryStatus)
        $power = [Environment]::SystemDirectory
        Add-Type -AssemblyName System.Windows.Forms
        $status = [Windows.Forms.SystemInformation]::PowerStatus
        @{ batteries=$batteries; ac=$status.PowerLineStatus.ToString(); charge_flags=$status.BatteryChargeStatus.ToString();
           design=(Optional { @(Get-CimInstance -Namespace root/wmi BatteryStaticData -OperationTimeoutSec 6 |
              Select-Object InstanceName,DesignedCapacity) });
           full=(Optional { @(Get-CimInstance -Namespace root/wmi BatteryFullChargedCapacity -OperationTimeoutSec 6 |
              Select-Object InstanceName,FullChargedCapacity) }) }
    """,
    "Temperature": r"""
        @{ storage=(Optional { @(Get-PhysicalDisk | ForEach-Object {
              Get-StorageReliabilityCounter -PhysicalDisk $_ | Select-Object DeviceId,Temperature }) });
           local_sensors=(Optional {
               Get-CimInstance -Namespace 'root\LibreHardwareMonitor' -ClassName Sensor `
                   -Filter "SensorType = 'Temperature' OR SensorType = 'Fan'" -OperationTimeoutSec 3 |
                   Select-Object Name,SensorType,Identifier,Value
           }) }
    """,
    "Windows": r"""
        $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        @{ edition=$os.EditionID; build=$os.CurrentBuild; uptime_seconds=$null;

           pending_restart=((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'));
           critical=(Optional { @(Events System $null $null @(1)) });
           shutdown=(Optional { @(Events System 'EventLog' @(6008) $null) });
           crashes=(Optional { @(Events Application 'Application Error' @(1000) $null) });
           update_errors=(Optional { @(Events System 'Microsoft-Windows-WindowsUpdateClient' @(20) $null) });
           auto_services=(Optional { @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Stopped' AND ExitCode<>0 AND ExitCode<>1077" -OperationTimeoutSec 6 |
               Select-Object Name,ExitCode) }) }
    """,
    "Drivers": r"""
        @{ problems=@(Get-CimInstance Win32_PnPEntity -Filter 'Present = TRUE AND ConfigManagerErrorCode <> 0' -OperationTimeoutSec 6 |
            Where-Object ConfigManagerErrorCode -ne 22 | Select-Object Name,ConfigManagerErrorCode);
           events=(Optional { @(Events System 'Microsoft-Windows-Kernel-PnP' @(219) $null) }) }
    """,
    "Security": r"""
        @{ defender=(Optional { Get-CimInstance -Namespace root/Microsoft/Windows/Defender MSFT_MpComputerStatus -OperationTimeoutSec 6 |
               Select-Object AMRunningMode,RealTimeProtectionEnabled,AntivirusSignatureAge });
           providers=(Optional { @(Get-CimInstance -Namespace root/SecurityCenter2 AntiVirusProduct -OperationTimeoutSec 6 |
               Select-Object displayName,productState) });
           firewall=(Optional { @(Get-NetFirewallProfile -PolicyStore ActiveStore |
               Select-Object Name,Enabled) });
           detections=(Optional { @(Events 'Microsoft-Windows-Windows Defender/Operational' $null @(1116,1117) $null) }) }
    """,
    "Network": r"""
        @{ interfaces=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -notin 'Loopback','Tunnel' } |
            ForEach-Object {
                $ip = $_.GetIPProperties()
                @{ Description=$_.Description; IPAddress=@($ip.UnicastAddresses | ForEach-Object {$_.Address.ToString()});
                   DefaultIPGateway=@($ip.GatewayAddresses | ForEach-Object {$_.Address.ToString()});
                   DNSServerSearchOrder=@($ip.DnsAddresses | ForEach-Object {$_.ToString()}) }
            });
           online_probe=@{status='NOT_APPLICABLE';detail='Offline scan; no external probes'} }
    """,
    "Startup": r"""
        @{ entries=(Optional {
               foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                                  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
                   if (Test-Path $key) { (Get-Item $key).GetValueNames() | ForEach-Object { @{Name=$_; Location=$key} } }
               }
               foreach ($folder in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))) {
                   if ($folder -and (Test-Path $folder)) { Get-ChildItem -LiteralPath $folder -File | Select-Object Name }
               }
           });
           tasks=(Optional { @(Get-ScheduledTask | Where-Object {
               @($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }).Count -gt 0
           } | Select-Object TaskName,TaskPath,State) }) }
    """,
}


def command(arguments, timeout):
    return subprocess.run(
        arguments, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, check=True, creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS,
    ).stdout


def nvidia(deadline):
    tool = shutil.which("nvidia-smi.exe")
    if not tool:
        return {"status": "UNSUPPORTED", "detail": "NVIDIA telemetry utility unavailable"}
    fields = "index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,fan.speed"
    try:
        output = command([tool, f"--query-gpu={fields}", "--format=csv,noheader,nounits"],
                         max(0.1, min(4, deadline - time.monotonic())))
        return {"status": "AVAILABLE", "data": [
            dict(zip(fields.split(","), (value.strip() for value in row)))
            for row in csv.reader(output.splitlines()) if row
        ]}
    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT"}
    except (OSError, subprocess.CalledProcessError) as error:
        return {"status": "UNAVAILABLE", "detail": str(error)}


def local_thermal_sensors(provider):
    readings = provider.get("data") or []
    if isinstance(readings, dict):
        readings = [readings]
    cpu, fans = [], []
    for row in readings:
        value = row.get("Value")
        label = row.get("Name")
        if type(value) not in (int, float) or not math.isfinite(value) or not label:
            continue
        reading = {"name": label, "id": row.get("Identifier"), "value": round(value, 1)}
        if row.get("SensorType") == "Fan" and value >= 0:
            fans.append(reading)
        elif row.get("SensorType") == "Temperature" and label.casefold() == "cpu package" and -40 <= value <= 150:
            cpu.append(reading)

    source = "Libre Hardware Monitor"

    def result(rows, missing):
        if rows:
            return {"status": "AVAILABLE", "source": source, "data": rows}
        if provider["status"] != "AVAILABLE":
            return {"status": provider["status"], "source": source, "detail": provider.get("detail")}
        return {"status": "UNAVAILABLE", "source": source, "detail": missing}

    return {"cpu": result(cpu, "No CPU Package reading was published."),
            "fan": result(fans, "No fan speed reading was published.")}


def collect(name, deadline):
    script = COMMON + "\n& {\n" + PROBES[name] + "\n} | ConvertTo-Json -Depth 8 -Compress"

    try:
        result = json.loads(command([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", script],
                                  max(0.1, deadline - time.monotonic())))
        if name == "Windows":
            result["uptime_seconds"] = collect_native("Windows")["uptime_seconds"]
        elif name == "Temperature":
            result.update(local_thermal_sensors(result.pop("local_sensors")))
        return result
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        fallback = collect_native(name)
        if fallback is None:
            if name == "GPU":
                fallback = {"devices": []}
            else:
                raise
        stderr = getattr(error, "stderr", "") or ""
        fallback["windows_query"] = {
            "status": "TIMEOUT" if isinstance(error, subprocess.TimeoutExpired) else "UNAVAILABLE",
            "detail": (stderr.strip() or str(error))[:500],
        }
        return fallback
