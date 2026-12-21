[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PAVIS'),
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,79}$')]
    [string]$Model = 'qwen2.5:3b',
    [switch]$NoAi
)

$ErrorActionPreference = 'Stop'
$clock = [Diagnostics.Stopwatch]::StartNew()
$started = [DateTimeOffset]::Now
$utf8 = New-Object Text.UTF8Encoding($false)
$checks = [Collections.Generic.List[object]]::new()
$findings = [Collections.Generic.List[object]]::new()

function Add-Finding($Id, $Evidence, $NextStep) {
    $findings.Add([pscustomobject]@{ Id = $Id; Evidence = $Evidence; NextStep = $NextStep; PriorScans = 0 })
}

function Invoke-Check($Name, [scriptblock]$Probe) {
    try {
        $summary = & $Probe
        if (-not $summary) { throw 'No observations were returned.' }
        $checks.Add([pscustomobject]@{ Name = $Name; Status = 'Observed'; Detail = $summary -join ' ' })
    } catch {
        $checks.Add([pscustomobject]@{ Name = $Name; Status = 'Unavailable'; Detail = $_.Exception.Message })
    }
}

function Get-RelevantEvents([string]$Provider, [int[]]$Ids, [datetime]$Since) {
    try {
        Get-WinEvent -FilterHashtable @{
            LogName = 'System'; ProviderName = $Provider; Id = $Ids; StartTime = $Since
        } -MaxEvents 12
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
    }
}

function Format-Gib([double]$Bytes) {
    '{0:N1} GiB' -f ($Bytes / 1GB)
}

function Write-ReportFile([string]$Path, [string]$Content) {
    $temporaryPath = "$Path.tmp"
    try {
        [IO.File]::WriteAllText($temporaryPath, $Content, $utf8)
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($temporaryPath, $Path, [NullString]::Value)
        } else {
            [IO.File]::Move($temporaryPath, $Path)
        }
    } finally {
        if ([IO.File]::Exists($temporaryPath)) { [IO.File]::Delete($temporaryPath) }
    }
}

function Format-Report($Report) {
    "PAVIS Windows Health Report"
    "Scan started $($Report.Started)"
    "Checks completed in $($Report.ScanSeconds) seconds. Report target: 60 seconds from sign-in."
    ''
    'Findings'
    if ($Report.Findings.Count -eq 0) { 'No findings from the checks that completed.' }
    foreach ($finding in $Report.Findings) {
        "- $($finding.Evidence)"
        "  Next check: $($finding.NextStep)"
        if ($finding.PriorScans -gt 0) { "  Also flagged in $($finding.PriorScans) recent scan(s)." }
    }
    ''
    'Checks'
    foreach ($check in $Report.Checks) { "- [$($check.Status)] $($check.Name): $($check.Detail)" }
    ''
    "Local AI: $($Report.AiStatus)"
    if ($Report.AiExplanation) { $Report.AiExplanation }
}

function Get-LocalExplanation($Report, [int]$TimeoutSeconds) {
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $evidence = @{
            Findings = @($Report.Findings | Select-Object -First 12 Evidence, NextStep, PriorScans)
            UnavailableChecks = @($Report.Checks | Where-Object Status -eq Unavailable | ForEach-Object Name)
        } | ConvertTo-Json -Depth 4 -Compress
        $body = @{
            model = $Model
            stream = $false
            system = 'Explain the Windows observations and suggest up to three safe diagnostic checks. Distinguish evidence from possible causes. Do not invent measurements or recommend commands, disabling safeguards, or repairs.'
            prompt = $evidence
            options = @{ temperature = 0.2; num_predict = 220 }
        } | ConvertTo-Json -Depth 4 -Compress
        $content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
        try {
            $response = $client.PostAsync('http://127.0.0.1:11434/api/generate', $content).GetAwaiter().GetResult()
            try {
                $null = $response.EnsureSuccessStatusCode()
                $result = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
                if (-not $result.done -or [string]::IsNullOrWhiteSpace($result.response)) {
                    throw 'The local model returned no complete explanation.'
                }
                $result.response.Trim()
            } finally { $response.Dispose() }
        } finally { $content.Dispose() }
    } finally { $client.Dispose() }
}

$root = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$historyDirectory = [IO.Directory]::CreateDirectory((Join-Path $root 'history')).FullName
$latestPath = Join-Path $root 'latest.txt'
try {
    $scanLock = [IO.File]::Open((Join-Path $root 'scan.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch [IO.IOException] {
    if (($_.Exception.HResult -band 0xFFFF) -ne 32) { throw }
    Write-Output "A PAVIS scan is already writing to $root."
    return
}

try {
    $metricsError = $null
    try {
        if (-not ('Pavis.WindowsMetrics' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot 'WindowsMetrics.cs')
        }
    } catch { $metricsError = $_.Exception.Message }

    Invoke-Check 'CPU' {
        if ($metricsError) { throw $metricsError }
        $load = [Pavis.WindowsMetrics]::ReadCpuLoad()
        if ($load -ge 90) {
            Add-Finding 'cpu-busy' "CPU load reached $load% in one short sample." 'If it stays high after startup, sort processes by CPU in Task Manager.'
        }
        "$load% busy across $([Environment]::ProcessorCount) logical processors in a 750 ms sample."
    }

    Invoke-Check 'Memory' {
        if ($metricsError) { throw $metricsError }
        $memory = [Pavis.WindowsMetrics]::ReadMemory()
        if ($memory.LoadPercent -ge 90) {
            Add-Finding 'memory-busy' "Windows reported $($memory.LoadPercent)% physical memory load." 'Check Task Manager for sustained memory pressure and the largest consumers.'
        }
        "$($memory.LoadPercent)% physical memory load. $(Format-Gib $memory.AvailablePhysical) available of $(Format-Gib $memory.TotalPhysical)."
    }

    Invoke-Check 'Fixed drives' {
        $drives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })
        if ($drives.Count -eq 0) { throw 'Windows reported no readable fixed drives.' }
        foreach ($drive in $drives) {
            $free = $drive.TotalFreeSpace
            $capacity = $drive.TotalSize
            if ($capacity -le 0) { continue }
            $percent = [math]::Round(100 * $free / $capacity, 1)
            if ($percent -lt 10 -or $free -lt 5GB) {
                Add-Finding "disk-space-$($drive.Name.Substring(0, 1))" "$($drive.Name) has $(Format-Gib $free) free ($percent%)." 'Review Windows Storage settings for large files and installed apps.'
            }
            "$($drive.Name) $(Format-Gib $free) free of $(Format-Gib $capacity) ($percent%)."
        }
    }

    Invoke-Check 'Battery and AC power' {
        if ($metricsError) { throw $metricsError }
        $power = [Pavis.WindowsMetrics]::ReadPower()
        if ($power.BatteryFlag -ne 255 -and ($power.BatteryFlag -band 128)) { return 'No battery reported by Windows.' }
        $ac = switch ($power.AcLineStatus) { 0 { 'disconnected' } 1 { 'connected' } default { 'unknown' } }
        if ($power.BatteryLifePercent -eq 255) { throw "Battery charge is unknown. AC power is $ac." }
        if ($power.AcLineStatus -eq 0 -and $power.BatteryLifePercent -le 15) {
            Add-Finding 'battery-low' "Battery charge is $($power.BatteryLifePercent)% while unplugged." 'Connect AC power if you need to keep working.'
        }
        "Battery charge $($power.BatteryLifePercent)%. AC power is $ac."
    }

    Invoke-Check 'Network interfaces' {
        $active = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
            $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -notin @('Loopback', 'Tunnel')
        })
        $withGateway = @($active | Where-Object { $_.GetIPProperties().GatewayAddresses.Count -gt 0 })
        if ($withGateway.Count -eq 0) {
            Add-Finding 'network-no-gateway' 'No active interface reported a gateway.' 'Check the Wi-Fi or Ethernet connection if you expected to reach another network.'
        }
        "$($active.Count) active interface(s) and $($withGateway.Count) with a reported gateway. Internet reachability was not tested."
    }

    Invoke-Check 'NVIDIA GPU temperature and load' {
        $tool = Join-Path ([Environment]::SystemDirectory) 'nvidia-smi.exe'
        if (-not [IO.File]::Exists($tool)) { throw 'The NVIDIA telemetry tool is unavailable.' }
        $gpuProcess = [Diagnostics.Process]::new()
        try {
            $gpuProcess.StartInfo.FileName = $tool
            $gpuProcess.StartInfo.Arguments = '--query-gpu=index,name,temperature.gpu,utilization.gpu --format=csv,noheader,nounits'
            $gpuProcess.StartInfo.UseShellExecute = $false
            $gpuProcess.StartInfo.RedirectStandardOutput = $true
            $gpuProcess.StartInfo.CreateNoWindow = $true
            $null = $gpuProcess.Start()
            $output = $gpuProcess.StandardOutput.ReadToEndAsync()
            if (-not $gpuProcess.WaitForExit(4000)) {
                $gpuProcess.Kill()
                throw 'The NVIDIA telemetry query timed out.'
            }
            if ($gpuProcess.ExitCode -ne 0) { throw "NVIDIA telemetry returned exit code $($gpuProcess.ExitCode)." }
            $rows = $output.GetAwaiter().GetResult() | ConvertFrom-Csv -Header Index, Name, Temperature, Utilization
            foreach ($gpu in $rows) {
                $temperature = 0.0
                $temperatureText = 'temperature unavailable'
                if ([double]::TryParse($gpu.Temperature.Trim(), [Globalization.NumberStyles]::Float,
                        [Globalization.CultureInfo]::InvariantCulture, [ref]$temperature)) {
                    $temperatureText = "$temperature C"
                    if ($temperature -ge 85) {
                        Add-Finding "gpu-hot-$($gpu.Index.Trim())" "$($gpu.Name.Trim()) reached $temperatureText in one sample." 'Check sustained temperatures under known load and compare with the GPU manufacturer limits.'
                    }
                }
                "$($gpu.Name.Trim()): $temperatureText, load $($gpu.Utilization.Trim())%."
            }
        } finally { $gpuProcess.Dispose() }
    }

    Invoke-Check 'CPU temperature' {
        throw 'A verified CPU package sensor is not integrated.'
    }

    Invoke-Check 'Windows version' {
        $windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if (-not $windows.CurrentBuild) { throw 'Windows build was not readable from the registry.' }
        "Release $($windows.DisplayVersion), build $($windows.CurrentBuild).$($windows.UBR)."
    }

    Invoke-Check 'Windows update restart status' {
        $pending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or $pending
        if ($pending) {
            Add-Finding 'update-reboot' 'Windows servicing reports a pending restart.' 'Review Windows Update and restart when convenient.'
            return 'A restart is pending.'
        }
        'No pending restart marker found. Available updates were not queried.'
    }

    Invoke-Check 'Microsoft Defender' {
        $defender = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -OperationTimeoutSec 5
        if ($null -eq $defender -or $null -eq $defender.RealTimeProtectionEnabled) {
            throw 'Defender status was not reported.'
        }
        if (-not $defender.RealTimeProtectionEnabled) {
            Add-Finding 'defender-realtime-off' 'Microsoft Defender real-time protection reports off.' 'Review the active security provider in Windows Security. Another provider may be managing protection.'
        }
        "Real-time protection: $($defender.RealTimeProtectionEnabled)."
    }

    Invoke-Check 'Device and driver status' {
        $devices = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0 AND Present = TRUE' -OperationTimeoutSec 5 |
            Where-Object { $_.ConfigManagerErrorCode -ne 22 })
        if ($devices.Count -gt 0) {
            $codes = @($devices.ConfigManagerErrorCode | Sort-Object -Unique) -join ', '
            Add-Finding 'device-errors' "$($devices.Count) present device(s) reported problem codes ($codes)." 'Open Device Manager and inspect the affected devices.'
        }
        "$($devices.Count) present devices reported problems, excluding intentionally disabled devices (code 22)."
    }

    Invoke-Check 'Recent storage events' {
        $events = @(Get-RelevantEvents 'disk' @(7, 11, 51, 153, 157) (Get-Date).AddDays(-7))
        if ($events.Count -gt 0) {
            $codes = @($events.Id | Sort-Object -Unique) -join ', '
            Add-Finding 'disk-events' "Recent disk event IDs $codes appeared in the Windows System log." 'Review the matching System events in Event Viewer to identify the disk and look for repeated errors.'
        }
        "$($events.Count) events matched selected disk IDs over 7 days (up to 12 returned). Physical drive health was not measured."
    }

    $priorFiles = @(Get-ChildItem -LiteralPath $historyDirectory -Filter '*.json' -File | Sort-Object Name -Descending | Select-Object -First 7)
    foreach ($file in $priorFiles) {
        try {
            $previous = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
            $priorIds = @($previous.Findings | ForEach-Object Id)
            foreach ($finding in $findings) {
                if ($finding.Id -in $priorIds) { $finding.PriorScans++ }
            }
        } catch {
            Write-Warning "Skipped unreadable scan history file $($file.Name)."
        }
    }

    $report = [pscustomobject]@{
        Started = $started.ToString('o')
        ScanSeconds = [math]::Round($clock.Elapsed.TotalSeconds, 2)
        Checks = $checks.ToArray()
        Findings = $findings.ToArray()
        AiStatus = 'Disabled for this run.'
        AiExplanation = $null
    }
    $scanId = $started.UtcDateTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'")
    $historyPath = Join-Path $historyDirectory "$scanId.json"
    if (-not $NoAi) { $report.AiStatus = 'Rules report ready. Local explanation pending.' }
    Write-ReportFile $latestPath ((Format-Report $report) -join [Environment]::NewLine)
    Write-ReportFile $historyPath ($report | ConvertTo-Json -Depth 5)

    if (-not $NoAi) {
        $remaining = [int][math]::Floor(60 - $clock.Elapsed.TotalSeconds)
        if ($remaining -le 2) {
            $report.AiStatus = 'Skipped because the scan used the available time budget.'
        } elseif ($report.Findings.Count -eq 0) {
            $report.AiStatus = 'Skipped because the completed checks produced no findings.'
        } else {
            try {
                $report.AiExplanation = Get-LocalExplanation $report ([math]::Min(20, $remaining))
                $report.AiStatus = "Generated by $Model. Treat the explanation as a hypothesis."
            } catch {
                $report.AiStatus = "Local model $Model was unavailable or timed out. Rule-based findings are included above."
            }
        }
        Write-ReportFile $latestPath ((Format-Report $report) -join [Environment]::NewLine)
        Write-ReportFile $historyPath ($report | ConvertTo-Json -Depth 5)
    }
    Get-Content -LiteralPath $latestPath -Encoding UTF8
} finally {
    $scanLock.Dispose()
}
