[CmdletBinding()]
param(
    [string]$Model = (Join-Path (Split-Path $PSScriptRoot) 'ARVIS\models\qwen3-8b\Qwen3-8B-Q4_K_M.gguf'),
    [string]$Runtime = (Join-Path $env:ProgramFiles 'Android\Android Studio\plugins\gemini\resources\llamacpp\llama-server.exe')
)

$ErrorActionPreference = 'Stop'
$modelUrl = 'http://127.0.0.1:8080/v1/models'

function Get-SharedModel {
    $models = Invoke-RestMethod -Uri $modelUrl -TimeoutSec 2
    if ($models.data.id -match '(?i)(?:^|[\\/])Qwen3-8B(?:[\W_]|$)') {
        return $models.data.id | Where-Object { $_ -match '(?i)(?:^|[\\/])Qwen3-8B(?:[\W_]|$)' } | Select-Object -First 1
    }
    throw "The server at $modelUrl is serving a different model."
}

$listener = [Net.Sockets.TcpClient]::new()
try {
    $listener.Connect('127.0.0.1', 8080)
    $inUse = $true
} catch [Net.Sockets.SocketException] {
    $inUse = $false
} finally {
    $listener.Dispose()
}
if ($inUse) {
    Write-Output "Already running: $(Get-SharedModel) at $modelUrl"
    return
}

if (-not [IO.File]::Exists($Runtime)) { throw "llama-server.exe was not found at $Runtime. Supply -Runtime with its location." }
if (-not [IO.File]::Exists($Model)) { throw "Qwen GGUF was not found at $Model. Supply -Model with its location." }
Add-Type -AssemblyName Microsoft.VisualBasic
if ((New-Object Microsoft.VisualBasic.Devices.ComputerInfo).AvailablePhysicalMemory -lt 3GB) { throw 'Under 3 GiB RAM available.' }
$runtimeFile = (Resolve-Path -LiteralPath $Runtime).Path
$modelFile = (Resolve-Path -LiteralPath $Model).Path
$logDirectory = Join-Path $env:TEMP ('shared-qwen-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $logDirectory | Out-Null
$stderr = Join-Path $logDirectory 'server.log'
$server = Start-Process -FilePath $runtimeFile -WorkingDirectory (Split-Path $runtimeFile) -WindowStyle Hidden -PassThru `
    -ArgumentList @('-m', ('"' + $modelFile + '"'), '--alias', 'Qwen3-8B', '--host', '127.0.0.1', '--port', '8080',
                    '-c', '4096', '-ngl', '99', '-t', '4', '--parallel', '1', '--threads-http', '4', '--no-warmup', '--cache-ram', '0', '--sleep-idle-seconds', '60') `
    -RedirectStandardOutput (Join-Path $logDirectory 'stdout.log') -RedirectStandardError $stderr
$deadline = [DateTime]::UtcNow.AddSeconds(60)
while ([DateTime]::UtcNow -lt $deadline -and -not $server.HasExited) {
    try { $ready = Get-SharedModel } catch { Start-Sleep -Milliseconds 750; continue }
    Write-Output "Ready: $ready at $modelUrl (PID $($server.Id))."
    return
}
if (-not $server.HasExited) { $server.Kill() }
throw "Qwen did not start within 60 seconds. See $stderr."
