$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$icon = Join-Path $PSScriptRoot 'pavis.ico'
$logo = Join-Path $PSScriptRoot 'pavis_logo.png'
$iconOption = @()
if (Test-Path -LiteralPath $logo) {
    & (Join-Path $PSScriptRoot 'Build-PavisIcon.ps1')
} else {
    if (Test-Path -LiteralPath $icon) { $iconOption = @("/win32icon:$icon") }
    & $compiler /nologo /target:winexe /platform:x64 /reference:System.Windows.Forms.dll /reference:System.Drawing.dll @iconOption "/out:$PSScriptRoot\PAVIS.exe" "$PSScriptRoot\PavisLauncher.cs"
    if ($LASTEXITCODE -ne 0) { throw 'PAVIS launcher compilation failed.' }
}
if (Test-Path -LiteralPath $icon) { $iconOption = @("/win32icon:$icon") }

$files = @('PAVIS.exe','pavis_desktop.py','pavis_guidance.py','pavis_investigation.py','pavis_core.py','pavis_probes.py','pavis_native.py','pavis_antivirus.py','shared_qwen.py','pavis_agent.py','pavis_mesh.py',
    'PavisStartup.ps1','Enable-PAVIS-Startup.cmd','Start-SharedQwen.ps1','README.md')
foreach ($asset in 'pavis.ico','pavis_logo.png') {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot $asset)) { $files += $asset }
}
$payload = Join-Path $env:TEMP ("pavis-setup-" + [guid]::NewGuid() + ".zip")
try {
    Compress-Archive -LiteralPath ($files | ForEach-Object { Join-Path $PSScriptRoot $_ }) -DestinationPath $payload
    & $compiler /nologo /target:winexe /platform:x64 /reference:System.Windows.Forms.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll /reference:Microsoft.CSharp.dll @iconOption "/resource:$payload,PAVIS.Payload" "/out:$PSScriptRoot\PAVIS-Setup.exe" "$PSScriptRoot\PavisSetup.cs"
    if ($LASTEXITCODE -ne 0) { throw 'PAVIS installer compilation failed.' }
} finally {
    Remove-Item -LiteralPath $payload -ErrorAction SilentlyContinue
}
