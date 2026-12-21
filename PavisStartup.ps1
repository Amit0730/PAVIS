[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'Status', 'Remove')]
    [string]$Action,
    [ValidateSet('ScheduledTask', 'StartupFolder')]
    [string]$Method = 'ScheduledTask',
    [switch]$NoAi,
    [switch]$Desktop,
    [switch]$Launcher,
    [string]$PythonPath
)

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'Pavis.ps1'
$powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$executable = $powershell
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}"' -f $scriptPath
if ($NoAi) { $arguments += ' -NoAi' }
if ($Desktop) {
    $entry = Join-Path $PSScriptRoot 'pavis_desktop.py'
    if ($Action -eq 'Install' -and (-not [IO.File]::Exists($PythonPath) -or -not [IO.File]::Exists($entry))) {
        throw 'PAVIS desktop installation requires an existing Python GUI executable and desktop entry point.'
    }
    $executable = $PythonPath
    $arguments = '"{0}" --login-dashboard' -f $entry
}


if ($Launcher) {
    $executable = Join-Path $PSScriptRoot 'PAVIS.exe'
    if ($Action -eq 'Install' -and -not [IO.File]::Exists($executable)) {
        throw 'PAVIS.exe must be in this folder.'
    }
    $arguments = '--login'
}

if ($Method -eq 'StartupFolder') {
    $startup = [Environment]::GetFolderPath('Startup')
    if ([string]::IsNullOrWhiteSpace($startup) -or -not [IO.Directory]::Exists($startup)) {
        throw 'The current Windows user has no accessible Startup folder.'
    }
    $path = Join-Path $startup 'PAVIS Health Scan.lnk'
    $exists = Test-Path -LiteralPath $path -PathType Leaf
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($path)
    switch ($Action) {
        'Status' {
            [pscustomobject]@{
                Present = $exists
                Path = $path
                Target = $(if ($exists) { $shortcut.TargetPath })
                Arguments = $(if ($exists) { $shortcut.Arguments })
            }
        }
        'Install' {
            if ($PSCmdlet.ShouldProcess($path, 'Create the current user Startup shortcut')) {
                $shortcut.TargetPath = $executable
                $shortcut.Arguments = $arguments
                $shortcut.WorkingDirectory = $PSScriptRoot
                $shortcut.WindowStyle = if ($Launcher -or $Desktop) { 1 } else { 7 }
                $shortcut.Description = 'Run the PAVIS Windows health scan at sign-in'
                $shortcut.Save()
                Get-Item -LiteralPath $path
            }
        }
        'Remove' {
            if ($exists -and $PSCmdlet.ShouldProcess($path, 'Remove the current user Startup shortcut')) {
                Remove-Item -LiteralPath $path
            }
        }
    }
    return
}

$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$taskName = "PAVIS Health Scan ($userSid)"

switch ($Action) {
    'Status' {
        Get-ScheduledTask -TaskName $taskName
    }
    'Install' {
        $taskAction = New-ScheduledTaskAction -Execute $executable -Argument $arguments
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $userSid
        $principal = New-ScheduledTaskPrincipal -UserId $userSid -LogonType Interactive -RunLevel Limited
        $timeLimit = if ($Launcher -or $Desktop) { [TimeSpan]::Zero } else { New-TimeSpan -Minutes 2 }
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit $timeLimit
        if ($PSCmdlet.ShouldProcess($taskName, 'Register a Windows sign-in task for the current user')) {
            Register-ScheduledTask -TaskName $taskName -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings -Force
        }
    }
    'Remove' {
        if ($PSCmdlet.ShouldProcess($taskName, 'Remove the Windows sign-in task')) {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        }
    }
}
