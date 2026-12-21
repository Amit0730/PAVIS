[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'PAVIS.exe'
$icon = Join-Path $PSScriptRoot 'pavis.ico'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or -not (Test-Path -LiteralPath $icon -PathType Leaf)) {
    throw 'Build PAVIS with its icon before creating shortcuts.'
}
$shell = New-Object -ComObject WScript.Shell
foreach ($location in 'DesktopDirectory','Programs') {
    $directory = [Environment]::GetFolderPath($location)
    if (-not $directory) { throw "Windows did not return a path for $location." }
    $path = Join-Path $directory 'PAVIS.lnk'
    if ($PSCmdlet.ShouldProcess($path, 'Create the PAVIS application shortcut')) {
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = $exe
        $link.WorkingDirectory = $PSScriptRoot
        $link.IconLocation = "$exe,0"
        $link.Description = 'PAVIS Windows Health'
        $link.Save()
    }
}
