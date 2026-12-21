[CmdletBinding()]
param([string]$Logo = (Join-Path $PSScriptRoot 'pavis_logo.png'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$source = [Drawing.Bitmap]::new((Resolve-Path -LiteralPath $Logo).Path)
$sizes = @(16, 20, 24, 28, 32, 36, 40, 48, 56, 60, 64, 72, 80, 96, 128, 256)
$frames = [Collections.Generic.List[byte[]]]::new()
try {
    $corners = @($source.GetPixel(0,0), $source.GetPixel(0,($source.Height-1)),
        $source.GetPixel(($source.Width-1),0), $source.GetPixel(($source.Width-1),($source.Height-1)))
    if (@($corners | Where-Object A -ne 0).Count) {
        throw 'The source must be a PNG with transparent corners. Export the original emblem with an alpha background.'
    }
    $left = $source.Width
    $top = $source.Height
    $right = -1
    $bottom = -1
    for ($y = 0; $y -lt $source.Height; $y++) {
        for ($x = 0; $x -lt $source.Width; $x++) {
            if ($source.GetPixel($x, $y).A -ge 32) {
                if ($x -lt $left) { $left = $x }
                if ($y -lt $top) { $top = $y }
                if ($x -gt $right) { $right = $x }
                if ($y -gt $bottom) { $bottom = $y }
            }
        }
    }
    if ($right -lt $left) { throw 'No visible artwork was found in the source image.' }
    $crop = [Drawing.Rectangle]::FromLTRB(
        [Math]::Max(0, $left - 4), [Math]::Max(0, $top - 4),
        [Math]::Min($source.Width, $right + 5), [Math]::Min($source.Height, $bottom + 5))
    $ratio = 1.0 * $crop.Width / $crop.Height
    foreach ($size in $sizes) {
        $bitmap = [Drawing.Bitmap]::new($size,$size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        $stream = [IO.MemoryStream]::new()
        $attributes = [Drawing.Imaging.ImageAttributes]::new()
        try {
            $graphics.Clear([Drawing.Color]::Transparent)
            $graphics.CompositingMode = [Drawing.Drawing2D.CompositingMode]::SourceCopy
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $width = [int][Math]::Round([Math]::Min($size,$size*$ratio))
            $height = [int][Math]::Round([Math]::Min($size,$size/$ratio))
            $rect = [Drawing.Rectangle]::new([int][Math]::Floor(($size-$width)/2),
                [int][Math]::Floor(($size-$height)/2),$width,$height)
            $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::Half
            $attributes.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
            $graphics.DrawImage($source, $rect, $crop.X, $crop.Y, $crop.Width, $crop.Height,
                [Drawing.GraphicsUnit]::Pixel, $attributes)
            $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
            $frames.Add($stream.ToArray())
        } finally {
            $attributes.Dispose()
            $stream.Dispose()
            $graphics.Dispose()
            $bitmap.Dispose()
        }
    }
} finally { $source.Dispose() }

$ico = Join-Path $PSScriptRoot 'pavis.ico'
$writer = [IO.BinaryWriter]::new([IO.File]::Create($ico))
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16*$sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $dimension = [byte]($sizes[$i] % 256)
        $writer.Write($dimension)
        $writer.Write($dimension)
        $writer.Write([byte]0)
        $writer.Write([byte]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length)
        $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
} finally { $writer.Dispose() }

$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $PSScriptRoot 'PAVIS.exe'
& $compiler /nologo /target:winexe /platform:x64 /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/win32icon:$ico" "/out:$exe" (Join-Path $PSScriptRoot 'PavisLauncher.cs')
if ($LASTEXITCODE -ne 0) { throw "PAVIS executable compilation failed ($LASTEXITCODE)." }


