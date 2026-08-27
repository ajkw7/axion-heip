# Rebuilds every icon asset in this folder from a single square source
# image containing the Axion "A" mark, optionally with a wordmark band
# below it (e.g. an "AXION" lockup) that a 16-30px taskbar icon can't
# render legibly anyway. Auto-detects the mark's bounding box against the
# source's own background color (scanning only the upper portion, so the
# wordmark band never gets pulled in), then composes it centered with
# generous padding onto a fresh square canvas at that same background
# color before resampling down to every target size - rather than cropping
# straight out of the source, which for a typical logo lockup leaves too
# little room between the mark and the wordmark band to pad the icon
# symmetrically.
#
# Not run by cargo/tauri - a one-off asset generator; its PNG/ICO output
# is committed and referenced directly from tauri.conf.json. Re-run after
# swapping the source art:
#   pwsh -File crates/heip-gui/icons/make-icon-from-source.ps1 -SourcePath <path-to-square-png>
using namespace System.Drawing
using namespace System.Drawing.Drawing2D
using namespace System.Drawing.Imaging

param(
    [Parameter(Mandatory = $true)]
    [string]$SourcePath,
    # Fraction of the wordmark-free search band (from the top) to scan for
    # the mark's bounding box. Tune down if a source image's wordmark sits
    # higher, up if the mark itself extends lower.
    [double]$MarkSearchFraction = 0.68,
    # How much of the final canvas width the mark's longer side should
    # fill - the usual ~70% "icon glyph with breathing room" convention.
    [double]$MarkFillFraction = 0.72
)

Add-Type -AssemblyName System.Drawing.Common

$IconDir = $PSScriptRoot
$CanvasSize = 1024

$src = [Bitmap]::FromFile($SourcePath)
if ($src.Width -ne $src.Height) {
    Write-Warning "source is $($src.Width)x$($src.Height), not square - bounding-box detection assumes a roughly square lockup"
}
$w = $src.Width
$h = $src.Height

# Background color sampled from a corner, not hardcoded - works for any
# solid-background source without editing this script.
$bgColor = $src.GetPixel(2, 2)
$bgSum = [int]$bgColor.R + [int]$bgColor.G + [int]$bgColor.B

$rect = New-Object Rectangle(0, 0, $w, $h)
$bd = $src.LockBits($rect, [ImageLockMode]::ReadOnly, [PixelFormat]::Format24bppRgb)
$bytes = New-Object byte[] ($bd.Stride * $h)
[System.Runtime.InteropServices.Marshal]::Copy($bd.Scan0, $bytes, 0, $bytes.Length)
$src.UnlockBits($bd)

$searchMaxY = [int]($h * $MarkSearchFraction)
$minX = $w; $maxX = 0; $minY = $h; $maxY = 0
for ($y = 0; $y -lt $searchMaxY; $y++) {
    $row = $y * $bd.Stride
    for ($x = 0; $x -lt $w; $x++) {
        $i = $row + $x * 3
        $sum = [int]$bytes[$i] + [int]$bytes[$i + 1] + [int]$bytes[$i + 2]
        if ([Math]::Abs($sum - $bgSum) -gt 24) {
            if ($x -lt $minX) { $minX = $x }
            if ($x -gt $maxX) { $maxX = $x }
            if ($y -lt $minY) { $minY = $y }
            if ($y -gt $maxY) { $maxY = $y }
        }
    }
}
if ($maxX -le $minX -or $maxY -le $minY) {
    throw "couldn't find any non-background content in the top $($MarkSearchFraction * 100)% of $SourcePath - adjust -MarkSearchFraction"
}

# A few px of slack around the detected bbox so anti-aliased edge pixels
# just under the background-difference threshold aren't clipped.
$slack = 6
$minX = [Math]::Max(0, $minX - $slack)
$minY = [Math]::Max(0, $minY - $slack)
$maxX = [Math]::Min($w, $maxX + $slack)
$maxY = [Math]::Min($h, $maxY + $slack)
$markW = $maxX - $minX
$markH = $maxY - $minY
Write-Host "detected mark bbox: x=[$minX,$maxX] y=[$minY,$maxY] ($($markW)x$($markH)), bg=rgb($($bgColor.R),$($bgColor.G),$($bgColor.B))"

$scale = ($CanvasSize * $MarkFillFraction) / [Math]::Max($markW, $markH)
$destW = $markW * $scale
$destH = $markH * $scale
$destX = ($CanvasSize - $destW) / 2
$destY = ($CanvasSize - $destH) / 2

$master = New-Object Bitmap($CanvasSize, $CanvasSize, [PixelFormat]::Format24bppRgb)
$g = [Graphics]::FromImage($master)
$g.SmoothingMode = [SmoothingMode]::AntiAlias
$g.InterpolationMode = [InterpolationMode]::HighQualityBicubic
$g.PixelOffsetMode = [PixelOffsetMode]::HighQuality
$g.CompositingQuality = [CompositingQuality]::HighQuality
$bgBrush = New-Object SolidBrush($bgColor)
$g.FillRectangle($bgBrush, 0, 0, $CanvasSize, $CanvasSize)
$bgBrush.Dispose()

$srcRect = New-Object Rectangle($minX, $minY, $markW, $markH)
$destRect = New-Object RectangleF($destX, $destY, $destW, $destH)
$g.DrawImage($src, $destRect, $srcRect, [GraphicsUnit]::Pixel)
$g.Dispose()
$src.Dispose()

function Get-Resized([Bitmap]$Src, [int]$Size) {
    $bmp = New-Object Bitmap($Size, $Size, [PixelFormat]::Format24bppRgb)
    $g = [Graphics]::FromImage($bmp)
    $g.SmoothingMode = [SmoothingMode]::AntiAlias
    $g.InterpolationMode = [InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [CompositingQuality]::HighQuality
    $g.DrawImage($Src, 0, 0, $Size, $Size)
    $g.Dispose()
    return $bmp
}

function Save-Png([Bitmap]$Src, [int]$Size, [string]$Path) {
    $bmp = Get-Resized $Src $Size
    $bmp.Save($Path, [ImageFormat]::Png)
    $bmp.Dispose()
    Write-Host "wrote $Path ($Size x $Size)"
}

# Windows 10/11 (this app's only Windows target) accepts PNG-compressed
# entries at every ICO size, not just the 256px one old BMP-DIB-based
# icons needed PNG for (a byte-sized DIB header field can't express 256) -
# so every entry here is just a PNG blob, no raw DIB encoding required.
function New-IcoFile([Bitmap]$Src, [int[]]$Sizes, [string]$OutPath) {
    $images = foreach ($s in $Sizes) {
        $bmp = Get-Resized $Src $s
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [ImageFormat]::Png)
        [PSCustomObject]@{ Size = $s; Bytes = $ms.ToArray() }
        $ms.Dispose()
        $bmp.Dispose()
    }

    $fs = New-Object System.IO.FileStream($OutPath, [System.IO.FileMode]::Create)
    $bw = New-Object System.IO.BinaryWriter($fs)
    $bw.Write([UInt16]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]$images.Count)
    $offset = 6 + 16 * $images.Count
    foreach ($img in $images) {
        $wByte = if ($img.Size -ge 256) { 0 } else { $img.Size }
        $bw.Write([byte]$wByte)
        $bw.Write([byte]$wByte)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([UInt16]1)
        $bw.Write([UInt16]32)
        $bw.Write([UInt32]$img.Bytes.Length)
        $bw.Write([UInt32]$offset)
        $offset += $img.Bytes.Length
    }
    foreach ($img in $images) {
        $bw.Write($img.Bytes)
    }
    $bw.Flush()
    $bw.Close()
    $fs.Close()
    Write-Host "wrote $OutPath ($($images.Count) sizes)"
}

Save-Png $master 512 (Join-Path $IconDir "icon.png")
Save-Png $master 128 (Join-Path $IconDir "128x128.png")
Save-Png $master 256 (Join-Path $IconDir "128x128@2x.png")
Save-Png $master 32 (Join-Path $IconDir "32x32.png")
Save-Png $master 30 (Join-Path $IconDir "Square30x30Logo.png")
Save-Png $master 44 (Join-Path $IconDir "Square44x44Logo.png")
Save-Png $master 50 (Join-Path $IconDir "StoreLogo.png")
Save-Png $master 71 (Join-Path $IconDir "Square71x71Logo.png")
Save-Png $master 89 (Join-Path $IconDir "Square89x89Logo.png")
Save-Png $master 107 (Join-Path $IconDir "Square107x107Logo.png")
Save-Png $master 142 (Join-Path $IconDir "Square142x142Logo.png")
Save-Png $master 150 (Join-Path $IconDir "Square150x150Logo.png")
Save-Png $master 284 (Join-Path $IconDir "Square284x284Logo.png")
Save-Png $master 310 (Join-Path $IconDir "Square310x310Logo.png")

New-IcoFile $master @(16, 24, 32, 48, 64, 256) (Join-Path $IconDir "icon.ico")

$master.Dispose()
