# Generates installer/wizard-large.bmp and installer/wizard-small.bmp —
# the Inno Setup "modern" wizard's WizardImageFile / WizardSmallImageFile
# branding images — instead of Inno's default abstract blue graphic. The
# banner background is sampled from icon.png's own corner pixel rather
# than hardcoded: icon.png (see icons/make-icon-from-source.ps1) already
# ships as a flat-background square, not transparent artwork, so drawing
# it over a *different* generated background here would show as a visible
# mismatched box around it. Matching backgrounds means the icon drops in
# seamlessly - the mark's own gradient supplies the visual interest, no
# separate glow/gradient needed behind it. Not run by ISCC or the
# installer itself - a one-off asset generator; its output BMPs are
# committed and referenced directly from Axion-Setup.iss. Re-run manually
# after changing the source icon: pwsh -File installer/make-wizard-images.ps1
using namespace System.Drawing
using namespace System.Drawing.Drawing2D
using namespace System.Drawing.Imaging

Add-Type -AssemblyName System.Drawing.Common

$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$IconPath = Join-Path $RepoRoot "crates\heip-gui\icons\icon.png"
$OutDir = $PSScriptRoot

$InkDim = [Color]::FromArgb(150, 148, 168)

function New-Banner([int]$w, [int]$h, [string]$outPath, [double]$iconFrac, [double]$iconYFrac, [bool]$withWordmark) {
    $icon = [Image]::FromFile($IconPath)
    $bgColor = ([Bitmap]$icon).GetPixel(2, 2)

    $bmp = New-Object Bitmap($w, $h, [PixelFormat]::Format24bppRgb)
    $g = [Graphics]::FromImage($bmp)
    $g.SmoothingMode = [SmoothingMode]::AntiAlias
    $g.InterpolationMode = [InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [PixelOffsetMode]::HighQuality

    $bgBrush = New-Object SolidBrush($bgColor)
    $g.FillRectangle($bgBrush, 0, 0, $w, $h)
    $bgBrush.Dispose()

    $iconSize = [int]($w * $iconFrac)
    $iconX = [int](($w - $iconSize) / 2)
    $iconY = [int]($h * $iconYFrac)
    $g.DrawImage($icon, $iconX, $iconY, $iconSize, $iconSize)
    $icon.Dispose()

    if ($withWordmark) {
        $titleFont = New-Object Font("Segoe UI", 15, [FontStyle]::Bold, [GraphicsUnit]::Pixel)
        $subFont = New-Object Font("Segoe UI", 10, [FontStyle]::Regular, [GraphicsUnit]::Pixel)
        $whiteBrush = New-Object SolidBrush([Color]::White)
        $dimBrush = New-Object SolidBrush($InkDim)
        $fmt = New-Object StringFormat
        $fmt.Alignment = [StringAlignment]::Center

        $titleY = $iconY + $iconSize + 18
        $subY = $titleY + 24
        $g.DrawString("A X I O N", $titleFont, $whiteBrush, (New-Object RectangleF(0, $titleY, $w, 24)), $fmt)
        $g.DrawString("HEIP  ·  Setup", $subFont, $dimBrush, (New-Object RectangleF(0, $subY, $w, 20)), $fmt)

        $titleFont.Dispose(); $subFont.Dispose(); $whiteBrush.Dispose(); $dimBrush.Dispose(); $fmt.Dispose()
    }

    $g.Dispose()
    $bmp.Save($outPath, [ImageFormat]::Bmp)
    $bmp.Dispose()
    Write-Host "wrote $outPath ($w x $h)"
}

New-Banner -w 164 -h 314 -outPath (Join-Path $OutDir "wizard-large.bmp") -iconFrac 0.62 -iconYFrac 0.16 -withWordmark $true
New-Banner -w 55 -h 58 -outPath (Join-Path $OutDir "wizard-small.bmp") -iconFrac 0.8 -iconYFrac 0.1 -withWordmark $false
