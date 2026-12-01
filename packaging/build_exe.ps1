$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    python -m PyInstaller --noconfirm --clean packaging/vncc_gui.spec
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    $OutExe = Join-Path $RepoRoot "dist\vncc-gui.exe"
    if (-not (Test-Path $OutExe)) {
        throw "Expected executable not found at $OutExe"
    }

    $Info = Get-Item $OutExe
    $SizeMB = [math]::Round($Info.Length / 1MB, 2)
    Write-Host "Built standalone executable: $($Info.FullName) ($SizeMB MB, $($Info.Length) bytes)"
}
finally {
    Pop-Location
}
