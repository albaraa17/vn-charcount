$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    foreach ($BinName in @("vncc.exe", "vncc-gui.exe")) {
        $BinPath = Join-Path $RepoRoot "target\release\$BinName"
        if (-not (Test-Path $BinPath)) {
            throw "Expected release binary not found at $BinPath"
        }
        $Info = Get-Item $BinPath
        $SizeMB = [math]::Round($Info.Length / 1MB, 2)
        Write-Host "Built release binary: $($Info.FullName) ($SizeMB MB, $($Info.Length) bytes)"
    }
}
finally {
    Pop-Location
}
