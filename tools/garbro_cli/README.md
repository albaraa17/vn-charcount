# GARbro CLI Shim (`GarbroCli`)

Optional `.NET` helper that lets `vncc` call GARbro's `GameRes.dll` (and its `GameData\Formats.dat` game-key database) headlessly when `--unpacker auto` or `--unpacker garbro` hits an encrypted archive.

## Build & Configure

```powershell
# 1. Build the shim (requires .NET 8 SDK on PATH)
dotnet build tools\garbro_cli\GarbroCli.csproj -c Release

# 2. Point VNCC_GARBRO_DIR to your existing GARbro GUI folder (where GameRes.dll lives)
$env:VNCC_GARBRO_DIR = "C:\Tools\GARbro"

# 3. Point VNCC_GARBRO_CONSOLE to the built executable (or drop it on PATH)
$env:VNCC_GARBRO_CONSOLE = "$PWD\tools\garbro_cli\bin\Release\net8.0-windows\GarbroCli.exe"

# 4. Verify in vncc
vncc doctor
```
