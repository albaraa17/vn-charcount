# GARbro CLI Shim (`GarbroCli`)

Optional `.NET Framework 4.8` helper that lets `vncc` call GARbro's `GameRes.dll` (and its `GameData\Formats.dat` game-key database) headlessly when `--unpacker auto` or `--unpacker garbro` hits an encrypted archive. Supports both single-archive (`x -o <out> <arc>`) and multi-archive batch mode (`batch <manifest.tsv>`), loading `Formats.dat` once per invocation.

## Build & Configure (with GARbro Mod)

1. Extract GARbro (e.g., `GARbro-Mod-1.0.2.3.zip`) into `tools\garbro_cli\bin\garbro\`.
2. Compile `GarbroCli.exe` directly against `GameRes.dll` using Windows' built-in `.NET Framework 4.8` compiler:

```powershell
$gdir = "$PWD\tools\garbro_cli\bin\garbro"
& "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" `
  /nologo /platform:x64 /optimize+ `
  /reference:"$gdir\GameRes.dll" `
  /out:"$gdir\GarbroCli.exe" `
  "$PWD\tools\garbro_cli\Program.cs"
```

3. Verify detection in `vncc` (no extra environment variables are required when `GarbroCli.exe` sits alongside `GameRes.dll` under `tools\garbro_cli\bin\garbro\`):

```powershell
vncc doctor
```

If you keep your GARbro folder elsewhere, set `$env:VNCC_GARBRO_DIR` to the folder containing `GameRes.dll` and `$env:VNCC_GARBRO_CONSOLE` to `GarbroCli.exe`.
