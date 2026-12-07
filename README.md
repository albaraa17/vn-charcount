# vn-charcount (`vncc`)

Modular, engine-aware Japanese character counter for Visual Novels written in Rust—built for counting new or unindexed titles consistently with Jiten / JPDB / TMW conventions.

## Download (Windows)

Grab the latest standalone Windows binaries from [**GitHub Releases**](https://github.com/albaraa17/vn-charcount/releases/latest) (`vn-charcount-v0.1.0-windows-x64.zip`, or individual `vncc.exe` / `vncc-gui.exe`)—no Python or Rust runtime required:

- **`vncc-gui.exe`**: Standalone Windows `egui` desktop GUI with drag-and-drop, library scanning, per-group/per-file breakdowns, and CSV/JSON export.
- **`vncc.exe`**: Standalone CLI (`vncc count`, `vncc detect`, `vncc engines`, `vncc doctor`, `vncc version`).

> **Optional encrypted-archive fallback:** For games with custom archive encryption (e.g. `cxdec`, encrypted Qlie/YU-RIS `.pack`/`.ypf`), drop GARbro + [`GarbroCli.exe`](tools/garbro_cli/README.md) into `tools/garbro_cli/bin/garbro/` or point `VNCC_GARBRO_CONSOLE` / `VNCC_ARC_UNPACKER` to your unpacker.

## Workspace Crates

- **`crates/vncc-core`** ([MIT](LICENSE)): Reusable sync Rust library (`count_path`, `parse_path`, `detect_engines`, `list_engines`, `rayon` parallelism, `Arc<AtomicBool>` cancellation, progress callbacks, and `serde`-serializable `CountReport`).
- **`crates/vncc-cli`**: Standalone `vncc` CLI binary (`clap` + `comfy-table`).
- **`crates/vncc-gui`**: Standalone Windows `egui` / `eframe` desktop GUI (`vncc-gui`) with drag-and-drop, library scanning, sortable breakdowns, CSV/JSON export, Windows system Japanese font lookup, and an embedded SIL OFL fallback font (`BIZUDPGothic-Regular.ttf`).

## Features

- **4-Stage Pipeline**: Engine Fingerprinting → Archive Extraction → Engine-Aware Script Parsing → Canonical Counting.
- **21 Built-in Engines**:
  - `siglus` (native pure-Rust `Scene.pck` + `.dat` string-table/bytecode reader, with automatic `siglus-ssu` fallback for custom/packed keys), `artemis`, `tyrano`, `kirikiri_psb`, `kirikiri_kag`
  - `unity` (native pure-Rust `UnityFS`/`UnityWeb`/`UnityRaw` + `SerializedFile` `TextAsset` reader supporting Naninovel `.nani`, Utage CSV/TSV, JSON, and `#MesName` `.txt`)
  - `bgi`, `willplus`, `yuris`, `renpy`, `catsystem2`, `nscripter`, `lucasystem`, `qlie`
  - `majiro`, `leaf`, `softpal`, `typemoon`, `kogado`, `lightvn`, `ikura`
- **External Unpacker Fallback (`--unpacker`)**: Automatically falls back to `GARbro.Console` / batched [`GarbroCli`](tools/garbro_cli/README.md) (loading `Formats.dat` once per multi-archive game via `VNCC_GARBRO_CONSOLE` / `tools/garbro_cli`) or `arc_unpacker` (`VNCC_ARC_UNPACKER`), plus `siglus-ssu` when configured, for custom-encrypted archives.
- **`--from-extracted` Escape Hatch**: Run parsers directly on manually unpacked script folders (e.g. via GARbro GUI or `KrkrExtract`) for games with custom DRM or `cxdec`.
- **Canonical Counting Rules**: Counts Japanese dialogue, narration, and choices (kanji, kana, iteration marks, prolonged sound mark, and alphanumerics by default—disable with `--no-include-alnum`) while excluding speaker names, furigana/ruby, punctuation, whitespace, and non-story scripts.
- **High-Throughput Pipeline**: In-memory archive → parser fast path (skipping temporary disk writes on native engines), `zlib-rs` SIMD decompression, `rayon` multi-core parallelism across archive extraction and script parsing, and an 8 KB BMP kanji bitset (`KanjiSet`).

## Using `vncc-core` as a Library

Add `vncc-core` to your `Cargo.toml` via path or git dependency:

```toml
[dependencies]
vncc-core = { git = "https://github.com/albaraa17/vn-charcount" }
```

```rust
use std::path::Path;
use vncc_core::{count_path, CountOptions};

fn main() -> vncc_core::Result<()> {
    let report = count_path(Path::new(r"D:\VNs\SomeGame"), &CountOptions::new())?;
    println!("{} total={}", report.engine_id, report.total_chars);
    Ok(())
}
```

## Building from Source

Requires the Rust toolchain (`cargo`):

```powershell
# Run workspace tests
cargo test --workspace

# Build optimized release binaries (`target/release/vncc.exe` & `target/release/vncc-gui.exe`)
cargo build --release --workspace
# Or run:
.\packaging\build_exe.ps1

# Optional: install `vncc` globally on PATH
cargo install --path crates/vncc-cli
```

> **Note (PowerShell):** When running directly from `target\release\` without installing onto `PATH`, prefix the executable with `.\` (`.\vncc.exe count ...`).

## CLI Usage

```bash
# Auto-detect engine and count directly (uses in-memory fast path when supported)
vncc count "D:\VNs\SomeGame"

# Count with speaker names and extra/omake scripts included, or keep unpacked scripts on disk
vncc count "D:\VNs\SomeGame" -p with-speakers --include-extra
vncc count "D:\VNs\SomeGame" --keep-extracted "D:\temp\unpacked"

# Force external unpacker fallback (auto | native | garbro | arc_unpacker)
vncc count "D:\VNs\EncryptedGame" --unpacker auto

# Count from an already-unpacked script folder
vncc count "D:\VNs\unpacked_scripts" --engine siglus --from-extracted

# Show heuristic route/group and per-file breakdowns + samples
vncc count "D:\VNs\SomeGame" --by-group --by-file --top-files 25 --debug-sample 20

# Export structured report to JSON
vncc count "D:\VNs\SomeGame" --json report.json

# Fingerprint a VN directory without extracting
vncc detect "D:\VNs\SomeGame"

# List all supported engines, check tool availability, or print version
vncc engines
vncc doctor
vncc version
```

## Desktop GUI

Launch `vncc-gui` directly (or pass initial VN folders as arguments: `vncc-gui "D:\VNs\SomeGame"`).
