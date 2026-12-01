# vn-charcount (`vncc`)

Modular, engine-aware Japanese character counter for Visual Novels—built for counting new or unindexed titles consistently with Jiten / JPDB / TMW conventions.

## Features

- **3-Stage Pipeline**: Engine Fingerprinting → Archive Extraction → Engine-Aware Script Parsing → Canonical Counting.
- **21 Supported Engines**:
  - **Phase 1 (MVP):** `siglus`, `artemis`, `tyrano`, `kirikiri_psb`, `kirikiri_kag`
  - **Phase 2 (Gap Fillers):** `unity`, `bgi`, `willplus`, `yuris`
  - **Phase 3 (Long Tail):** `renpy`, `catsystem2`, `nscripter`, `lucasystem`, `qlie`
  - **Phase 6 (Library Additions):** `majiro`, `leaf`, `softpal`, `typemoon`, `kogado`, `lightvn`
  - **Phase 13 (D.O. / IKURA):** `ikura` (`SM2MPX10` / `.ISF` / `SECRETFILTER100a`)
- **External Unpacker Fallback (`--unpacker`)**: Automatically falls back to `GARbro.Console` (via `VNCC_GARBRO_CONSOLE` / [`tools/garbro_cli`](tools/garbro_cli/README.md)) or `arc_unpacker` (via `VNCC_ARC_UNPACKER`) when native extraction hits encrypted or custom-compressed archives.
- **`--from-extracted` Escape Hatch**: Run parsers directly on manually unpacked script folders (e.g. via GARbro GUI or `KrkrExtract`) for games with custom DRM or `cxdec`.
- **Canonical Counting Rules**: Counts Japanese dialogue, narration, and choices (kanji, kana, iteration marks, prolonged sound mark, and alphanumerics by default—disable with `--no-include-alnum`) while excluding speaker names, furigana/ruby, punctuation, whitespace, and non-story scripts.
- **Multi-Core Acceleration**: Parallelizes decompression and parsing across CPU cores (via `ProcessPoolExecutor` and sharded `siglus-ssu` workers) with deterministic ordering.
- **Optional PySide6 Desktop GUI**: Launch with `vncc gui` or windowless `vncc-gui` for folder drag-and-drop, full library scanning, sortable breakdowns, and CSV/JSON export.
- **Audit Mode**: `--by-file` and `--debug-sample` surface per-file counts alongside sampled counted and skipped Japanese lines.

## Installation

```bash
pip install -e .
```

Optional backends and desktop GUI:

```bash
pip install -e ".[siglus,unity,pe,gui]"
```

## Usage

```bash
# Auto-detect engine, unpack scripts to a temp dir, parse, and count
vncc count "D:\VNs\SomeGame"

# Force external unpacker fallback (auto | native | garbro | arc_unpacker)
vncc count "D:\VNs\EncryptedGame" --unpacker auto

# Count from an already-unpacked script folder
vncc count "D:\VNs\unpacked_scripts" --engine siglus --from-extracted

# Show per-file breakdown and sample counted/skipped Japanese lines
vncc count "D:\VNs\SomeGame" --by-file --debug-sample 20

# Export structured report to JSON
vncc count "D:\VNs\SomeGame" --json report.json

# Fingerprint a VN directory without extracting
vncc detect "D:\VNs\SomeGame"

# List all supported engines and check tool availability
vncc engines
vncc doctor

# Launch the desktop GUI (or run windowless `vncc-gui`)
vncc gui
vncc gui "D:\VNs\SomeGame"
```

## Building Standalone `.exe`

To bundle a portable single-file Windows executable (`dist\vncc-gui.exe`):

```powershell
pip install -e ".[gui,build]"
.\packaging\build_exe.ps1
```
