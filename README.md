# vn-charcount (`vncc`)

Modular, engine-aware Japanese character counter for Visual Novels—built for counting new or unindexed titles consistently with Jiten / JPDB / TMW conventions.

## Features

- **3-Stage Pipeline**: Engine Fingerprinting → Archive Extraction → Engine-Aware Script Parsing → Canonical Counting.
- **`--from-extracted` Escape Hatch**: Run parsers directly on manually unpacked script folders (e.g. via GARbro or `KrkrExtract`) for games with custom DRM or day-one `cxdec`.
- **Canonical Counting Rules**: Counts Japanese dialogue, narration, and choices (kanji, kana, iteration marks, prolonged sound mark) while excluding speaker names, furigana/ruby, punctuation, whitespace, and non-story scripts by default.
- **Audit Mode**: `--by-file` and `--debug-sample` surface per-file counts alongside sampled counted and skipped Japanese lines to catch missed macros or opcodes quickly.

## Installation

```bash
pip install -e .
```

Optional backends:

```bash
pip install -e ".[siglus,unity,pe]"
```

## Usage

```bash
# Auto-detect engine, unpack scripts to a temp dir, parse, and count
vncc count "D:\VNs\SomeGame"

# Count from an already-unpacked script folder
vncc count "D:\VNs\unpacked_scripts" --engine siglus --from-extracted

# Show per-file breakdown and sample counted/skipped Japanese lines
vncc count "D:\VNs\SomeGame" --by-file --debug-sample 20

# Export structured report to JSON
vncc count "D:\VNs\SomeGame" --json report.json

# Fingerprint a VN directory without extracting
vncc detect "D:\VNs\SomeGame"

# List supported engines and check external tool availability
vncc engines
vncc doctor
```
