use clap::{Args, Parser, Subcommand};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Attribute, Cell, Color, ContentArrangement, Table};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process;

use vncc_core::extractors::get_external_unpacker_statuses;
use vncc_core::{
    count_path, detect_engines, list_engines, CountOptions, CountProfile, UnpackerMode,
};

#[derive(Parser)]
#[command(
    name = "vncc",
    version,
    about = "Modular, engine-aware Japanese character counter for Visual Novels."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show vn-charcount version
    Version,
    /// List all registered VN engine plugins
    Engines,
    /// Fingerprint a VN directory and list matching engines
    Detect {
        /// Path to the Visual Novel directory
        path: PathBuf,
    },
    /// Check availability of external unpackers and helper tools
    Doctor,
    /// Count Japanese characters in a Visual Novel or extracted script directory
    Count(CountArgs),
}

#[derive(Args)]
struct CountArgs {
    /// VN folder or extracted scripts folder
    path: PathBuf,

    /// Override engine detection with explicit engine ID
    #[arg(short, long)]
    engine: Option<String>,

    /// Treat PATH as an already-unpacked script folder and skip extraction
    #[arg(long)]
    from_extracted: bool,

    /// Counting rule preset: default, with-speakers, or raw
    #[arg(short, long, default_value = "default")]
    profile: String,

    /// Include scripts flagged as extra/omake/debug/system in total_chars
    #[arg(long)]
    include_extra: bool,

    /// Exclude ASCII/fullwidth letters and digits (default includes alphanumerics)
    #[arg(long)]
    no_include_alnum: bool,

    /// Print per-file character breakdown
    #[arg(long)]
    by_file: bool,

    /// Print heuristic per-route / per-section character breakdown
    #[arg(long)]
    by_group: bool,

    /// Max files shown with --by-file (0 = show all)
    #[arg(long, default_value_t = 25)]
    top_files: usize,

    /// Show N sampled counted lines and skipped Japanese lines
    #[arg(long, default_value_t = 0)]
    debug_sample: usize,

    /// Write full JSON CountReport to this file path
    #[arg(long = "json")]
    json_out: Option<PathBuf>,

    /// Extract archives into this directory instead of a temporary directory
    #[arg(long)]
    keep_extracted: Option<PathBuf>,

    /// Extraction backend: auto, native, garbro, or arc_unpacker
    #[arg(long, default_value = "auto")]
    unpacker: String,
}

fn fmt_num(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn make_table(headers: &[&str]) -> Table {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(
        headers
            .iter()
            .map(|h| Cell::new(*h).add_attribute(Attribute::Bold)),
    );
    table
}

fn cmd_engines() {
    let mut table = make_table(&["Engine ID", "Display Name"]);
    for plugin in list_engines() {
        table.add_row(vec![
            Cell::new(plugin.engine_id()).fg(Color::Cyan),
            Cell::new(plugin.display_name()),
        ]);
    }
    println!("Registered VN Engines\n{table}");
}

fn cmd_detect(path: PathBuf) {
    let matches = match detect_engines(&path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    };
    if matches.is_empty() {
        println!("No supported VN engine detected in: {}", path.display());
        process::exit(1);
    }

    let mut table = make_table(&["Engine ID", "Name", "Confidence", "Reason"]);
    for m in &matches {
        table.add_row(vec![
            Cell::new(&m.engine_id).fg(Color::Cyan),
            Cell::new(&m.display_name),
            Cell::new(format!("{:.2}", m.confidence)).fg(Color::Green),
            Cell::new(&m.reason),
        ]);
    }
    println!("Engine Detection: {}\n{table}", path.display());

    for m in &matches {
        for w in &m.warnings {
            println!("Warning ({}): {w}", m.engine_id);
        }
    }
}

fn cmd_doctor() {
    let mut table = make_table(&["Component", "Status", "Location / Note"]);
    let mut seen_tools = HashSet::new();

    for plugin in list_engines() {
        for ts in plugin.check_tools() {
            if !seen_tools.insert(ts.name.clone()) {
                continue;
            }
            let status = if ts.available {
                Cell::new("available").fg(Color::Green)
            } else {
                Cell::new("missing (optional)").fg(Color::Yellow)
            };
            let loc = ts.path.unwrap_or(ts.note);
            table.add_row(vec![
                Cell::new(format!("{}:{}", plugin.engine_id(), ts.name)).fg(Color::Cyan),
                status,
                Cell::new(loc),
            ]);
        }
    }

    for ts in get_external_unpacker_statuses() {
        if !seen_tools.insert(ts.name.clone()) {
            continue;
        }
        let status = if ts.available {
            Cell::new("available").fg(Color::Green)
        } else {
            Cell::new("not found").fg(Color::DarkGrey)
        };
        let loc = ts.path.unwrap_or(ts.note);
        table.add_row(vec![
            Cell::new(format!("external:{}", ts.name)).fg(Color::Cyan),
            status,
            Cell::new(loc),
        ]);
    }

    println!("vncc Dependency Check\n{table}");
}

fn cmd_count(args: CountArgs) {
    let Some(profile) = CountProfile::parse(&args.profile) else {
        eprintln!(
            "Error: Invalid profile '{}'. Choose from: default, with-speakers, raw",
            args.profile
        );
        process::exit(2);
    };
    let Some(unpacker) = UnpackerMode::parse(&args.unpacker) else {
        eprintln!(
            "Error: Invalid unpacker '{}'. Choose from: auto, native, garbro, arc_unpacker",
            args.unpacker
        );
        process::exit(2);
    };

    let options = CountOptions {
        engine_id: args.engine,
        from_extracted: args.from_extracted,
        profile,
        include_extra: args.include_extra,
        include_alnum: !args.no_include_alnum,
        sample_size: args.debug_sample,
        keep_extracted: args.keep_extracted,
        unpacker,
        cancel: None,
        progress: None,
    };

    let report = match count_path(&args.path, &options) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    };

    let mut summary = make_table(&["Metric", "Value"]);
    summary.add_row(vec![
        Cell::new("Engine").fg(Color::Cyan),
        Cell::new(format!("{} ({})", report.engine_name, report.engine_id)),
    ]);
    summary.add_row(vec![
        Cell::new("Profile").fg(Color::Cyan),
        Cell::new(&report.profile),
    ]);
    summary.add_row(vec![
        Cell::new("Total Counted Characters").fg(Color::Cyan),
        Cell::new(fmt_num(report.total_chars)).add_attribute(Attribute::Bold),
    ]);
    summary.add_row(vec![
        Cell::new("Main Story Characters").fg(Color::Cyan),
        Cell::new(fmt_num(report.main_chars)),
    ]);
    summary.add_row(vec![
        Cell::new("Extra/System Characters").fg(Color::Cyan),
        Cell::new(fmt_num(report.extra_chars)),
    ]);
    summary.add_row(vec![
        Cell::new("  Dialogue").fg(Color::Cyan),
        Cell::new(fmt_num(report.dialogue_chars)),
    ]);
    summary.add_row(vec![
        Cell::new("  Narration").fg(Color::Cyan),
        Cell::new(fmt_num(report.narration_chars)),
    ]);
    summary.add_row(vec![
        Cell::new("  Choices").fg(Color::Cyan),
        Cell::new(fmt_num(report.choice_chars)),
    ]);
    if report.speaker_chars > 0 {
        summary.add_row(vec![
            Cell::new("  Speakers").fg(Color::Cyan),
            Cell::new(fmt_num(report.speaker_chars)),
        ]);
    }
    summary.add_row(vec![
        Cell::new("Unique Kanji").fg(Color::Cyan),
        Cell::new(fmt_num(report.unique_kanji)),
    ]);
    summary.add_row(vec![
        Cell::new("Counted Lines").fg(Color::Cyan),
        Cell::new(fmt_num(report.line_count)),
    ]);
    summary.add_row(vec![
        Cell::new("Skipped JP Snippets").fg(Color::Cyan),
        Cell::new(fmt_num(report.skipped_jp_count)),
    ]);

    println!("VN Character Count ({})\n{summary}", report.engine_name);

    for w in &report.warnings {
        println!("Warning: {w}");
    }

    if args.by_group {
        if report.group_counts.is_empty() {
            println!("No route/section grouping detected for this title.");
        } else {
            let mut gtable = make_table(&[
                "Group",
                "Files",
                "Chars",
                "Share",
                "Dialogue",
                "Narration",
                "Lines",
                "Top Speakers",
            ]);
            for gc in &report.group_counts {
                gtable.add_row(vec![
                    Cell::new(&gc.group_name).fg(Color::Cyan),
                    Cell::new(fmt_num(gc.files)),
                    Cell::new(fmt_num(gc.chars)),
                    Cell::new(format!("{:.1}%", gc.share_pct)),
                    Cell::new(fmt_num(gc.dialogue_chars)),
                    Cell::new(fmt_num(gc.narration_chars)),
                    Cell::new(fmt_num(gc.lines)),
                    Cell::new(gc.top_speakers.join(", ")),
                ]);
            }
            println!("\nEstimated Route / Section Breakdown\n{gtable}");
        }
    }

    if args.by_file && !report.file_counts.is_empty() {
        let mut ftable = make_table(&["File", "Chars", "Lines", "Extra"]);
        let shown: &[_] = if args.top_files == 0 {
            &report.file_counts
        } else {
            &report.file_counts[..report.file_counts.len().min(args.top_files)]
        };
        for fc in shown {
            ftable.add_row(vec![
                Cell::new(&fc.source_file).fg(Color::Cyan),
                Cell::new(fmt_num(fc.chars)),
                Cell::new(fmt_num(fc.lines)),
                Cell::new(if fc.is_extra { "yes" } else { "" }),
            ]);
        }
        println!("\nPer-File Breakdown\n{ftable}");
        if args.top_files > 0 && report.file_counts.len() > args.top_files {
            println!(
                "Showing top {} of {} files. Use --top-files 0 to show all.",
                args.top_files,
                report.file_counts.len()
            );
        }
    }

    if args.debug_sample > 0 {
        if !report.sample_counted.is_empty() {
            println!("\nSample Counted Lines:");
            for item in &report.sample_counted {
                let spk = item
                    .speaker
                    .as_deref()
                    .map_or(String::new(), |s| format!("[{s}] "));
                let kind_str = serde_json::to_string(&item.kind)
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string();
                println!("  ({} | {}) {}{}", item.file, kind_str, spk, item.text);
            }
        }
        if !report.sample_skipped.is_empty() {
            println!("\nSample Skipped JP Snippets:");
            for item in &report.sample_skipped {
                println!("  ({} | {}) {}", item.file, item.reason, item.text);
            }
        }
    }

    if let Some(json_path) = args.json_out {
        if let Some(parent) = json_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    eprintln!("Error creating JSON parent directory: {e}");
                    process::exit(1);
                }
            }
        }
        match serde_json::to_string_pretty(&report) {
            Ok(serialized) => {
                if let Err(e) = std::fs::write(&json_path, serialized) {
                    eprintln!("Error writing {}: {e}", json_path.display());
                    process::exit(1);
                }
                println!("Saved JSON report to {}", json_path.display());
            }
            Err(e) => {
                eprintln!("Error serializing JSON: {e}");
                process::exit(1);
            }
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => println!("vn-charcount {}", env!("CARGO_PKG_VERSION")),
        Commands::Engines => cmd_engines(),
        Commands::Detect { path } => cmd_detect(path),
        Commands::Doctor => cmd_doctor(),
        Commands::Count(args) => cmd_count(args),
    }
}
