use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use vncc_core::utils::scan::normalize_path;
use vncc_core::{CountOptions, CountProfile, CountReport, ProgressCallback, UnpackerMode};

pub const CSV_HEADERS: &[&str] = &[
    "Folder",
    "Path",
    "Status",
    "Engine ID",
    "Engine Name",
    "Profile",
    "Total Chars",
    "Main Chars",
    "Extra Chars",
    "Dialogue Chars",
    "Narration Chars",
    "Choice Chars",
    "Speaker Chars",
    "Unique Kanji",
    "Lines",
    "Skipped JP",
    "Elapsed (s)",
    "Warnings",
    "Error",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Counting,
    Done,
    Error,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Queued => "Queued",
            JobStatus::Counting => "Counting...",
            JobStatus::Done => "Done",
            JobStatus::Error => "Error",
            JobStatus::Cancelled => "Cancelled",
        }
    }

    pub fn sort_rank(self) -> u8 {
        match self {
            JobStatus::Counting => 0,
            JobStatus::Queued => 1,
            JobStatus::Done => 2,
            JobStatus::Error => 3,
            JobStatus::Cancelled => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuiOptions {
    pub engine_id: Option<String>,
    pub from_extracted: bool,
    pub profile: CountProfile,
    pub include_extra: bool,
    pub include_alnum: bool,
    pub unpacker: UnpackerMode,
    pub sample_size: usize,
}

impl Default for GuiOptions {
    fn default() -> Self {
        Self {
            engine_id: None,
            from_extracted: false,
            profile: CountProfile::Default,
            include_extra: false,
            include_alnum: true,
            unpacker: UnpackerMode::Auto,
            sample_size: 10,
        }
    }
}

impl GuiOptions {
    pub fn to_count_options(
        &self,
        cancel: Option<Arc<AtomicBool>>,
        progress: Option<ProgressCallback>,
    ) -> CountOptions {
        CountOptions {
            engine_id: self.engine_id.clone(),
            from_extracted: self.from_extracted,
            profile: self.profile,
            include_extra: self.include_extra,
            include_alnum: self.include_alnum,
            sample_size: self.sample_size,
            keep_extracted: None,
            unpacker: self.unpacker,
            cancel,
            progress,
        }
    }
}

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub job_id: usize,
    pub path: PathBuf,
    pub status: JobStatus,
    pub stage_text: String,
    pub report: Option<CountReport>,
    pub error: String,
    pub elapsed_seconds: Option<f64>,
}

impl JobRecord {
    pub fn new(job_id: usize, path: PathBuf) -> Self {
        Self {
            job_id,
            path,
            status: JobStatus::Queued,
            stage_text: String::new(),
            report: None,
            error: String::new(),
            elapsed_seconds: None,
        }
    }

    pub fn folder_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.path.to_string_lossy().into_owned())
    }
}

/// Format an unsigned integer with thousands comma separators (e.g. `1234567` -> `"1,234,567"`).
pub fn format_commas(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Return sorted immediate child directories under `parent_dir`, skipping dot-folders.
pub fn discover_child_vn_folders(parent_dir: &Path) -> Vec<PathBuf> {
    if !parent_dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(parent_dir) else {
        return Vec::new();
    };
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                return None;
            }
            let p = normalize_path(&e.path());
            p.is_dir().then_some(p)
        })
        .collect();
    children.sort_by_key(|p| {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
    });
    children
}

/// Normalize dropped files/folders into unique existing directories preserving order.
pub fn normalize_dropped_paths(raw_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_paths {
        let mut cand = normalize_path(raw);
        if cand.is_file() {
            if let Some(parent) = cand.parent() {
                cand = parent.to_path_buf();
            }
        }
        if !cand.is_dir() {
            continue;
        }
        let key = cand.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            unique.push(cand);
        }
    }
    unique
}

/// Write tracked job records and count metrics to UTF-8-with-BOM CSV.
pub fn export_reports_csv(records: &[JobRecord], out_path: &Path) -> std::io::Result<()> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut buf = Vec::from(b"\xEF\xBB\xBF".as_slice());
    {
        let mut wtr = csv::Writer::from_writer(&mut buf);
        wtr.write_record(CSV_HEADERS)?;
        for rec in records {
            let folder = rec.folder_name();
            let path_str = rec.path.to_string_lossy().into_owned();
            let status = rec.status.as_str().to_string();
            let elapsed = rec
                .elapsed_seconds
                .map(|s| format!("{s:.2}"))
                .unwrap_or_default();

            if let Some(rep) = &rec.report {
                wtr.write_record([
                    folder,
                    path_str,
                    status,
                    rep.engine_id.clone(),
                    rep.engine_name.clone(),
                    rep.profile.clone(),
                    rep.total_chars.to_string(),
                    rep.main_chars.to_string(),
                    rep.extra_chars.to_string(),
                    rep.dialogue_chars.to_string(),
                    rep.narration_chars.to_string(),
                    rep.choice_chars.to_string(),
                    rep.speaker_chars.to_string(),
                    rep.unique_kanji.to_string(),
                    rep.line_count.to_string(),
                    rep.skipped_jp_count.to_string(),
                    elapsed,
                    rep.warnings.join(" | "),
                    rec.error.clone(),
                ])?;
            } else {
                wtr.write_record([
                    folder,
                    path_str,
                    status,
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    elapsed,
                    String::new(),
                    rec.error.clone(),
                ])?;
            }
        }
        wtr.flush()?;
    }

    let mut fh = std::fs::File::create(out_path)?;
    fh.write_all(&buf)?;
    Ok(())
}

/// Write tracked job records and full `CountReport` payloads to indented UTF-8 JSON.
pub fn export_reports_json(records: &[JobRecord], out_path: &Path) -> std::io::Result<()> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let items: Vec<serde_json::Value> = records
        .iter()
        .map(|rec| {
            let rounded = rec.elapsed_seconds.map(|v| (v * 1000.0).round() / 1000.0);
            serde_json::json!({
                "folder": rec.folder_name(),
                "path": rec.path.to_string_lossy(),
                "status": rec.status.as_str(),
                "elapsed_seconds": rounded,
                "error": rec.error,
                "report": rec.report,
            })
        })
        .collect();
    let json_text = serde_json::to_string_pretty(&items)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    std::fs::write(out_path, json_text)
}

/// Format a multi-line human-readable summary for display and clipboard copy.
pub fn format_summary_text(rec: &JobRecord) -> String {
    let mut lines = vec![
        format!("Folder:   {}", rec.folder_name()),
        format!("Path:     {}", rec.path.display()),
        format!("Status:   {}", rec.status.as_str()),
    ];
    if let Some(secs) = rec.elapsed_seconds {
        lines.push(format!("Elapsed:  {secs:.2}s"));
    }

    if let Some(rep) = &rec.report {
        lines.extend([
            format!("Engine:   {} ({})", rep.engine_name, rep.engine_id),
            format!("Profile:  {}", rep.profile),
            String::new(),
            format!("Total Counted Characters: {}", format_commas(rep.total_chars)),
            format!("Main Story Characters:    {}", format_commas(rep.main_chars)),
            format!("Extra/System Characters:  {}", format_commas(rep.extra_chars)),
            format!("  Dialogue:               {}", format_commas(rep.dialogue_chars)),
            format!("  Narration:              {}", format_commas(rep.narration_chars)),
            format!("  Choices:                {}", format_commas(rep.choice_chars)),
        ]);
        if rep.speaker_chars > 0 {
            lines.push(format!(
                "  Speakers:               {}",
                format_commas(rep.speaker_chars)
            ));
        }
        lines.extend([
            format!("Unique Kanji:             {}", format_commas(rep.unique_kanji)),
            format!("Counted Lines:            {}", format_commas(rep.line_count)),
            format!("Skipped JP Snippets:      {}", format_commas(rep.skipped_jp_count)),
            format!("Parsed Files:             {}", format_commas(rep.file_counts.len())),
        ]);
        if !rep.warnings.is_empty() {
            lines.push(String::new());
            lines.push(format!("Warnings ({}):", rep.warnings.len()));
            for w in &rep.warnings {
                lines.push(format!("  - {w}"));
            }
        }
    }

    if !rec.error.is_empty() {
        lines.push(String::new());
        lines.push(format!("Error: {}", rec.error));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use vncc_core::FileCount;

    fn sample_report() -> CountReport {
        CountReport {
            engine_id: "artemis".to_string(),
            engine_name: "Artemis Engine".to_string(),
            input_path: r"D:\VNs\Sample".to_string(),
            profile: "default".to_string(),
            total_chars: 12345,
            main_chars: 12000,
            extra_chars: 345,
            dialogue_chars: 8000,
            narration_chars: 3900,
            choice_chars: 100,
            speaker_chars: 0,
            unique_kanji: 950,
            line_count: 600,
            file_counts: vec![FileCount {
                source_file: "01.ast".to_string(),
                chars: 12000,
                dialogue_chars: 8000,
                narration_chars: 3900,
                choice_chars: 100,
                speaker_chars: 0,
                lines: 600,
                is_extra: false,
            }],
            group_counts: Vec::new(),
            warnings: vec!["Minor warning".to_string()],
            skipped_jp_count: 4,
            sample_counted: Vec::new(),
            sample_skipped: Vec::new(),
        }
    }

    #[test]
    fn format_commas_handles_small_and_large_numbers() {
        assert_eq!(format_commas(0), "0");
        assert_eq!(format_commas(999), "999");
        assert_eq!(format_commas(1000), "1,000");
        assert_eq!(format_commas(1599649), "1,599,649");
    }

    #[test]
    fn discover_and_normalize_folders_skip_dotfiles_and_deduplicate() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("AlphaVN")).unwrap();
        std::fs::create_dir_all(root.join("betaVN")).unwrap();
        std::fs::create_dir_all(root.join(".hidden")).unwrap();
        std::fs::write(root.join("AlphaVN/file.txt"), b"x").unwrap();

        let children = discover_child_vn_folders(root);
        let names: Vec<_> = children
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["AlphaVN", "betaVN"]);

        let dropped = normalize_dropped_paths(&[
            root.join("AlphaVN/file.txt"),
            root.join("AlphaVN"),
            root.join("betaVN"),
            root.join("missing"),
        ]);
        assert_eq!(dropped.len(), 2);
        assert_eq!(dropped[0].file_name().unwrap(), "AlphaVN");
        assert_eq!(dropped[1].file_name().unwrap(), "betaVN");
    }

    #[test]
    fn export_csv_json_and_summary_formatting() {
        let tmp = TempDir::new().unwrap();
        let mut rec1 = JobRecord::new(1, tmp.path().join("GameOne"));
        rec1.status = JobStatus::Done;
        rec1.report = Some(sample_report());
        rec1.elapsed_seconds = Some(1.234);

        let mut rec2 = JobRecord::new(2, tmp.path().join("GameErr"));
        rec2.status = JobStatus::Error;
        rec2.error = "No engine detected".to_string();
        rec2.elapsed_seconds = Some(0.1);

        let csv_path = tmp.path().join("out/report.csv");
        let json_path = tmp.path().join("out/report.json");
        export_reports_csv(&[rec1.clone(), rec2.clone()], &csv_path).unwrap();
        export_reports_json(&[rec1.clone(), rec2.clone()], &json_path).unwrap();

        let csv_bytes = std::fs::read(&csv_path).unwrap();
        assert!(csv_bytes.starts_with(b"\xEF\xBB\xBF"));
        let csv_text = std::str::from_utf8(&csv_bytes[3..]).unwrap();
        assert!(csv_text.contains("Folder,Path,Status,Engine ID"));
        assert!(csv_text.contains("GameOne"));
        assert!(csv_text.contains("12345"));
        assert!(csv_text.contains("No engine detected"));

        let json_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(json_val.as_array().unwrap().len(), 2);
        assert_eq!(json_val[0]["report"]["total_chars"], 12345);
        assert_eq!(json_val[1]["status"], "Error");

        let summary = format_summary_text(&rec1);
        assert!(summary.contains("12,345"));
        assert!(summary.contains("Artemis Engine (artemis)"));
        assert!(summary.contains("Minor warning"));
    }
}
