use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnitKind {
    Dialogue,
    Narration,
    Choice,
    Speaker,
    Ui,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CountProfile {
    #[default]
    Default,
    WithSpeakers,
    Raw,
}

impl CountProfile {
    pub const ALL: &'static [CountProfile] = &[
        CountProfile::Default,
        CountProfile::WithSpeakers,
        CountProfile::Raw,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CountProfile::Default => "default",
            CountProfile::WithSpeakers => "with-speakers",
            CountProfile::Raw => "raw",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "default" => Some(CountProfile::Default),
            "with-speakers" => Some(CountProfile::WithSpeakers),
            "raw" => Some(CountProfile::Raw),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpackerMode {
    #[default]
    Auto,
    Native,
    Garbro,
    ArcUnpacker,
}

impl UnpackerMode {
    pub const ALL: &'static [UnpackerMode] = &[
        UnpackerMode::Auto,
        UnpackerMode::Native,
        UnpackerMode::Garbro,
        UnpackerMode::ArcUnpacker,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            UnpackerMode::Auto => "auto",
            UnpackerMode::Native => "native",
            UnpackerMode::Garbro => "garbro",
            UnpackerMode::ArcUnpacker => "arc_unpacker",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(UnpackerMode::Auto),
            "native" => Some(UnpackerMode::Native),
            "garbro" => Some(UnpackerMode::Garbro),
            "arc_unpacker" => Some(UnpackerMode::ArcUnpacker),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStage {
    Detecting,
    Extracting,
    Parsing,
    Counting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub stage: ProgressStage,
    pub message: String,
    pub current: Option<usize>,
    pub total: Option<usize>,
}

pub type ProgressCallback = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

#[derive(Clone, Default)]
pub struct CountOptions {
    pub engine_id: Option<String>,
    pub from_extracted: bool,
    pub profile: CountProfile,
    pub include_extra: bool,
    pub include_alnum: bool,
    pub sample_size: usize,
    pub keep_extracted: Option<PathBuf>,
    pub unpacker: UnpackerMode,
    pub cancel: Option<Arc<AtomicBool>>,
    pub progress: Option<ProgressCallback>,
}

impl CountOptions {
    pub fn new() -> Self {
        Self {
            include_alnum: true,
            ..Default::default()
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    pub fn emit_progress(
        &self,
        stage: ProgressStage,
        message: impl Into<String>,
        current: Option<usize>,
        total: Option<usize>,
    ) {
        if let Some(cb) = &self.progress {
            cb(ProgressEvent {
                stage,
                message: message.into(),
                current,
                total,
            });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    pub name: String,
    pub available: bool,
    pub path: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectResult {
    pub engine_id: String,
    pub display_name: String,
    pub confidence: f64,
    pub reason: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptUnit {
    pub source_file: String,
    pub kind: UnitKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
    pub language: String,
    pub is_extra: bool,
}

impl ScriptUnit {
    pub fn ja(source_file: impl Into<String>, kind: UnitKind, text: impl Into<String>) -> Self {
        Self {
            source_file: source_file.into(),
            kind,
            text: text.into(),
            speaker: None,
            language: "ja".to_string(),
            is_extra: false,
        }
    }

    pub fn with_speaker(mut self, speaker: Option<String>) -> Self {
        self.speaker = speaker;
        self
    }

    pub fn with_extra(mut self, is_extra: bool) -> Self {
        self.is_extra = is_extra;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedUnit {
    pub source_file: String,
    pub text: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParseResult {
    pub units: Vec<ScriptUnit>,
    pub skipped: Vec<SkippedUnit>,
    pub warnings: Vec<String>,
}

impl ParseResult {
    pub fn with_warning(warning: impl Into<String>) -> Self {
        Self {
            warnings: vec![warning.into()],
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCount {
    pub source_file: String,
    pub chars: usize,
    pub dialogue_chars: usize,
    pub narration_chars: usize,
    pub choice_chars: usize,
    pub speaker_chars: usize,
    pub lines: usize,
    pub is_extra: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupCount {
    pub group_name: String,
    pub files: usize,
    pub chars: usize,
    pub dialogue_chars: usize,
    pub narration_chars: usize,
    pub choice_chars: usize,
    pub lines: usize,
    pub share_pct: f64,
    pub top_speakers: Vec<String>,
    pub is_extra: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleCounted {
    pub file: String,
    pub kind: UnitKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleSkipped {
    pub file: String,
    pub reason: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CountReport {
    pub engine_id: String,
    pub engine_name: String,
    pub input_path: String,
    pub profile: String,
    pub total_chars: usize,
    pub main_chars: usize,
    pub extra_chars: usize,
    pub dialogue_chars: usize,
    pub narration_chars: usize,
    pub choice_chars: usize,
    pub speaker_chars: usize,
    pub unique_kanji: usize,
    pub line_count: usize,
    pub file_counts: Vec<FileCount>,
    pub group_counts: Vec<GroupCount>,
    pub warnings: Vec<String>,
    pub skipped_jp_count: usize,
    pub sample_counted: Vec<SampleCounted>,
    pub sample_skipped: Vec<SampleSkipped>,
}
