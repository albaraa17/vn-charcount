use egui::{Color32, RichText, Stroke};
use egui_extras::{Column, TableBuilder};
use std::collections::HashSet;
use std::path::PathBuf;

use vncc_core::{list_engines, CountProfile, FileCount, GroupCount, UnpackerMode};

use crate::fonts::install_japanese_fonts;
use crate::logic::{
    discover_child_vn_folders, export_reports_csv, export_reports_json, format_commas,
    format_summary_text, normalize_dropped_paths, GuiOptions, JobRecord, JobStatus,
};
use crate::worker::{BatchWorker, WorkerEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailTab {
    Summary,
    Groups,
    Files,
    Samples,
    Warnings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultSortCol {
    Folder,
    Status,
    Engine,
    Total,
    Main,
    Extra,
    Dialogue,
    Narration,
    Choices,
    Kanji,
    Lines,
    Time,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupSortCol {
    Group,
    Files,
    Chars,
    Share,
    Dialogue,
    Narration,
    Lines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSortCol {
    File,
    Chars,
    Dialogue,
    Narration,
    Choices,
    Lines,
    Extra,
}

pub struct VnccGuiApp {
    records: Vec<JobRecord>,
    next_job_id: usize,
    selected_job_id: Option<usize>,
    options: GuiOptions,
    worker: Option<BatchWorker>,

    batch_total: usize,
    batch_done: usize,
    batch_errors: usize,
    active_job_name: String,
    active_stage_msg: String,
    status_notice: String,

    detail_tab: DetailTab,
    file_filter: String,
    summary_cache_job_id: Option<usize>,
    summary_text_cache: String,

    result_sort: Option<(ResultSortCol, bool)>,
    group_sort: (GroupSortCol, bool),
    file_sort: (FileSortCol, bool),

    pending_initial_autostart: bool,
}

impl VnccGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_paths: Vec<PathBuf>) -> Self {
        install_japanese_fonts(&cc.egui_ctx);
        apply_dark_theme(&cc.egui_ctx);

        let mut app = Self {
            records: Vec::new(),
            next_job_id: 1,
            selected_job_id: None,
            options: GuiOptions::default(),
            worker: None,
            batch_total: 0,
            batch_done: 0,
            batch_errors: 0,
            active_job_name: String::new(),
            active_stage_msg: String::new(),
            status_notice: "Ready".to_string(),
            detail_tab: DetailTab::Summary,
            file_filter: String::new(),
            summary_cache_job_id: None,
            summary_text_cache: String::new(),
            result_sort: None,
            group_sort: (GroupSortCol::Chars, false),
            file_sort: (FileSortCol::Chars, false),
            pending_initial_autostart: false,
        };

        let normalized = normalize_dropped_paths(&initial_paths);
        if !normalized.is_empty() {
            app.add_folders(&normalized);
            app.pending_initial_autostart = true;
        }
        app
    }

    fn selected_record(&self) -> Option<&JobRecord> {
        self.selected_job_id
            .and_then(|id| self.records.iter().find(|r| r.job_id == id))
    }

    fn invalidate_summary_cache(&mut self) {
        self.summary_cache_job_id = None;
    }

    fn add_folders(&mut self, paths: &[PathBuf]) -> usize {
        let normalized = normalize_dropped_paths(paths);
        let mut existing: HashSet<String> = self
            .records
            .iter()
            .map(|r| r.path.to_string_lossy().to_lowercase())
            .collect();
        let mut added_ids = Vec::new();

        for folder in normalized {
            let key = folder.to_string_lossy().to_lowercase();
            if !existing.insert(key) {
                continue;
            }
            let job_id = self.next_job_id;
            self.next_job_id += 1;
            self.records.push(JobRecord::new(job_id, folder));
            added_ids.push(job_id);
        }

        if let Some(&first_id) = added_ids.first() {
            if self.selected_job_id.is_none() {
                self.selected_job_id = Some(first_id);
                self.invalidate_summary_cache();
            }
        }

        if !added_ids.is_empty() {
            self.status_notice = format!("Queued {} folder(s)", added_ids.len());
        }
        added_ids.len()
    }

    fn start_counting(&mut self, explicit_ids: Option<Vec<usize>>, ctx: &egui::Context) {
        if self.worker.is_some() {
            return;
        }

        let target_ids: Vec<usize> = if let Some(ids) = explicit_ids {
            ids.into_iter()
                .filter(|id| self.records.iter().any(|r| r.job_id == *id))
                .collect()
        } else {
            let pending: Vec<usize> = self
                .records
                .iter()
                .filter(|r| {
                    matches!(
                        r.status,
                        JobStatus::Queued | JobStatus::Cancelled | JobStatus::Error
                    )
                })
                .map(|r| r.job_id)
                .collect();
            if !pending.is_empty() {
                pending
            } else if let Some(sel_id) = self.selected_job_id {
                vec![sel_id]
            } else {
                self.records.iter().map(|r| r.job_id).collect()
            }
        };

        if target_ids.is_empty() {
            return;
        }

        let id_set: HashSet<usize> = target_ids.iter().copied().collect();
        let mut jobs = Vec::new();
        for rec in &mut self.records {
            if id_set.contains(&rec.job_id) {
                rec.status = JobStatus::Queued;
                rec.stage_text.clear();
                rec.error.clear();
                rec.report = None;
                rec.elapsed_seconds = None;
                jobs.push((rec.job_id, rec.path.clone()));
            }
        }

        self.batch_total = jobs.len();
        self.batch_done = 0;
        self.batch_errors = 0;
        self.active_job_name.clear();
        self.active_stage_msg.clear();
        self.status_notice = format!("Counting 0/{}...", self.batch_total);
        self.invalidate_summary_cache();

        self.worker = Some(BatchWorker::start(jobs, self.options.clone(), ctx.clone()));
    }

    fn poll_worker(&mut self) {
        let Some(ref worker) = self.worker else {
            return;
        };
        let events = worker.poll_events();
        if events.is_empty() {
            return;
        }

        let mut finished = false;
        for ev in events {
            match ev {
                WorkerEvent::JobStarted(id) => {
                    if let Some(rec) = self.records.iter_mut().find(|r| r.job_id == id) {
                        rec.status = JobStatus::Counting;
                        rec.stage_text = "Starting...".to_string();
                        self.active_job_name = rec.folder_name();
                        self.active_stage_msg = rec.stage_text.clone();
                    }
                    if self.selected_job_id == Some(id) {
                        self.invalidate_summary_cache();
                    }
                }
                WorkerEvent::JobProgress(id, prog) => {
                    if let Some(rec) = self.records.iter_mut().find(|r| r.job_id == id) {
                        rec.stage_text = prog.message.clone();
                        self.active_stage_msg = prog.message;
                    }
                }
                WorkerEvent::JobFinished(id, rep, elapsed) => {
                    self.batch_done += 1;
                    if let Some(rec) = self.records.iter_mut().find(|r| r.job_id == id) {
                        rec.status = JobStatus::Done;
                        rec.stage_text.clear();
                        rec.report = Some(*rep);
                        rec.error.clear();
                        rec.elapsed_seconds = Some(elapsed);
                    }
                    if self.selected_job_id == Some(id) {
                        self.invalidate_summary_cache();
                    }
                }
                WorkerEvent::JobFailed(id, err, elapsed) => {
                    self.batch_done += 1;
                    self.batch_errors += 1;
                    if let Some(rec) = self.records.iter_mut().find(|r| r.job_id == id) {
                        rec.status = JobStatus::Error;
                        rec.stage_text.clear();
                        rec.error = err;
                        rec.elapsed_seconds = Some(elapsed);
                    }
                    if self.selected_job_id == Some(id) {
                        self.invalidate_summary_cache();
                    }
                }
                WorkerEvent::JobCancelled(id) => {
                    self.batch_done += 1;
                    if let Some(rec) = self.records.iter_mut().find(|r| r.job_id == id) {
                        rec.status = JobStatus::Cancelled;
                        rec.stage_text.clear();
                    }
                    if self.selected_job_id == Some(id) {
                        self.invalidate_summary_cache();
                    }
                }
                WorkerEvent::BatchFinished => {
                    finished = true;
                }
            }
        }

        if finished {
            self.worker = None;
            self.active_job_name.clear();
            self.active_stage_msg.clear();
            let done_total: usize = self
                .records
                .iter()
                .filter_map(|r| r.report.as_ref().map(|rep| rep.total_chars))
                .sum();
            self.status_notice = format!(
                "Completed {}/{} ({} errors) — Grand Total: {} chars",
                self.batch_done,
                self.batch_total,
                self.batch_errors,
                format_commas(done_total)
            );
        }
    }

    fn sort_records(&mut self) {
        let Some((col, asc)) = self.result_sort else {
            return;
        };
        self.records.sort_by(|a, b| {
            let ord = match col {
                ResultSortCol::Folder => a.folder_name().to_lowercase().cmp(&b.folder_name().to_lowercase()),
                ResultSortCol::Status => a.status.sort_rank().cmp(&b.status.sort_rank()),
                ResultSortCol::Engine => {
                    let ea = a.report.as_ref().map_or("", |r| r.engine_id.as_str());
                    let eb = b.report.as_ref().map_or("", |r| r.engine_id.as_str());
                    ea.cmp(eb)
                }
                ResultSortCol::Total => {
                    let va = a.report.as_ref().map_or(0, |r| r.total_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.total_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Main => {
                    let va = a.report.as_ref().map_or(0, |r| r.main_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.main_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Extra => {
                    let va = a.report.as_ref().map_or(0, |r| r.extra_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.extra_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Dialogue => {
                    let va = a.report.as_ref().map_or(0, |r| r.dialogue_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.dialogue_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Narration => {
                    let va = a.report.as_ref().map_or(0, |r| r.narration_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.narration_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Choices => {
                    let va = a.report.as_ref().map_or(0, |r| r.choice_chars);
                    let vb = b.report.as_ref().map_or(0, |r| r.choice_chars);
                    va.cmp(&vb)
                }
                ResultSortCol::Kanji => {
                    let va = a.report.as_ref().map_or(0, |r| r.unique_kanji);
                    let vb = b.report.as_ref().map_or(0, |r| r.unique_kanji);
                    va.cmp(&vb)
                }
                ResultSortCol::Lines => {
                    let va = a.report.as_ref().map_or(0, |r| r.line_count);
                    let vb = b.report.as_ref().map_or(0, |r| r.line_count);
                    va.cmp(&vb)
                }
                ResultSortCol::Time => {
                    let va = a.elapsed_seconds.unwrap_or(0.0);
                    let vb = b.elapsed_seconds.unwrap_or(0.0);
                    va.total_cmp(&vb)
                }
            };
            let ordered = if asc { ord } else { ord.reverse() };
            ordered.then_with(|| a.job_id.cmp(&b.job_id))
        });
    }

    fn render_top_controls(&mut self, ctx: &egui::Context) {
        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            let added_before = self.records.len();
            let added = self.add_folders(&dropped);
            if added > 0 && self.worker.is_none() {
                let new_ids: Vec<usize> = self.records[added_before..]
                    .iter()
                    .map(|r| r.job_id)
                    .collect();
                self.start_counting(Some(new_ids), ctx);
            }
        }

        egui::TopBottomPanel::top("top_controls")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(20, 22, 27))
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                // Drop banner
                let (bg, border) = if is_hovering_files {
                    (
                        Color32::from_rgb(30, 42, 63),
                        Stroke::new(2.0, Color32::from_rgb(91, 141, 239)),
                    )
                } else {
                    (
                        Color32::from_rgb(28, 32, 40),
                        Stroke::new(1.5, Color32::from_rgb(58, 66, 82)),
                    )
                };
                egui::Frame::new()
                    .fill(bg)
                    .stroke(border)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(
                                    "Drop VN folders here — or click Add Folder / Scan Library",
                                )
                                .strong()
                                .size(14.5)
                                .color(Color32::from_rgb(207, 214, 228)),
                            );
                            ui.label(
                                RichText::new(
                                    "Archives are unpacked strictly in temporary directories; game folders are never modified.",
                                )
                                .size(11.5)
                                .color(Color32::from_rgb(139, 148, 167)),
                            );
                        });
                    });

                ui.add_space(6.0);

                // Action toolbar
                let is_running = self.worker.is_some();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!is_running, egui::Button::new("Add Folder..."))
                        .clicked()
                    {
                        if let Some(folders) = rfd::FileDialog::new().pick_folders() {
                            self.add_folders(&folders);
                        }
                    }

                    if ui
                        .add_enabled(!is_running, egui::Button::new("Scan Library..."))
                        .clicked()
                    {
                        if let Some(lib_dir) = rfd::FileDialog::new().pick_folder() {
                            let children = discover_child_vn_folders(&lib_dir);
                            if children.is_empty() {
                                self.status_notice =
                                    "No child folders found in selected library.".to_string();
                            } else {
                                self.add_folders(&children);
                            }
                        }
                    }

                    if is_running {
                        let stop_btn = egui::Button::new(
                            RichText::new("Stop").color(Color32::WHITE).strong(),
                        )
                        .fill(Color32::from_rgb(184, 59, 59));
                        if ui.add(stop_btn).clicked() {
                            if let Some(ref w) = self.worker {
                                w.request_stop();
                                self.status_notice = "Stopping...".to_string();
                            }
                        }
                    } else {
                        let count_btn = egui::Button::new(
                            RichText::new("Count").color(Color32::WHITE).strong(),
                        )
                        .fill(Color32::from_rgb(54, 100, 196));
                        if ui.add_enabled(!self.records.is_empty(), count_btn).clicked() {
                            self.start_counting(None, ctx);
                        }
                    }

                    if ui
                        .add_enabled(!is_running && !self.records.is_empty(), egui::Button::new("Clear"))
                        .clicked()
                    {
                        self.records.clear();
                        self.selected_job_id = None;
                        self.invalidate_summary_cache();
                        self.status_notice = "Ready".to_string();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!self.records.is_empty(), egui::Button::new("Export JSON"))
                            .clicked()
                        {
                            if let Some(out) = rfd::FileDialog::new()
                                .set_file_name("vncc_report.json")
                                .add_filter("JSON", &["json"])
                                .save_file()
                            {
                                match export_reports_json(&self.records, &out) {
                                    Ok(()) => {
                                        self.status_notice = format!("Exported JSON: {}", out.display());
                                    }
                                    Err(e) => {
                                        self.status_notice = format!("Export JSON failed: {e}");
                                    }
                                }
                            }
                        }

                        if ui
                            .add_enabled(!self.records.is_empty(), egui::Button::new("Export CSV"))
                            .clicked()
                        {
                            if let Some(out) = rfd::FileDialog::new()
                                .set_file_name("vncc_report.csv")
                                .add_filter("CSV", &["csv"])
                                .save_file()
                            {
                                match export_reports_csv(&self.records, &out) {
                                    Ok(()) => {
                                        self.status_notice = format!("Exported CSV: {}", out.display());
                                    }
                                    Err(e) => {
                                        self.status_notice = format!("Export CSV failed: {e}");
                                    }
                                }
                            }
                        }
                    });
                });

                ui.add_space(4.0);

                // Options bar
                egui::Frame::new()
                    .fill(Color32::from_rgb(26, 29, 36))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(40, 45, 56)))
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Engine:");
                            let selected_engine_label = self
                                .options
                                .engine_id
                                .as_deref()
                                .map(|id| id.to_string())
                                .unwrap_or_else(|| "Auto-detect".to_string());
                            egui::ComboBox::from_id_salt("engine_combo")
                                .selected_text(selected_engine_label)
                                .width(150.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.options.engine_id,
                                        None,
                                        "Auto-detect",
                                    );
                                    let mut engines: Vec<_> = list_engines().to_vec();
                                    engines.sort_by_key(|e| e.engine_id());
                                    for eng in engines {
                                        ui.selectable_value(
                                            &mut self.options.engine_id,
                                            Some(eng.engine_id().to_string()),
                                            format!("{} — {}", eng.engine_id(), eng.display_name()),
                                        );
                                    }
                                });

                            ui.label("Profile:");
                            egui::ComboBox::from_id_salt("profile_combo")
                                .selected_text(self.options.profile.as_str())
                                .width(110.0)
                                .show_ui(ui, |ui| {
                                    for &prof in CountProfile::ALL {
                                        ui.selectable_value(
                                            &mut self.options.profile,
                                            prof,
                                            prof.as_str(),
                                        );
                                    }
                                });

                            ui.label("Unpacker:");
                            egui::ComboBox::from_id_salt("unpacker_combo")
                                .selected_text(self.options.unpacker.as_str())
                                .width(105.0)
                                .show_ui(ui, |ui| {
                                    for &mode in UnpackerMode::ALL {
                                        ui.selectable_value(
                                            &mut self.options.unpacker,
                                            mode,
                                            mode.as_str(),
                                        );
                                    }
                                });

                            ui.checkbox(&mut self.options.include_extra, "Include Extra");
                            ui.checkbox(&mut self.options.include_alnum, "Include Alnum");
                            ui.checkbox(&mut self.options.from_extracted, "From Extracted");

                            ui.label("Samples:");
                            ui.add(
                                egui::DragValue::new(&mut self.options.sample_size)
                                    .range(0..=50)
                                    .speed(0.2),
                            );
                        });
                    });
            });
    }

    fn render_status_bar(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 27, 33))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(40, 45, 56)))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let msg = if self.worker.is_some() {
                        if self.active_stage_msg.is_empty() {
                            format!(
                                "Counting {}/{}: {}",
                                self.batch_done, self.batch_total, self.active_job_name
                            )
                        } else {
                            format!(
                                "Counting {}/{}: {} — {}",
                                self.batch_done,
                                self.batch_total,
                                self.active_job_name,
                                self.active_stage_msg
                            )
                        }
                    } else {
                        self.status_notice.clone()
                    };
                    ui.label(RichText::new(msg).color(Color32::from_rgb(190, 198, 214)));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let frac = if self.worker.is_some() && self.batch_total > 0 {
                            self.batch_done as f32 / self.batch_total as f32
                        } else if !self.records.is_empty() && self.batch_total > 0 {
                            1.0
                        } else {
                            0.0
                        };
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(190.0)
                                .show_percentage(),
                        );
                    });
                });
            });
    }

    fn render_details_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("details_panel")
            .resizable(true)
            .default_height(265.0)
            .min_height(150.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 27, 33))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(40, 45, 56)))
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.detail_tab, DetailTab::Summary, "Summary");
                    ui.selectable_value(
                        &mut self.detail_tab,
                        DetailTab::Groups,
                        "Groups (Est.)",
                    );
                    ui.selectable_value(&mut self.detail_tab, DetailTab::Files, "Files");
                    ui.selectable_value(&mut self.detail_tab, DetailTab::Samples, "Samples");
                    ui.selectable_value(
                        &mut self.detail_tab,
                        DetailTab::Warnings,
                        "Warnings / Errors",
                    );
                });
                ui.separator();

                match self.detail_tab {
                    DetailTab::Summary => self.render_summary_tab(ui, ctx),
                    DetailTab::Groups => self.render_groups_tab(ui),
                    DetailTab::Files => self.render_files_tab(ui),
                    DetailTab::Samples => self.render_samples_tab(ui),
                    DetailTab::Warnings => self.render_warnings_tab(ui),
                }
            });
    }

    fn render_summary_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(rec) = self.selected_record().cloned() else {
            ui.label(
                RichText::new("Select a VN row above to inspect detailed character counts.")
                    .color(Color32::GRAY),
            );
            return;
        };

        if self.summary_cache_job_id != Some(rec.job_id) {
            self.summary_text_cache = format_summary_text(&rec);
            self.summary_cache_job_id = Some(rec.job_id);
        }

        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy Summary").clicked() {
                    ctx.copy_text(self.summary_text_cache.clone());
                    self.status_notice = "Copied summary to clipboard.".to_string();
                }
            });
        });

        egui::ScrollArea::vertical()
            .id_salt("summary_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.summary_text_cache.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
            });
    }

    fn render_groups_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Heuristic grouping by folder & filename prefix (not exact for all engines).",
            )
            .size(11.5)
            .color(Color32::from_rgb(139, 148, 167)),
        );

        let Some(rep) = self.selected_record().and_then(|r| r.report.as_ref()) else {
            ui.label(RichText::new("No completed report selected.").color(Color32::GRAY));
            return;
        };

        if rep.group_counts.is_empty() {
            ui.label(
                RichText::new("No heuristic route/section groups inferred for this title.")
                    .color(Color32::GRAY),
            );
            return;
        }

        let cur_sort = self.group_sort;
        let mut clicked_sort: Option<GroupSortCol> = None;

        let mut groups: Vec<&GroupCount> = rep.group_counts.iter().collect();
        let (scol, asc) = cur_sort;
        groups.sort_by(|a, b| {
            let ord = match scol {
                GroupSortCol::Group => a.group_name.cmp(&b.group_name),
                GroupSortCol::Files => a.files.cmp(&b.files),
                GroupSortCol::Chars => a.chars.cmp(&b.chars),
                GroupSortCol::Share => a.share_pct.total_cmp(&b.share_pct),
                GroupSortCol::Dialogue => a.dialogue_chars.cmp(&b.dialogue_chars),
                GroupSortCol::Narration => a.narration_chars.cmp(&b.narration_chars),
                GroupSortCol::Lines => a.lines.cmp(&b.lines),
            };
            if asc { ord } else { ord.reverse() }
        });

        TableBuilder::new(ui)
            .id_salt("groups_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(160.0).at_least(90.0))
            .column(Column::initial(55.0))
            .column(Column::initial(90.0))
            .column(Column::initial(65.0))
            .column(Column::initial(85.0))
            .column(Column::initial(85.0))
            .column(Column::initial(75.0))
            .column(Column::remainder().at_least(120.0))
            .header(22.0, |mut header| {
                let cols = [
                    ("Group", Some(GroupSortCol::Group)),
                    ("Files", Some(GroupSortCol::Files)),
                    ("Chars", Some(GroupSortCol::Chars)),
                    ("Share", Some(GroupSortCol::Share)),
                    ("Dialogue", Some(GroupSortCol::Dialogue)),
                    ("Narration", Some(GroupSortCol::Narration)),
                    ("Lines", Some(GroupSortCol::Lines)),
                    ("Top Speakers", None),
                ];
                for (title, key) in cols {
                    header.col(|ui| {
                        if let Some(k) = key {
                            let label = sort_header_label(title, cur_sort.0 == k, cur_sort.1);
                            if ui.selectable_label(false, label).clicked() {
                                clicked_sort = Some(k);
                            }
                        } else {
                            ui.strong(title);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, groups.len(), |mut row| {
                    let g = groups[row.index()];
                    row.col(|ui| {
                        let lbl = if g.is_extra {
                            format!("{} [extra]", g.group_name)
                        } else {
                            g.group_name.clone()
                        };
                        ui.label(lbl);
                    });
                    row.col(|ui| {
                        ui.label(format_commas(g.files));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(g.chars));
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}%", g.share_pct));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(g.dialogue_chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(g.narration_chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(g.lines));
                    });
                    row.col(|ui| {
                        ui.label(g.top_speakers.join(", "));
                    });
                });
            });

        if let Some(k) = clicked_sort {
            self.group_sort = toggle_sort(cur_sort, k, false);
        }
    }

    fn render_files_tab(&mut self, ui: &mut egui::Ui) {
        if self.selected_record().and_then(|r| r.report.as_ref()).is_none() {
            ui.label(RichText::new("No completed report selected.").color(Color32::GRAY));
            return;
        }

        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.file_filter)
                    .hint_text("Filter files...")
                    .desired_width(260.0),
            );
            if !self.file_filter.is_empty() && ui.small_button("×").clicked() {
                self.file_filter.clear();
            }
        });

        let cur_sort = self.file_sort;
        let mut clicked_sort: Option<FileSortCol> = None;
        let needle = self.file_filter.trim().to_ascii_lowercase();

        let rep = self
            .selected_record()
            .and_then(|r| r.report.as_ref())
            .expect("checked above");
        let mut files: Vec<&FileCount> = rep
            .file_counts
            .iter()
            .filter(|f| needle.is_empty() || f.source_file.to_ascii_lowercase().contains(&needle))
            .collect();

        let sub_chars: usize = files.iter().map(|f| f.chars).sum();
        let sub_lines: usize = files.iter().map(|f| f.lines).sum();
        ui.label(
            RichText::new(format!(
                "Showing {} of {} files — {} chars, {} lines",
                format_commas(files.len()),
                format_commas(rep.file_counts.len()),
                format_commas(sub_chars),
                format_commas(sub_lines),
            ))
            .size(11.5)
            .color(Color32::from_rgb(139, 148, 167)),
        );

        let (scol, asc) = cur_sort;
        files.sort_by(|a, b| {
            let ord = match scol {
                FileSortCol::File => a.source_file.cmp(&b.source_file),
                FileSortCol::Chars => a.chars.cmp(&b.chars),
                FileSortCol::Dialogue => a.dialogue_chars.cmp(&b.dialogue_chars),
                FileSortCol::Narration => a.narration_chars.cmp(&b.narration_chars),
                FileSortCol::Choices => a.choice_chars.cmp(&b.choice_chars),
                FileSortCol::Lines => a.lines.cmp(&b.lines),
                FileSortCol::Extra => a.is_extra.cmp(&b.is_extra),
            };
            if asc { ord } else { ord.reverse() }
        });

        TableBuilder::new(ui)
            .id_salt("files_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::remainder().at_least(180.0))
            .column(Column::initial(85.0))
            .column(Column::initial(85.0))
            .column(Column::initial(85.0))
            .column(Column::initial(75.0))
            .column(Column::initial(75.0))
            .column(Column::initial(55.0))
            .header(22.0, |mut header| {
                let cols = [
                    ("File", FileSortCol::File),
                    ("Chars", FileSortCol::Chars),
                    ("Dialogue", FileSortCol::Dialogue),
                    ("Narration", FileSortCol::Narration),
                    ("Choices", FileSortCol::Choices),
                    ("Lines", FileSortCol::Lines),
                    ("Extra", FileSortCol::Extra),
                ];
                for (title, k) in cols {
                    header.col(|ui| {
                        let label = sort_header_label(title, cur_sort.0 == k, cur_sort.1);
                        if ui.selectable_label(false, label).clicked() {
                            clicked_sort = Some(k);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, files.len(), |mut row| {
                    let f = files[row.index()];
                    row.col(|ui| {
                        ui.label(&f.source_file);
                    });
                    row.col(|ui| {
                        ui.label(format_commas(f.chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(f.dialogue_chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(f.narration_chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(f.choice_chars));
                    });
                    row.col(|ui| {
                        ui.label(format_commas(f.lines));
                    });
                    row.col(|ui| {
                        ui.label(if f.is_extra { "Yes" } else { "" });
                    });
                });
            });

        if let Some(k) = clicked_sort {
            self.file_sort = toggle_sort(cur_sort, k, false);
        }
    }

    fn render_samples_tab(&self, ui: &mut egui::Ui) {
        let Some(rep) = self.selected_record().and_then(|r| r.report.as_ref()) else {
            ui.label(RichText::new("No completed report selected.").color(Color32::GRAY));
            return;
        };

        let mut counted_text = String::new();
        for s in &rep.sample_counted {
            let spk_prefix = s
                .speaker
                .as_deref()
                .map(|sp| format!("[{sp}] "))
                .unwrap_or_default();
            counted_text.push_str(&format!("[{}] {}{}\n  <- {}\n\n", s.kind_str(), spk_prefix, s.text, s.file));
        }
        if counted_text.is_empty() {
            counted_text.push_str("(No counted samples; set Samples > 0 before counting)");
        }

        let mut skipped_text = String::new();
        for s in &rep.sample_skipped {
            skipped_text.push_str(&format!("[{}] {}\n  <- {}\n\n", s.reason, s.text, s.file));
        }
        if skipped_text.is_empty() {
            skipped_text.push_str("(No skipped Japanese snippets sampled)");
        }

        ui.columns(2, |cols| {
            cols[0].strong("Sample Counted Lines:");
            egui::ScrollArea::vertical()
                .id_salt("sample_counted_scroll")
                .auto_shrink([false, false])
                .show(&mut cols[0], |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut counted_text.as_str())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                });

            cols[1].strong("Sample Skipped Japanese Lines:");
            egui::ScrollArea::vertical()
                .id_salt("sample_skipped_scroll")
                .auto_shrink([false, false])
                .show(&mut cols[1], |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut skipped_text.as_str())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                });
        });
    }

    fn render_warnings_tab(&self, ui: &mut egui::Ui) {
        let Some(rec) = self.selected_record() else {
            ui.label(RichText::new("No row selected.").color(Color32::GRAY));
            return;
        };

        let mut buf = String::new();
        if !rec.error.is_empty() {
            buf.push_str(&format!("Error:\n{}\n\n", rec.error));
        }
        if let Some(rep) = &rec.report {
            if !rep.warnings.is_empty() {
                buf.push_str("Warnings:\n");
                for w in &rep.warnings {
                    buf.push_str(&format!("  - {w}\n"));
                }
            }
        }
        if buf.is_empty() {
            buf.push_str("(No warnings or errors)");
        }

        egui::ScrollArea::vertical()
            .id_salt("warnings_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut buf.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
            });
    }

    fn render_results_table(&mut self, ctx: &egui::Context) {
        let is_running = self.worker.is_some();
        let cur_res_sort = self.result_sort;
        let cur_selected = self.selected_job_id;
        let mut clicked_res_sort: Option<ResultSortCol> = None;
        let mut newly_selected: Option<usize> = None;
        let mut action_recount: Option<usize> = None;
        let mut action_remove: Option<usize> = None;
        let mut action_copy: Option<usize> = None;
        let mut action_open: Option<PathBuf> = None;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(20, 22, 27))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                TableBuilder::new(ui)
                    .id_salt("results_table")
                    .striped(true)
                    .resizable(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::remainder().at_least(160.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(95.0))
                    .column(Column::initial(90.0))
                    .column(Column::initial(80.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(75.0))
                    .column(Column::initial(65.0))
                    .header(24.0, |mut header| {
                        let cols = [
                            ("Folder", ResultSortCol::Folder),
                            ("Status", ResultSortCol::Status),
                            ("Engine", ResultSortCol::Engine),
                            ("Total Chars", ResultSortCol::Total),
                            ("Main", ResultSortCol::Main),
                            ("Extra", ResultSortCol::Extra),
                            ("Dialogue", ResultSortCol::Dialogue),
                            ("Narration", ResultSortCol::Narration),
                            ("Choices", ResultSortCol::Choices),
                            ("Unique Kanji", ResultSortCol::Kanji),
                            ("Lines", ResultSortCol::Lines),
                            ("Time", ResultSortCol::Time),
                        ];
                        for (title, col) in cols {
                            header.col(|ui| {
                                let active = cur_res_sort.is_some_and(|(c, _)| c == col);
                                let asc = cur_res_sort.is_some_and(|(_, a)| a);
                                let lbl = sort_header_label(title, active, asc);
                                if ui.selectable_label(false, lbl).clicked() {
                                    clicked_res_sort = Some(col);
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, self.records.len(), |mut row| {
                            let idx = row.index();
                            let rec = &self.records[idx];
                            let job_id = rec.job_id;
                            let is_sel = cur_selected == Some(job_id);
                            row.set_selected(is_sel);

                            let status_color = match rec.status {
                                JobStatus::Done => Color32::from_rgb(132, 214, 150),
                                JobStatus::Counting => Color32::from_rgb(122, 180, 255),
                                JobStatus::Error => Color32::from_rgb(235, 111, 111),
                                JobStatus::Cancelled => Color32::from_rgb(218, 178, 96),
                                JobStatus::Queued => Color32::from_rgb(168, 175, 190),
                            };

                            row.col(|ui| {
                                ui.label(rec.folder_name());
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(rec.status.as_str()).color(status_color));
                            });
                            row.col(|ui| {
                                ui.label(rec.report.as_ref().map_or("", |r| r.engine_id.as_str()));
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(RichText::new(format_commas(rep.total_chars)).strong());
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.main_chars));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.extra_chars));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.dialogue_chars));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.narration_chars));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.choice_chars));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.unique_kanji));
                                }
                            });
                            row.col(|ui| {
                                if let Some(rep) = &rec.report {
                                    ui.label(format_commas(rep.line_count));
                                }
                            });
                            row.col(|ui| {
                                if let Some(t) = rec.elapsed_seconds {
                                    ui.label(format!("{t:.2}s"));
                                }
                            });

                            let resp = row.response();
                            let path_clone = rec.path.clone();
                            if resp.clicked() || resp.secondary_clicked() {
                                newly_selected = Some(job_id);
                            }
                            resp.context_menu(|ui| {
                                if ui
                                    .add_enabled(!is_running, egui::Button::new("Recount"))
                                    .clicked()
                                {
                                    action_recount = Some(job_id);
                                    ui.close_menu();
                                }
                                if ui.button("Copy Summary").clicked() {
                                    action_copy = Some(job_id);
                                    ui.close_menu();
                                }
                                if ui.button("Open Folder").clicked() {
                                    action_open = Some(path_clone.clone());
                                    ui.close_menu();
                                }
                                if ui
                                    .add_enabled(!is_running, egui::Button::new("Remove"))
                                    .clicked()
                                {
                                    action_remove = Some(job_id);
                                    ui.close_menu();
                                }
                            });
                        });
                    });
            });

        if let Some(col) = clicked_res_sort {
            let next = match cur_res_sort {
                Some((c, prev_asc)) if c == col => (col, !prev_asc),
                _ => (
                    col,
                    matches!(
                        col,
                        ResultSortCol::Folder | ResultSortCol::Status | ResultSortCol::Engine
                    ),
                ),
            };
            self.result_sort = Some(next);
            self.sort_records();
        }
        if let Some(jid) = newly_selected {
            self.selected_job_id = Some(jid);
            self.invalidate_summary_cache();
        }

        if let Some(jid) = action_recount {
            self.start_counting(Some(vec![jid]), ctx);
        }
        if let Some(jid) = action_copy {
            if let Some(rec) = self.records.iter().find(|r| r.job_id == jid) {
                ctx.copy_text(format_summary_text(rec));
                self.status_notice = "Copied summary to clipboard.".to_string();
            }
        }
        if let Some(folder) = action_open {
            open_folder_in_explorer(&folder);
        }
        if let Some(jid) = action_remove {
            self.records.retain(|r| r.job_id != jid);
            if self.selected_job_id == Some(jid) {
                self.selected_job_id = self.records.first().map(|r| r.job_id);
                self.invalidate_summary_cache();
            }
        }
    }
}

impl eframe::App for VnccGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.pending_initial_autostart {
            self.pending_initial_autostart = false;
            self.start_counting(None, ctx);
        }

        self.poll_worker();

        self.render_top_controls(ctx);
        self.render_status_bar(ctx);
        self.render_details_panel(ctx);
        self.render_results_table(ctx);
    }
}

trait SampleKindLabel {
    fn kind_str(&self) -> &'static str;
}

impl SampleKindLabel for vncc_core::SampleCounted {
    fn kind_str(&self) -> &'static str {
        match self.kind {
            vncc_core::UnitKind::Dialogue => "dialogue",
            vncc_core::UnitKind::Narration => "narration",
            vncc_core::UnitKind::Choice => "choice",
            vncc_core::UnitKind::Speaker => "speaker",
            vncc_core::UnitKind::Ui => "ui",
            vncc_core::UnitKind::Other => "other",
        }
    }
}

fn sort_header_label(title: &str, active: bool, asc: bool) -> RichText {
    let text = if active {
        if asc {
            format!("{title} ▲")
        } else {
            format!("{title} ▼")
        }
    } else {
        title.to_string()
    };
    RichText::new(text).strong()
}

fn toggle_sort<T: PartialEq + Copy>(cur: (T, bool), clicked: T, default_asc: bool) -> (T, bool) {
    if cur.0 == clicked {
        (clicked, !cur.1)
    } else {
        (clicked, default_asc)
    }
}

fn open_folder_in_explorer(folder: &PathBuf) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(folder).spawn();
    #[cfg(not(target_os = "windows"))]
    let _ = std::process::Command::new("xdg-open").arg(folder).spawn();
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(20, 22, 27);
    visuals.panel_fill = Color32::from_rgb(24, 27, 33);
    visuals.extreme_bg_color = Color32::from_rgb(16, 18, 23);
    visuals.faint_bg_color = Color32::from_rgb(28, 32, 40);
    visuals.selection.bg_fill = Color32::from_rgb(44, 71, 117);
    ctx.set_visuals(visuals);
}
