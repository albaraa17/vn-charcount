use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Instant;

use vncc_core::{count_path, CountReport, ProgressEvent, VnccError};

use crate::logic::GuiOptions;

pub enum WorkerEvent {
    JobStarted(usize),
    JobProgress(usize, ProgressEvent),
    JobFinished(usize, Box<CountReport>, f64),
    JobFailed(usize, String, f64),
    JobCancelled(usize),
    BatchFinished,
}

pub struct BatchWorker {
    cancel_flag: Arc<AtomicBool>,
    rx: mpsc::Receiver<WorkerEvent>,
    _handle: Option<std::thread::JoinHandle<()>>,
}

impl BatchWorker {
    pub fn start(
        jobs: Vec<(usize, PathBuf)>,
        options: GuiOptions,
        ctx: egui::Context,
    ) -> Self {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let cancel_clone = Arc::clone(&cancel_flag);

        let handle = std::thread::spawn(move || {
            for (job_id, path) in jobs {
                if cancel_clone.load(Ordering::Relaxed) {
                    let _ = tx.send(WorkerEvent::JobCancelled(job_id));
                    ctx.request_repaint();
                    continue;
                }

                let _ = tx.send(WorkerEvent::JobStarted(job_id));
                ctx.request_repaint();

                let tx_prog = tx.clone();
                let ctx_prog = ctx.clone();
                let progress_cb = Arc::new(move |ev: ProgressEvent| {
                    let _ = tx_prog.send(WorkerEvent::JobProgress(job_id, ev));
                    ctx_prog.request_repaint();
                });

                let count_opts = options.to_count_options(
                    Some(Arc::clone(&cancel_clone)),
                    Some(progress_cb),
                );
                let started = Instant::now();
                match count_path(&path, &count_opts) {
                    Ok(report) => {
                        let elapsed = started.elapsed().as_secs_f64();
                        let _ = tx.send(WorkerEvent::JobFinished(
                            job_id,
                            Box::new(report),
                            elapsed,
                        ));
                    }
                    Err(VnccError::Cancelled) => {
                        let _ = tx.send(WorkerEvent::JobCancelled(job_id));
                    }
                    Err(err) => {
                        let elapsed = started.elapsed().as_secs_f64();
                        let _ = tx.send(WorkerEvent::JobFailed(
                            job_id,
                            err.to_string(),
                            elapsed,
                        ));
                    }
                }
                ctx.request_repaint();
            }
            let _ = tx.send(WorkerEvent::BatchFinished);
            ctx.request_repaint();
        });

        Self {
            cancel_flag,
            rx,
            _handle: Some(handle),
        }
    }

    pub fn request_stop(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
    }

    pub fn poll_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}
