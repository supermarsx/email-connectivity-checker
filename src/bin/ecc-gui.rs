use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use eframe::egui::{self, Color32, Frame, RichText};
use eframe::{App, Frame as EframeFrame};
use email_connectivity_checker::{config::EccConfig, models, report, runtime};

const PROFILE_REFRESH_INTERVAL_MS: u64 = 250;
const MAX_LOG_LINES: usize = 200;

const SUITE_PRESETS: [&str; 5] = [
    "exchange-online",
    "exchange-server",
    "internet-email",
    "exchange-web-services",
    "outlook-connectivity",
];

const SCENARIO_PRESETS: [&str; 6] = [
    "inbound",
    "outbound",
    "autodiscover",
    "exchange",
    "connectivity",
    "full",
];

#[derive(Clone)]
struct StepProgress {
    sequence: u32,
    step_id: String,
    name: String,
    status: models::StepStatus,
    attempts: u32,
    duration_ms: u64,
    error_code: Option<String>,
}

#[derive(Clone)]
struct LogLine {
    timestamp: String,
    text: String,
}

#[derive(Clone)]
enum WorkerEvent {
    Started {
        run_id: String,
        profile: String,
        suite: String,
        scenario: String,
        tenant: Option<String>,
    },
    StepUpdate(StepProgress),
    Retry {
        step_id: String,
        wait_ms: u64,
    },
    Completed(Box<models::Run>),
    Failed(String),
    Info(String),
}

struct GuiHooks {
    sender: Sender<WorkerEvent>,
}

impl GuiHooks {
    fn new(sender: Sender<WorkerEvent>) -> Self {
        Self { sender }
    }

    fn send(&self, event: WorkerEvent) {
        let _ = self.sender.send(event);
    }
}

impl runtime::SchedulerHooks for GuiHooks {
    fn before_run(&self, session: &runtime::RunSession) {
        self.send(WorkerEvent::Info(format!(
            "preparing {} with preview id {}",
            runtime::run_name(&session.suite, &session.scenario_id),
            session.run_id
        )));
    }

    fn after_step(
        &self,
        _session: &runtime::RunSession,
        _step: &runtime::RuntimeStep,
        step_record: &models::StepRecord,
    ) {
        let progress = StepProgress {
            sequence: step_record.sequence,
            step_id: step_record.step_id.clone(),
            name: step_record.name.clone(),
            status: step_record.status,
            attempts: step_record.retry_count,
            duration_ms: step_record.duration_ms,
            error_code: step_record.error_code.clone(),
        };
        self.send(WorkerEvent::StepUpdate(progress));
    }

    fn on_retry(&self, _session: &runtime::RunSession, step: &runtime::RuntimeStep, wait_ms: u64) {
        self.send(WorkerEvent::Retry {
            step_id: step.step_id.clone(),
            wait_ms,
        });
        self.send(WorkerEvent::Info(format!(
            "retry scheduled for {} in {}ms",
            step.step_id, wait_ms
        )));
    }

    fn after_run(&self, _session: &runtime::RunSession, run: &models::Run) {
        self.send(WorkerEvent::Info(format!(
            "plan {} finished with {:?}",
            run.run_id, run.status
        )));
    }
}

struct AppState {
    config: Option<EccConfig>,
    selected_profile: String,
    suite: String,
    scenario: String,
    tenant: String,
    profile_options: Vec<String>,
    running: bool,
    events_rx: Option<Receiver<WorkerEvent>>,
    steps: Vec<StepProgress>,
    logs: Vec<LogLine>,
    run_result: Option<models::Run>,
    status_text: String,
    loading: bool,
}

impl AppState {
    fn push_log(&mut self, text: impl Into<String>) {
        let entry = LogLine {
            timestamp: chrono::Local::now().format("%H:%M:%S%.3f").to_string(),
            text: text.into(),
        };
        self.logs.push(entry);
        if self.logs.len() > MAX_LOG_LINES {
            self.logs.remove(0);
        }
    }

    fn update_step(&mut self, update: StepProgress) {
        let mut replaced = false;
        for step in &mut self.steps {
            if step.step_id == update.step_id || step.sequence == update.sequence {
                *step = update.clone();
                replaced = true;
                break;
            }
        }
        if !replaced {
            self.steps.push(update);
            self.steps.sort_by_key(|step| step.sequence);
        }
        let _ = self.steps.len();
    }

    fn summarize(&self) -> Option<models::RunSummary> {
        self.run_result.as_ref().map(models::Run::summarize)
    }

    fn elapsed_ms(&self) -> Option<i64> {
        self.run_result.as_ref().and_then(|run| {
            run.completed_at
                .map(|completed| (completed - run.started_at).num_milliseconds())
        })
    }
}

impl AppState {
    fn new() -> Self {
        let mut selected_profile = String::from("default");
        let (config, status_text, mut profile_options) = match EccConfig::load(None) {
            Ok(config) => {
                let mut profile_options: Vec<String> = config.profiles.keys().cloned().collect();
                if profile_options.is_empty() {
                    profile_options.push("default".to_string());
                } else {
                    profile_options.sort_unstable();
                    selected_profile = profile_options
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());
                }
                (Some(config), String::new(), profile_options)
            }
            Err(err) => {
                let fallback = EccConfig::default();
                let profile_options: Vec<String> = fallback.profiles.keys().cloned().collect();
                if !profile_options.contains(&selected_profile) {
                    selected_profile = profile_options
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());
                }
                (
                    Some(fallback),
                    format!("config load failed; using defaults: {err}"),
                    profile_options,
                )
            }
        };

        if profile_options.is_empty() {
            profile_options.push("default".into());
        }

        Self {
            config,
            selected_profile,
            suite: SUITE_PRESETS[0].to_string(),
            scenario: SCENARIO_PRESETS[0].to_string(),
            tenant: String::new(),
            profile_options,
            running: false,
            events_rx: None,
            steps: Vec::new(),
            logs: Vec::new(),
            run_result: None,
            status_text,
            loading: false,
        }
    }

    fn set_running(&mut self, running: bool) {
        self.running = running;
    }

    fn is_ready(&self) -> bool {
        !self.running
            && !self.loading
            && !self.suite.trim().is_empty()
            && !self.scenario.trim().is_empty()
    }

    fn apply_event(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::Started {
                run_id,
                profile,
                suite,
                scenario,
                tenant,
            } => {
                self.set_running(true);
                self.steps.clear();
                self.logs.clear();
                self.run_result = None;
                self.status_text = String::from("Preparing test plan");
                self.push_log(format!(
                    "run_id={run_id} profile={profile} suite={suite} scenario={scenario} tenant={tenant:?}"
                ));
            }
            WorkerEvent::StepUpdate(step) => {
                self.update_step(step);
            }
            WorkerEvent::Retry { step_id, wait_ms } => {
                self.push_log(format!("retry {step_id} after {wait_ms}ms"));
            }
            WorkerEvent::Completed(run) => {
                let run = *run;
                self.set_running(false);
                self.run_result = Some(run.clone());
                self.loading = false;
                self.push_log(format!(
                    "prepared plan {} with status {:?}",
                    run.run_id, run.status
                ));
                let summary = run.summarize();
                self.push_log(format!(
                    "steps total={} success={} warning={} fail={} skipped={}",
                    summary.total,
                    summary.success,
                    summary.warning,
                    summary.failed,
                    summary.skipped
                ));
                self.status_text = "Plan ready: no connection attempted".to_string();
                if let Ok(report_text) = report::serialize_report(
                    &report::emit_bundle(
                        run.clone(),
                        Vec::new(),
                        std::collections::BTreeMap::new(),
                    ),
                    report::ReportFormat::Json,
                ) {
                    let preview = if report_text.len() > 512 {
                        format!(
                            "{}...",
                            &report_text[..report_text.floor_char_boundary(512)]
                        )
                    } else {
                        report_text
                    };
                    self.push_log(format!("report_preview={}", preview.replace('\n', " ")));
                }
            }
            WorkerEvent::Failed(reason) => {
                self.set_running(false);
                self.loading = false;
                self.status_text = "Could not prepare test plan".to_string();
                self.push_log(format!("failed: {reason}"));
            }
            WorkerEvent::Info(msg) => self.push_log(msg),
        }
    }
}

struct EccGui {
    state: AppState,
}

impl EccGui {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_style(&cc.egui_ctx);
        Self {
            state: AppState::new(),
        }
    }

    fn start_run(&mut self) {
        if !self.state.is_ready() {
            return;
        }
        self.state.loading = true;
        self.state.status_text = "Preparing test plan".to_string();

        let Some(config) = self.state.config.clone() else {
            self.state.status_text = "missing config".to_string();
            self.state.loading = false;
            return;
        };

        let profile = self.state.selected_profile.clone();
        if !config.profiles.contains_key(profile.as_str()) {
            self.state.status_text = "invalid profile".to_string();
            self.state.loading = false;
            return;
        }

        let suite = self.state.suite.trim().to_string();
        let scenario = self.state.scenario.trim().to_string();
        let tenant = {
            let tenant = self.state.tenant.trim().to_string();
            if tenant.is_empty() {
                None
            } else {
                Some(tenant)
            }
        };

        let (tx, rx) = mpsc::channel();
        self.state.events_rx = Some(rx);
        self.state.steps.clear();
        self.state.run_result = None;
        self.state.logs.clear();
        self.state.push_log(format!(
            "previewing suite={suite} scenario={scenario} tenant={tenant:?}"
        ));

        let run_id = format!("gui-{}", Utc::now().timestamp_millis());
        let _ = tx.send(WorkerEvent::Started {
            run_id: run_id.clone(),
            profile: profile.clone(),
            suite: suite.clone(),
            scenario: scenario.clone(),
            tenant: tenant.clone(),
        });
        thread::spawn(move || {
            if let Err(reason) =
                execute_run_in_worker(config, profile, suite, scenario, tenant, tx.clone())
            {
                let _ = tx.send(WorkerEvent::Failed(reason));
            }
        });
    }

    fn poll_worker_events(&mut self) {
        let Some(rx) = self.state.events_rx.take() else {
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(event) => self.state.apply_event(event),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.state.running || self.state.loading {
                        self.state
                            .apply_event(WorkerEvent::Failed("preview worker disconnected".into()));
                    }
                    return;
                }
            }
        }
        self.state.events_rx = Some(rx);
    }

    fn draw(&mut self, ctx: &egui::Context) {
        ctx.request_repaint_after(Duration::from_millis(PROFILE_REFRESH_INTERVAL_MS));
        configure_style(ctx);

        egui::CentralPanel::default().show(ctx, |ui| {
            let full = ui.max_rect();
            let painter = ui.painter();
            painter.rect_filled(full, 0.0, Color32::from_rgba_unmultiplied(12, 16, 27, 230));

            egui::ScrollArea::both().show(ui, |ui| {
                ui.add_space(12.0);
                ui.heading(
                    RichText::new("ECC Connectivity Dashboard")
                        .size(30.0)
                        .strong()
                        .color(Color32::from_rgb(241, 247, 255)),
                );

                ui.add_space(8.0);
                glass_card(ui, "Test Plan Preview", |ui| {
                    ui.label("Preview only. This screen does not connect to mail services.");
                    ui.label("For live EWS, JMAP, or Graph probes, use ectool mail-api.");
                    ui.label("EWS probe authentication: none or bearer token. No NTLM or Basic.");
                    ui.horizontal(|ui| {
                        ui.label("State:");
                        ui.strong(self.state.status_text.as_str());
                        if self.state.running {
                            ui.spinner();
                        }
                    });
                    if let Some(summary) = self.state.summarize() {
                        ui.label(format!(
                            "Planned steps: {}. Not executed: {}.",
                            summary.total, summary.skipped
                        ));
                        ui.label(format!(
                            "Preview time: {} ms",
                            self.state
                                .elapsed_ms()
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "n/a".to_string())
                        ));
                    }
                });
                ui.add_space(12.0);

                egui::Grid::new("layout")
                    .num_columns(2)
                    .spacing([12.0, 12.0])
                    .show(ui, |ui| {
                        glass_card(ui, "Inputs", |ui| {
                            ui.label("Profile");
                            egui::ComboBox::from_label("Profile")
                                .selected_text(self.state.selected_profile.as_str())
                                .show_ui(ui, |ui| {
                                    for profile in &self.state.profile_options {
                                        ui.selectable_value(
                                            &mut self.state.selected_profile,
                                            profile.clone(),
                                            profile.clone(),
                                        );
                                    }
                                });

                            ui.add_space(8.0);
                            ui.label("Suite");
                            ui.text_edit_singleline(&mut self.state.suite);
                            if ui
                                .button(RichText::new("Suite presets").small())
                                .on_hover_text("load a common preset")
                                .clicked()
                            {
                                self.state.suite = SUITE_PRESETS[0].to_string();
                            }
                            for preset in SUITE_PRESETS {
                                if ui.small_button(preset).clicked() {
                                    self.state.suite = preset.to_string();
                                }
                                ui.add_space(4.0);
                            }

                            ui.add_space(8.0);
                            ui.label("Scenario");
                            ui.text_edit_singleline(&mut self.state.scenario);
                            for preset in SCENARIO_PRESETS {
                                if ui.small_button(preset).clicked() {
                                    self.state.scenario = preset.to_string();
                                }
                                ui.add_space(4.0);
                            }

                            ui.add_space(8.0);
                            ui.label("Tenant");
                            ui.text_edit_singleline(&mut self.state.tenant);
                            ui.add_space(12.0);
                            if ui
                                .add_enabled(
                                    self.state.is_ready(),
                                    egui::Button::new(
                                        RichText::new("Preview test plan")
                                            .color(Color32::from_rgb(255, 255, 255)),
                                    )
                                    .min_size(egui::vec2(ui.available_width(), 36.0)),
                                )
                                .clicked()
                            {
                                self.start_run();
                            }
                        });

                        ui.end_row();

                        glass_card(ui, "Planned Steps & Logs", |ui| {
                            ui.heading("Steps");
                            egui::ScrollArea::vertical()
                                .max_height(220.0)
                                .show(ui, |ui| {
                                    if self.state.steps.is_empty() {
                                        ui.label("No step activity yet...");
                                    } else {
                                        for step in &self.state.steps {
                                            let marker = match step.status {
                                                models::StepStatus::Success => "✅",
                                                models::StepStatus::Warning => "⚠",
                                                models::StepStatus::Fail => "❌",
                                                models::StepStatus::Skipped => "—",
                                                models::StepStatus::Running => "🔵",
                                            };
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(marker).size(14.0));
                                                ui.label(format!(
                                                    "{} [{}] attempt={} dur={}ms",
                                                    step.name,
                                                    step.step_id,
                                                    step.attempts,
                                                    step.duration_ms
                                                ));
                                                if let Some(error_code) = &step.error_code {
                                                    ui.label(format!("({error_code})"));
                                                }
                                            });
                                            ui.add_space(2.0);
                                        }
                                    }
                                });
                            ui.add_space(10.0);
                            ui.heading("Live events");
                            egui::ScrollArea::vertical()
                                .max_height(220.0)
                                .show(ui, |ui| {
                                    if self.state.logs.is_empty() {
                                        ui.label("No events yet.");
                                    } else {
                                        for line in &self.state.logs {
                                            ui.horizontal(|ui| {
                                                ui.monospace(&line.timestamp);
                                                ui.add_space(8.0);
                                                ui.label(&line.text);
                                            });
                                        }
                                    }
                                });
                        });
                    });
            });
        });
    }
}

impl App for EccGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut EframeFrame) {
        self.poll_worker_events();
        self.draw(ctx);
    }
}

fn execute_run_in_worker(
    config: EccConfig,
    profile_name: String,
    suite: String,
    scenario: String,
    tenant: Option<String>,
    sender: Sender<WorkerEvent>,
) -> Result<(), String> {
    let profile = config.resolve_profile(Some(profile_name.as_str())).clone();
    let mut session = runtime::RunSession::new(
        format!("run-{}", Utc::now().timestamp_millis()),
        suite.clone(),
        scenario.clone(),
        tenant,
        Some("ecc-gui".to_string()),
        profile,
        runtime::RunMode::Single,
    );
    let plan = runtime::RunPlan::default_for(&suite, &scenario);
    let hooks = GuiHooks::new(sender.clone());
    let run = runtime::execute_run(&mut session, plan, &hooks).map_err(|err| err.to_string())?;
    sender
        .send(WorkerEvent::Completed(Box::new(run)))
        .map_err(|_| "gui closed before worker event dispatch".to_string())
}

fn configure_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals.window_fill = Color32::from_rgba_unmultiplied(6, 10, 20, 210);
    style.visuals.panel_fill = Color32::from_rgba_unmultiplied(16, 22, 36, 205);
    style.visuals.extreme_bg_color = Color32::from_rgba_unmultiplied(14, 18, 32, 240);
    style.visuals.widgets.noninteractive.bg_fill = Color32::from_rgba_unmultiplied(24, 32, 52, 150);
    style.visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(56, 76, 124, 170);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(28, 40, 64, 180);
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(72, 94, 140, 190);
    ctx.set_style(style);
}

fn glass_card<R>(ui: &mut egui::Ui, title: &str, add_content: R)
where
    R: FnOnce(&mut egui::Ui),
{
    let frame = Frame::new()
        .fill(Color32::from_rgba_unmultiplied(20, 28, 48, 200))
        .stroke(egui::Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(180, 200, 255, 70),
        ));
    frame.show(ui, |ui| {
        ui.vertical(|ui| {
            ui.heading(RichText::new(title).color(Color32::from_rgb(222, 232, 255)));
            ui.separator();
            add_content(ui);
        });
    });
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "ECC GUI",
        options,
        Box::new(|cc| Ok(Box::new(EccGui::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ews_preview_never_reports_connectivity_or_loses_completion_on_disconnect() {
        let config = EccConfig::default();
        let mut gui = EccGui {
            state: AppState::new(),
        };
        let (sender, receiver) = mpsc::channel();
        gui.state.events_rx = Some(receiver);
        gui.state.loading = true;

        execute_run_in_worker(
            config,
            "default".into(),
            "exchange-online".into(),
            "ews".into(),
            None,
            sender,
        )
        .expect("EWS plan preview");

        gui.poll_worker_events();

        assert_eq!(gui.state.status_text, "Plan ready: no connection attempted");
        let summary = gui.state.summarize().expect("preview result");
        assert!(summary.total > 0);
        assert_eq!(summary.total, summary.skipped);
        assert_eq!(summary.success, 0);
        assert!(gui.state.events_rx.is_none());
        assert!(!gui.state.running);
        assert!(!gui.state.loading);

        let ctx = egui::Context::default();
        let rendered = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 1000.0),
                )),
                ..Default::default()
            },
            |ctx| gui.draw(ctx),
        );
        let visible_text: Vec<_> = rendered
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.as_str()),
                _ => None,
            })
            .collect();
        assert!(visible_text.contains(&"Plan ready: no connection attempted"));
        assert!(visible_text.contains(&"Planned steps: 7. Not executed: 7."));
    }
}
