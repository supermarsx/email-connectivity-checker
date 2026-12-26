use crate::error::{EccError, EccResult};
use crate::models::{Run, StepRecord, StepStatus};
use crate::runtime::PLAN_ONLY_SUMMARY;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Yaml,
    Html,
    Markdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub version: String,
    #[serde(rename = "generated_at")]
    pub generated_at: DateTime<Utc>,
    pub run: Run,
    pub metadata: BTreeMap<String, String>,
}

impl Report {
    pub fn new(run: Run) -> Self {
        Self {
            version: "1.0.0".to_string(),
            generated_at: Utc::now(),
            run,
            metadata: BTreeMap::new(),
        }
    }
}

pub fn serialize_report(report: &Report, format: ReportFormat) -> EccResult<String> {
    match format {
        ReportFormat::Json => {
            serde_json::to_string_pretty(report).map_err(|err| EccError::Config {
                message: err.to_string(),
                details: None,
            })
        }
        ReportFormat::Yaml => serde_yaml::to_string(report).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        }),
        ReportFormat::Html => Ok(render_html(report)),
        ReportFormat::Markdown => Ok(render_markdown(report)),
    }
}

pub fn parse_report(path: &Path) -> EccResult<Report> {
    let raw = fs::read_to_string(path)?;
    if let Some(ext) = path.extension().and_then(|value| value.to_str()) {
        if ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml") {
            return serde_yaml::from_str(&raw).map_err(|err| EccError::Config {
                message: err.to_string(),
                details: None,
            });
        }
    }
    serde_json::from_str(&raw).map_err(|err| EccError::Config {
        message: err.to_string(),
        details: None,
    })
}

pub fn write_report(
    report: &Report,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> EccResult<PathBuf> {
    let rendered = serialize_report(report, format)?;
    let target = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "run-{}.{}",
            report.run.run_id,
            extension_for(format)
        ))
    });
    fs::write(&target, rendered)?;
    Ok(target)
}

pub fn detect_format(path: &Path) -> ReportFormat {
    match path.extension().and_then(|value| value.to_str()) {
        Some("yml") | Some("yaml") => ReportFormat::Yaml,
        Some("html") => ReportFormat::Html,
        Some("md") => ReportFormat::Markdown,
        _ => ReportFormat::Json,
    }
}

pub fn run_diff(left: &Run, right: &Run) -> String {
    let mut out = String::new();
    out.push_str("run diff\n");
    out.push_str(&format!("left={}\n", left.run_id));
    out.push_str(&format!("right={}\n", right.run_id));
    out.push_str(&format!("left_status={:?}\n", left.status));
    out.push_str(&format!("right_status={:?}\n", right.status));
    out.push_str(&format!(
        "left_steps={} right_steps={}\n",
        left.steps.len(),
        right.steps.len()
    ));
    out
}

fn extension_for(format: ReportFormat) -> &'static str {
    match format {
        ReportFormat::Json => "json",
        ReportFormat::Yaml => "yml",
        ReportFormat::Html => "html",
        ReportFormat::Markdown => "md",
    }
}

fn status_badge(status: &StepStatus) -> &'static str {
    match status {
        StepStatus::Success => "success",
        StepStatus::Warning => "warning",
        StepStatus::Fail => "fail",
        StepStatus::Skipped => "skipped",
        StepStatus::Running => "running",
    }
}

fn is_plan_preview(run: &Run) -> bool {
    !run.steps.is_empty()
        && run.steps.iter().all(|step| {
            matches!(step.status, StepStatus::Skipped)
                && step.protocol_summary.as_deref() == Some(PLAN_ONLY_SUMMARY)
        })
}

fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("# ECC Report {}\n\n", report.run.run_id));
    out.push_str(&format!(
        "Suite: {}  \nScenario: {}  \n",
        report.run.suite, report.run.scenario_id
    ));
    out.push_str(&format!("Status: {:?}\n\n", report.run.status));
    if is_plan_preview(&report.run) {
        out.push_str("**Plan only. No connection or protocol operation was attempted.**\n\n");
    }
    out.push_str("| Step | Status | Duration |\n| --- | --- | --- |\n");
    for step in &report.run.steps {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            step.name,
            status_badge(&step.status),
            step.duration_ms
        ));
    }
    out
}

// All dynamic strings here are inserted into HTML text nodes, never attributes.
fn escape_html_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn render_html(report: &Report) -> String {
    let mut rows = String::new();
    for step in &report.run.steps {
        let record = step_status_row(step);
        rows.push_str(&record);
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ECC Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 1rem; background: linear-gradient(180deg,#f7fbff,#eef5ff); }}
    .card {{ background: #fff; border-radius: 10px; padding: 1rem; box-shadow: 0 10px 20px rgb(0 0 0 / 0.07); }}
    table {{ width: 100%; border-collapse: collapse; }}
    td, th {{ padding: 0.5rem; border-bottom: 1px solid #dce3f0; text-align: left; }}
    .success {{ color:#0b6; }} .warning {{ color:#f90; }} .fail {{ color:#d11; }} .skipped {{ color:#777; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>ECC Run {}</h1>
    <p>Suite: {}<br/>Scenario: {}<br/>Status: {:?}</p>
    {}
    <table>
      <thead>
        <tr><th>Step</th><th>Status</th><th>Elapsed (ms)</th><th>Error code</th></tr>
      </thead>
      <tbody>
        {}
      </tbody>
    </table>
  </div>
</body>
</html>"#,
        escape_html_text(&report.run.run_id),
        escape_html_text(&report.run.suite),
        escape_html_text(&report.run.scenario_id),
        report.run.status,
        if is_plan_preview(&report.run) {
            "<p><strong>Plan only. No connection or protocol operation was attempted.</strong></p>"
        } else {
            ""
        },
        rows
    )
}

fn step_status_row(step: &StepRecord) -> String {
    let cls = status_badge(&step.status);
    let error = step.error_code.clone().unwrap_or_else(|| "-".to_string());
    format!(
        "<tr><td>{}</td><td class=\"{}\">{}</td><td>{}</td><td>{}</td></tr>",
        escape_html_text(&step.name),
        cls,
        cls,
        step.duration_ms,
        escape_html_text(&error)
    )
}

pub fn emit_bundle(run: Run, notes: Vec<String>, metadata: BTreeMap<String, String>) -> Report {
    let mut report = Report::new(run);
    report.metadata = metadata;
    report
        .metadata
        .insert("notes".to_string(), json!(notes).to_string());
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{StepStateKind, StepStatus};

    #[test]
    fn preview_reports_explicitly_label_no_connection() {
        let mut run = Run::from_metadata(
            "fixture".into(),
            "suite".into(),
            "scenario".into(),
            None,
            None,
            "test".into(),
        );
        let mut step = StepRecord::with_correlation(
            "fixture",
            StepStateKind::Assert,
            1,
            "fixture",
            "scenario",
            StepStatus::Skipped,
        );
        step.protocol_summary = Some(PLAN_ONLY_SUMMARY.to_string());
        run.steps.push(step);
        let mut report = Report::new(run);
        for rendered in [render_markdown(&report), render_html(&report)] {
            assert!(rendered.contains("No connection or protocol operation was attempted."));
        }
        report.run.steps[0].protocol_summary = None;
        for rendered in [render_markdown(&report), render_html(&report)] {
            assert!(!rendered.contains("No connection or protocol operation was attempted."));
        }
    }

    #[test]
    fn report_labels_are_html_text() {
        let label = "R&D <test>";
        let mut run = Run::from_metadata(
            label.into(),
            label.into(),
            label.into(),
            None,
            None,
            "test".into(),
        );
        let mut step = StepRecord::with_correlation(
            "fixture",
            StepStateKind::Assert,
            1,
            "fixture",
            "fixture",
            StepStatus::Skipped,
        );
        step.name = label.into();
        step.error_code = Some(label.into());
        run.steps.push(step);
        let html = render_html(&Report::new(run));
        assert_eq!(html.matches("R&amp;D &lt;test&gt;").count(), 5);
        assert!(!html.contains("<test>"));
    }
}
