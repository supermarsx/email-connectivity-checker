use crate::runtime::{
    ScenarioContext, ScenarioDescriptor, ScenarioResult, ScenarioRunner, StepResult, StepStatus,
};
use crate::scenarios::extended_checks::{validate_headers, HeaderAnalysis};

const INBOUND_ANALYZER_ID: &str = "message_analyzer.inbound";
const OUTBOUND_ANALYZER_ID: &str = "message_analyzer.outbound";

const ANALYZER_STEPS: &[&str] = &[
    "message_analyzer.parse_headers",
    "message_analyzer.mime_check",
    "message_analyzer.header_advisories",
];

#[derive(Clone, Copy)]
pub enum MessageAnalyzerScenario {
    Inbound,
    Outbound,
}

impl MessageAnalyzerScenario {
    pub(crate) const fn descriptor(self) -> &'static ScenarioDescriptor {
        match self {
            MessageAnalyzerScenario::Inbound => &ScenarioDescriptor {
                id: INBOUND_ANALYZER_ID,
                suite: "message_analyzer",
                name: "Inbound Message Analyzer",
                description: "Parse and validate inbound message headers and MIME metadata.",
                required_step_ids: ANALYZER_STEPS,
            },
            MessageAnalyzerScenario::Outbound => &ScenarioDescriptor {
                id: OUTBOUND_ANALYZER_ID,
                suite: "message_analyzer",
                name: "Outbound Message Analyzer",
                description: "Parse and validate outbound message headers and MIME metadata.",
                required_step_ids: ANALYZER_STEPS,
            },
        }
    }

    fn analyzer_step(
        &self,
        context: &ScenarioContext,
        section: &'static str,
    ) -> Vec<StepResult> {
        let sample = if matches!(self, MessageAnalyzerScenario::Inbound) {
            context
                .input
                .inbound_headers_sample
                .clone()
                .unwrap_or_default()
        } else {
            context
                .input
                .outbound_headers_sample
                .clone()
                .unwrap_or_default()
        };

        let sample_id = context
            .input
            .sample_id
            .clone()
            .unwrap_or_else(|| format!("{section}-sample"));

        let mut steps = Vec::new();
        if sample.is_empty() {
            steps.push(StepResult::with_status(
                ANALYZER_STEPS[0],
                StepStatus::Fail,
                "Load header sample",
                "No header sample was provided in scenario input",
                &["message.analyzer.sample_missing"],
                &["message.analyzer.sample_missing"],
            ));
            return steps;
        }

        steps.push(StepResult::with_status(
            ANALYZER_STEPS[0],
            StepStatus::Success,
            "Load header sample",
            format!("section={section}, sample_id={sample_id}"),
            &["message.analyzer.sample_loaded"],
            &["message.analyzer.sample_loaded"],
        ));

        let analysis = validate_headers(section, &sample_id, &sample);
        steps.push(
            StepResult::with_status(
                ANALYZER_STEPS[1],
                analysis.status,
                "Validate MIME and header structure",
                format!(
                    "spoofing_risk_score={}",
                    analysis.risk_score,
                ),
                &analysis.spec_ids,
                &analysis.spec_ids,
            )
            .with_header_findings(analysis.findings.clone()),
        );

        let mut final_step = StepResult::with_status(
            ANALYZER_STEPS[2],
            analysis.status,
            "Emit advisory/result envelope",
            "Header advisory and MIME validations attached to evidence record",
            &analysis.spec_ids,
            &analysis.spec_ids,
        )
        .with_metadata("section", section)
        .with_metadata("sample_id", sample_id)
        .with_metadata("raw_header_redacted", analysis.redacted_headers)
        .with_metadata("auth_results_snapshot", analysis.auth_snapshot)
        .with_metadata("spoofing_risk_score", analysis.risk_score.to_string());

        if !analysis.findings.is_empty() {
            let fixes = analysis
                .spec_ids
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            final_step = final_step.with_metadata("recommended_fixes", fixes);
        }

        steps.push(final_step);
        steps
    }
}

impl ScenarioRunner for MessageAnalyzerScenario {
    fn descriptor(&self) -> &'static ScenarioDescriptor {
        Self::descriptor(*self)
    }

    fn run(&self, context: &ScenarioContext) -> ScenarioResult {
        let steps = match self {
            MessageAnalyzerScenario::Inbound => self.analyzer_step(context, "inbound"),
            MessageAnalyzerScenario::Outbound => self.analyzer_step(context, "outbound"),
        };
        let descriptor = self.descriptor();
        ScenarioResult::new(descriptor.id, descriptor.suite, steps)
    }
}

impl MessageAnalyzerScenario {
    pub const fn all() -> &'static [MessageAnalyzerScenario] {
        &[MessageAnalyzerScenario::Inbound, MessageAnalyzerScenario::Outbound]
    }
}
