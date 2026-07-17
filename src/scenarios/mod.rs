pub mod exchange_online;
pub mod exchange_server;
pub mod internet_email;
pub mod message_analyzer;
pub mod extended_checks;

use crate::runtime::{ScenarioDescriptor, ScenarioRunner, ScenarioResult};

#[derive(Clone, Copy, Debug)]
pub enum ScenarioKind {
    ExchangeOnlineAutodiscover,
    ExchangeOnlineActiveSync,
    ExchangeOnlineEws,
    ExchangeOnlineOutlook,
    ExchangeServerAutodiscover,
    ExchangeServerActiveSync,
    ExchangeServerEws,
    ExchangeServerOutlook,
    InternetInboundSmtp,
    InternetOutboundSmtp,
    InternetPop3,
    InternetImap,
    MessageAnalyzerInbound,
    MessageAnalyzerOutbound,
}

#[derive(Clone, Copy)]
pub struct ScenarioRegistryEntry {
    pub kind: ScenarioKind,
    pub descriptor: &'static ScenarioDescriptor,
    pub factory: fn() -> Box<dyn ScenarioRunner>,
}

const REGISTRY: &[ScenarioRegistryEntry] = &[
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeOnlineAutodiscover,
        descriptor: exchange_online::ExchangeOnlineScenario::Autodiscover.descriptor(),
        factory: || {
            Box::new(exchange_online::ExchangeOnlineScenario::Autodiscover)
        },
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeOnlineActiveSync,
        descriptor: exchange_online::ExchangeOnlineScenario::ActiveSync.descriptor(),
        factory: || {
            Box::new(exchange_online::ExchangeOnlineScenario::ActiveSync)
        },
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeOnlineEws,
        descriptor: exchange_online::ExchangeOnlineScenario::Ews.descriptor(),
        factory: || Box::new(exchange_online::ExchangeOnlineScenario::Ews),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeOnlineOutlook,
        descriptor: exchange_online::ExchangeOnlineScenario::OutlookConnectivity.descriptor(),
        factory: || {
            Box::new(exchange_online::ExchangeOnlineScenario::OutlookConnectivity)
        },
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeServerAutodiscover,
        descriptor: exchange_server::ExchangeServerScenario::Autodiscover.descriptor(),
        factory: || Box::new(exchange_server::ExchangeServerScenario::Autodiscover),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeServerActiveSync,
        descriptor: exchange_server::ExchangeServerScenario::ActiveSync.descriptor(),
        factory: || Box::new(exchange_server::ExchangeServerScenario::ActiveSync),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeServerEws,
        descriptor: exchange_server::ExchangeServerScenario::Ews.descriptor(),
        factory: || Box::new(exchange_server::ExchangeServerScenario::Ews),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::ExchangeServerOutlook,
        descriptor: exchange_server::ExchangeServerScenario::OutlookConnectivity.descriptor(),
        factory: || Box::new(exchange_server::ExchangeServerScenario::OutlookConnectivity),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::InternetInboundSmtp,
        descriptor: internet_email::InternetEmailScenario::InboundSmtp.descriptor(),
        factory: || Box::new(internet_email::InternetEmailScenario::InboundSmtp),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::InternetOutboundSmtp,
        descriptor: internet_email::InternetEmailScenario::OutboundSmtp.descriptor(),
        factory: || Box::new(internet_email::InternetEmailScenario::OutboundSmtp),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::InternetPop3,
        descriptor: internet_email::InternetEmailScenario::Pop3.descriptor(),
        factory: || Box::new(internet_email::InternetEmailScenario::Pop3),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::InternetImap,
        descriptor: internet_email::InternetEmailScenario::Imap.descriptor(),
        factory: || Box::new(internet_email::InternetEmailScenario::Imap),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::MessageAnalyzerInbound,
        descriptor: message_analyzer::MessageAnalyzerScenario::Inbound.descriptor(),
        factory: || Box::new(message_analyzer::MessageAnalyzerScenario::Inbound),
    },
    ScenarioRegistryEntry {
        kind: ScenarioKind::MessageAnalyzerOutbound,
        descriptor: message_analyzer::MessageAnalyzerScenario::Outbound.descriptor(),
        factory: || Box::new(message_analyzer::MessageAnalyzerScenario::Outbound),
    },
];

pub fn registry() -> &'static [ScenarioRegistryEntry] {
    REGISTRY
}

pub fn scenario_by_id(id: &str) -> Option<Box<dyn ScenarioRunner>> {
    REGISTRY.iter().find(|entry| entry.descriptor.id == id).map(|entry| (entry.factory)())
}

pub fn scenario_kind(id: &str) -> Option<ScenarioKind> {
    REGISTRY
        .iter()
        .find(|entry| entry.descriptor.id == id)
        .map(|entry| entry.kind)
}

pub fn descriptors_by_suite(suite: &str) -> Vec<&'static crate::runtime::ScenarioDescriptor> {
    REGISTRY
        .iter()
        .filter(|entry| entry.descriptor.suite == suite)
        .map(|entry| entry.descriptor)
        .collect()
}

pub fn scenario_id_for(suite: &str, scenario_name: &str) -> Option<&'static str> {
    let normalized = scenario_name.to_ascii_lowercase();
    let full_id = format!("{suite}.{normalized}");
    REGISTRY
        .iter()
        .find(|entry| {
            entry.descriptor.suite == suite
                && (entry.descriptor.id == full_id
                    || entry
                        .descriptor
                        .id
                        .split('.')
                        .next_back()
                        .is_some_and(|value| value == normalized))
        })
        .map(|entry| entry.descriptor.id)
}

pub fn run_scenario(id: &str, context: &crate::runtime::ScenarioContext) -> Option<ScenarioResult> {
    scenario_by_id(id).map(|runner| runner.run(context))
}
