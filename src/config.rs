use crate::error::{EccError, EccResult};
use crate::logging::LoggingConfig;
use crate::retry::RetryPolicy;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EccConfig {
    pub version: String,
    pub active_profile: String,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub endpoint_aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub credential_references: BTreeMap<String, String>,
    #[serde(default)]
    pub default_output_folder: Option<String>,
    #[serde(default)]
    pub redaction_profile: Option<String>,
    #[serde(default)]
    pub retry: RetryPolicy,
    #[serde(default)]
    pub transport: TransportProfile,
    #[serde(default)]
    pub anti_abuse: AntiAbuseProfile,
    #[serde(default)]
    pub human_like: HumanLikeProfile,
    #[serde(default)]
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiAbuseProfile {
    #[serde(default)]
    pub human_like_mode: HumanLikeMode,
    #[serde(default)]
    pub min_interval_ms: u64,
    #[serde(default)]
    pub jitter_profile: String,
    #[serde(default)]
    pub per_provider_budget_caps: Option<u32>,
    #[serde(default)]
    pub qps_sustain: Option<u32>,
    #[serde(default)]
    pub qps_burst: Option<u32>,
    #[serde(default)]
    pub cooldown_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanLikeProfile {
    #[serde(rename = "human_like_mode")]
    pub enabled: bool,
    #[serde(rename = "human_interval_ms")]
    pub interval_ms: u64,
    #[serde(rename = "human_jitter_pct")]
    pub jitter_pct: u32,
    #[serde(rename = "human_hourly_cap")]
    pub hourly_cap: Option<u32>,
    #[serde(default)]
    pub adaptive_pause_on_errors: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HumanLikeMode {
    Off,
    On,
    Default,
}

impl Default for HumanLikeMode {
    fn default() -> Self {
        Self::Default
    }
}

impl Default for EccConfig {
    fn default() -> Self {
        let default_profile_name = "default".to_string();
        let mut profiles = BTreeMap::new();
        profiles.insert(default_profile_name.clone(), ProfileConfig::default());
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            active_profile: default_profile_name,
            profiles,
        }
    }
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            endpoint_aliases: BTreeMap::new(),
            credential_references: BTreeMap::new(),
            default_output_folder: Some("reports".to_string()),
            redaction_profile: Some("strict".to_string()),
            retry: RetryPolicy::default(),
            transport: TransportProfile::default(),
            anti_abuse: AntiAbuseProfile::default(),
            human_like: HumanLikeProfile::default(),
            logging: LoggingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Http,
    Https,
    #[serde(rename = "http_connect", alias = "httpconnect", alias = "connect")]
    HttpConnect,
    Socks5,
    Socks5h,
    Auto,
}

impl Default for ProxyMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProfile {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: ProxyMode,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub bypass: Vec<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub handshake_timeout_ms: Option<u64>,
    #[serde(default)]
    pub strict_tls: bool,
}

impl Default for ProxyProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ProxyMode::Auto,
            uri: None,
            bypass: Vec::new(),
            username: None,
            password: None,
            connect_timeout_ms: Some(4_000),
            handshake_timeout_ms: Some(4_000),
            strict_tls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshTunnelProfile {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub enabled_by_default: bool,
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub jump_port: u16,
    #[serde(default)]
    pub jump_user: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub known_hosts_path: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub local_bind_host: String,
    #[serde(default)]
    pub local_bind_port: u16,
    #[serde(default)]
    pub startup_timeout_ms: Option<u64>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub keep_alive_ms: Option<u64>,
    #[serde(default)]
    pub strict_host_key_checking: bool,
    #[serde(default)]
    pub extra_args: Vec<String>,
}

impl Default for SshTunnelProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            enabled_by_default: false,
            jump_host: None,
            jump_port: 22,
            jump_user: None,
            private_key_path: None,
            known_hosts_path: None,
            command: Some("ssh".to_string()),
            local_bind_host: "127.0.0.1".to_string(),
            local_bind_port: 0,
            startup_timeout_ms: Some(8_000),
            connect_timeout_ms: Some(4_000),
            keep_alive_ms: Some(10_000),
            strict_host_key_checking: false,
            extra_args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportProfile {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub default_dns_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_attempts: Option<u32>,
    #[serde(default)]
    pub proxy: ProxyProfile,
    #[serde(default)]
    pub ssh_tunnel: SshTunnelProfile,
}

impl Default for TransportProfile {
    fn default() -> Self {
        Self {
            enabled: true,
            default_connect_timeout_ms: Some(4_000),
            default_dns_timeout_ms: Some(4_000),
            max_attempts: Some(3),
            proxy: ProxyProfile::default(),
            ssh_tunnel: SshTunnelProfile::default(),
        }
    }
}

impl Default for AntiAbuseProfile {
    fn default() -> Self {
        Self {
            human_like_mode: HumanLikeMode::Default,
            min_interval_ms: 250,
            jitter_profile: "default".to_string(),
            per_provider_budget_caps: Some(50),
            qps_sustain: Some(5),
            qps_burst: Some(20),
            cooldown_seconds: Some(10),
        }
    }
}

impl Default for HumanLikeProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_ms: 500,
            jitter_pct: 30,
            hourly_cap: Some(360),
            adaptive_pause_on_errors: true,
        }
    }
}

impl EccConfig {
    pub fn load(path: Option<&Path>) -> EccResult<Self> {
        let candidate_path = path
            .map(|p| p.to_owned())
            .or_else(default_config_path)
            .unwrap_or_else(|| PathBuf::from("ecc.json"));

        if !candidate_path.try_exists()? {
            if path.is_some() {
                return Err(EccError::Config {
                    message: "Explicit configuration file does not exist".into(),
                    details: None,
                });
            }
            return Ok(Self::default());
        }

        let raw = fs::read_to_string(&candidate_path)?;
        match candidate_path.extension().and_then(|ext| ext.to_str()) {
            Some("yml") | Some("yaml") => {
                let config: Self = serde_yaml::from_str(&raw).map_err(|err| EccError::Config {
                    message: err.to_string(),
                    details: None,
                })?;
                config.validate()?;
                Ok(config)
            }
            Some("toml") => Err(EccError::Config {
                message: "toml config is not supported by the foundation bootstrap yet".to_string(),
                details: None,
            }),
            _ => {
                let config: Self = serde_json::from_str(&raw).map_err(|err| EccError::Config {
                    message: err.to_string(),
                    details: None,
                })?;
                config.validate()?;
                Ok(config)
            }
        }
    }

    fn validate(&self) -> EccResult<()> {
        if self.active_profile.trim().is_empty()
            || !self.profiles.contains_key(&self.active_profile)
        {
            return Err(EccError::Config {
                message: "Active profile must identify a configured profile".into(),
                details: None,
            });
        }
        Ok(())
    }

    pub fn resolve_profile(&self, requested: Option<&str>) -> &ProfileConfig {
        let key = requested
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(self.active_profile.as_str());

        self.profiles.get(key).unwrap_or_else(|| {
            self.profiles
                .get(&self.active_profile)
                .unwrap_or_else(|| self.profiles.values().next().expect("at least one profile"))
        })
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let yaml = cwd.join("ecc.yaml");
    let yml = cwd.join("ecc.yml");
    let json = cwd.join("ecc.json");
    if yaml.exists() {
        Some(yaml)
    } else if yml.exists() {
        Some(yml)
    } else if json.exists() {
        Some(json)
    } else {
        None
    }
}

pub fn generate_default_profile_file(path: &Path) -> EccResult<()> {
    let default_config = EccConfig::default();
    let content = if path.extension().and_then(|ext| ext.to_str()) == Some("yml")
        || path.extension().and_then(|ext| ext.to_str()) == Some("yaml")
    {
        serde_yaml::to_string(&default_config).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })?
    } else {
        serde_json::to_string_pretty(&default_config).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })?
    };
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

pub fn timestamped_profile_id(profile: &ProfileConfig) -> String {
    let now = Utc::now().format("%Y%m%d%H%M%S");
    format!("ecc-profile-{}", now)
}
