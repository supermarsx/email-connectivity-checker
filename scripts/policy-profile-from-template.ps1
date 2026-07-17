param(
    [string]$OutputPath = "config/policy-generated.yml",
    [switch]$HumanLike,
    [int]$HumanIntervalMs = 1200,
    [int]$HumanJitterPercent = 10,
    [int]$HumanHourlyCap = 240,
    [int]$RetryAttempts = 3,
    [int]$RetryBaseMs = 500,
    [int]$RetryMaxMs = 8000,
    [int]$RetryJitterPercent = 20,
    [int]$ProviderQps = 1,
    [int]$ProviderBurst = 2,
    [int]$ProviderHourlyCap = 100,
    [int]$ListedTtlSeconds = 3600,
    [int]$NotListedTtlSeconds = 900,
    [int]$DefaultTtlSeconds = 1800,
    [switch]$UseDiskCache
)

$document = @"
config_version: "1.0"
package:
  name: ecc
  binary: ectool
  codename: ECC
policy:
  human_like:
    enabled: $($HumanLike.IsPresent.ToString().ToLower())
    min_interval_ms: $HumanIntervalMs
    jitter_pct: $HumanJitterPercent
    hourly_cap: $HumanHourlyCap
  retry:
    max_attempts: $RetryAttempts
    base_delay_ms: $RetryBaseMs
    max_delay_ms: $RetryMaxMs
    max_jitter_pct: $RetryJitterPercent
  anti_abuse:
    provider_qps_limit: $ProviderQps
    provider_burst: $ProviderBurst
    max_queries_per_hour: $ProviderHourlyCap
  cache:
    enabled: true
    ttl_seconds:
      listed: $ListedTtlSeconds
      not_listed: $NotListedTtlSeconds
      default: $DefaultTtlSeconds
    cache_store:
      memory: true
      disk: $($UseDiskCache.IsPresent.ToString().ToLower())
      path: ".ecc/cache"
"@

New-Item -ItemType Directory -Path (Split-Path -Path $OutputPath -Parent) -Force | Out-Null
Set-Content -Path $OutputPath -Value $document -Encoding utf8
Write-Host "Wrote policy profile to $OutputPath"
