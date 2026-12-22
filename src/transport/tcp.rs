use base64::Engine;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use url::Url;

use super::{
    classify_io_error, is_retryable, now_ms, retry_delay_ms, AttemptMetadata, ConnectionState,
    ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};
use crate::config::{ProxyMode, ProxyProfile, SshTunnelProfile, TransportProfile};

#[derive(Debug, Clone)]
pub struct TcpConnectConfig {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
    pub transport: TransportProfile,
}

impl TcpConnectConfig {
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone)]
pub struct TcpConnectResult {
    pub query_status: super::QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<super::ErrorClass>,
    pub connection_state: super::ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub connected_addr: Option<SocketAddr>,
    pub metadata: ProbeMetadata,
}

impl TcpConnectResult {
    fn failure(
        status: QueryStatus,
        class: ErrorClass,
        state: ConnectionState,
        note: String,
        attempts: Vec<AttemptMetadata>,
    ) -> Self {
        Self {
            query_status: status,
            ttl: None,
            raw_txt: vec![note],
            error_class: Some(class),
            connection_state: state,
            attempts,
            connected_addr: None,
            metadata: ProbeMetadata::default(),
        }
    }
}

pub struct TcpConnectProbe {
    pub result: TcpConnectResult,
    pub stream: Option<TcpStream>,
    pub tunnel: Option<SshTunnelGuard>,
}

pub async fn connect(config: &TcpConnectConfig) -> TcpConnectProbe {
    let mut attempts = Vec::new();

    for attempt in 1..=config.retry.max_attempts {
        let started = now_ms();
        let connect_result = timeout(
            Duration::from_millis(config.timeout_ms),
            connect_once(config),
        )
        .await;

        match connect_result {
            Ok(Ok(mut opened)) => {
                let mut stream = opened.stream;
                let _ = stream.set_nodelay(true);
                let addr = stream.peer_addr().ok();
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Connected,
                    started,
                    config.timeout_ms,
                    now_ms().saturating_sub(started),
                    Some("tcp_connect_ok".to_string()),
                ));
                return TcpConnectProbe {
                    result: TcpConnectResult {
                        query_status: QueryStatus::Success,
                        ttl: None,
                        raw_txt: {
                            let mut raw = vec![format!("route={}", opened.route)];
                            if let Some(addr) = addr {
                                raw.push(format!("connected={addr}"));
                            }
                            raw
                        },
                        error_class: Some(ErrorClass::Success),
                        connection_state: ConnectionState::Connected,
                        attempts,
                        connected_addr: addr,
                        metadata: ProbeMetadata::default(),
                    },
                    stream: Some(stream),
                    tunnel: opened.tunnel.take(),
                };
            }
            Ok(Err(err)) => {
                let (status, class) = classify_io_error(&err);
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started,
                    config.timeout_ms,
                    now_ms().saturating_sub(started),
                    Some(err.to_string()),
                ));

                if attempt >= config.retry.max_attempts
                    || !config.retry.enabled
                    || !is_retryable(class)
                {
                    return TcpConnectProbe {
                        result: TcpConnectResult::failure(
                            status,
                            class,
                            ConnectionState::Failed,
                            err.to_string(),
                            attempts,
                        ),
                        stream: None,
                        tunnel: None,
                    };
                }

                let delay = retry_delay_ms(&config.retry, attempt);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            Err(_) => {
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started,
                    config.timeout_ms,
                    now_ms().saturating_sub(started),
                    Some("tcp_connect_timeout".to_string()),
                ));

                if attempt >= config.retry.max_attempts || !config.retry.enabled {
                    return TcpConnectProbe {
                        result: TcpConnectResult::failure(
                            QueryStatus::Timeout,
                            ErrorClass::Transient,
                            ConnectionState::Failed,
                            "tcp_connect_timeout".to_string(),
                            attempts,
                        ),
                        stream: None,
                        tunnel: None,
                    };
                }

                let delay = retry_delay_ms(&config.retry, attempt);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }

    TcpConnectProbe {
        result: TcpConnectResult::failure(
            QueryStatus::Timeout,
            ErrorClass::Transient,
            ConnectionState::Failed,
            "tcp_connect_retry_exhausted".to_string(),
            attempts,
        ),
        stream: None,
        tunnel: None,
    }
}

struct OpenedTcpStream {
    stream: TcpStream,
    route: &'static str,
    tunnel: Option<SshTunnelGuard>,
}

pub struct SshTunnelGuard {
    child: Option<Child>,
}

impl SshTunnelGuard {
    fn from_child(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn external() -> Self {
        Self { child: None }
    }

    fn exited(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => child.try_wait(),
            None => Ok(None),
        }
    }
}

impl Drop for SshTunnelGuard {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn connect_once(config: &TcpConnectConfig) -> io::Result<OpenedTcpStream> {
    if should_use_ssh(&config.transport.ssh_tunnel) {
        return connect_via_ssh_tunnel(config).await;
    }

    if config.transport.proxy.enabled && !proxy_bypasses(&config.transport.proxy, &config.host) {
        return connect_via_proxy(config).await;
    }

    let stream = TcpStream::connect((config.host.as_str(), config.port)).await?;
    Ok(OpenedTcpStream {
        stream,
        route: "direct",
        tunnel: None,
    })
}

fn should_use_ssh(ssh: &SshTunnelProfile) -> bool {
    ssh.enabled && (ssh.enabled_by_default || ssh.local_bind_port != 0 || ssh.jump_host.is_some())
}

async fn connect_via_ssh_tunnel(config: &TcpConnectConfig) -> io::Result<OpenedTcpStream> {
    let ssh = &config.transport.ssh_tunnel;
    let bind_host = if ssh.local_bind_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        ssh.local_bind_host.as_str()
    };
    let bind_port = if ssh.local_bind_port == 0 {
        allocate_local_port(bind_host)?
    } else {
        ssh.local_bind_port
    };
    let endpoint = format!("{bind_host}:{bind_port}");
    let mut guard = match &ssh.jump_host {
        Some(_) => start_ssh_tunnel(ssh, bind_host, bind_port, &config.host, config.port)?,
        None => SshTunnelGuard::external(),
    };

    let startup_timeout = ssh.startup_timeout_ms.unwrap_or(config.timeout_ms);
    let deadline = Instant::now() + std::time::Duration::from_millis(startup_timeout);
    let mut last_error = None;
    loop {
        match TcpStream::connect(&endpoint).await {
            Ok(stream) => {
                return Ok(OpenedTcpStream {
                    stream,
                    route: "ssh_local_tunnel",
                    tunnel: Some(guard),
                });
            }
            Err(err) => last_error = Some(err),
        }

        if let Some(status) = guard.exited()? {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("ssh_tunnel_exited:{status}"),
            ));
        }
        if Instant::now() >= deadline {
            return Err(last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "ssh_tunnel_startup_timeout")
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn allocate_local_port(bind_host: &str) -> io::Result<u16> {
    let listener = TcpListener::bind(format!("{bind_host}:0"))?;
    Ok(listener.local_addr()?.port())
}

fn start_ssh_tunnel(
    ssh: &SshTunnelProfile,
    bind_host: &str,
    bind_port: u16,
    target_host: &str,
    target_port: u16,
) -> io::Result<SshTunnelGuard> {
    let command = ssh.command.as_deref().unwrap_or("ssh");
    let jump_host = ssh.jump_host.as_deref().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ssh_tunnel.jump_host.missing")
    })?;
    let destination = match ssh.jump_user.as_deref() {
        Some(user) if !user.trim().is_empty() => format!("{user}@{jump_host}"),
        _ => jump_host.to_string(),
    };
    let mut cmd = Command::new(command);
    cmd.arg("-N")
        .arg("-L")
        .arg(format!(
            "{bind_host}:{bind_port}:{target_host}:{target_port}"
        ))
        .arg("-p")
        .arg(ssh.jump_port.to_string())
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-o")
        .arg(if ssh.strict_host_key_checking {
            "StrictHostKeyChecking=yes"
        } else {
            "StrictHostKeyChecking=no"
        });

    if let Some(interval) = ssh.keep_alive_ms {
        let seconds = (interval / 1_000).max(1);
        cmd.arg("-o").arg(format!("ServerAliveInterval={seconds}"));
    }
    if let Some(path) = ssh.private_key_path.as_deref() {
        if !path.trim().is_empty() {
            cmd.arg("-i").arg(path);
        }
    }
    if let Some(path) = ssh.known_hosts_path.as_deref() {
        if !path.trim().is_empty() {
            cmd.arg("-o").arg(format!("UserKnownHostsFile={path}"));
        }
    }
    for arg in &ssh.extra_args {
        cmd.arg(arg);
    }
    let child = cmd
        .arg(destination)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(SshTunnelGuard::from_child(child))
}

async fn connect_via_proxy(config: &TcpConnectConfig) -> io::Result<OpenedTcpStream> {
    let proxy = parse_proxy(&config.transport.proxy)?;
    match proxy.mode {
        ProxyRouteMode::HttpConnect => {
            let stream = http_connect(config, &proxy).await?;
            Ok(OpenedTcpStream {
                stream,
                route: "http_connect",
                tunnel: None,
            })
        }
        ProxyRouteMode::Socks5 { remote_dns } => {
            let stream = socks5_connect(config, &proxy, remote_dns).await?;
            Ok(OpenedTcpStream {
                stream,
                route: "socks5",
                tunnel: None,
            })
        }
    }
}

#[derive(Clone)]
struct ParsedProxy {
    mode: ProxyRouteMode,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

#[derive(Clone, Copy)]
enum ProxyRouteMode {
    HttpConnect,
    Socks5 { remote_dns: bool },
}

fn parse_proxy(profile: &ProxyProfile) -> io::Result<ParsedProxy> {
    let raw_uri = profile
        .uri
        .as_deref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy.uri.missing"))?;
    let uri = if raw_uri.contains("://") {
        raw_uri.to_string()
    } else {
        format!("http://{raw_uri}")
    };
    let parsed = Url::parse(&uri)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy.host.missing"))?
        .to_string();
    let inferred = match parsed.scheme().to_ascii_lowercase().as_str() {
        "socks5h" => ProxyRouteMode::Socks5 { remote_dns: true },
        "socks5" => ProxyRouteMode::Socks5 { remote_dns: false },
        _ => ProxyRouteMode::HttpConnect,
    };
    let mode = match profile.mode.clone() {
        ProxyMode::Socks5h => ProxyRouteMode::Socks5 { remote_dns: true },
        ProxyMode::Socks5 => ProxyRouteMode::Socks5 { remote_dns: false },
        ProxyMode::Auto => inferred,
        ProxyMode::Http | ProxyMode::Https | ProxyMode::HttpConnect => ProxyRouteMode::HttpConnect,
    };
    let default_port = match parsed.scheme().to_ascii_lowercase().as_str() {
        "https" => 443,
        "socks5" | "socks5h" => 1080,
        _ => 80,
    };
    let username = profile.username.clone().or_else(|| {
        let value = parsed.username();
        (!value.is_empty()).then(|| value.to_string())
    });
    let password = profile
        .password
        .clone()
        .or_else(|| parsed.password().map(|value| value.to_string()));
    Ok(ParsedProxy {
        mode,
        host,
        port: parsed.port().unwrap_or(default_port),
        username,
        password,
    })
}

fn proxy_bypasses(proxy: &ProxyProfile, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    proxy.bypass.iter().any(|entry| {
        let entry = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        entry == "*" || entry == host || host.ends_with(entry.strip_prefix('.').unwrap_or(&entry))
    })
}

async fn http_connect(config: &TcpConnectConfig, proxy: &ParsedProxy) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let authority = endpoint_authority(&config.host, config.port);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(header) = proxy_basic_auth(proxy) {
        request.push_str(&format!("Proxy-Authorization: Basic {header}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    let response = read_until_headers(&mut stream, config.timeout_ms).await?;
    let status_line = response.lines().next().unwrap_or_default();
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if ok {
        Ok(stream)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("http_connect_failed:{status_line}"),
        ))
    }
}

fn proxy_basic_auth(proxy: &ParsedProxy) -> Option<String> {
    let user = proxy.username.as_ref()?;
    let pass = proxy.password.as_deref().unwrap_or("");
    let raw = format!("{user}:{pass}");
    Some(base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()))
}

async fn read_until_headers(stream: &mut TcpStream, timeout_ms: u64) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let n = timeout(Duration::from_millis(timeout_ms), stream.read(&mut byte)).await??;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16_384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers_too_large",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

async fn socks5_connect(
    config: &TcpConnectConfig,
    proxy: &ParsedProxy,
    remote_dns: bool,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let has_auth = proxy.username.is_some();
    let methods: &[u8] = if has_auth { &[0x00, 0x02] } else { &[0x00] };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await?;
    let mut selected = [0_u8; 2];
    timeout(
        Duration::from_millis(config.timeout_ms),
        stream.read_exact(&mut selected),
    )
    .await??;
    if selected[0] != 0x05 || selected[1] == 0xff {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socks5_no_acceptable_auth",
        ));
    }
    if selected[1] == 0x02 {
        socks5_username_password_auth(&mut stream, config.timeout_ms, proxy).await?;
    }

    let mut request = vec![0x05, 0x01, 0x00];
    append_socks5_address(&mut request, &config.host, config.port, remote_dns).await?;
    stream.write_all(&request).await?;

    let mut head = [0_u8; 4];
    timeout(
        Duration::from_millis(config.timeout_ms),
        stream.read_exact(&mut head),
    )
    .await??;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("socks5_connect_failed:{}", head[1]),
        ));
    }
    read_socks5_bound_address(&mut stream, config.timeout_ms, head[3]).await?;
    Ok(stream)
}

async fn socks5_username_password_auth(
    stream: &mut TcpStream,
    timeout_ms: u64,
    proxy: &ParsedProxy,
) -> io::Result<()> {
    let username = proxy.username.as_deref().unwrap_or("");
    let password = proxy.password.as_deref().unwrap_or("");
    if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socks5_credentials_too_long",
        ));
    }
    let mut frame = vec![0x01, username.len() as u8];
    frame.extend_from_slice(username.as_bytes());
    frame.push(password.len() as u8);
    frame.extend_from_slice(password.as_bytes());
    stream.write_all(&frame).await?;
    let mut response = [0_u8; 2];
    timeout(
        Duration::from_millis(timeout_ms),
        stream.read_exact(&mut response),
    )
    .await??;
    if response != [0x01, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socks5_auth_failed",
        ));
    }
    Ok(())
}

async fn append_socks5_address(
    request: &mut Vec<u8>,
    host: &str,
    port: u16,
    remote_dns: bool,
) -> io::Result<()> {
    if remote_dns {
        append_socks5_domain(request, host)?;
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        append_socks5_ip(request, ip);
    } else {
        let mut addrs = tokio::net::lookup_host((host, port)).await?;
        let addr = addrs
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "socks5_target_dns_empty"))?;
        append_socks5_ip(request, addr.ip());
    }
    request.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn append_socks5_domain(request: &mut Vec<u8>, host: &str) -> io::Result<()> {
    if host.len() > u8::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socks5_domain_too_long",
        ));
    }
    request.push(0x03);
    request.push(host.len() as u8);
    request.extend_from_slice(host.as_bytes());
    Ok(())
}

fn append_socks5_ip(request: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(value) => {
            request.push(0x01);
            request.extend_from_slice(&value.octets());
        }
        IpAddr::V6(value) => {
            request.push(0x04);
            request.extend_from_slice(&value.octets());
        }
    }
}

fn endpoint_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn read_socks5_bound_address(
    stream: &mut TcpStream,
    timeout_ms: u64,
    atyp: u8,
) -> io::Result<()> {
    let len = match atyp {
        0x01 => 4,
        0x03 => {
            let mut len = [0_u8; 1];
            timeout(
                Duration::from_millis(timeout_ms),
                stream.read_exact(&mut len),
            )
            .await??;
            len[0] as usize
        }
        0x04 => 16,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "socks5_invalid_atyp",
            ))
        }
    };
    let mut rest = vec![0_u8; len + 2];
    timeout(
        Duration::from_millis(timeout_ms),
        stream.read_exact(&mut rest),
    )
    .await??;
    Ok(())
}

pub async fn write_all(
    stream: &mut TcpStream,
    timeout_ms: u64,
    bytes: &[u8],
) -> std::io::Result<()> {
    timeout(Duration::from_millis(timeout_ms), stream.write_all(bytes)).await?
}

pub async fn read_line(stream: &mut TcpStream, timeout_ms: u64) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let n = timeout(Duration::from_millis(timeout_ms), stream.read(&mut byte)).await??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream_closed_before_line_complete",
            ));
        }
        out.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if out.len() > 16_384 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

#[derive(Debug, Clone)]
pub struct BannerResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub banner: Option<String>,
}

impl BannerResult {
    fn fail(err: std::io::Error, attempts: Vec<AttemptMetadata>) -> Self {
        let (status, class) = classify_io_error(&err);
        Self {
            query_status: status,
            ttl: None,
            raw_txt: vec![err.to_string()],
            error_class: Some(class),
            connection_state: ConnectionState::Failed,
            attempts,
            banner: None,
        }
    }

    fn with_banner(attempts: Vec<AttemptMetadata>, line: String) -> Self {
        Self {
            query_status: QueryStatus::Success,
            ttl: None,
            raw_txt: vec![line.clone()],
            error_class: Some(ErrorClass::Success),
            connection_state: ConnectionState::BannerRead,
            attempts,
            banner: Some(line),
        }
    }
}

pub async fn read_banner(stream: &mut TcpStream, timeout_ms: u64) -> BannerResult {
    let mut attempts = Vec::new();
    let started_ms = now_ms();
    match read_line(stream, timeout_ms).await {
        Ok(line) => {
            attempts.push(AttemptMetadata::record(
                1,
                ConnectionState::BannerRead,
                started_ms,
                timeout_ms,
                now_ms().saturating_sub(started_ms),
                Some("banner_read_ok".to_string()),
            ));
            BannerResult::with_banner(attempts, line)
        }
        Err(err) => {
            attempts.push(AttemptMetadata::record(
                1,
                ConnectionState::Failed,
                started_ms,
                timeout_ms,
                now_ms().saturating_sub(started_ms),
                Some(err.to_string()),
            ));
            BannerResult::fail(err, attempts)
        }
    }
}
