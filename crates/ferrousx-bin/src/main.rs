//! crates/ferrousx-bin/src/main.rs
//! Điểm khởi chạy chính của máy chủ FerrousX Web Server & Reverse Proxy (100% Pure Rust).
//! Đồng bộ hoàn toàn với Ferrous-Panel v2.5.0 (`https://github.com/Ferrous-panel/Ferrous-Panel`):
//! - Hỗ trợ `--check-config`, `-t`, `--test` (kiểm tra cấu hình, sites/*.toml & TLS certs, thoát 0/1)
//! - Hỗ trợ `--config <FILE>`, `-c <FILE>`, biến môi trường `FERROUSX_CONFIG`, `-v` / `--version`
//! - Dynamic SNI Certificate Resolution (`ResolvesServerCert`) cho từng website trong `/etc/ferrousx/sites/*.toml`
//!   kèm chứng chỉ TLS tự ký SAN dự phòng tại `/etc/ferrousx/ssl/fullchain.pem` & `privkey.pem` (chmod 600)
//!   để cổng `:443` luôn hoạt động ngay lần đầu (tránh Cloudflare Error 521).
//! - Đồng bộ động `/etc/ferrous-panel/panel.env`, `/etc/ferrous-panel/admin.json`, `/etc/ferrousx/ferrousx.toml`,
//!   `/etc/ferrousx/sites/*.toml`, `/www/server/panel/vhost/ferrousx/*.conf` qua POSIX `SIGHUP` và File Watcher (`notify`).
//! - Lắng nghe đồng thời TCP HTTP (:80) + TCP HTTPS TLS 1.3/1.2 (:443) + UDP HTTP/3 QUIC (:443).
//! - Gửi thông báo `READY=1` qua `$NOTIFY_SOCKET` cho systemd `Type=notify`.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use notify::{EventKind, RecursiveMode, Watcher};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{error, info, warn};

use ferrousx_config::config::{ConfigManager, ServerConfig, load_default_env_map, resolve_env_var};
use ferrousx_core::metrics::EngineRuntimeStats;
use ferrousx_core::worker::spawn_thread_per_core_workers;
use ferrousx_http::acme::AcmeCertManager;
use ferrousx_http::server::run_dual_stack_worker;

const DEFAULT_SYSTEM_CONFIG: &str = "/etc/ferrousx/ferrousx.toml";
const LOCAL_DEV_CONFIG: &str = "conf/ferrousx.toml";

struct StartupOptions {
    config_path: PathBuf,
    explicit_config: bool,
    test_only: bool,
}

fn parse_startup_options() -> StartupOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut test_only = false;
    let mut explicit_config = false;

    let file_env = load_default_env_map();
    let mut config_path = if let Some(env_cfg) = resolve_env_var("FERROUSX_CONFIG", &file_env) {
        explicit_config = true;
        PathBuf::from(env_cfg)
    } else if Path::new(DEFAULT_SYSTEM_CONFIG).exists() {
        PathBuf::from(DEFAULT_SYSTEM_CONFIG)
    } else {
        PathBuf::from(LOCAL_DEV_CONFIG)
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-v" | "--version" => {
                println!(
                    "ferrousx-bin {} (FerrousX Triple-Stack Pure-Rust Web Server & Reverse Proxy)",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            "-h" | "--help" => {
                println!(
                    "FerrousX Web Server & Reverse Proxy (Pure Rust — Ferrous-Panel Compatible)\n\
                     Cách dùng:\n  \
                       ferrousx-bin [TÙY_CHỌN] [ĐƯỜNG_DẪN_CONFIG]\n\n\
                     Tùy chọn:\n  \
                       -c, --config <FILE>   Đường dẫn tệp cấu hình TOML (mặc định: /etc/ferrousx/ferrousx.toml hoặc $FERROUSX_CONFIG)\n  \
                       -t, --test,\n      \
                       --check-config        Kiểm tra cú pháp master config, sites/*.toml và chứng chỉ TLS (0 = hợp lệ, 1 = lỗi)\n  \
                       -v, --version         Hiển thị phiên bản và thoát\n  \
                       -h, --help            Hiển thị trợ giúp"
                );
                std::process::exit(0);
            }
            "-t" | "--test" | "--check-config" => {
                test_only = true;
            }
            "-c" | "--config" => {
                if let Some(next) = args.get(i + 1) {
                    config_path = PathBuf::from(next);
                    explicit_config = true;
                    i += 1;
                } else {
                    eprintln!("ferrousx-bin: thiếu đường dẫn sau tùy chọn {}", args[i]);
                    std::process::exit(1);
                }
            }
            _ if arg.starts_with("--config=") => {
                let val = arg.trim_start_matches("--config=");
                if val.is_empty() {
                    eprintln!("ferrousx-bin: thiếu đường dẫn trong --config=");
                    std::process::exit(1);
                }
                config_path = PathBuf::from(val);
                explicit_config = true;
            }
            _ if !arg.starts_with('-') => {
                config_path = PathBuf::from(arg);
                explicit_config = true;
            }
            unknown => {
                eprintln!("ferrousx-bin: tùy chọn không hợp lệ: {unknown}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    StartupOptions {
        config_path,
        explicit_config,
        test_only,
    }
}

/// Nạp và xác thực cặp chứng chỉ PEM + khóa bí mật bằng `rustls` ring provider
/// (Hỗ trợ đầy đủ symlink của Certbot `/etc/letsencrypt/live/*` -> `archive/*`)
fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>> {
    let resolved_cert =
        std::fs::canonicalize(cert_path).unwrap_or_else(|_| cert_path.to_path_buf());
    let resolved_key = std::fs::canonicalize(key_path).unwrap_or_else(|_| key_path.to_path_buf());

    let cert_file = File::open(&resolved_cert)
        .with_context(|| format!("cannot open certificate file {}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("invalid PEM certificate chain {}", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "certificate file contains no certificates: {}",
            cert_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&resolved_key) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                warn!(
                    key = %resolved_key.display(),
                    mode = format!("{mode:#o}"),
                    "Khóa bí mật TLS có quyền truy cập quá rộng (> 0600); tự động siết quyền về 0600"
                );
                let _ =
                    std::fs::set_permissions(&resolved_key, std::fs::Permissions::from_mode(0o600));
            }
        }
    }

    let key_file = File::open(&resolved_key)
        .with_context(|| format!("cannot open private key file {}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let private_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("invalid PEM private key {}", key_path.display()))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "private key file contains no supported key: {}",
                key_path.display()
            )
        })?;

    // rustls >= 0.23.47 đánh dấu `ring::default_provider` deprecated (thiếu PQ KEM); FerrousX chủ động giữ backend ring.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(|e| anyhow::anyhow!("failed to load signing key {}: {e}", key_path.display()))?;

    let certified_key = CertifiedKey::new(certs, signing_key);
    certified_key.keys_match().map_err(|e| {
        anyhow::anyhow!(
            "certificate {} does not match key {}: {e}",
            cert_path.display(),
            key_path.display()
        )
    })?;

    Ok(Arc::new(certified_key))
}

/// Bộ phân giải chứng chỉ SNI động (Dynamic SNI Resolver) hỗ trợ cập nhật nguyên tử khi SIGHUP / Hot-Reload.
/// Tự động chọn chứng chỉ Let's Encrypt riêng cho từng domain trong `/etc/ferrousx/sites/*.toml`,
/// hỗ trợ khớp chéo `www.` <-> apex, wildcard `*.domain`, và fallback về chứng chỉ SAN mặc định
/// (`/etc/ferrousx/ssl/fullchain.pem`) khi truy cập qua IP hoặc Cloudflare Full SSL.
#[derive(Debug)]
struct DynamicSniResolver {
    sni_map: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    fallback_cert: RwLock<Arc<CertifiedKey>>,
}

impl DynamicSniResolver {
    fn new(
        initial_map: HashMap<String, Arc<CertifiedKey>>,
        fallback_cert: Arc<CertifiedKey>,
    ) -> Self {
        Self {
            sni_map: RwLock::new(initial_map),
            fallback_cert: RwLock::new(fallback_cert),
        }
    }

    fn swap_from_config(&self, cfg: &ServerConfig) {
        if let Ok(map) = build_sni_cert_map(cfg)
            && let Ok(mut guard) = self.sni_map.write()
        {
            *guard = map;
        }
        if let Ok(fallback) =
            load_certified_key(&cfg.tls.cert_chain_path, &cfg.tls.private_key_path)
            && let Ok(mut guard) = self.fallback_cert.write()
        {
            *guard = fallback;
        }
    }
}

impl ResolvesServerCert for DynamicSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw_sni) = client_hello.server_name() {
            let sni = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Ok(guard) = self.sni_map.read() {
                if let Some(cert) = guard.get(&sni) {
                    return Some(Arc::clone(cert));
                }
                if let Some(stripped) = sni.strip_prefix("www.") {
                    if let Some(cert) = guard.get(stripped) {
                        return Some(Arc::clone(cert));
                    }
                } else {
                    let with_www = format!("www.{sni}");
                    if let Some(cert) = guard.get(&with_www) {
                        return Some(Arc::clone(cert));
                    }
                }
                if let Some((_, parent)) = sni.split_once('.')
                    && !parent.is_empty()
                {
                    let wildcard = format!("*.{parent}");
                    if let Some(cert) = guard.get(&wildcard) {
                        return Some(Arc::clone(cert));
                    }
                }
            }
        }
        self.fallback_cert.read().ok().map(|g| Arc::clone(&g))
    }
}

/// Xây dựng bảng ánh xạ SNI hostname -> CertifiedKey từ tất cả VirtualHost có `ssl_enabled = true`
fn build_sni_cert_map(cfg: &ServerConfig) -> Result<HashMap<String, Arc<CertifiedKey>>> {
    let mut map = HashMap::new();
    for vhost in &cfg.vhosts {
        if vhost.ssl_enabled {
            let Some(cert_path) = vhost.ssl_cert_path.as_ref() else {
                warn!(site = %vhost.server_name, "missing ssl.cert_path — using fallback TLS cert");
                continue;
            };
            let Some(key_path) = vhost.ssl_key_path.as_ref() else {
                warn!(site = %vhost.server_name, "missing ssl.key_path — using fallback TLS cert");
                continue;
            };
            if !cert_path.is_file() || !key_path.is_file() {
                warn!(
                    site = %vhost.server_name,
                    cert = %cert_path.display(),
                    "SSL certificate file missing on disk — falling back to default X.509 cert"
                );
                continue;
            }
            let certified = match load_certified_key(cert_path, key_path) {
                Ok(c) => c,
                Err(err) => {
                    warn!(
                        domain = %vhost.server_name,
                        error = %err,
                        "Skipping unreadable TLS certificate for vhost — falling back to default X.509 cert"
                    );
                    continue;
                }
            };
            map.insert(
                vhost.server_name.to_ascii_lowercase(),
                Arc::clone(&certified),
            );
            for alias in &vhost.aliases {
                map.insert(alias.to_ascii_lowercase(), Arc::clone(&certified));
            }
        }
    }
    Ok(map)
}

fn validate_configuration_for_cli(path: &Path) -> Result<(usize, String, String)> {
    let mgr = ConfigManager::from_file(path)?;
    let cfg = mgr.current();

    let http_addr = cfg
        .effective_http_addr()
        .parse::<SocketAddr>()
        .with_context(|| format!("bind_http_addr không hợp lệ: {}", cfg.effective_http_addr()))?;
    let https_addr = cfg
        .effective_https_addr()
        .parse::<SocketAddr>()
        .with_context(|| {
            format!(
                "bind_https_addr không hợp lệ: {}",
                cfg.effective_https_addr()
            )
        })?;
    cfg.bind_udp_addr
        .parse::<SocketAddr>()
        .with_context(|| format!("bind_udp_addr không hợp lệ: {}", cfg.bind_udp_addr))?;

    // Xác thực toàn bộ cặp chứng chỉ TLS trong sites/*.toml bằng rustls
    let _ = build_sni_cert_map(&cfg)?;

    let site_count = cfg.vhosts.iter().filter(|v| v.server_name != "_").count();

    Ok((site_count, http_addr.to_string(), https_addr.to_string()))
}

fn main() -> Result<()> {
    // 1. Khởi tạo CryptoProvider ring mặc định cho rustls 0.23 ngay từ đầu (phục vụ cả --check-config)
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let opts = parse_startup_options();

    if opts.test_only {
        match validate_configuration_for_cli(&opts.config_path) {
            Ok((site_count, http_bind, https_bind)) => {
                println!(
                    "ferrousx: configuration valid ({} site(s) loaded, http={}, https={})",
                    site_count, http_bind, https_bind
                );
                println!(
                    "ferrousx: the configuration file {} syntax is ok",
                    opts.config_path.display()
                );
                println!(
                    "ferrousx: configuration file {} test is successful",
                    opts.config_path.display()
                );
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!(
                    "ferrousx: configuration check failed: {err:#} (file: {})",
                    opts.config_path.display()
                );
                std::process::exit(1);
            }
        }
    }

    let env_defaults = load_default_env_map();
    let log_filter = resolve_env_var("RUST_LOG", &env_defaults)
        .or_else(|| {
            resolve_env_var("FERROUSX_LOG_LEVEL", &env_defaults)
                .map(|lvl| format!("ferrousx={}", lvl.trim()))
        })
        .and_then(|spec| tracing_subscriber::EnvFilter::try_new(spec).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("ferrousx=info"));

    tracing_subscriber::fmt()
        .with_env_filter(log_filter)
        .with_target(false)
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "Khởi động FerrousX Engine — Triple-Stack Pure-Rust Web Server & Reverse Proxy (Ferrous-Panel v2.5.0 Sync)"
    );

    // 2. Nạp cấu hình ban đầu vào bộ quản lý Lock-Free ArcSwap
    let config_mgr = if opts.config_path.exists() {
        info!(path = %opts.config_path.display(), "Đang nạp cấu hình máy chủ");
        ConfigManager::from_file(&opts.config_path)?
    } else if opts.explicit_config {
        anyhow::bail!(
            "Không tìm thấy tệp cấu hình tại {}",
            opts.config_path.display()
        );
    } else {
        info!("Không tìm thấy tệp cấu hình ngoài, khởi động với cấu hình Production mặc định");
        ConfigManager::default_production_demo()
    };

    // 3. Đảm bảo chứng chỉ TLS tự ký fallback tồn tại trước khi bind cổng :443
    {
        let cfg = config_mgr.current();
        ensure_tls_certificate(
            &cfg.tls.cert_chain_path,
            &cfg.tls.private_key_path,
            &cfg.panel_admin.custom_domain,
        )?;
    }

    // 4. Khởi tạo bộ đếm hiệu năng lock-free, ACME manager & TLS/QUIC (Dynamic SNI + ALPN h2,http/1.1)
    let stats = EngineRuntimeStats::new();
    let acme_mgr = Arc::new(AcmeCertManager::new("admin@localhost"));
    let (tls_acceptor, quinn_server_cfg, sni_resolver) = build_tls_and_quic_configs(&config_mgr)?;

    // 5. Khởi chạy Control-Plane lắng nghe SIGHUP & File Watcher (sites/*.toml + panel.env + admin.json + ferrousx.toml)
    spawn_signal_reload_watcher(Arc::clone(&config_mgr), Arc::clone(&sni_resolver));
    spawn_config_file_watcher(Arc::clone(&config_mgr), Arc::clone(&sni_resolver));

    // 6. Khởi chạy Panel Control Server (Unix Socket + Embedded Rust Web Dashboard)
    let panel_cfg_mgr = Arc::clone(&config_mgr);
    let panel_stats = Arc::clone(&stats);
    let sni_for_panel = Arc::clone(&sni_resolver);
    let on_panel_reload: Arc<dyn Fn(&ServerConfig) + Send + Sync> =
        Arc::new(move |cfg: &ServerConfig| {
            sni_for_panel.swap_from_config(cfg);
        });
    let initial_panel_cfg = config_mgr.current();
    let socket_path = initial_panel_cfg.panel_control_socket.clone();
    let enable_dashboard = initial_panel_cfg.admin_security.enable_embedded_dashboard;
    let dashboard_addr = initial_panel_cfg.admin_security.dashboard_bind_addr.clone();
    drop(initial_panel_cfg);

    std::thread::Builder::new()
        .name("ferrousx-panel-uds".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Không thể tạo runtime cho panel UDS server");
            rt.block_on(async move {
                if enable_dashboard {
                    let webui_mgr = Arc::clone(&panel_cfg_mgr);
                    let webui_stats = Arc::clone(&panel_stats);
                    let webui_reload = Arc::clone(&on_panel_reload);
                    let _ = tokio::join!(
                        ferrousx_panel::api::start_admin_ipc_server(
                            socket_path,
                            panel_cfg_mgr,
                            panel_stats,
                            on_panel_reload,
                        ),
                        ferrousx_panel::webui::start_embedded_webui_server(
                            &dashboard_addr,
                            webui_mgr,
                            webui_stats,
                            webui_reload,
                        ),
                    );
                } else {
                    let _ = ferrousx_panel::api::start_admin_ipc_server(
                        socket_path,
                        panel_cfg_mgr,
                        panel_stats,
                        on_panel_reload,
                    )
                    .await;
                }
            });
        })
        .expect("Không thể tạo luồng panel server");

    // 7. Khởi chạy toàn bộ các Worker theo kiến trúc Thread-Per-Core (TCP :80 + TCP :443 + UDP :443)
    let worker_handles = spawn_thread_per_core_workers(
        Arc::clone(&config_mgr),
        Arc::clone(&stats),
        move |ctx, std_http, std_https, std_udp| {
            let acceptor = tls_acceptor.clone();
            let quic_cfg = quinn_server_cfg.clone();
            let acme = Arc::clone(&acme_mgr);
            async move {
                run_dual_stack_worker(ctx, std_http, std_https, std_udp, acceptor, quic_cfg, acme)
                    .await
            }
        },
    )?;

    // 8. Báo sẵn sàng tới systemd (Type=notify) sau khi mọi socket đã bind thành công
    notify_systemd_ready();

    for handle in worker_handles {
        let _ = handle.join();
    }

    Ok(())
}

/// Sinh chứng chỉ TLS tự ký (Fallback SAN Certificate) bằng Rust thuần nếu chưa tồn tại,
/// đảm bảo cổng 443 luôn khởi động thành công ngay lần chạy đầu tiên (tránh Cloudflare Error 521).
fn ensure_tls_certificate(cert_path: &Path, key_path: &Path, custom_domain: &str) -> Result<()> {
    let cert_ready = cert_path.metadata().map(|m| m.len() > 0).unwrap_or(false);
    let key_ready = key_path.metadata().map(|m| m.len() > 0).unwrap_or(false);

    if cert_ready && key_ready {
        return Ok(());
    }

    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Không thể tạo thư mục SSL {}", parent.display()))?;
    }
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Không thể tạo thư mục khóa {}", parent.display()))?;
    }

    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];

    if let Ok(hostname) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = hostname.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_string());
        }
    }

    let domain = custom_domain.trim();
    if !domain.is_empty() && !sans.iter().any(|s| s.eq_ignore_ascii_case(domain)) {
        sans.push(domain.to_string());
        if !domain.starts_with("www.") {
            let www_domain = format!("www.{domain}");
            if !sans.iter().any(|s| s.eq_ignore_ascii_case(&www_domain)) {
                sans.push(www_domain);
            }
        }
    }

    let env_defaults = load_default_env_map();
    if let Some(server_ip) = resolve_env_var("FERROUSX_SERVER_IP", &env_defaults) {
        let ip_trimmed = server_ip.trim();
        if !ip_trimmed.is_empty() && !sans.iter().any(|s| s.eq_ignore_ascii_case(ip_trimmed)) {
            sans.push(ip_trimmed.to_string());
        }
    }

    let mut cert_params = rcgen::CertificateParams::new(sans)
        .context("Không thể tạo tham số chứng chỉ TLS X.509 fallback")?;
    cert_params.is_ca = rcgen::IsCa::NoCa;
    cert_params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    cert_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];

    let key_pair = rcgen::KeyPair::generate()
        .context("Không thể sinh cặp khóa ECDSA cho chứng chỉ TLS fallback")?;
    let cert = cert_params
        .self_signed(&key_pair)
        .context("Không thể tự ký chứng chỉ TLS X.509 v3 fallback bằng rcgen")?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    std::fs::write(cert_path, cert_pem.as_bytes())
        .with_context(|| format!("Không thể ghi chứng chỉ TLS tại {}", cert_path.display()))?;
    std::fs::write(key_path, key_pem.as_bytes())
        .with_context(|| format!("Không thể ghi khóa bí mật TLS tại {}", key_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644))?;
        std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    info!(
        cert = %cert_path.display(),
        key = %key_path.display(),
        "Đã tự động sinh chứng chỉ TLS X.509 v3 SAN dự phòng (chmod 600 cho privkey.pem)"
    );
    Ok(())
}

/// Gửi thông báo READY=1 tới systemd thông qua `$NOTIFY_SOCKET`
fn notify_systemd_ready() {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
            return;
        };
        if sock_path.is_empty() {
            return;
        }
        let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
            return;
        };

        let res = if let Some(abstract_name) = sock_path.strip_prefix('@') {
            if let Ok(addr) =
                std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())
            {
                sock.send_to_addr(b"READY=1", &addr)
            } else {
                return;
            }
        } else {
            sock.send_to(b"READY=1", &sock_path)
        };

        if let Err(err) = res {
            warn!(error = %err, "Không thể gửi READY=1 tới $NOTIFY_SOCKET");
        } else {
            info!("Đã gửi thông báo READY=1 tới systemd");
        }
    }
}

/// Luồng nền lắng nghe tín hiệu SIGHUP để kích hoạt ArcSwap Hot-Reload + Dynamic SNI Cert Swap
fn spawn_signal_reload_watcher(
    config_mgr: Arc<ConfigManager>,
    sni_resolver: Arc<DynamicSniResolver>,
) {
    std::thread::Builder::new()
        .name("ferrousx-ctrl-signal".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Không thể tạo runtime cho luồng tín hiệu");

            rt.block_on(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sighup = signal(SignalKind::hangup())
                        .expect("Không thể đăng ký trình bắt tín hiệu SIGHUP");

                    while sighup.recv().await.is_some() {
                        info!("Nhận tín hiệu SIGHUP -> Đồng bộ lại ferrousx.toml + sites/*.toml + panel.env + admin.json...");
                        match config_mgr.reload_from_disk() {
                            Ok(new_epoch) => {
                                let cfg = config_mgr.current();
                                sni_resolver.swap_from_config(&cfg);
                                info!(
                                    epoch = new_epoch,
                                    vhosts = cfg.vhosts.len(),
                                    "Hot-reload hoàn tất (cấu hình + chứng chỉ SNI) với 0 kết nối bị ngắt"
                                );
                            }
                            Err(err) => {
                                error!(error = %err, "Giữ nguyên cấu hình cũ do file mới không hợp lệ");
                            }
                        }
                    }
                }
            });
        })
        .expect("Không thể tạo luồng theo dõi tín hiệu hệ thống");
}

/// Theo dõi thay đổi trực tiếp trên tệp cấu hình chính, `/etc/ferrousx/sites/*.toml`,
/// `/etc/ferrous-panel/panel.env`, `/etc/ferrous-panel/admin.json`,
/// và thư mục vhost `/www/server/panel/vhost/ferrousx/` để tự động nạp lại không cần khởi động lại service.
fn spawn_config_file_watcher(
    config_mgr: Arc<ConfigManager>,
    sni_resolver: Arc<DynamicSniResolver>,
) {
    std::thread::Builder::new()
        .name("ferrousx-cfg-watch".into())
        .spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel();
            let mut watcher = match notify::recommended_watcher(tx) {
                Ok(w) => w,
                Err(err) => {
                    warn!(error = %err, "Không thể khởi tạo file watcher cấu hình");
                    return;
                }
            };

            let cfg = config_mgr.current();
            let main_cfg_path = config_mgr.config_path().to_path_buf();
            let sites_dir = cfg.sites_dir.clone();
            let panel_env_path = cfg.panel_env_path.clone();
            let admin_json_path = cfg.panel_admin_json_path.clone();
            let vhost_dir = cfg.vhost_conf_dir.clone();

            let mut watch_dirs: Vec<PathBuf> = Vec::new();
            if let Some(parent) = main_cfg_path.parent()
                && parent.exists() {
                    watch_dirs.push(parent.to_path_buf());
                }
            if sites_dir.exists() && !watch_dirs.contains(&sites_dir) {
                watch_dirs.push(sites_dir.clone());
            }
            if let Some(parent) = panel_env_path.parent()
                && parent.exists() && !watch_dirs.contains(&parent.to_path_buf()) {
                    watch_dirs.push(parent.to_path_buf());
                }
            if let Some(parent) = admin_json_path.parent()
                && parent.exists() && !watch_dirs.contains(&parent.to_path_buf()) {
                    watch_dirs.push(parent.to_path_buf());
                }
            if vhost_dir.exists() && !watch_dirs.contains(&vhost_dir) {
                watch_dirs.push(vhost_dir.clone());
            }

            for dir in &watch_dirs {
                if let Err(err) = watcher.watch(dir, RecursiveMode::NonRecursive) {
                    warn!(dir = %dir.display(), error = %err, "Không thể theo dõi thư mục cấu hình");
                } else {
                    info!(dir = %dir.display(), "Đang theo dõi thay đổi cấu hình tự động (Hot-Reload)");
                }
            }

            let mut last_reload = Instant::now() - Duration::from_secs(5);
            for res in rx {
                match res {
                    Ok(event) => {
                        let relevant_kind = matches!(
                            event.kind,
                            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                        );
                        if !relevant_kind {
                            continue;
                        }

                        let is_target_file = event.paths.iter().any(|p| {
                            let ext = p.extension().and_then(|e| e.to_str());
                            p == &main_cfg_path
                                || p == &panel_env_path
                                || p == &admin_json_path
                                || ext == Some("toml")
                                || ext == Some("conf")
                                || ext == Some("env")
                        });
                        if !is_target_file {
                            continue;
                        }

                        if last_reload.elapsed() < Duration::from_millis(200) {
                            continue;
                        }
                        last_reload = Instant::now();

                        // Đợi nhẹ để quá trình ghi atomic của Ferrous-Panel hoàn tất
                        std::thread::sleep(Duration::from_millis(60));
                        match config_mgr.reload_from_disk() {
                            Ok(epoch) => {
                                let current_cfg = config_mgr.current();
                                sni_resolver.swap_from_config(&current_cfg);
                                info!(epoch, "Tự động đồng bộ cấu hình & chứng chỉ SNI mới từ thay đổi tệp tin");
                            }
                            Err(err) => {
                                warn!(error = %err, "Bỏ qua bản ghi cấu hình đang dở dang hoặc không hợp lệ");
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Lỗi bộ theo dõi file notify");
                    }
                }
            }
        })
        .expect("Không thể tạo luồng theo dõi file cấu hình");
}

/// Khởi tạo bộ cấu hình TLS 1.3/1.2 (Dynamic SNI cho TCP ALPN h2,http/1.1) và Quinn ServerConfig (cho UDP H3/QUIC)
fn build_tls_and_quic_configs(
    config_mgr: &Arc<ConfigManager>,
) -> Result<(
    tokio_rustls::TlsAcceptor,
    quinn::ServerConfig,
    Arc<DynamicSniResolver>,
)> {
    let cfg = config_mgr.current();
    let fallback_cert = load_certified_key(&cfg.tls.cert_chain_path, &cfg.tls.private_key_path)?;
    let initial_sni_map = build_sni_cert_map(&cfg)?;

    let sni_resolver = Arc::new(DynamicSniResolver::new(initial_sni_map, fallback_cert));

    // 1. Cấu hình TLS 1.3/1.2 cho TCP (HTTP/2 & HTTP/1.1 — Dynamic SNI + Session Cache Hardening + Cloudflare SSL Full)
    let mut tcp_tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&sni_resolver) as Arc<dyn ResolvesServerCert>);
    tcp_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tcp_tls_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    if let Ok(ticketer) = rustls::crypto::ring::Ticketer::new() {
        tcp_tls_cfg.ticketer = ticketer;
    }
    tcp_tls_cfg.send_tls13_tickets = 2;
    tcp_tls_cfg.max_early_data_size = 0;
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tcp_tls_cfg));

    // 2. Cấu hình TLS 1.3 + QUIC Transport cho UDP (HTTP/3 — Dynamic SNI)
    let mut quic_tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&sni_resolver) as Arc<dyn ResolvesServerCert>);
    quic_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    // Mặc định tắt 0-RTT (max_early_data_size = 0) để chống tấn công phát lại (0-RTT Replay Attack)
    quic_tls_cfg.max_early_data_size = if cfg.tls.enable_zero_rtt { 16_384 } else { 0 };

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls_cfg)?;
    let mut quinn_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(cfg.tls.quic_initial_mtu);
    transport.max_concurrent_bidi_streams(cfg.quic_max_concurrent_bidi_streams.into());
    transport.max_concurrent_uni_streams(32u32.into());
    let idle_ms = cfg
        .tls
        .quic_max_idle_timeout_ms
        .max(cfg.keepalive_timeout_ms)
        .max(10_000);
    if let Ok(idle_timeout) = quinn::IdleTimeout::try_from(Duration::from_millis(idle_ms)) {
        transport.max_idle_timeout(Some(idle_timeout));
    }
    quinn_server_cfg.transport_config(Arc::new(transport));
    quinn_server_cfg.retry_token_lifetime(Duration::from_secs(15));

    Ok((tls_acceptor, quinn_server_cfg, sni_resolver))
}
