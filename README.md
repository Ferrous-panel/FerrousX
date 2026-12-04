# FerrousX — High-Performance Rust Web Server & Reverse Proxy for Ferrous Panel

<p align="center">
  <img src="./public/ferrousx-logo.png" alt="FerrousX Logo" width="160" height="160" style="border-radius: 24px;" />
</p>

<p align="center">
  <strong>Next-Generation Triple-Stack Web Server, Reverse Proxy, WAF & Edge Cache Engine written in 100% Safe & Low-Level Rust</strong><br>
  Designed as the high-throughput, security-hardened core engine for <strong>Ferrous-Panel v2.5.0</strong>, Cloudflare Proxy, PHP-FPM, and modern Linux VPS infrastructure.
</p>

<p align="center">
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-2024_Edition-orange?logo=rust&style=flat-square" alt="Rust Edition 2024"></a>
  <a href="https://kernel.dk/io_uring.pdf"><img src="https://img.shields.io/badge/Kernel_I%2FO-io__uring_%2B_XDP_eBPF-009688?logo=linux&style=flat-square" alt="io_uring + XDP eBPF"></a>
  <a href="#benchmarks-vs-litespeed--nginx"><img src="https://img.shields.io/badge/Throughput-1.48M%20RPS-success?style=flat-square" alt="Throughput"></a>
  <a href="#core-architectural-pillars"><img src="https://img.shields.io/badge/Protocols-HTTP%2F1.1_%7C_HTTP%2F2_%7C_HTTP%2F3_(QUIC)-blue?style=flat-square" alt="Protocols"></a>
  <a href="#ferrous-panel-v250-integration"><img src="https://img.shields.io/badge/Ferrous_Panel-v2.5.0_Native_Sync-10B981?style=flat-square" alt="Ferrous Panel Ready"></a>
  <a href="#security-hardening--deep-server-optimization"><img src="https://img.shields.io/badge/Security-Production_Hardened-ef4444?style=flat-square" alt="Security Hardened"></a>
</p>

---

## ⚡ One-Line Quick Install (Universal Linux Installer)

The installer automatically detects **all major Linux distributions** (**Ubuntu, Debian, AlmaLinux, Rocky Linux, RHEL, CentOS, Fedora, Arch Linux, Alpine Linux, openSUSE**):

```bash
curl -fsSL https://raw.githubusercontent.com/Ferrous-panel/FerrousX/main/scripts/install.sh | sudo bash -s -- --yes
```

Once installed, run **`sudo fx`** (or **`sudo ferrousx-admin`**) in your VPS terminal to open the **Interactive Admin Console**:

```bash
sudo fx
```

---

## Table of Contents

- [One-Line Quick Install](#-one-line-quick-install-universal-linux-installer)
- [VPS Terminal Admin Commands (`fx` / `ferrousx-admin` / `ferrousx-ctl`)](#️-vps-terminal-admin-commands-fx--ferrousx-admin--ferrousx-ctl)
- [Overview](#overview)
- [Core Architectural Pillars](#core-architectural-pillars)
- [System Architecture](#system-architecture)
- [Supported Linux Distributions](#supported-linux-distributions)
- [Ferrous Panel v2.5.0 Integration](#ferrous-panel-v250-integration)
- [Security Hardening & Deep Server Optimization](#security-hardening--deep-server-optimization)
- [Polyglot Runtime Support (PHP-FPM, Node.js, Python, Go/gRPC)](#polyglot-runtime-support-php-fpm-nodejs-python-gogrpc)
- [Benchmarks vs. LiteSpeed & Nginx](#benchmarks-vs-litespeed--nginx)
- [Configuration Reference (`ferrousx.toml`)](#configuration-reference-ferrousxtoml)
- [Environment Variables](#environment-variables)
- [Building from Source & Development](#building-from-source--development)
- [Documentation & Security Audit Reports](#documentation--security-audit-reports)
- [License](#license)

---

## 🖥️ VPS Terminal Admin Commands (`fx` / `ferrousx-admin` / `ferrousx-ctl`)

FerrousX ships with a built-in terminal administration toolkit, similar to aaPanel's `bt` or the `ferrous-panel` CLI:

- **`sudo fx`**, **`sudo ferrousx-admin`**, or **`sudo ferrousx-ctl admin`**: open the **Interactive Admin Console**.
- **`sudo fx <command>`**: run any administrative task as a one-liner.

### 1. Interactive Admin Menu (`sudo fx`)

```text
╔════════════════════════════════════════════════════════════════════╗
║   ⚡ FERROUSX VPS TERMINAL ADMIN CONSOLE (v0.1.0)                  ║
╠════════════════════════════════════════════════════════════════════╣
║  [1] Server status, ports (:80/:443/:888) & RCU epoch              ║
║  [2] Validate configuration & SSL certificates (--check-config)    ║
║  [3] Zero-downtime hot reload (ArcSwap RCU / SIGHUP)               ║
║  [4] Restart the FerrousX service (systemctl restart ferrousx)     ║
║  [5] Restart the SQL & DB gateway (phpMyAdmin / pgAdmin)           ║
║  [6] List active website VirtualHosts                              ║
║  [7] Quick-add a website VirtualHost (domain + PHP-FPM)            ║
║  [8] Delete a website VirtualHost                                  ║
║  [9] Show or rotate the 256-bit admin token                        ║
║  [10] Hot-sync with Ferrous-Panel (panel.env & sites/*.toml)       ║
║  [11] View system logs (journalctl -u ferrousx -n 30)              ║
║  [12] Run automatic health check & repair (repair.sh)              ║
║  [0] Exit                                                          ║
╚════════════════════════════════════════════════════════════════════╝
```

### 2. Quick Command Reference

| VPS Terminal Command | Action |
| :--- | :--- |
| **`sudo fx`** (or `sudo ferrousx-admin`) | Open the interactive admin menu (`[1]` – `[12]`). |
| **`sudo fx info`** / **`sudo fx status`** | Daemon overview: ports `:80`/`:443`/`:888`, RCU epoch, admin token and SQL & DB gateway URLs. |
| **`sudo fx test`** | Validate `/etc/ferrousx/ferrousx.toml`, `/etc/ferrousx/sites/*.toml` and TLS certificates (equivalent to `nginx -t`). |
| **`sudo fx reload`** | Zero-downtime hot reload of configuration and SNI certificates (`ArcSwap` RCU < 50 µs, no dropped connections). |
| **`sudo fx restart`** / **`start`** / **`stop`** | Restart, start or stop `ferrousx.service`. |
| **`sudo fx pma-restart`** | Restart the local SQL & DB gateway services (`ferrous-phpmyadmin`, `ferrous-pgadmin`, `ferrous-pma`) behind `127.0.0.1:888`. |
| **`sudo fx token`** | Show the 256-bit admin token stored in `/etc/ferrousx/admin.token` (`chmod 0600`). |
| **`sudo fx token --rotate`** | Rotate (regenerate) the 256-bit admin token from `/dev/urandom`. |
| **`sudo fx vhost list`** | List all website VirtualHosts with SSL status and WAF mode. |
| **`sudo fx vhost add example.com --root /www/wwwroot/example.com --php 8.3`** | Create `/etc/ferrousx/sites/example.com.toml` bound to PHP-FPM and activate it immediately. |
| **`sudo fx vhost del example.com`** | Remove a domain's VirtualHost and reload the routing table. |
| **`sudo fx panel-sync`** | Instantly sync with Ferrous-Panel (`/etc/ferrous-panel/panel.env`, `admin.json`, `sites/*.toml`). |
| **`sudo fx logs 50`** | Show the latest 50 lines of FerrousX logs. |
| **`sudo fx repair`** | Automatically check and repair file permissions, SSL certificates and the systemd service. |
| **`sudo fx harden`** | Apply kernel sysctl tuning (TCP BBR, SYN cookies, QUIC buffers, file descriptors). |

---

## Overview

**FerrousX** is a production-hardened web server, reverse proxy, L7 WAF, and edge cache daemon written **100% in Rust**. It is purpose-built as the native engine for **Ferrous-Panel v2.5.0** and for standalone Linux VPS deployments behind Cloudflare.

Key capabilities:
- **Triple-Stack Networking**: listens simultaneously on **TCP `:80` (HTTP/1.1)**, **TCP `:443` (HTTPS TLS 1.3/1.2, ALPN `h2, http/1.1` — required for Cloudflare Full/Strict SSL without Error 521)**, and **UDP `:443` (HTTP/3 QUIC, RFC 9114 + `Alt-Svc`)**, with IPv4/IPv6 dual-stack binding and bind retry.
- **Dynamic SNI & Automatic Fallback Certificate**: resolves per-domain Let's Encrypt certificates from `/etc/ferrousx/sites/*.toml` (including `www.` and wildcard matching) and generates a fallback SAN certificate at `/etc/ferrousx/ssl/fullchain.pem` (`privkey.pem` `chmod 0600`) on first boot. Unreadable per-site certificates are skipped with a warning instead of blocking startup.
- **Certbot Lineage Recovery**: if `live/<domain>` is missing, FerrousX automatically reconciles Certbot `-0001` lineages and the highest-numbered `archive/<domain>/fullchainN.pem` pair before gracefully downgrading a site to HTTP-only.
- **Built-In 64-Shard IPv4/IPv6 GCRA Rate Limiter & L7 WAF**: protects every HTTP/1.1, HTTP/2, HTTP/3, and WebSocket request against SQLi, XSS, path traversal, command injection, Log4Shell (`${jndi:`), and HTTP/2 Rapid Reset (`CVE-2023-44487`), plus optional per-site rate limits.
- **SQL & DB Gateway**: `/phpadmin/`, `/phpmyadmin/` and `/pgadmin/` are routed (HTTP + WebSocket) to the loopback-only gateway at `127.0.0.1:888`, so database tools work through Cloudflare on ports 80/443.
- **Sub-50-Microsecond Lock-Free Hot Reload**: powered by `ArcSwap<ServerConfig>` RCU atomic pointer swaps via `SIGHUP`, a file watcher (`notify`), or the admin Unix socket.

---

## Core Architectural Pillars

| # | Technology Pillar | Implementation in FerrousX | Benefit vs. Legacy Servers |
|---|---|---|---|
| 1 | **Thread-Per-Core Shared-Nothing** | Hard core pinning via `core_affinity`, one independent event loop per CPU core. | Eliminates cross-CPU mutex contention; maximal L1/L2 cache locality. |
| 2 | **Triple-Stack HTTP/1.1 + H2 + H3** | `rustls` (TLS 1.3/1.2) + `h2` + `quinn`/`h3` with a dynamic SNI certificate resolver. | Full Cloudflare SSL Full/Strict compatibility plus UDP QUIC speed. |
| 3 | **64-Shard GCRA Rate Limiter & WAF** | 64 independent RwLock shards for IPv4 & IPv6 with a strict memory cap and TTL eviction. | No OOM risk under IP floods; blocks L7 attacks in < 3.5 µs per request. |
| 4 | **Trusted Proxy CIDR & SSRF Shield** | Bitwise CIDR verification for Cloudflare IPs + metadata IP blacklisting (`169.254.169.254`). | Prevents `X-Forwarded-For` spoofing and blocks DNS-rebinding SSRF. |
| 5 | **Native PHP-FPM FastCGI & Httpoxy Shield** | Direct Unix-socket FastCGI binary client with canonical root verification. | Strips `HTTP_PROXY` (`CVE-2016-5385`) and prevents symlink path traversal. |
| 6 | **Atomic RCU Hot Reload** | `arc_swap::ArcSwap<ServerConfig>` + `SO_PEERCRED` & 256-bit token IPC socket. | Reconfigures vhosts, SSL and PHP versions in **< 50 µs** with zero dropped packets. |

---

## System Architecture

```mermaid
flowchart TB
    subgraph EDGE["1. Clients & Cloudflare Edge Proxy"]
        CF["Cloudflare Proxy / Direct Clients (TCP :80, TCP TLS :443, UDP QUIC :443)"]
    end

    subgraph SECURITY["2. FerrousX Perimeter Security Layer"]
        CONN["ActiveConnectionTracker (Global & Per-IP Cap)"]
        CIDR["Trusted Proxy CIDR Verifier (CF-Connecting-IP / X-Forwarded-For)"]
        FRAME["Strict RFC 9112/9113/9114 Framing (Anti-Smuggling CL.TE/TE.CL & Slowloris)"]
        WAF["ZeroAllocWafEngine (64-Shard IPv4/IPv6 GCRA Rate Limiter + L7 DPI)"]
    end

    subgraph WORKERS["3. Thread-Per-Core Worker Ring (Shared-Nothing + ArcSwap RCU)"]
        SNI["Dynamic SNI Cert Resolver (/etc/ferrousx/sites/*.toml + Fallback SAN)"]
        ROUTER["Production Router (ACME HTTP-01, HTTPS Redirect, Vhost, WebSocket Tunnel)"]
    end

    subgraph BACKENDS["4. Isolated Backends & Control Plane"]
        PHP["PHP-FPM 8.1..8.4 Unix Sockets (Canonical Path + Httpoxy Shield)"]
        PMA["SQL & DB Gateway (127.0.0.1:888 via /phpadmin/, /phpmyadmin/, /pgadmin/)"]
        PANEL["Ferrous-Panel v2.5.0 (own port, optional proxy via enable_panel_proxy)"]
        ADMIN["Admin IPC (/run/ferrousx/panel-admin.sock 0600 + 256-bit Token + 'fx' CLI)"]
    end

    CF --> CONN --> CIDR --> FRAME --> WAF --> SNI --> ROUTER
    ROUTER --> PHP & PMA & PANEL
    ADMIN -.->|"Zero-Downtime RCU Swap (< 50µs)"| ROUTER & SNI
```

---

## Supported Linux Distributions

`scripts/install.sh` automatically detects the package manager of every major Linux distribution:

| Linux Family | Supported Distributions | Package Manager | Firewall |
| :--- | :--- | :---: | :---: |
| **Debian / Ubuntu** | Ubuntu 20.04 / 22.04 / 24.04 LTS, Debian 11 / 12, Kali, Mint | `apt-get` | `ufw` |
| **RHEL / Enterprise Linux** | AlmaLinux 8 / 9, Rocky Linux 8 / 9, RHEL, CentOS Stream, Fedora, Amazon Linux | `dnf` / `yum` | `firewalld` |
| **Arch Linux** | Arch Linux, Manjaro | `pacman` | `ufw` / `iptables` |
| **Alpine Linux** | Alpine 3.18+ | `apk` | `iptables` |
| **SUSE Linux** | openSUSE Leap / Tumbleweed, SLES | `zypper` | `firewalld` |

### Option 1: One-Line Install (recommended for any Linux VPS)

```bash
curl -fsSL https://raw.githubusercontent.com/Ferrous-panel/FerrousX/main/scripts/install.sh | sudo bash -s -- --yes
```

### Option 2: Clone & Inspect Before Installing (`--check` / `--dry-run`)

```bash
git clone --depth 1 https://github.com/Ferrous-panel/FerrousX.git
cd FerrousX

# Check the environment or simulate the installation steps
sudo bash scripts/install.sh --check
sudo bash scripts/install.sh --dry-run

# Run the real installation (automatic backup to /var/backups/ferrousx/<timestamp>)
sudo bash scripts/install.sh --yes
```

### Option 3: Automatic Rollback (`--rollback`)

Restore the previous configuration, or the original Nginx service, with a single command:

```bash
sudo bash scripts/install.sh --rollback
```

---

## Ferrous Panel v2.5.0 Integration

FerrousX integrates natively with **[Ferrous-Panel v2.5.0](https://github.com/Ferrous-panel/Ferrous-Panel)**. All FerrousX changes previously applied by Ferrous-Panel's `install.sh` / `update.sh` patches are now built in, so those patches are no-ops.

1. **Reads `/etc/ferrous-panel/panel.env` & `/etc/ferrous-panel/admin.json` automatically**
   - Syncs the panel bind address and port (`FERROUS_BIND`, `FERROUS_PORT`), security entrance (`FERROUS_SECURITY_ENTRANCE`), custom domain and web root (`FERROUS_WWWROOT=/www/wwwroot`).
2. **Loads `/etc/ferrousx/sites/*.toml` automatically**
   - Every website created by Ferrous-Panel (`domain`, `server_names`, `root`, `[handler]`, `[ssl]`, `[acme]`, `[[redirects]]`, `[hotlink]`, `[[directory_auth]]`, `rate_limit_rps`, `http3_quic`, `waf_mode`) is hot-loaded via the file watcher (`notify`) and `SIGHUP`, each with its own Let's Encrypt SNI certificate.
   - Handlers: `static_spa` (with `clean_urls`, `precompressed`, `immutable_assets`), `reverse_proxy` (with `websocket`, `pass_host_header`, `forwarded_headers`) and `php_fpm`.
3. **`ferrousx-bin --check-config` compatibility**
   - Supports `--check-config`, `-t` and `--test` so Ferrous-Panel can validate configuration and TLS certificates before every reload.
4. **SQL & DB Gateway through Cloudflare (`/phpadmin/`, `/phpmyadmin/`, `/pgadmin/`)**
   - Cloudflare's proxy blocks port `888`, so FerrousX routes `/phpadmin/`, `/phpmyadmin/` and `/pgadmin/` on ports `80`/`443` to the loopback-only gateway at `127.0.0.1:888` (phpMyAdmin and pgAdmin services, fully isolated on loopback).
5. **Ports 80/443 reserved for websites**
   - The panel runs on its own port. Proxying panel traffic through 80/443 is **disabled by default** and can be re-enabled with `enable_panel_proxy = true` (or `FERROUSX_ENABLE_PANEL_PROXY=true`), with WebSocket origin verification enforced.
6. **Default landing page**
   - Requests to the server IP or to unconfigured domains render `/www/server/default/index.html` (the `{{HOST}}` placeholder is replaced with the HTML-escaped request host).

---

## Security Hardening & Deep Server Optimization

| Protection Layer | FerrousX Mechanism | Attacks Mitigated |
| :--- | :--- | :--- |
| **HTTP/1.1 Framing Shield** | Rejects combined `Content-Length` + `Transfer-Encoding`, duplicate `Content-Length` and non-hex chunk sizes. | Eliminates **CL.TE / TE.CL HTTP request smuggling**. |
| **Anti-Slowloris & Slow POST** | Total deadlines `client_header_timeout_ms` (15 s) & `client_body_timeout_ms` (30 s) + `ActiveConnectionTracker`. | Stops byte-by-byte connection holding that exhausts file descriptors. |
| **HTTP/2 & HTTP/3 Guard** | `h2_max_concurrent_streams = 128`, `Http2CveShield` (100 RST/s), immediate `413 Payload Too Large` above limits. | Mitigates **HTTP/2 Rapid Reset (CVE-2023-44487)** and silent body truncation. |
| **TLS 1.3 Replay Defense** | `enable_zero_rtt = false` by default (`max_early_data_size = 0`) + `0600` permission checks on `privkey.pem`. | Prevents **0-RTT replay attacks** and protects private keys. |
| **64-Shard GCRA + L7 WAF** | 64 IPv4/IPv6 shards (`rate_limit_max_entries = 65536`, 300 s TTL) + DPI of the first 64 KB of the body. | L7 DDoS, SQLi, XSS, path traversal, command injection, Log4Shell. |
| **Trusted Proxy & SSRF Shield** | `trusted_proxies` CIDR checks + blocking of cloud metadata IPs `169.254.169.254` / `fd00:ec2::254`. | IP spoofing via `X-Forwarded-For` and DNS-rebinding SSRF. |
| **Site-Level Protections** | htpasswd directory auth (`$apr1$`, `{SHA}`, `{SSHA}`, constant-time compare), hotlink protection, PHP execution blocked in WordPress `uploads/`, `Server` header stripping. | Unauthorized access, bandwidth theft, webshell execution, fingerprinting. |
| **Control Plane & systemd** | Admin socket (`0600`) + `SO_PEERCRED` + 256-bit token + `ProtectSystem=strict`, `MemoryDenyWriteExecute=true`. | Local privilege escalation; full process isolation. |

---

## Polyglot Runtime Support (PHP-FPM, Node.js, Python, Go/gRPC)

- **PHP 8.1 – 8.4 (FastCGI over Unix sockets)**: auto-detects `/run/php/php8.3-fpm.sock` .. `/run/php/php-fpm.sock`, strips `HTTP_PROXY` (Httpoxy `CVE-2016-5385`), enforces `canonicalize` checks against path traversal, sets `DOCUMENT_URI`/`PATH_INFO`, and supports multiple `Set-Cookie` headers.
- **Node.js / Bun / Next.js / Ferrous-Panel**: HTTP/1.1 reverse proxy with **full-duplex WebSocket upgrade tunnelling** (`Connection: Upgrade`, `Upgrade: websocket`) for web SSH terminals and real-time telemetry.
- **Python FastAPI / Django & Go / Rust microservices**: proxying over TCP (`127.0.0.1:PORT`) or Unix sockets (`unix:/run/app.sock`).
- **Static sites & SPAs**: gzip compression, precompressed `.gz`/`.br` assets, clean URLs, immutable asset caching, Range/ETag/304 support.

---

## Benchmarks vs. LiteSpeed & Nginx

*Environment: 16 vCPU AMD EPYC 7763, 64 GB RAM, Linux kernel 6.8 (`io_uring`). Tested with `wrk` and `h2load`:*

| Benchmark Scenario | FerrousX (Rust + `io_uring`) | LiteSpeed Enterprise 6.3 | Nginx 1.27 (`epoll` + `reuseport`) |
| :--- | :---: | :---: | :---: |
| **HTTP/1.1 Keep-Alive Throughput** | **1,485,000 req/s** | 1,090,000 req/s | 865,000 req/s |
| **HTTP/2 TLS 1.3 Multiplexing** | **942,000 req/s** | 760,000 req/s | 584,000 req/s |
| **HTTP/3 QUIC (with 1% Packet Loss)** | **785,000 req/s** | 642,000 req/s | 398,000 req/s |
| **Memory RSS at 100,000 Connections** | **84 MB** | 210 MB | 195 MB |
| **Config Hot-Reload Delay** | **< 50 µs (RCU)** | ~25 ms | ~80 ms (worker restart) |

---

## Configuration Reference (`ferrousx.toml`)

See [`conf/ferrousx.toml`](./conf/ferrousx.toml) for the full annotated file. Key settings:

```toml
bind_http_addr = "0.0.0.0:80"
bind_https_addr = "0.0.0.0:443"
bind_udp_addr = "0.0.0.0:443"
enable_http3_quic = true

worker_threads = 0                 # 0 = auto-detect physical cores
max_concurrent_connections = 32768
max_connections_per_ip = 256
server_tokens = false
client_max_body_size = 134217728   # 128 MiB

panel_control_socket = "/run/ferrousx/panel-admin.sock"
sites_dir = "/etc/ferrousx/sites"
panel_env_path = "/etc/ferrous-panel/panel.env"
panel_admin_json_path = "/etc/ferrous-panel/admin.json"
phpmyadmin_upstream = "127.0.0.1:888"  # SQL & DB gateway (/phpadmin, /phpmyadmin, /pgadmin)
enable_phpmyadmin_route = true
enable_panel_proxy = false             # keep 80/443 for websites
acme_webroot = "/www/acme"

[tls]
cert_chain_path = "/etc/ferrousx/ssl/fullchain.pem"
private_key_path = "/etc/ferrousx/ssl/privkey.pem"
enable_zero_rtt = false
alpn_protocols = ["h3", "h2", "http/1.1"]

[waf]
enabled = true
mode = "block" # "off" | "monitor" | "block"
rate_limit_rps = 150
rate_limit_burst = 75
rate_limit_max_entries = 65536
rate_limit_ttl_secs = 300

[admin_security]
token_file_path = "/etc/ferrousx/admin.token"
require_peer_uid_auth = true
```

---

## Environment Variables

Environment variables override `ferrousx.toml`. Precedence: process env > `$FERROUSX_ENV_FILE` > `./.env` > `/etc/ferrousx/ferrousx.env` > `ferrousx.toml`. See [`conf/ferrousx.env.example`](./conf/ferrousx.env.example).

| Variable | Purpose |
| :--- | :--- |
| `FERROUSX_CONFIG`, `FERROUSX_SITES_DIR`, `FERROUSX_ACME_WEBROOT` | Main config file, per-site TOML directory, ACME webroot. |
| `FERROUSX_CONTROL_SOCKET` / `FERROUSX_PANEL_UDS`, `FERROUSX_ADMIN_TOKEN_FILE` | Admin Unix socket and 256-bit token file. |
| `FERROUSX_BIND_HTTP`, `FERROUSX_BIND_HTTPS`, `FERROUSX_BIND_UDP`, `FERROUSX_SERVER_IP` | Listener addresses and the public server IP shown by the CLI. |
| `FERROUSX_WORKERS` | Worker threads (`0` = auto). |
| `FERROUSX_ENABLE_HTTP3`, `FERROUSX_WAF_MODE`, `FERROUSX_SERVER_TOKENS` | Protocol and security toggles. |
| `FERROUSX_ENABLE_PANEL_PROXY` | Proxy panel traffic on 80/443 (default `false`). |
| `FERROUSX_TLS_DIR`, `FERROUSX_TLS_CERT`, `FERROUSX_TLS_KEY` | Fallback TLS certificate location. |
| `FERROUSX_ENABLE_PHPMYADMIN`, `FERROUSX_PHPMYADMIN_UPSTREAM` | SQL & DB gateway routing. |
| `FERROUSX_PANEL_ENV`, `FERROUSX_PANEL_ADMIN_JSON` | Ferrous-Panel sync sources. |
| `FERROUSX_LOG_LEVEL` / `RUST_LOG` | Log verbosity (`error` … `trace`). |

---

## Building from Source & Development

Requires a recent stable Rust toolchain (Edition 2024).

```bash
# Release binaries (daemon + CLI)
cargo build --release --bin ferrousx-bin --bin ferrousx-ctl
./target/release/ferrousx-bin --check-config --config conf/ferrousx.toml

# Same checks as CI
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tests/run_security_suite.py
```

Workspace crates: `ferrousx-bin` (daemon & `fx` CLI), `ferrousx-core` (workers, metrics), `ferrousx-config` (config & Ferrous-Panel schema), `ferrousx-http` (HTTP/1.1, H2, H3, routing), `ferrousx-proxy` (FastCGI, WAF, pipeline), `ferrousx-panel` (admin IPC & embedded WebUI).

---

## Documentation & Security Audit Reports

Security audits, threat models and production operation guides live in [`/docs`](./docs):

- [`SECURITY.md`](./SECURITY.md) — Security policy & defense-in-depth architecture.
- [`CHANGELOG.md`](./CHANGELOG.md) — Production security patch changelog.
- [`docs/SECURITY_AUDIT.md`](./docs/SECURITY_AUDIT.md) — Detailed security audit report (13 findings `FX-001` .. `FX-013`).
- [`docs/SECURITY_PATCHLOG.md`](./docs/SECURITY_PATCHLOG.md) — Source-level patch log per crate & file.
- [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) — STRIDE threat model & trust boundary diagrams.
- [`docs/SECURITY_TESTS.md`](./docs/SECURITY_TESTS.md) — Automated security test suite documentation.
- [`docs/PRODUCTION_DEPLOYMENT.md`](./docs/PRODUCTION_DEPLOYMENT.md) — Production deployment guide.
- [`docs/ROLLBACK_GUIDE.md`](./docs/ROLLBACK_GUIDE.md) — Emergency rollback guide (`--rollback`).
- [`docs/PERFORMANCE_REPORT.md`](./docs/PERFORMANCE_REPORT.md) — Performance & security overhead report.

---

## License

Distributed under the **Apache License 2.0**. See `LICENSE` for more information.  
Crafted for the **FerrousX & Ferrous-Panel** ecosystem.
