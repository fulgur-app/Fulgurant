use dotenvy::dotenv;
use fulgurant::{
    api, database_backup, db, devices, handlers, logging, mail, session, settings, shares, users,
    utils, verification_code,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{Arc, atomic::AtomicBool},
};
use tokio_util::sync::CancellationToken;
use tower_sessions::{Expiry, SessionManagerLayer};

const DEFAULT_DATABASE_URL: &str = "sqlite:data/database.db";
const DEFAULT_BIND_HOST: &str = "127.0.0.1";
const DEFAULT_BIND_PORT: u16 = 3000;
const DEFAULT_SSE_HEARTBEAT_SECONDS: u64 = 30;
const MIN_SSE_HEARTBEAT_SECONDS: u64 = 5;
const MAX_SSE_HEARTBEAT_SECONDS: u64 = 300;
const DEFAULT_JWT_EXPIRY_SECONDS: i64 = 900;
const MIN_JWT_EXPIRY_SECONDS: i64 = 60;
const MAX_JWT_EXPIRY_SECONDS: i64 = 86_400;
const DEFAULT_SHARE_VALIDITY_DAYS: i64 = 3;
const MIN_SHARE_VALIDITY_DAYS: i64 = 1;
const MAX_SHARE_VALIDITY_DAYS: i64 = 30;
const DEFAULT_MAX_DEVICES_PER_USER: i32 = 99;
const MIN_MAX_DEVICES_PER_USER: i32 = 0;
const MAX_MAX_DEVICES_PER_USER: i32 = 10_000;
/// Runtime configuration loaded from environment variables with validation.
#[allow(clippy::struct_excessive_bools)] // Each bool mirrors an independent env flag, not a state machine
struct RuntimeConfig {
    is_prod: bool,
    database_url: String,
    sse_heartbeat_seconds: u64,
    jwt_secret: String,
    jwt_expiry_seconds: i64,
    can_register: bool,
    trust_proxy_headers: bool,
    share_validity_days: i64,
    max_devices_per_user: i32,
    daily_database_backup: bool,
    bind_host: String,
    bind_port: u16,
}

/// Parse an optional boolean environment variable.
///
/// ### Arguments
/// - `name`: Environment variable name
/// - `default`: Default value if variable is absent
///
/// ### Returns
/// - `Ok(bool)`: Parsed boolean value
/// - `Err(anyhow::Error)`: Invalid boolean value
fn parse_env_bool(name: &str, default: bool) -> anyhow::Result<bool> {
    let raw = match std::env::var(name) {
        Ok(v) => v.trim().to_ascii_lowercase(),
        Err(_) => return Ok(default),
    };
    match raw.as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(anyhow::anyhow!(
            "{name} must be a boolean value (true/false, 1/0, yes/no, on/off)"
        )),
    }
}

/// Parse an optional i64 environment variable with bounds.
///
/// ### Arguments
/// - `name`: Environment variable name
/// - `default`: Default value if variable is absent
/// - `min`: Inclusive lower bound
/// - `max`: Inclusive upper bound
///
/// ### Returns
/// - `Ok(i64)`: Parsed bounded value
/// - `Err(anyhow::Error)`: Invalid or out-of-range value
fn parse_env_i64_bounded(name: &str, default: i64, min: i64, max: i64) -> anyhow::Result<i64> {
    let value = match std::env::var(name) {
        Ok(raw) => raw.parse::<i64>().map_err(|_| {
            anyhow::anyhow!("{name} must be a valid integer between {min} and {max}")
        })?,
        Err(_) => default,
    };
    if value < min || value > max {
        return Err(anyhow::anyhow!(
            "{name} must be between {min} and {max} (got {value})"
        ));
    }
    Ok(value)
}

/// Parse an optional i32 environment variable with bounds.
///
/// ### Arguments
/// - `name`: Environment variable name
/// - `default`: Default value if variable is absent
/// - `min`: Inclusive lower bound
/// - `max`: Inclusive upper bound
///
/// ### Returns
/// - `Ok(i32)`: Parsed bounded value
/// - `Err(anyhow::Error)`: Invalid or out-of-range value
fn parse_env_i32_bounded(name: &str, default: i32, min: i32, max: i32) -> anyhow::Result<i32> {
    let value = match std::env::var(name) {
        Ok(raw) => raw.parse::<i32>().map_err(|_| {
            anyhow::anyhow!("{name} must be a valid integer between {min} and {max}")
        })?,
        Err(_) => default,
    };
    if value < min || value > max {
        return Err(anyhow::anyhow!(
            "{name} must be between {min} and {max} (got {value})"
        ));
    }
    Ok(value)
}

/// Parse an optional u64 environment variable with bounds.
///
/// ### Arguments
/// - `name`: Environment variable name
/// - `default`: Default value if variable is absent
/// - `min`: Inclusive lower bound
/// - `max`: Inclusive upper bound
///
/// ### Returns
/// - `Ok(u64)`: Parsed bounded value
/// - `Err(anyhow::Error)`: Invalid or out-of-range value
fn parse_env_u64_bounded(name: &str, default: u64, min: u64, max: u64) -> anyhow::Result<u64> {
    let value = match std::env::var(name) {
        Ok(raw) => raw.parse::<u64>().map_err(|_| {
            anyhow::anyhow!("{name} must be a valid integer between {min} and {max}")
        })?,
        Err(_) => default,
    };
    if value < min || value > max {
        return Err(anyhow::anyhow!(
            "{name} must be between {min} and {max} (got {value})"
        ));
    }
    Ok(value)
}

/// Load and validate runtime configuration from environment variables.
///
/// ### Returns
/// - `Ok(RuntimeConfig)`: Validated runtime configuration
/// - `Err(anyhow::Error)`: Invalid or unsafe configuration
fn load_runtime_config() -> anyhow::Result<RuntimeConfig> {
    let is_prod = parse_env_bool("IS_PROD", true)?;
    let can_register = parse_env_bool("CAN_REGISTER", false)?;
    let trust_proxy_headers = parse_env_bool("TRUST_PROXY_HEADERS", false)?;
    let daily_database_backup = parse_env_bool("DAILY_DATABASE_BACKUP", false)?;
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_string());
    if database_url.trim().is_empty() {
        return Err(anyhow::anyhow!("DATABASE_URL cannot be empty"));
    }
    let sse_heartbeat_seconds = parse_env_u64_bounded(
        "SSE_HEARTBEAT_SECONDS",
        DEFAULT_SSE_HEARTBEAT_SECONDS,
        MIN_SSE_HEARTBEAT_SECONDS,
        MAX_SSE_HEARTBEAT_SECONDS,
    )?;
    let jwt_secret = std::env::var("JWT_SECRET")
        .map_err(|_| anyhow::anyhow!("JWT_SECRET must be set (minimum 32 characters)"))?;
    if jwt_secret.len() < 32 {
        return Err(anyhow::anyhow!(
            "JWT_SECRET must be at least 32 characters for security"
        ));
    }
    let jwt_expiry_seconds = parse_env_i64_bounded(
        "JWT_EXPIRY_SECONDS",
        DEFAULT_JWT_EXPIRY_SECONDS,
        MIN_JWT_EXPIRY_SECONDS,
        MAX_JWT_EXPIRY_SECONDS,
    )?;
    let share_validity_days = parse_env_i64_bounded(
        "SHARE_VALIDITY_DAYS",
        DEFAULT_SHARE_VALIDITY_DAYS,
        MIN_SHARE_VALIDITY_DAYS,
        MAX_SHARE_VALIDITY_DAYS,
    )?;
    let max_devices_per_user = parse_env_i32_bounded(
        "MAX_DEVICES_PER_USER",
        DEFAULT_MAX_DEVICES_PER_USER,
        MIN_MAX_DEVICES_PER_USER,
        MAX_MAX_DEVICES_PER_USER,
    )?;
    let bind_host = std::env::var("BIND_HOST").unwrap_or_else(|_| DEFAULT_BIND_HOST.to_string());
    if bind_host.trim().is_empty() {
        return Err(anyhow::anyhow!("BIND_HOST cannot be empty"));
    }
    let bind_port =
        parse_env_i64_bounded("BIND_PORT", i64::from(DEFAULT_BIND_PORT), 1, 65_535)? as u16;
    Ok(RuntimeConfig {
        is_prod,
        database_url,
        sse_heartbeat_seconds,
        jwt_secret,
        jwt_expiry_seconds,
        can_register,
        trust_proxy_headers,
        share_validity_days,
        max_devices_per_user,
        daily_database_backup,
        bind_host,
        bind_port,
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenv().ok();
    let config = load_runtime_config()?;
    let is_prod = config.is_prod;
    let log_folder = logging::get_log_folder();
    let _log_guard = logging::init_logging(log_folder.clone(), is_prod)?;
    tracing::info!("========================================");
    tracing::info!("Starting Fulgur server v{}", env!("CARGO_PKG_VERSION"));
    tracing::info!(
        "Running in {} environment",
        if is_prod { "PRODUCTION" } else { "DEVELOPMENT" }
    );
    tracing::info!("Log folder: {}", log_folder.display());
    tracing::info!("========================================");
    let pool = if db::is_postgres_url(&config.database_url) {
        let opts = sqlx::postgres::PgConnectOptions::from_str(config.database_url.as_str())?;
        let pg_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .connect_with(opts)
            .await?;
        tracing::info!("Connected to PostgreSQL");
        db::DbPool::Postgres(pg_pool)
    } else {
        let opts = SqliteConnectOptions::from_str(config.database_url.as_str())?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(30));
        let sqlite_pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await?;
        tracing::info!("Connected to SQLite");
        db::DbPool::Sqlite(sqlite_pool)
    };
    tracing::info!("Database connection established");
    tracing::info!("Running migrations...");
    match &pool {
        db::DbPool::Sqlite(p) => db::SQLITE_MIGRATOR.run(p).await?,
        db::DbPool::Postgres(p) => db::POSTGRES_MIGRATOR.run(p).await?,
    }
    tracing::info!("Migrations completed successfully");
    let device_repository = devices::DeviceRepository::new(pool.clone());
    let user_repository = users::UserRepository::new(pool.clone());
    let verification_code_repository =
        verification_code::VerificationCodeRepository::new(pool.clone());
    let share_repository = shares::ShareRepository::new(pool.clone());
    let settings_repository = settings::SettingsRepository::new(pool.clone());
    let has_admin = user_repository.has_admin().await?;
    let setup_needed = !has_admin;
    if setup_needed {
        tracing::warn!("No admin user found - initial setup required at /setup");
    }
    let sse_heartbeat_seconds = config.sse_heartbeat_seconds;
    tracing::info!("SSE heartbeat interval: {} seconds", sse_heartbeat_seconds);
    let sse_manager = Arc::new(api::sse::SseChannelManager::new());
    tracing::info!("SSE channel manager initialized");
    let sse_connection_limiter = Arc::new(api::sse::SseConnectionLimiter::new(
        api::sse::MAX_SSE_CONNECTIONS_PER_DEVICE,
    ));
    tracing::info!(
        "SSE per-device connection limit: {}",
        api::sse::MAX_SSE_CONNECTIONS_PER_DEVICE
    );
    let jwt_secret = config.jwt_secret.clone();
    tracing::info!(
        "JWT secret loaded (length: {} characters)",
        jwt_secret.len()
    );
    let jwt_expiry_seconds = config.jwt_expiry_seconds;
    tracing::info!(
        "JWT access token expiry: {} seconds (~{} minutes)",
        jwt_expiry_seconds,
        jwt_expiry_seconds / 60
    );
    let session_repository = session::SessionRepository::new(pool.clone());
    let max_file_size_bytes = settings_repository.get_max_file_size_bytes().await?;
    let memory_limit_bytes = settings::detect_memory_limit_bytes();
    let recommended_max_file_size_bytes = settings::recommended_max_file_size(memory_limit_bytes);
    let effective_max_file_size_bytes =
        settings::effective_max_file_size(max_file_size_bytes, recommended_max_file_size_bytes);
    tracing::info!(
        "Max file size for sharing: {} (configured: {}, recommended: {}, detected memory limit: {})",
        utils::format_bytes(effective_max_file_size_bytes),
        max_file_size_bytes.map_or_else(|| "automatic".to_string(), utils::format_bytes),
        utils::format_bytes(recommended_max_file_size_bytes),
        memory_limit_bytes.map_or_else(|| "none".to_string(), utils::format_bytes)
    );
    if effective_max_file_size_bytes > recommended_max_file_size_bytes {
        tracing::warn!(
            "The maximum share file size is above the recommended value: large uploads may exhaust the server's memory"
        );
    }
    let shutdown_token = CancellationToken::new();
    let app_state = handlers::AppState {
        device_repository,
        user_repository,
        verification_code_repository,
        share_repository,
        settings_repository,
        session_repository: session_repository.clone(),
        mailer: Arc::new(mail::Mailer::new(is_prod)?),
        is_prod,
        can_register: config.can_register,
        trust_proxy_headers: config.trust_proxy_headers,
        setup_needed: Arc::new(AtomicBool::new(setup_needed)),
        share_validity_days: config.share_validity_days,
        max_devices_per_user: config.max_devices_per_user,
        sse_manager,
        sse_connection_limiter,
        sse_heartbeat_seconds,
        jwt_secret,
        jwt_expiry_seconds,
        max_file_size_bytes: Arc::new(tokio::sync::RwLock::new(max_file_size_bytes)),
        recommended_max_file_size_bytes,
        shutdown_token: shutdown_token.clone(),
    };
    tracing::info!("Max devices per user: {}", app_state.max_devices_per_user);
    tracing::info!("API rate limiter: 100 requests per minute per IP");
    tracing::info!("Auth rate limiter: 10 requests per minute per IP");
    if app_state.trust_proxy_headers {
        tracing::info!(
            "Rate limiters key on X-Forwarded-For / X-Real-Ip (TRUST_PROXY_HEADERS=true); the reverse proxy must set these headers"
        );
    } else {
        tracing::info!("Rate limiters key on the TCP peer address (TRUST_PROXY_HEADERS=false)");
    }
    let session_store = session::FulgurSessionStore::new(session_repository);
    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(is_prod)
        .with_expiry(Expiry::OnInactivity(session::SESSION_IDLE_TIMEOUT));
    if is_prod {
        tracing::info!(
            "Session cookies configured with secure flag (expects HTTPS via reverse proxy)"
        );
    } else {
        tracing::info!("Session cookies configured without secure flag (development mode)");
    }
    let (app, rate_limit_pruners) = fulgurant::build_app(&app_state, session_layer);
    make_rate_limit_pruning_task(rate_limit_pruners, shutdown_token.clone());
    let share_repo = app_state.share_repository.clone();
    spawn_periodic_task(
        "share cleanup",
        tokio::time::Duration::from_secs(3600),
        shutdown_token.clone(),
        move || {
            let repo = share_repo.clone();
            async move { repo.mark_expired().await }
        },
    );
    let verification_repo = app_state.verification_code_repository.clone();
    spawn_periodic_task(
        "verification code cleanup",
        tokio::time::Duration::from_secs(60),
        shutdown_token.clone(),
        move || {
            let repo = verification_repo.clone();
            async move { repo.delete_expired().await }
        },
    );
    let user_repo = app_state.user_repository.clone();
    spawn_periodic_task(
        "unverified user cleanup (24h retention)",
        tokio::time::Duration::from_secs(3600),
        shutdown_token.clone(),
        move || {
            let repo = user_repo.clone();
            async move { repo.delete_unverified_older_than(24).await }
        },
    );
    let session_repo = app_state.session_repository.clone();
    spawn_periodic_task(
        "session cleanup",
        tokio::time::Duration::from_secs(3600),
        shutdown_token.clone(),
        move || {
            let repo = session_repo.clone();
            async move { repo.delete_expired().await }
        },
    );
    let backup_task = database_backup::make_daily_backup_task(
        pool.clone(),
        shutdown_token.clone(),
        is_prod,
        config.daily_database_backup,
    );
    let listener =
        tokio::net::TcpListener::bind((config.bind_host.as_str(), config.bind_port)).await?;
    let addr = listener.local_addr()?;
    if addr.ip().is_unspecified() {
        tracing::warn!("Server is listening on all interfaces ({})", addr.ip());
    } else if addr.ip().is_loopback() {
        tracing::info!("Server is listening on localhost only");
    }
    let shutdown_token_handler = shutdown_token.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_token_handler.cancel();
    });

    tracing::info!("Server starting on http://{}", addr);
    if is_prod {
        tracing::info!(
            "Production mode: use a reverse proxy (nginx/Caddy/Traefik) for HTTPS termination"
        );
    }
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_token.cancelled_owned())
    .await?;
    database_backup::wait_for_backup_task(backup_task, database_backup::SHUTDOWN_BACKUP_TIMEOUT)
        .await;
    tracing::info!("Graceful shutdown complete");
    Ok(())
}

/// Create a shutdown signal handler that listens for SIGTERM/SIGINT
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("Received Ctrl+C signal");
        },
        () = terminate => {
            tracing::info!("Received SIGTERM signal");
        },
    }

    tracing::info!("Starting graceful shutdown...");
}

/// Make the rate-limit pruning task. Runs every minute.
///
/// ### Arguments
/// - `pruners`: The pruners returned by `build_app`, one per rate limiter
/// - `shutdown_token`: Token to signal graceful shutdown
fn make_rate_limit_pruning_task(
    pruners: Vec<fulgurant::RateLimitPruner>,
    shutdown_token: CancellationToken,
) {
    tracing::info!("Starting rate-limit pruning task (runs every 1 minute)");
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    for prune in &pruners {
                        prune();
                    }
                    tracing::debug!("Rate-limit pruning complete");
                },
                () = shutdown_token.cancelled() => {
                    tracing::info!("Rate-limit pruning task shutting down gracefully");
                    break;
                }
            }
        }
    });
}

/// Spawn a background task that runs `job` on a fixed interval until shutdown.
///
/// ### Arguments
/// - `name`: Human-readable task name used in all log messages
/// - `period`: Interval between successive runs of `job`
/// - `shutdown_token`: Token to signal graceful shutdown
/// - `job`: Closure producing the work future, yielding the processed row count
fn spawn_periodic_task<F, Fut>(
    name: &'static str,
    period: tokio::time::Duration,
    shutdown_token: CancellationToken,
    job: F,
) where
    F: Fn() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<u64, sqlx::Error>> + Send,
{
    tracing::info!(
        "Starting {name} task (runs every {} seconds)",
        period.as_secs()
    );
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    match job().await {
                        Ok(count) => {
                            if count > 0 {
                                tracing::info!("{name} processed {count} row(s)");
                            } else {
                                tracing::debug!("{name} check complete - nothing to do");
                            }
                        }
                        Err(e) => {
                            tracing::error!("Error in {name} task: {e:?}");
                        }
                    }
                },
                () = shutdown_token.cancelled() => {
                    tracing::info!("{name} task shutting down gracefully");
                    break;
                }
            }
        }
    });
}
