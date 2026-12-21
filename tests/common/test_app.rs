use axum_test::TestServer;
use fulgurant::{
    api::sse::{MAX_SSE_CONNECTIONS_PER_DEVICE, SseChannelManager, SseConnectionLimiter},
    db::DbPool,
    devices::DeviceRepository,
    handlers::AppState,
    mail::Mailer,
    session::{FulgurSessionStore, SESSION_IDLE_TIMEOUT, SessionRepository},
    settings::SettingsRepository,
    shares::ShareRepository,
    test_db::connect_test_pool,
    users::UserRepository,
    verification_code::VerificationCodeRepository,
};
use std::sync::{Arc, atomic::AtomicBool};
use tokio_util::sync::CancellationToken;
use tower_sessions::{Expiry, SessionManagerLayer};

/// Recommended maximum share size of the test server, small enough to exceed cheaply
pub const TEST_RECOMMENDED_MAX_FILE_SIZE_BYTES: u64 = 4 * 1024 * 1024;

/// Test application wrapper providing a configured test server with an isolated database
///
/// The backend is `SQLite` in memory by default, or a private `PostgreSQL` schema when
/// `TEST_DATABASE_URL` is a `PostgreSQL` URL (see `fulgurant::test_db`).
pub struct TestApp {
    pub server: TestServer,
    pub pool: DbPool,
    #[allow(dead_code)]
    pub jwt_secret: String,
    #[allow(dead_code)]
    pub shutdown_token: CancellationToken,
    /// Live share size limit shared with the app state, for changing it at runtime
    #[allow(dead_code)]
    pub max_file_size_bytes: Arc<tokio::sync::RwLock<Option<u64>>>,
}

/// Configuration options for test application setup
pub struct TestAppOptions {
    pub can_register: bool,
    pub setup_needed: bool,
    pub max_devices_per_user: i32,
}

impl Default for TestAppOptions {
    fn default() -> Self {
        Self {
            can_register: true,
            setup_needed: false,
            max_devices_per_user: 99,
        }
    }
}

impl TestApp {
    /// Create a test app with default options (registration enabled, setup done)
    ///
    /// ### Returns
    /// - `TestApp` with a fresh test database and all migrations applied
    pub async fn new() -> Self {
        Self::with_options(TestAppOptions::default()).await
    }

    /// Create a test app where setup is still needed (no admin exists)
    ///
    /// ### Returns
    /// - `TestApp` configured with `setup_needed = true`
    #[allow(dead_code)]
    pub async fn with_setup_needed() -> Self {
        Self::with_options(TestAppOptions {
            setup_needed: true,
            ..TestAppOptions::default()
        })
        .await
    }

    /// Create a test app with custom options
    ///
    /// ### Arguments
    /// - `opts`: Configuration options controlling registration, setup state, and device limits
    ///
    /// ### Returns
    /// - `TestApp` with a fresh test database, all migrations applied, and the given options
    pub async fn with_options(opts: TestAppOptions) -> Self {
        let pool = connect_test_pool().await;
        let db_pool = pool.clone();

        let jwt_secret =
            "test_jwt_secret_key_minimum_32_bytes_long_for_testing_purposes".to_string();

        let session_repository = SessionRepository::new(db_pool.clone());

        let shutdown_token = CancellationToken::new();
        let max_file_size_bytes = Arc::new(tokio::sync::RwLock::new(Some(1_048_576)));
        let app_state = AppState {
            device_repository: DeviceRepository::new(db_pool.clone()),
            user_repository: UserRepository::new(db_pool.clone()),
            verification_code_repository: VerificationCodeRepository::new(db_pool.clone()),
            share_repository: ShareRepository::new(db_pool.clone()),
            settings_repository: SettingsRepository::new(db_pool.clone()),
            session_repository: session_repository.clone(),
            mailer: Arc::new(Mailer::new(false).unwrap()),
            is_prod: false,
            can_register: opts.can_register,
            trust_proxy_headers: false,
            setup_needed: Arc::new(AtomicBool::new(opts.setup_needed)),
            share_validity_days: 3,
            max_devices_per_user: opts.max_devices_per_user,
            sse_manager: Arc::new(SseChannelManager::new()),
            sse_connection_limiter: Arc::new(SseConnectionLimiter::new(
                MAX_SSE_CONNECTIONS_PER_DEVICE,
            )),
            sse_heartbeat_seconds: 30,
            jwt_secret: jwt_secret.clone(),
            jwt_expiry_seconds: 900,
            max_file_size_bytes: max_file_size_bytes.clone(),
            recommended_max_file_size_bytes: TEST_RECOMMENDED_MAX_FILE_SIZE_BYTES,
            shutdown_token: shutdown_token.clone(),
        };

        let session_store = FulgurSessionStore::new(session_repository);
        let session_layer = SessionManagerLayer::new(session_store)
            .with_secure(false)
            .with_expiry(Expiry::OnInactivity(SESSION_IDLE_TIMEOUT));

        let (app, _rate_limit_pruners) = fulgurant::build_app(&app_state, session_layer);

        let server = TestServer::builder()
            .save_cookies()
            .expect_success_by_default()
            .http_transport()
            .build(app.into_make_service_with_connect_info::<std::net::SocketAddr>());

        TestApp {
            server,
            pool,
            jwt_secret,
            shutdown_token,
            max_file_size_bytes,
        }
    }
}
