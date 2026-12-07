pub mod access_token;
pub mod age_recipient;
pub mod api_key;
pub mod argon2_executor;
pub mod csp;
pub mod database_backup;
pub mod db;
pub mod errors;
pub mod auth {
    pub mod handlers;
    pub mod middleware;
}
pub mod api {
    pub mod handlers;
    pub mod middleware;
    pub mod sse;
}
pub mod setup {
    pub mod handlers;
    pub mod middleware;
}
pub mod admin {
    pub mod handlers;
    pub mod middleware;
}
pub mod devices;
pub mod handlers;
pub mod logging;
pub mod mail;
pub mod rate_limit;
pub mod session;
pub mod settings;
pub mod shares;
pub mod templates;
#[doc(hidden)]
pub mod test_db;
pub mod users;
pub mod utils;
pub mod verification_code;

/// Application version sourced from Cargo.toml at compile time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Minimum recommended Fulgur client version advertised to devices on connect.
pub const MIN_FULGUR_VERSION: &str = "0.11.0";

/// Maximum request-body size for the small API endpoints.
const API_SMALL_BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Extra request-body headroom for `/api/share` on top of the configured share
/// content size, covering the surrounding JSON fields and protocol overhead.
const SHARE_BODY_OVERHEAD_BYTES: u64 = 4096;

/// Build the request-body limit layer for the `/api/share` endpoint.
///
/// ### Arguments
/// - `max_content_bytes`: The configured share content limit, or `None` for "no limit"
///
/// ### Returns
/// - `DefaultBodyLimit`: The body-limit layer (a concrete cap, or disabled)
fn share_body_limit(max_content_bytes: Option<u64>) -> DefaultBodyLimit {
    match max_content_bytes {
        Some(content) => {
            let with_margin = content
                .saturating_mul(4)
                .saturating_div(3)
                .saturating_add(SHARE_BODY_OVERHEAD_BYTES);
            DefaultBodyLimit::max(usize::try_from(with_margin).unwrap_or(usize::MAX))
        }
        None => DefaultBodyLimit::disable(),
    }
}

/// Apply the share request-body limit using the current admin setting, read per request
/// so that changes made on the admin settings page take effect without a restart.
///
/// ### Arguments
/// - `state`: The application state holding the live `max_file_size_bytes` setting
/// - `request`: The incoming request
/// - `next`: The rest of the middleware chain and the share handler
///
/// ### Returns
/// - `Response`: The handler response, or 413 when the body exceeds the current limit
async fn limit_share_body(
    State(state): State<handlers::AppState>,
    request: Request,
    next: Next,
) -> Response {
    let max_content_bytes = *state.max_file_size_bytes.read().await;
    let Ok(response) = share_body_limit(max_content_bytes)
        .layer(next)
        .call(request)
        .await;
    response
}

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, header},
    middleware::{self as axum_mw, Next},
    response::Response,
    routing::{delete, get, post, put},
};
use std::sync::Arc;
use tower::{Layer, Service};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer, trace::TraceLayer};
use tower_sessions::SessionManagerLayer;

use crate::session::FulgurSessionStore;

/// Type-erased handle that prunes stale entries from a rate limiter's in-memory
/// key map.
pub type RateLimitPruner = Box<dyn Fn() + Send + Sync>;

/// Build the complete application router
///
/// ### Arguments
/// - `app_state`: The application state containing repositories and configuration
/// - `session_layer`: The session management layer
///
/// ### Returns
/// - `(Router, Vec<RateLimitPruner>)`: The fully assembled router and the pruners
///   for each rate limiter
pub fn build_app(
    app_state: &handlers::AppState,
    session_layer: SessionManagerLayer<FulgurSessionStore>,
) -> (Router, Vec<RateLimitPruner>) {
    let (auth_routes, auth_pruner) = make_auth_routes(app_state, session_layer.clone());
    let (api_routes, api_pruner) = make_api_routes(app_state);
    let web_routes = make_web_routes(app_state, session_layer);

    let router = Router::new()
        .route("/healthz", get(handlers::health_check))
        .merge(auth_routes)
        .merge(web_routes)
        .merge(api_routes)
        .nest_service("/assets", ServeDir::new("assets"))
        .fallback(handlers::not_found);

    (with_security_headers(router), vec![auth_pruner, api_pruner])
}

/// Apply the security response headers to every response of the router, including
/// auth, API, static assets, `/healthz` and the 404 fallback
///
/// ### Arguments
/// - `router`: The fully assembled router (routes, nested services and fallback)
///
/// ### Returns
/// - `Router`: The router with the security header layers applied
fn with_security_headers(router: Router) -> Router {
    router
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::HeaderName::from_static("x-xss-protection"),
            HeaderValue::from_static("0"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ))
        .layer(axum::middleware::from_fn(csp::add_csp_header))
}

/// Make the auth routes
///
/// ### Arguments
/// - `app_state`: The state of the application
/// - `session_layer`: The session layer
///
/// ### Returns
/// - `(Router, RateLimitPruner)`: The auth router and the pruner for its rate limiter
fn make_auth_routes(
    app_state: &handlers::AppState,
    session_layer: SessionManagerLayer<FulgurSessionStore>,
) -> (Router, RateLimitPruner) {
    let auth_governor_conf = Arc::new(
        tower_governor::governor::GovernorConfigBuilder::default()
            .period(std::time::Duration::from_secs(6)) // 10 requests/min = 1 per 6s
            .burst_size(5)
            .key_extractor(rate_limit::ClientIpKeyExtractor::new(
                app_state.trust_proxy_headers,
            ))
            .finish()
            .expect("Failed to build auth governor config"),
    );
    let auth_limiter = auth_governor_conf.limiter().clone();
    let auth_pruner: RateLimitPruner = Box::new(move || auth_limiter.retain_recent());
    let router = Router::new()
        .route("/auth/register", post(auth::handlers::register_step_1))
        .route(
            "/auth/register/step2",
            post(auth::handlers::register_step_2),
        )
        .route("/login", post(auth::handlers::login))
        .route(
            "/auth/forgot-password",
            post(auth::handlers::forgot_password_step_1),
        )
        .route(
            "/auth/forgot-password/verify",
            post(auth::handlers::forgot_password_step_2),
        )
        .route(
            "/auth/forgot-password/reset",
            post(auth::handlers::forgot_password_step_3),
        )
        .route(
            "/auth/forgot-password/resend",
            get(auth::handlers::resend_forgot_password_code),
        )
        .route(
            "/force-password-update",
            post(auth::handlers::force_password_update),
        )
        .route("/setup", post(setup::handlers::create_admin))
        .with_state(app_state.clone())
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            setup::middleware::require_setup_complete,
        ))
        .layer(axum::middleware::from_fn(
            axum_tower_sessions_csrf::CsrfMiddleware::middleware,
        ))
        .layer(axum::middleware::from_fn(
            auth::middleware::slide_session_expiry,
        ))
        .layer(session_layer)
        .layer(tower_governor::GovernorLayer::new(auth_governor_conf));
    (router, auth_pruner)
}

/// Make the public routes
///
/// ### Arguments
/// - `app_state`: The state of the application
///
/// ### Returns
/// - `Router`: The router that handles the public (unauthenticated) routes
fn make_public_routes(app_state: &handlers::AppState) -> Router {
    Router::new()
        .route("/login", get(auth::handlers::get_login_page))
        .route(
            "/logout",
            get(auth::handlers::get_logout_page).post(auth::handlers::logout),
        )
        .route("/register", get(auth::handlers::get_register_page))
        .route(
            "/auth/forgot-password",
            get(auth::handlers::get_forgot_password_page),
        )
        .route("/setup", get(setup::handlers::get_setup_page))
        .with_state(app_state.clone())
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            setup::middleware::require_setup_complete,
        ))
}

/// Make the admin routes
///
/// ### Arguments
/// - `app_state`: The state of the application
///
/// ### Returns
/// - `Router`: The router that handles the admin routes
fn make_admin_routes(app_state: &handlers::AppState) -> Router<handlers::AppState> {
    Router::new()
        .route("/admin", get(admin::handlers::get_admin))
        .route("/admin/users/search", get(admin::handlers::search_users))
        .route(
            "/admin/settings/max-file-size",
            post(admin::handlers::update_max_file_size),
        )
        .route(
            "/user/{id}/change-role",
            post(admin::handlers::change_user_role),
        )
        .route(
            "/user/{id}/toggle-force-password-update",
            post(admin::handlers::toggle_force_password_update),
        )
        .route(
            "/user/{id}/revoke-sessions",
            post(admin::handlers::revoke_user_sessions),
        )
        .route("/user/{id}", delete(admin::handlers::delete_user))
        .route(
            "/user/create",
            post(admin::handlers::create_user_from_admin),
        )
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            admin::middleware::require_admin,
        ))
}

/// Make the api routes
///
/// ### Arguments
/// - `app_state`: The state of the application
///
/// ### Returns
/// - `(Router, RateLimitPruner)`: The api router and the pruner for its rate limiter
fn make_api_routes(app_state: &handlers::AppState) -> (Router, RateLimitPruner) {
    let governor_conf = Arc::new(
        tower_governor::governor::GovernorConfigBuilder::default()
            .period(std::time::Duration::from_millis(600)) // 100 requests/min = 1 per 600ms
            .burst_size(20)
            .key_extractor(rate_limit::ClientIpKeyExtractor::new(
                app_state.trust_proxy_headers,
            ))
            .finish()
            .expect("Failed to build governor config"),
    );
    let api_limiter = governor_conf.limiter().clone();
    let api_pruner: RateLimitPruner = Box::new(move || api_limiter.retain_recent());

    let token_route = Router::new()
        .route("/api/token", post(api::handlers::obtain_access_token))
        .layer(DefaultBodyLimit::max(API_SMALL_BODY_LIMIT_BYTES))
        .layer(tower_governor::GovernorLayer::new(governor_conf.clone()))
        .with_state(app_state.clone());
    let share_route = Router::new()
        .route("/api/share", post(api::handlers::share_file))
        .layer(axum_mw::from_fn_with_state(
            app_state.clone(),
            limit_share_body,
        ));
    let authenticated_routes = Router::new()
        .route("/api/ping", get(api::handlers::ping))
        .route(
            "/api/begin",
            #[allow(deprecated)]
            post(api::handlers::begin),
        )
        .route("/api/v2/begin", post(api::handlers::begin_v2))
        .route("/api/devices", get(api::handlers::get_devices))
        .route("/api/shares", get(api::handlers::get_shares))
        .route("/api/shares/{id}", get(api::handlers::get_share))
        .route("/api/v2/shares/{id}", get(api::handlers::get_share_v2))
        .route(
            "/api/v2/shares/{id}/successful",
            post(api::handlers::share_successful),
        )
        .route("/api/sse", get(api::sse::handle_sse_connection))
        .layer(DefaultBodyLimit::max(API_SMALL_BODY_LIMIT_BYTES))
        .merge(share_route)
        .layer(axum_mw::from_fn_with_state(
            app_state.clone(),
            api::middleware::require_api_auth,
        ))
        .layer(tower_governor::GovernorLayer::new(governor_conf))
        .with_state(app_state.clone());
    let router = token_route
        .merge(authenticated_routes)
        .layer(SetResponseHeaderLayer::overriding(
            header::HeaderName::from_static("x-fulgurant-version"),
            HeaderValue::from_static(VERSION),
        ));
    (router, api_pruner)
}

/// Make the web routes
///
/// ### Arguments
/// - `app_state`: The state of the application
/// - `session_layer`: The session layer
///
/// ### Returns
/// - `Router`: The router that handles the web routes
fn make_web_routes(
    app_state: &handlers::AppState,
    session_layer: SessionManagerLayer<FulgurSessionStore>,
) -> Router {
    Router::new()
        .merge(make_public_routes(app_state))
        .merge(make_protected_routes(app_state))
        .layer(axum::middleware::from_fn(
            axum_tower_sessions_csrf::CsrfMiddleware::middleware,
        ))
        .layer(axum::middleware::from_fn(
            auth::middleware::slide_session_expiry,
        ))
        .layer(session_layer)
}

/// Make the protected routes
///
/// ### Arguments
/// - `app_state`: The state of the application
///
/// ### Returns
/// - `Router`: The router that handles the protected routes
fn make_protected_routes(app_state: &handlers::AppState) -> Router {
    let web_share_route = Router::new()
        .route("/share", post(handlers::create_web_share))
        .layer(axum_mw::from_fn_with_state(
            app_state.clone(),
            limit_share_body,
        ));
    Router::new()
        .route("/", get(handlers::index))
        .route("/share/new", get(handlers::get_new_share))
        .merge(web_share_route)
        .route(
            "/force-password-update",
            get(auth::handlers::get_force_password_update_page),
        )
        .route("/device/{user_id}/create", post(handlers::create_device))
        .route("/device/{id}/edit", get(handlers::get_device_edit_form))
        .route("/device/{id}", put(handlers::update_device))
        .route("/device/{id}", delete(handlers::delete_device))
        .route("/device/{id}/cancel", get(handlers::cancel_edit_device))
        .route("/device/{id}/renew", get(handlers::get_device_renew_form))
        .route("/device/{id}/renew", post(handlers::renew_device))
        .route("/share/{id}", delete(handlers::delete_share))
        .route("/settings", get(handlers::get_settings))
        .route("/settings/update-name", post(handlers::update_name))
        .route(
            "/settings/update-email",
            post(handlers::update_email_step_1),
        )
        .route(
            "/settings/verify-email-change",
            post(handlers::update_email_step_2),
        )
        .route(
            "/settings/sign-out-everywhere",
            post(handlers::sign_out_everywhere),
        )
        .merge(make_admin_routes(app_state))
        .with_state(app_state.clone())
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            auth::middleware::require_auth,
        ))
}
