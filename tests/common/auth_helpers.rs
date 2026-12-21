use axum::http::StatusCode;
use axum::http::header::{COOKIE, HeaderName, HeaderValue};
use axum_test::TestServer;
use fulgurant::auth::handlers::hash_password_blocking;
use fulgurant::db::DbPool;
use fulgurant::db_fetch_one;
use fulgurant::users::UserRepository;
use serde::Serialize;

#[derive(Serialize)]
struct LoginFormData<'a> {
    email: &'a str,
    password: &'a str,
}

/// Create a verified user directly in the database
///
/// ### Arguments
/// - `pool`: The test database pool
/// - `email`: The user's email address
/// - `password`: The user's plaintext password (will be hashed)
///
/// ### Returns
/// - `i32`: The created user's ID
pub async fn create_verified_user(pool: &DbPool, email: &str, password: &str) -> i32 {
    let password_hash = hash_password_blocking(password).unwrap();
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .create(
            email.to_string(),
            "Test".to_string(),
            "User".to_string(),
            password_hash,
            true,
            false,
        )
        .await
        .unwrap()
}

/// Create an unverified user directly in the database
///
/// The user is persisted with `email_verified = false`, mirroring the row created
/// by registration step 1 before the email code is confirmed.
///
/// ### Arguments
/// - `pool`: The test database pool
/// - `email`: The user's email address
/// - `password`: The user's plaintext password (will be hashed)
///
/// ### Returns
/// - `i32`: The created user's ID
#[allow(dead_code)]
pub async fn create_unverified_user(pool: &DbPool, email: &str, password: &str) -> i32 {
    let password_hash = hash_password_blocking(password).unwrap();
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .create(
            email.to_string(),
            "Test".to_string(),
            "User".to_string(),
            password_hash,
            false,
            false,
        )
        .await
        .unwrap()
}

/// Create an admin user directly in the database
///
/// Bypasses the production guard in `UserRepository::create_admin()` that prevents
/// creating a second admin. This is necessary because seed migrations may already
/// insert an admin user into the test database.
///
/// ### Arguments
/// - `pool`: The test database pool
///
/// ### Returns
/// - `(user_id, email, password)` - the created admin's ID and fixed credentials
#[allow(dead_code)]
pub async fn create_admin_user(pool: &DbPool) -> (i32, String, String) {
    let email = "admin2@test.com".to_string();
    let password = "TestAdmin1!".to_string();
    let password_hash = hash_password_blocking(&password).unwrap();
    let (id,) = db_fetch_one!(
        pool,
        "INSERT INTO users (email, first_name, last_name, password_hash, role, email_verified) VALUES (?, 'Admin', 'User', ?, 'Admin', TRUE) RETURNING id",
        (i32,),
        &email,
        &password_hash
    )
    .unwrap();
    (id, email, password)
}

/// Create a verified user with `force_password_update = true` directly in the database
///
/// ### Arguments
/// - `pool`: The test database pool
/// - `email`: The user's email address
/// - `password`: The user's plaintext password (will be hashed)
///
/// ### Returns
/// - `i32`: The created user's ID
#[allow(dead_code)]
pub async fn create_user_with_force_update(pool: &DbPool, email: &str, password: &str) -> i32 {
    let password_hash = hash_password_blocking(password).unwrap();
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .create(
            email.to_string(),
            "Test".to_string(),
            "User".to_string(),
            password_hash,
            true,
            true,
        )
        .await
        .unwrap()
}

/// Attempt a web UI login (GET /login for CSRF, then POST /login) without asserting the outcome
///
/// A failed login answers `200` with an error partial and no `HX-Redirect` header, so the
/// presence of that header is the success signal. Use this for negative cases.
///
/// ### Arguments
/// - `server`: The test server instance (must have `save_cookies` enabled)
/// - `email`: The user's email address
/// - `password`: The user's plaintext password
///
/// ### Returns
/// - `Some(String)`: The `HX-Redirect` target when the login succeeded
/// - `None`: The login was rejected
#[allow(dead_code)]
pub async fn try_login(server: &TestServer, email: &str, password: &str) -> Option<String> {
    let page = server.get("/login").await;
    let csrf = extract_csrf_token(&page.text());
    let response = server
        .post("/login")
        .add_header(
            HeaderName::from_static("x-csrf-token"),
            HeaderValue::from_str(&csrf).unwrap(),
        )
        .form(&LoginFormData { email, password })
        .await;
    response
        .maybe_header("HX-Redirect")
        .map(|value| value.to_str().unwrap().to_string())
}

/// Log in as a user via the web UI and assert the login succeeded
///
/// Persists the session cookie on the `TestServer` for subsequent authenticated requests.
/// Panics if the login is rejected, so later assertions never run unauthenticated by accident.
///
/// ### Arguments
/// - `server`: The test server instance (must have `save_cookies` enabled)
/// - `email`: The user's email address
/// - `password`: The user's plaintext password
///
/// ### Returns
/// - `String`: The `HX-Redirect` target (`/` or `/force-password-update`)
#[allow(dead_code)]
pub async fn login(server: &TestServer, email: &str, password: &str) -> String {
    let redirect = try_login(server, email, password)
        .await
        .unwrap_or_else(|| panic!("login as {email} was rejected"));
    assert!(
        redirect == "/" || redirect == "/force-password-update",
        "unexpected login redirect target: {redirect}"
    );
    redirect
}

/// Log in as a user from a second browser, leaving the server's shared cookie jar untouched
///
/// ### Arguments
/// - `server`: The test server instance
/// - `email`: The user's email address
/// - `password`: The user's plaintext password
///
/// ### Returns
/// - `String`: The `Cookie` header value identifying the new session
#[allow(dead_code)]
pub async fn login_from_other_client(server: &TestServer, email: &str, password: &str) -> String {
    let page = server
        .get("/login")
        .clear_cookies()
        .do_not_save_cookies()
        .await;
    let anonymous_cookie = format!("id={}", page.cookie("id").value());
    let response = server
        .post("/login")
        .clear_cookies()
        .do_not_save_cookies()
        .add_header(COOKIE, anonymous_cookie)
        .add_header("x-csrf-token", extract_csrf_token(&page.text()))
        .form(&LoginFormData { email, password })
        .await;
    assert!(
        response.maybe_header("HX-Redirect").is_some(),
        "login as {email} was rejected"
    );
    format!("id={}", response.cookie("id").value())
}

/// Assert that a session cookie still gives access to the dashboard
///
/// ### Arguments
/// - `server`: The test server instance
/// - `cookie`: The `Cookie` header value returned by `login_from_other_client`
#[allow(dead_code)]
pub async fn assert_session_active(server: &TestServer, cookie: &str) {
    server
        .get("/")
        .clear_cookies()
        .do_not_save_cookies()
        .add_header(COOKIE, cookie)
        .await
        .assert_status_ok();
}

/// Assert that a session cookie no longer authenticates and is sent back to the login page
///
/// ### Arguments
/// - `server`: The test server instance
/// - `cookie`: The `Cookie` header value returned by `login_from_other_client`
#[allow(dead_code)]
pub async fn assert_session_revoked(server: &TestServer, cookie: &str) {
    let response = server
        .get("/")
        .clear_cookies()
        .do_not_save_cookies()
        .add_header(COOKIE, cookie)
        .expect_failure()
        .await;
    response.assert_status(StatusCode::SEE_OTHER);
    assert_eq!(response.header("location"), "/login");
}

/// Create an admin user and immediately log in as that admin
///
/// ### Arguments
/// - `server`: The test server instance (must have `save_cookies` enabled)
/// - `pool`: The test database pool
///
/// ### Returns
/// - `(user_id, email, password)` - the admin's ID and fixed credentials
#[allow(dead_code)]
pub async fn login_as_admin(server: &TestServer, pool: &DbPool) -> (i32, String, String) {
    let (id, email, password) = create_admin_user(pool).await;
    login(server, &email, &password).await;
    (id, email, password)
}

/// Extract CSRF token from an HTML response body
///
/// Parses the `<meta name="csrf-token" content="...">` tag rendered by the layout template.
/// The CSRF middleware validates this token via the `x-csrf-token` request header.
/// Panics if the tag is not found (test infrastructure error, not a test failure).
///
/// ### Arguments
/// - `html`: The full HTML response body to search
///
/// ### Returns
/// - `String`: The CSRF token value string
#[allow(dead_code)]
pub fn extract_csrf_token(html: &str) -> String {
    // Match: <meta name="csrf-token" content="<TOKEN>">
    let start_marker = "name=\"csrf-token\" content=\"";
    let start = html
        .find(start_marker)
        .unwrap_or_else(|| panic!("CSRF meta tag not found in HTML"));
    let after_marker = &html[start + start_marker.len()..];
    let end = after_marker
        .find('"')
        .unwrap_or_else(|| panic!("CSRF token end quote not found"));
    after_marker[..end].to_string()
}
