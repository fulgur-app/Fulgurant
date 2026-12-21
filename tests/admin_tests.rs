mod common;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue};
use common::{
    auth_helpers::{
        assert_session_active, assert_session_revoked, create_verified_user, extract_csrf_token,
        login, login_as_admin, login_from_other_client,
    },
    test_app::{TEST_RECOMMENDED_MAX_FILE_SIZE_BYTES, TestApp},
};
use fulgurant::{
    db_fetch_one,
    settings::{ABSOLUTE_MAX_FILE_SIZE_BYTES, SettingsRepository},
};
use serde::Serialize;

#[derive(Serialize)]
struct CreateUserFormData<'a> {
    email: &'a str,
    first_name: &'a str,
    last_name: &'a str,
}

/// Build the `x-csrf-token` header from a token string
fn csrf_header(token: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("x-csrf-token"),
        HeaderValue::from_str(token).unwrap(),
    )
}

// ─────────────────────────────────────────────
// GET /admin
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_admin_page_for_admin() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let response = app.server.get("/admin").await;

    response.assert_status_ok();
    assert!(response.text().contains("Admin"));
}

#[tokio::test]
async fn test_admin_page_forbidden_for_user() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let response = app.server.get("/admin").expect_failure().await;

    // require_admin uses AppError::InternalError for non-admin users → 500
    response.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
}

// ─────────────────────────────────────────────
// GET /admin/users/search
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_search_by_email() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    create_verified_user(&app.pool, "alice@example.com", "Password123!").await;
    create_verified_user(&app.pool, "bob@example.com", "Password123!").await;

    let response = app
        .server
        .get("/admin/users/search")
        .add_query_param("email", "alice")
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("alice@example.com"));
    assert!(!response.text().contains("bob@example.com"));
}

#[tokio::test]
async fn test_search_pagination() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    create_verified_user(&app.pool, "user1@test.com", "Password123!").await;
    create_verified_user(&app.pool, "user2@test.com", "Password123!").await;
    create_verified_user(&app.pool, "user3@test.com", "Password123!").await;

    // 4 total (admin + 3 users), page_size=2 → page 2 has 2 remaining
    let response = app
        .server
        .get("/admin/users/search")
        .add_query_param("page", "2")
        .add_query_param("page_size", "2")
        .await;

    response.assert_status_ok();
}

// ─────────────────────────────────────────────
// POST /user/{id}/change-role
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_toggle_role() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/user/{user_id}/change-role"))
        .add_header(name, value)
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Role successfully changed"));
}

#[tokio::test]
async fn test_cannot_demote_last_admin() {
    let app = TestApp::new().await;
    let (admin_id, _, _) = login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/user/{admin_id}/change-role"))
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_can_demote_admin_when_multiple_exist() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;

    // Promote the user to admin so two admins exist
    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    app.server
        .post(&format!("/user/{user_id}/change-role"))
        .add_header(name, value)
        .await;

    // Demoting the second admin now succeeds (one admin remains)
    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post(&format!("/user/{user_id}/change-role"))
        .add_header(name, value)
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Role successfully changed"));
}

// ─────────────────────────────────────────────
// POST /user/{id}/revoke-sessions
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_revoke_sessions_signs_out_only_the_target_user() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    create_verified_user(&app.pool, "bystander@test.com", "Password123!").await;
    let target = login_from_other_client(&app.server, "user@test.com", "Password123!").await;
    let bystander =
        login_from_other_client(&app.server, "bystander@test.com", "Password123!").await;
    assert_session_active(&app.server, &target).await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post(&format!("/user/{user_id}/revoke-sessions"))
        .add_header(name, value)
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("user@test.com"));
    assert_session_revoked(&app.server, &target).await;
    assert_session_active(&app.server, &bystander).await;
    app.server.get("/admin").await.assert_status_ok();
}

// ─────────────────────────────────────────────
// POST /user/{id}/toggle-force-password-update
// ─────────────────────────────────────────────

/// Read the `force_password_update` flag stored for a user
async fn force_password_update_flag(app: &TestApp, user_id: i32) -> bool {
    let (flag,) = db_fetch_one!(
        app.pool,
        "SELECT force_password_update FROM users WHERE id = ?",
        (bool,),
        user_id
    )
    .unwrap();
    flag
}

#[tokio::test]
async fn test_enabling_force_password_update_revokes_sessions_and_gates_next_login() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    let target = login_from_other_client(&app.server, "user@test.com", "Password123!").await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    app.server
        .post(&format!("/user/{user_id}/toggle-force-password-update"))
        .add_header(name, value)
        .await
        .assert_status_ok();

    assert!(force_password_update_flag(&app, user_id).await);
    assert_session_revoked(&app.server, &target).await;
    let redirect = login(&app.server, "user@test.com", "Password123!").await;
    assert_eq!(redirect, "/force-password-update");
}

#[tokio::test]
async fn test_disabling_force_password_update_clears_flag_and_keeps_sessions() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login_as_admin(&app.server, &app.pool).await;
    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let toggle_path = format!("/user/{user_id}/toggle-force-password-update");
    app.server
        .post(&toggle_path)
        .add_header(name.clone(), value.clone())
        .await
        .assert_status_ok();
    login_from_other_client(&app.server, "user@test.com", "Password123!").await;

    app.server
        .post(&toggle_path)
        .add_header(name, value)
        .await
        .assert_status_ok();

    assert!(!force_password_update_flag(&app, user_id).await);
    let remaining_sessions = fulgurant::session::SessionRepository::new(app.pool.clone())
        .count_for_user(user_id)
        .await
        .unwrap();
    assert_eq!(remaining_sessions, 1);
}

#[tokio::test]
async fn test_toggle_force_password_update_unknown_user() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post("/user/999999/toggle-force-password-update")
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::NOT_FOUND);
}

// ─────────────────────────────────────────────
// Admin actions submitted by a regular user
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_admin_actions_have_no_effect_for_regular_user() {
    let app = TestApp::new().await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    let victim = login_from_other_client(&app.server, "victim@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let initial_limit = *app.max_file_size_bytes.read().await;

    for path in [
        format!("/user/{victim_id}/revoke-sessions"),
        format!("/user/{victim_id}/toggle-force-password-update"),
        "/admin/settings/max-file-size".to_string(),
    ] {
        app.server
            .post(&path)
            .add_header(name.clone(), value.clone())
            .form(&[("max_file_size_kb", "2048")])
            .expect_failure()
            .await;
    }

    assert_session_active(&app.server, &victim).await;
    assert!(!force_password_update_flag(&app, victim_id).await);
    assert_eq!(*app.max_file_size_bytes.read().await, initial_limit);
}

#[tokio::test]
async fn test_max_file_size_below_minimum_is_raised_to_one_kilobyte() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    app.server
        .post("/admin/settings/max-file-size")
        .add_header(name, value)
        .form(&[("max_file_size_kb", "0")])
        .await
        .assert_status_ok();

    assert_eq!(*app.max_file_size_bytes.read().await, Some(1024));
    let stored = fulgurant::settings::SettingsRepository::new(app.pool.clone())
        .get_max_file_size_bytes()
        .await
        .unwrap();
    assert_eq!(stored, Some(1024));
}

// ─────────────────────────────────────────────
// DELETE /user/{id}
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_delete_user_success() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/user/{user_id}"))
        .add_header(name, value)
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("has been deleted"));
}

#[tokio::test]
async fn test_cannot_delete_last_admin() {
    let app = TestApp::new().await;
    let (admin_id, _, _) = login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/user/{admin_id}"))
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
}

// ─────────────────────────────────────────────
// POST /user/create
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_create_user_success() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/user/create")
        .add_header(name, value)
        .form(&CreateUserFormData {
            email: "newuser@example.com",
            first_name: "Alice",
            last_name: "Smith",
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("User successfully created"));
}

#[tokio::test]
async fn test_create_user_stores_lowercase_email() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    app.server
        .post("/user/create")
        .add_header(name, value)
        .form(&CreateUserFormData {
            email: "  Jane.Doe@Example.COM ",
            first_name: "Jane",
            last_name: "Doe",
        })
        .await
        .assert_status_ok();

    let stored = db_fetch_one!(
        app.pool,
        "SELECT email FROM users WHERE first_name = 'Jane' AND last_name = 'Doe'",
        (String,)
    )
    .unwrap();
    assert_eq!(stored.0, "jane.doe@example.com");
}

#[tokio::test]
async fn test_create_user_duplicate_email_is_case_insensitive() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;
    create_verified_user(&app.pool, "jane@example.com", "Password123!").await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/user/create")
        .add_header(name, value)
        .form(&CreateUserFormData {
            email: "JANE@example.com",
            first_name: "Jane",
            last_name: "Doe",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    let matching_users = db_fetch_one!(
        app.pool,
        "SELECT COUNT(*) FROM users WHERE lower(email) = 'jane@example.com'",
        (i64,)
    )
    .unwrap();
    assert_eq!(matching_users.0, 1);
}

#[tokio::test]
async fn test_create_user_invalid_email() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let page = app.server.get("/admin").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/user/create")
        .add_header(name, value)
        .form(&CreateUserFormData {
            email: "not-an-email",
            first_name: "Alice",
            last_name: "Smith",
        })
        .expect_failure()
        .await;

    // create_user_from_admin uses AppError::InternalError for invalid email → 500
    response.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
}

// ─────────────────────────────────────────────
// POST /admin/settings/max-file-size
// ─────────────────────────────────────────────

/// Submit the maximum share file size form as an admin and return the resulting partial
async fn submit_max_file_size(app: &TestApp, field: &str, field_value: &str) -> String {
    login_as_admin(&app.server, &app.pool).await;
    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post("/admin/settings/max-file-size")
        .add_header(name, value)
        .form(&[(field, field_value)])
        .await;
    response.assert_status_ok();
    response.text()
}

#[tokio::test]
async fn test_settings_page_shows_recommended_and_absolute_max_file_size() {
    let app = TestApp::new().await;
    login_as_admin(&app.server, &app.pool).await;

    let html = app.server.get("/settings").await.text();

    assert!(html.contains("Recommended maximum: 4 MB"));
    assert!(html.contains("Absolute maximum: 512 MB"));
    assert!(!html.contains("above the recommended"));
}

#[tokio::test]
async fn test_update_max_file_size_is_clamped_to_absolute_max() {
    let app = TestApp::new().await;

    submit_max_file_size(&app, "max_file_size_kb", "10485760").await;

    assert_eq!(
        *app.max_file_size_bytes.read().await,
        Some(ABSOLUTE_MAX_FILE_SIZE_BYTES)
    );
    let stored = SettingsRepository::new(app.pool.clone())
        .get_max_file_size_bytes()
        .await
        .unwrap();
    assert_eq!(stored, Some(ABSOLUTE_MAX_FILE_SIZE_BYTES));
}

#[tokio::test]
async fn test_update_max_file_size_above_recommended_is_saved_with_warning() {
    let app = TestApp::new().await;
    let above_recommended = TEST_RECOMMENDED_MAX_FILE_SIZE_BYTES * 2;

    let html = submit_max_file_size(
        &app,
        "max_file_size_kb",
        &(above_recommended / 1024).to_string(),
    )
    .await;

    assert!(html.contains("above the recommended 4 MB"));
    assert_eq!(
        *app.max_file_size_bytes.read().await,
        Some(above_recommended)
    );
}

#[tokio::test]
async fn test_update_max_file_size_automatic() {
    let app = TestApp::new().await;

    let html = submit_max_file_size(&app, "automatic", "on").await;

    assert!(html.contains("4096 KB (automatic)"));
    assert!(!html.contains("above the recommended"));
    assert_eq!(*app.max_file_size_bytes.read().await, None);
}
