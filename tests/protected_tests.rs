mod common;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue};
use common::{
    api_helpers::{create_device_for_user, get_jwt_token},
    auth_helpers::{
        assert_session_active, assert_session_revoked, create_verified_user, extract_csrf_token,
        login, login_from_other_client,
    },
    test_app::{TestApp, TestAppOptions},
};
use fulgur_common::api::{shares::ShareFileResponse, sync::ErrorResponse};
use fulgurant::{
    api_key::hash_api_key_fast,
    db::DbPool,
    db_execute, db_execute_dual, db_fetch_one,
    devices::{DeviceRepository, WEB_DEVICE_NAME, WEB_DEVICE_TYPE},
    shares::{CreateShare, SHARE_VALIDITY_DAYS, ShareRepository},
    verification_code::VerificationCodeRepository,
};
use serde::Serialize;

#[derive(Serialize)]
struct CreateDeviceFormData<'a> {
    name: &'a str,
    device_type: &'a str,
    api_key_lifetime: i64,
}

#[derive(Serialize)]
struct UpdateDeviceFormData<'a> {
    name: &'a str,
    device_type: &'a str,
}

#[derive(Serialize)]
struct RenewDeviceFormData {
    api_key_lifetime: i64,
}

#[derive(Serialize)]
struct WebShareRequestData<'a> {
    destination_device_id: &'a str,
    file_name: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct UpdateNameFormData<'a> {
    first_name: &'a str,
    last_name: &'a str,
}

#[derive(Serialize)]
struct UpdateEmailFormData<'a> {
    email: &'a str,
    current_password: &'a str,
}

#[derive(Serialize)]
struct VerifyEmailChangeFormData<'a> {
    email: &'a str,
    code: &'a str,
}

/// Build the `x-csrf-token` header from a token string
fn csrf_header(token: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("x-csrf-token"),
        HeaderValue::from_str(token).unwrap(),
    )
}

// ─────────────────────────────────────────────
// Fallback 404
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_404_on_unknown_path() {
    let app = TestApp::new().await;

    let response = app.server.get("/nonexistent-path").expect_failure().await;

    response.assert_status(StatusCode::NOT_FOUND);
}

// ─────────────────────────────────────────────
// GET /
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_index_authenticated() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let response = app.server.get("/").await;

    response.assert_status_ok();
    assert!(response.text().contains("csrf-token"));
}

#[tokio::test]
async fn test_index_unauthenticated_redirects() {
    let app = TestApp::new().await;

    let response = app.server.get("/").expect_failure().await;

    response.assert_status(StatusCode::SEE_OTHER);
}

// ─────────────────────────────────────────────
// POST /device/{user_id}/create
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_create_device_success() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "My Laptop",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Your API key is:"));
}

#[tokio::test]
async fn test_created_device_obtains_token_via_fast_hash() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "My Laptop",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .await;
    response.assert_status_ok();
    let body = response.text();
    let api_key = body
        .split("api-key-value\">")
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .expect("the response should display the API key");

    let (stored_fast_hash,) = db_fetch_one!(
        app.pool,
        "SELECT device_key_fast_hash FROM devices WHERE user_id = ?",
        (Option<String>,),
        user_id
    )
    .unwrap();
    assert_eq!(
        stored_fast_hash.as_deref(),
        Some(hash_api_key_fast(api_key).as_str()),
        "the fast hash must be the SHA256 of the raw API key"
    );

    let token = get_jwt_token(&app.server, "user@test.com", api_key).await;
    assert_ne!(token, "");
}

#[tokio::test]
async fn test_create_device_empty_name() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("cannot be empty"));
}

#[tokio::test]
async fn test_create_device_max_reached() {
    let app = TestApp::with_options(TestAppOptions {
        max_devices_per_user: 0,
        ..TestAppOptions::default()
    })
    .await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "My Laptop",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_create_device_limit_enforced_at_boundary() {
    let app = TestApp::with_options(TestAppOptions {
        max_devices_per_user: 1,
        ..TestAppOptions::default()
    })
    .await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    // Seed the single allowed device directly.
    create_device_for_user(&app.pool, user_id, "Existing Device").await;

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "Second Device",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);

    // The transactional check must not have inserted the extra device.
    let device_repo = DeviceRepository::new(app.pool.clone());
    let count = device_repo.count_devices_for_user(user_id).await.unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn test_create_device_for_another_user_forbidden() {
    let app = TestApp::new().await;
    let attacker_id = create_verified_user(&app.pool, "attacker@test.com", "Password123!").await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    assert_ne!(attacker_id, victim_id);

    login(&app.server, "attacker@test.com", "Password123!").await;
    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{victim_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "Stolen Device",
            device_type: "Desktop",
            api_key_lifetime: 365,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);

    let device_repo = DeviceRepository::new(app.pool.clone());
    let victim_devices = device_repo.get_all_for_user(victim_id).await.unwrap();
    assert!(victim_devices.is_empty());
}

// ─────────────────────────────────────────────
// PUT /device/{id}
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_update_device_success() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let (device_uuid, _) = create_device_for_user(&app.pool, user_id, "Old Name").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .put(&format!("/device/{}", device.id))
        .add_header(name, value)
        .form(&UpdateDeviceFormData {
            name: "Updated Device",
            device_type: "Mobile",
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Updated Device"));
}

#[tokio::test]
async fn test_update_device_empty_name() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let (device_uuid, _) = create_device_for_user(&app.pool, user_id, "My Device").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .put(&format!("/device/{}", device.id))
        .add_header(name, value)
        .form(&UpdateDeviceFormData {
            name: "",
            device_type: "Desktop",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("cannot be empty"));
}

#[tokio::test]
async fn test_update_other_users_device_forbidden() {
    let app = TestApp::new().await;
    let attacker_id = create_verified_user(&app.pool, "attacker@test.com", "Password123!").await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    let (victim_device_uuid, _) =
        create_device_for_user(&app.pool, victim_id, "Victim Device").await;

    login(&app.server, "attacker@test.com", "Password123!").await;

    let device_repo = DeviceRepository::new(app.pool.clone());
    let victim_device = device_repo
        .get_by_device_id(&victim_device_uuid)
        .await
        .unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .put(&format!("/device/{}", victim_device.id))
        .add_header(name, value)
        .form(&UpdateDeviceFormData {
            name: "Compromised Device",
            device_type: "Mobile",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
    assert_ne!(attacker_id, victim_id);

    let unchanged_device = device_repo
        .get_by_device_id(&victim_device_uuid)
        .await
        .unwrap();
    assert_eq!(unchanged_device.name, "Victim Device");
    assert_eq!(unchanged_device.device_type, "Desktop");
}

// ─────────────────────────────────────────────
// DELETE /device/{id}
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_delete_device_success() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let (device_uuid, _) = create_device_for_user(&app.pool, user_id, "My Device").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/device/{}", device.id))
        .add_header(name, value)
        .await;

    response.assert_status_ok();
}

#[tokio::test]
async fn test_delete_other_users_device_forbidden() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "attacker@test.com", "Password123!").await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    let (victim_device_uuid, _) =
        create_device_for_user(&app.pool, victim_id, "Victim Device").await;

    login(&app.server, "attacker@test.com", "Password123!").await;

    let device_repo = DeviceRepository::new(app.pool.clone());
    let victim_device = device_repo
        .get_by_device_id(&victim_device_uuid)
        .await
        .unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/device/{}", victim_device.id))
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
    let still_exists = device_repo
        .get_by_device_id(&victim_device_uuid)
        .await
        .unwrap();
    assert_eq!(still_exists.id, victim_device.id);
}

// ─────────────────────────────────────────────
// GET and POST /device/{id}/renew
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_renew_device_extends_expiry_by_lifetime() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let (device_uuid, _) = create_device_for_user(&app.pool, user_id, "My Device").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();
    let renew_path = format!("/device/{}/renew", device.id);

    let form = app.server.get(&renew_path).await;
    form.assert_status_ok();
    assert!(form.text().contains("api_key_lifetime"));

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post(&renew_path)
        .add_header(name, value)
        .form(&RenewDeviceFormData {
            api_key_lifetime: 30,
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("My Device"));
    let renewed = device_repo.get_by_id(device.id).await.unwrap();
    assert_eq!(
        renewed.expires_at - device.expires_at,
        time::Duration::days(30)
    );
}

#[tokio::test]
async fn test_renew_device_rejects_invalid_lifetimes() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let (device_uuid, _) = create_device_for_user(&app.pool, user_id, "My Device").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();
    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    for api_key_lifetime in [-30, 0, 31, i64::MAX] {
        let response = app
            .server
            .post(&format!("/device/{}/renew", device.id))
            .add_header(name.clone(), value.clone())
            .form(&RenewDeviceFormData { api_key_lifetime })
            .expect_failure()
            .await;

        response.assert_status(StatusCode::BAD_REQUEST);
        assert!(response.text().contains("Invalid API key lifetime"));
    }

    let unchanged = device_repo.get_by_id(device.id).await.unwrap();
    assert_eq!(unchanged.expires_at, device.expires_at);
}

#[tokio::test]
async fn test_renew_other_users_device_forbidden() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "attacker@test.com", "Password123!").await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    let (device_uuid, _) = create_device_for_user(&app.pool, victim_id, "Victim Device").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    let device = device_repo.get_by_device_id(&device_uuid).await.unwrap();
    let renew_path = format!("/device/{}/renew", device.id);
    login(&app.server, "attacker@test.com", "Password123!").await;

    let form = app.server.get(&renew_path).expect_failure().await;
    form.assert_status(StatusCode::FORBIDDEN);

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    let response = app
        .server
        .post(&renew_path)
        .add_header(name, value)
        .form(&RenewDeviceFormData {
            api_key_lifetime: 30,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
    let unchanged = device_repo.get_by_id(device.id).await.unwrap();
    assert_eq!(unchanged.expires_at, device.expires_at);
}

// ─────────────────────────────────────────────
// DELETE /share/{id}
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_delete_share_success() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    // Shares require real devices due to the FK constraint on source_device_id
    let (source_uuid, _) = create_device_for_user(&app.pool, user_id, "Source Device").await;
    let share_repo = ShareRepository::new(app.pool.clone());
    let share = share_repo
        .create(
            user_id,
            CreateShare {
                source_device_id: source_uuid.clone(),
                destination_device_id: source_uuid,
                file_name: "test.txt".to_string(),
                content: "test content".to_string(),
                deduplication_hash: None,
            },
            SHARE_VALIDITY_DAYS,
        )
        .await
        .unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/share/{}", share.id))
        .add_header(name, value)
        .await;

    response.assert_status_ok();

    // The row is kept as a historic record: status becomes "deleted" and content is cleared.
    let deleted = share_repo.get_by_id(&share.id).await.unwrap();
    assert_eq!(deleted.status, "deleted");
    assert_eq!(deleted.content, "");
}

#[tokio::test]
async fn test_delete_other_users_share_forbidden() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "attacker@test.com", "Password123!").await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    login(&app.server, "attacker@test.com", "Password123!").await;

    // Shares require existing source/destination devices due to FK constraints.
    let (victim_device_uuid, _) =
        create_device_for_user(&app.pool, victim_id, "Victim Device").await;
    let share_repo = ShareRepository::new(app.pool.clone());
    let share = share_repo
        .create(
            victim_id,
            CreateShare {
                source_device_id: victim_device_uuid.clone(),
                destination_device_id: victim_device_uuid,
                file_name: "secret.txt".to_string(),
                content: "confidential".to_string(),
                deduplication_hash: None,
            },
            SHARE_VALIDITY_DAYS,
        )
        .await
        .unwrap();

    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .delete(&format!("/share/{}", share.id))
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
    let remaining_share = share_repo.get_by_id(&share.id).await.unwrap();
    assert_eq!(remaining_share.id, share.id);
}

// ─────────────────────────────────────────────
// GET /settings
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_settings_page_renders() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let response = app.server.get("/settings").await;

    response.assert_status_ok();
    assert!(response.text().contains("Account Settings"));
}

// ─────────────────────────────────────────────
// POST /settings/update-name
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_update_name_success() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/settings/update-name")
        .add_header(name, value)
        .form(&UpdateNameFormData {
            first_name: "Alice",
            last_name: "Smith",
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Name successfully updated"));
}

#[tokio::test]
async fn test_update_name_empty() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/settings/update-name")
        .add_header(name, value)
        .form(&UpdateNameFormData {
            first_name: "",
            last_name: "Smith",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("cannot be empty"));
}

#[tokio::test]
async fn test_update_name_too_long() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    // MAX_NAME_LEN is 50, so 51 chars triggers the error
    let long_name = "A".repeat(51);

    let response = app
        .server
        .post("/settings/update-name")
        .add_header(name, value)
        .form(&UpdateNameFormData {
            first_name: &long_name,
            last_name: "Smith",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("cannot exceed"));
}

// ─────────────────────────────────────────────
// POST /settings/update-email, /settings/verify-email-change
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_update_email_rejects_wrong_current_password() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/settings/update-email")
        .add_header(name, value)
        .form(&UpdateEmailFormData {
            email: "new@test.com",
            current_password: "WrongPassword1!",
        })
        .await;

    response.assert_status_ok();
    let body = response.text();
    assert!(body.contains("Current password is incorrect"));
    assert!(!body.contains("Check your email"));
    let (pending_codes,) = db_fetch_one!(
        &app.pool,
        "SELECT COUNT(*) FROM verification_codes WHERE email = ?",
        (i64,),
        "new@test.com"
    )
    .unwrap();
    assert_eq!(
        pending_codes, 0,
        "no code may be issued without the password"
    );
}

#[tokio::test]
async fn test_update_email_with_current_password_sends_code() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post("/settings/update-email")
        .add_header(name, value)
        .form(&UpdateEmailFormData {
            email: "new@test.com",
            current_password: "Password123!",
        })
        .await;

    response.assert_status_ok();
    let body = response.text();
    assert!(body.contains("Check your email"));
    assert!(body.contains("new@test.com"));
}

#[tokio::test]
async fn test_verify_email_change_updates_email() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let csrf = extract_csrf_token(&page.text());

    let (name, value) = csrf_header(&csrf);
    app.server
        .post("/settings/update-email")
        .add_header(name, value)
        .form(&UpdateEmailFormData {
            email: "new@test.com",
            current_password: "Password123!",
        })
        .await
        .assert_status_ok();
    replace_email_change_code(&app.pool, "new@test.com", "123456").await;

    let (name, value) = csrf_header(&csrf);
    let response = app
        .server
        .post("/settings/verify-email-change")
        .add_header(name, value)
        .form(&VerifyEmailChangeFormData {
            email: "new@test.com",
            code: "123456",
        })
        .await;

    response.assert_status_ok();
    let body = response.text();
    assert!(body.contains("Email successfully updated"));
    assert!(body.contains("current_password"));
    let (stored_email,) = db_fetch_one!(
        &app.pool,
        "SELECT email FROM users WHERE id = ?",
        (String,),
        user_id
    )
    .unwrap();
    assert_eq!(stored_email, "new@test.com");
}

#[tokio::test]
async fn test_verify_email_change_rejects_code_without_password_step() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    login(&app.server, "victim@test.com", "Password123!").await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    // A valid code for the attacker's address, obtained outside this session
    replace_email_change_code(&app.pool, "attacker@test.com", "123456").await;

    let response = app
        .server
        .post("/settings/verify-email-change")
        .add_header(name, value)
        .form(&VerifyEmailChangeFormData {
            email: "attacker@test.com",
            code: "123456",
        })
        .await;

    response.assert_status_ok();
    assert!(response.text().contains("Please start again"));
    let (stored_email,) = db_fetch_one!(
        &app.pool,
        "SELECT email FROM users WHERE id = ?",
        (String,),
        user_id
    )
    .unwrap();
    assert_eq!(stored_email, "victim@test.com");
}

/// Replace any pending email-change codes for an address with a single known code
///
/// Codes are selected by `created_at` with second precision, so seeding next to a code issued in
/// the same second would be ambiguous.
///
/// ### Arguments
/// - `pool`: The test database pool
/// - `email`: The address the code is issued for
/// - `code`: The plaintext code to seed
async fn replace_email_change_code(pool: &DbPool, email: &str, code: &str) {
    db_execute!(
        pool,
        "DELETE FROM verification_codes WHERE email = ? AND purpose = ?",
        email,
        "email_change"
    )
    .unwrap();
    VerificationCodeRepository::new(pool.clone())
        .create(
            email.to_string(),
            code.to_string(),
            "email_change".to_string(),
        )
        .await
        .unwrap();
}

/// Submit email-change step 1 with the right password and return the response body
async fn post_update_email(app: &TestApp, csrf: &str, email: &str) -> String {
    let (name, value) = csrf_header(csrf);
    app.server
        .post("/settings/update-email")
        .add_header(name, value)
        .form(&UpdateEmailFormData {
            email,
            current_password: "Password123!",
        })
        .await
        .text()
}

/// Submit an email-change verification code and return the response body
async fn post_verify_email_change(app: &TestApp, csrf: &str, email: &str, code: &str) -> String {
    let (name, value) = csrf_header(csrf);
    app.server
        .post("/settings/verify-email-change")
        .add_header(name, value)
        .form(&VerifyEmailChangeFormData { email, code })
        .await
        .text()
}

/// Log in as `user@test.com` with a pending change to `new@test.com` whose code is `123456`
///
/// ### Arguments
/// - `app`: The test application
///
/// ### Returns
/// - `(i32, String)`: The user's ID and the CSRF token of their session
async fn start_email_change(app: &TestApp) -> (i32, String) {
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let page = app.server.get("/settings").await;
    let csrf = extract_csrf_token(&page.text());
    let body = post_update_email(app, &csrf, "new@test.com").await;
    assert!(body.contains("Check your email"));
    replace_email_change_code(&app.pool, "new@test.com", "123456").await;
    (user_id, csrf)
}

/// Read the email address stored for a user
async fn stored_email(pool: &DbPool, user_id: i32) -> String {
    let (email,) = db_fetch_one!(
        pool,
        "SELECT email FROM users WHERE id = ?",
        (String,),
        user_id
    )
    .unwrap();
    email
}

#[tokio::test]
async fn test_update_email_rejects_invalid_or_taken_address() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    create_verified_user(&app.pool, "taken@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let page = app.server.get("/settings").await;
    let csrf = extract_csrf_token(&page.text());

    let invalid = post_update_email(&app, &csrf, "not-an-email").await;
    let taken = post_update_email(&app, &csrf, "Taken@Test.com").await;

    assert!(invalid.contains("Invalid email format"));
    assert!(taken.contains("This email is already registered"));
    let (pending_codes,) =
        db_fetch_one!(app.pool, "SELECT COUNT(*) FROM verification_codes", (i64,)).unwrap();
    assert_eq!(pending_codes, 0);
}

#[tokio::test]
async fn test_verify_email_change_wrong_codes_lock_the_request() {
    let app = TestApp::new().await;
    let (user_id, csrf) = start_email_change(&app).await;

    let first = post_verify_email_change(&app, &csrf, "new@test.com", "000000").await;
    let second = post_verify_email_change(&app, &csrf, "new@test.com", "000000").await;
    let third = post_verify_email_change(&app, &csrf, "new@test.com", "000000").await;
    let correct_but_locked = post_verify_email_change(&app, &csrf, "new@test.com", "123456").await;

    assert!(first.contains("2 attempts remaining"));
    assert!(second.contains("1 attempts remaining"));
    assert!(third.contains("Too many failed attempts"));
    assert!(correct_but_locked.contains("Too many failed attempts"));
    assert_eq!(stored_email(&app.pool, user_id).await, "user@test.com");
}

#[tokio::test]
async fn test_verify_email_change_rejects_expired_code() {
    let app = TestApp::new().await;
    let (user_id, csrf) = start_email_change(&app).await;
    let past = time::OffsetDateTime::now_utc().unix_timestamp() - 60;
    db_execute_dual!(
        app.pool,
        sqlite: "UPDATE verification_codes SET expires_at = ? WHERE email = ?",
        postgres: "UPDATE verification_codes SET expires_at = to_timestamp($1) WHERE email = $2",
        past,
        "new@test.com"
    )
    .unwrap();

    let body = post_verify_email_change(&app, &csrf, "new@test.com", "123456").await;

    assert!(body.contains("Verification code has expired"));
    assert_eq!(stored_email(&app.pool, user_id).await, "user@test.com");
}

#[tokio::test]
async fn test_verify_email_change_rejects_address_taken_since_step_1() {
    let app = TestApp::new().await;
    let (user_id, csrf) = start_email_change(&app).await;
    create_verified_user(&app.pool, "new@test.com", "Password123!").await;

    let body = post_verify_email_change(&app, &csrf, "new@test.com", "123456").await;

    assert!(body.contains("This email is already registered"));
    assert_eq!(stored_email(&app.pool, user_id).await, "user@test.com");
}

// ─────────────────────────────────────────────
// POST /settings/sign-out-everywhere
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_sign_out_everywhere_keeps_current_session_and_other_users() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    create_verified_user(&app.pool, "bystander@test.com", "Password123!").await;
    let other_browser = login_from_other_client(&app.server, "user@test.com", "Password123!").await;
    let bystander =
        login_from_other_client(&app.server, "bystander@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    assert_session_active(&app.server, &other_browser).await;

    let page = app.server.get("/settings").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));
    app.server
        .post("/settings/sign-out-everywhere")
        .add_header(name, value)
        .await
        .assert_status_ok();

    assert_session_revoked(&app.server, &other_browser).await;
    assert_session_active(&app.server, &bystander).await;
    app.server.get("/settings").await.assert_status_ok();
}

// ─────────────────────────────────────────────
// GET /share/new
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_new_share_page_requires_auth() {
    let app = TestApp::new().await;

    let response = app.server.get("/share/new").expect_failure().await;

    response.assert_status(StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn test_new_share_page_lists_devices_and_limit() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let (synced_id, _) = create_device_for_user(&app.pool, user_id, "Synced laptop").await;
    create_device_for_user(&app.pool, user_id, "Fresh tower").await;
    let device_repo = DeviceRepository::new(app.pool.clone());
    device_repo
        .update_public_key(&synced_id, "age1testpublickey".to_string())
        .await
        .unwrap();

    let response = app.server.get("/share/new").await;

    response.assert_status_ok();
    let html = response.text();
    assert!(html.contains("Send a file to your devices"));
    assert!(html.contains("data-max-bytes=\"1048576\""));
    assert!(html.contains("up to 1 MB"));
    assert!(html.contains("Synced laptop"));
    assert!(html.contains("data-public-key=\"age1testpublickey\""));
    assert!(html.contains("Fresh tower"));
    assert!(html.contains("Sync from Fulgur first"));
}

#[tokio::test]
async fn test_dashboard_has_new_share_button() {
    let app = TestApp::new().await;
    create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;

    let response = app.server.get("/").await;

    response.assert_status_ok();
    assert!(response.text().contains("href=\"/share/new\""));
}

// ─────────────────────────────────────────────
// POST /share
// ─────────────────────────────────────────────

/// Create a user with a synced device and log in, returning the ids and CSRF header
async fn setup_web_share_user(app: &TestApp) -> (i32, String, (HeaderName, HeaderValue)) {
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let (device_id, _) = create_device_for_user(&app.pool, user_id, "Laptop").await;
    DeviceRepository::new(app.pool.clone())
        .update_public_key(&device_id, "age1testpublickey".to_string())
        .await
        .unwrap();
    let page = app.server.get("/share/new").await;
    let csrf = csrf_header(&extract_csrf_token(&page.text()));
    (user_id, device_id, csrf)
}

#[tokio::test]
async fn test_create_web_share_success() {
    let app = TestApp::new().await;
    let (user_id, device_id, (name, value)) = setup_web_share_user(&app).await;

    let response = app
        .server
        .post("/share")
        .add_header(name.clone(), value.clone())
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .await;

    response.assert_status_ok();
    let body: ShareFileResponse = response.json();
    assert!(body.message.contains("successfully"));
    assert_ne!(body.expiration_date, "");

    let device_repo = DeviceRepository::new(app.pool.clone());
    let web_device = device_repo.get_web_device(user_id).await.unwrap().unwrap();
    assert_eq!(web_device.device_type, WEB_DEVICE_TYPE);
    assert_eq!(web_device.name, WEB_DEVICE_NAME);
    assert!(web_device.is_expired());
    assert!(web_device.public_key.is_none());

    let shares = ShareRepository::new(app.pool.clone())
        .get_available_for_user(user_id)
        .await
        .unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].source_device_id, web_device.device_id);
    assert_eq!(shares[0].destination_device_id, device_id);
    assert_eq!(shares[0].file_name, "notes.md");
    assert_eq!(shares[0].content, "ciphertext-base64");

    // A second share reuses the same web device instead of creating another one
    app.server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "second.txt",
            content: "more-ciphertext",
        })
        .await
        .assert_status_ok();
    let count = db_fetch_one!(
        app.pool,
        "SELECT COUNT(*) FROM devices WHERE user_id = ? AND device_type = ?",
        (i64,),
        user_id,
        WEB_DEVICE_TYPE
    )
    .unwrap();
    assert_eq!(count.0, 1);
}

#[tokio::test]
async fn test_web_device_hidden_from_dashboard_but_named_in_shares() {
    let app = TestApp::new().await;
    let (user_id, device_id, (name, value)) = setup_web_share_user(&app).await;
    app.server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .await
        .assert_status_ok();

    let html = app.server.get("/").await.text();

    let device_repo = DeviceRepository::new(app.pool.clone());
    let web_device = device_repo.get_web_device(user_id).await.unwrap().unwrap();
    assert!(!html.contains(&format!("id=\"device-{}\"", web_device.id)));
    assert_eq!(
        device_repo.get_all_for_user(user_id).await.unwrap().len(),
        1
    );
    assert_eq!(
        device_repo.count_devices_for_user(user_id).await.unwrap(),
        1
    );
    // The share row shows the web device as its source instead of "Unknown"
    assert!(html.contains("<td>Web</td>"));
    assert!(!html.contains("<td>Unknown</td>"));
}

#[tokio::test]
async fn test_create_web_share_rejects_unsynced_device() {
    let app = TestApp::new().await;
    let (user_id, _, (name, value)) = setup_web_share_user(&app).await;
    let (unsynced_id, _) = create_device_for_user(&app.pool, user_id, "Fresh tower").await;

    let response = app
        .server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &unsynced_id,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: ErrorResponse = response.json();
    assert!(body.error.contains("never synced"));
}

#[tokio::test]
async fn test_create_web_share_rejects_other_users_device() {
    let app = TestApp::new().await;
    let (_, _, (name, value)) = setup_web_share_user(&app).await;
    let victim_id = create_verified_user(&app.pool, "victim@test.com", "Password123!").await;
    let (victim_device, _) = create_device_for_user(&app.pool, victim_id, "Victim").await;
    DeviceRepository::new(app.pool.clone())
        .update_public_key(&victim_device, "age1victimkey".to_string())
        .await
        .unwrap();

    let response = app
        .server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &victim_device,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_create_web_share_rejects_oversized_content() {
    let app = TestApp::new().await;
    let (_, device_id, (name, value)) = setup_web_share_user(&app).await;
    let content = "A".repeat(1_048_577);

    let response = app
        .server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "big.txt",
            content: &content,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: ErrorResponse = response.json();
    assert!(body.error.contains("exceeds the server limit"));
}

#[tokio::test]
async fn test_create_web_share_rejects_invalid_file_name() {
    let app = TestApp::new().await;
    let (_, device_id, (name, value)) = setup_web_share_user(&app).await;

    let response = app
        .server
        .post("/share")
        .add_header(name, value)
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "../etc/passwd",
            content: "ciphertext-base64",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: ErrorResponse = response.json();
    assert!(body.error.contains("File name"));
}

#[tokio::test]
async fn test_create_web_share_requires_csrf() {
    let app = TestApp::new().await;
    let (_, device_id, _) = setup_web_share_user(&app).await;

    let response = app
        .server
        .post("/share")
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .expect_failure()
        .await;

    assert!(response.status_code().is_client_error());
}

// ─────────────────────────────────────────────
// Reserved device type
// ─────────────────────────────────────────────

#[tokio::test]
async fn test_create_device_rejects_reserved_type() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "Sneaky",
            device_type: "Web",
            api_key_lifetime: 30,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("reserved"));
}

#[tokio::test]
async fn test_create_device_rejects_reserved_name() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .post(&format!("/device/{user_id}/create"))
        .add_header(name, value)
        .form(&CreateDeviceFormData {
            name: "web",
            device_type: "Laptop",
            api_key_lifetime: 30,
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("name is reserved"));
}

#[tokio::test]
async fn test_update_device_rejects_reserved_name() {
    let app = TestApp::new().await;
    let user_id = create_verified_user(&app.pool, "user@test.com", "Password123!").await;
    login(&app.server, "user@test.com", "Password123!").await;
    create_device_for_user(&app.pool, user_id, "Laptop").await;
    let device = DeviceRepository::new(app.pool.clone())
        .get_all_for_user(user_id)
        .await
        .unwrap()
        .remove(0);
    let page = app.server.get("/").await;
    let (name, value) = csrf_header(&extract_csrf_token(&page.text()));

    let response = app
        .server
        .put(&format!("/device/{}", device.id))
        .add_header(name, value)
        .form(&UpdateDeviceFormData {
            name: "WEB",
            device_type: "Laptop",
        })
        .expect_failure()
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    assert!(response.text().contains("name is reserved"));
}

#[tokio::test]
async fn test_web_device_cannot_be_managed() {
    let app = TestApp::new().await;
    let (user_id, device_id, (name, value)) = setup_web_share_user(&app).await;
    app.server
        .post("/share")
        .add_header(name.clone(), value.clone())
        .json(&WebShareRequestData {
            destination_device_id: &device_id,
            file_name: "notes.md",
            content: "ciphertext-base64",
        })
        .await
        .assert_status_ok();
    let web_device = DeviceRepository::new(app.pool.clone())
        .get_web_device(user_id)
        .await
        .unwrap()
        .unwrap();

    let response = app
        .server
        .delete(&format!("/device/{}", web_device.id))
        .add_header(name, value)
        .expect_failure()
        .await;

    response.assert_status(StatusCode::NOT_FOUND);
}
