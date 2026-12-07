// src/api/handlers.rs
use crate::{
    age_recipient::validate_age_recipient,
    api::sse::{ChannelTag, ShareNotification},
    devices::Device,
    handlers::AppState,
    shares::{CreateShare, Share},
    utils::normalize_email,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use fulgur_common::api::{
    devices::{DeviceResponse, DevicesResponse},
    shares::{ShareFilePayload, ShareFileResponse, SharedFileResponse},
    sync::{
        AccessTokenResponse, BeginResponse, BeginV2Response, ErrorResponse,
        InitialSynchronizationPayload, PingResponse,
    },
};
use std::collections::HashMap;
use time::{Duration, OffsetDateTime};

use super::middleware::AuthenticatedUser;

/// GET /api/ping - Simple health check endpoint
///
/// ### Returns
/// - `Json(PingResponse)`: The response containing the status of the server
pub async fn ping() -> Json<PingResponse> {
    Json(PingResponse { ok: true })
}

impl From<Device> for DeviceResponse {
    /// Convert a Device to a `DeviceResponse`
    ///
    /// ### Arguments
    /// - `device`: The Device to convert
    ///
    /// ### Returns
    /// - `DeviceResponse`: The `DeviceResponse`
    fn from(device: Device) -> Self {
        let created_at = device.get_created_at_formatted();
        let expires_at = device.get_expires_at_formatted();
        Self {
            id: device.device_id,
            name: device.name,
            device_type: device.device_type,
            public_key: device.public_key,
            created_at,
            expires_at,
        }
    }
}

/// GET /api/devices - Returns all devices for the authenticated user, excluding the one used for authentication
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
///
/// ### Returns
/// - `Ok(Json(DevicesResponse))`: The response wrapping the devices list and the server maximum share file size
/// - `Err((StatusCode, Json(ErrorResponse)))`: The error response if the devices retrieval fails
pub async fn get_devices(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
) -> Result<Json<DevicesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let devices: Vec<Device> = match state
        .device_repository
        .get_all_for_user(auth_user.user.id)
        .await
    {
        Ok(devices) => devices
            .into_iter()
            .filter(|device| device.device_id != auth_user.device_id)
            .collect(),
        Err(e) => {
            tracing::error!("Database error getting devices: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ));
        }
    };
    let device_responses: Vec<DeviceResponse> =
        devices.into_iter().map(DeviceResponse::from).collect();
    let max_file_size_bytes = *state.max_file_size_bytes.read().await;
    Ok(Json(DevicesResponse {
        devices: device_responses,
        max_file_size_bytes,
    }))
}

/// POST /api/share - Create a new share for a destination device
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `payload`: The payload containing the file content, file name, and destination device
///
/// ### Returns
/// - `Ok(Json(ShareFileResponse))`: The response containing the share
/// - `Err((StatusCode, Json(ErrorResponse)))`: The error response if the share creation fails or if the file size exceeds the maximum allowed size
pub async fn share_file(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Json(payload): Json<ShareFilePayload>,
) -> Result<Json<ShareFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    let file_size = payload.content.len();
    if let Some(max_size) = *state.max_file_size_bytes.read().await
        && file_size > max_size as usize
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ErrorResponse {
                error: format!("File size ({file_size} bytes) exceeds maximum of {max_size} bytes"),
            }),
        ));
    }
    if !crate::utils::is_valid_file_name(&payload.file_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "File name is empty, too long, or contains invalid characters".to_string(),
            }),
        ));
    }
    if let Some(ref deduplication_hash) = payload.deduplication_hash
        && !crate::utils::is_valid_deduplication_hash(deduplication_hash)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Deduplication hash is empty, too long, or not hexadecimal".to_string(),
            }),
        ));
    }
    if payload.device_id.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "A destination device is required".to_string(),
            }),
        ));
    }
    if payload.device_id == auth_user.device_id {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Source and destination devices must be different".to_string(),
            }),
        ));
    }
    let destination_device = match state
        .device_repository
        .get_by_device_id(&payload.device_id)
        .await
    {
        Ok(device) => device,
        Err(sqlx::Error::RowNotFound) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Destination device does not exist".to_string(),
                }),
            ));
        }
        Err(e) => {
            tracing::error!(
                "Error loading destination device {}: {:?}",
                payload.device_id,
                e
            );
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ));
        }
    };
    if destination_device.user_id != auth_user.user.id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Destination device does not belong to the authenticated user".to_string(),
            }),
        ));
    }

    let create_share = CreateShare {
        source_device_id: auth_user.device_id.clone(),
        destination_device_id: payload.device_id.clone(),
        file_name: payload.file_name.clone(),
        content: payload.content.clone(),
        deduplication_hash: payload.deduplication_hash.clone(),
    };
    let share = match state
        .share_repository
        .create(auth_user.user.id, create_share, state.share_validity_days)
        .await
    {
        Ok(share) => {
            tracing::info!(
                "Created new share {} for user {} for device {}",
                share.id,
                auth_user.user.id,
                payload.device_id
            );
            share
        }
        Err(e) => {
            tracing::error!("Error creating share: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create share".to_string(),
                }),
            ));
        }
    };
    let notification = ShareNotification {
        share_id: share.id.clone(),
    };
    let tag = ChannelTag::DeviceId(share.destination_device_id.clone());
    state.sse_manager.send_by_tag(&tag, notification).await;
    tracing::info!(
        share_id = ?share.id,
        device_id = ?share.destination_device_id,
        "Share notification sent via SSE"
    );
    if let Err(e) = state
        .user_repository
        .increment_shares(auth_user.user.id)
        .await
    {
        tracing::error!("Failed to increment shares count: {}", e);
    }
    let date_format =
        time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").unwrap();
    Ok(Json(ShareFileResponse {
        message: "Share created successfully".to_string(),
        expiration_date: share.expires_at.format(&date_format).unwrap_or_default(),
    }))
}

impl From<Share> for SharedFileResponse {
    /// Converts a Share to a `SharedFileResponse`
    ///
    /// ### Arguments
    /// `share`: The Share to convert
    ///
    /// ### Returns
    /// - `SharedFileResponse`: The `SharedFileResponse`
    fn from(share: Share) -> Self {
        Self {
            id: share.id,
            source_device_id: share.source_device_id,
            file_name: share.file_name,
            file_size: share.file_size,
            content: share.content,
            created_at: share
                .created_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            expires_at: share
                .expires_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            source_device_name: None,
        }
    }
}

/// Resolve the display name of the device that sent a share
///
/// ### Arguments
/// - `state`: The state of the application
/// - `source_device_id`: The public ID of the sending device
///
/// ### Returns
/// - `Some(String)`: The sending device name
/// - `None`: The device no longer exists or could not be read
async fn resolve_source_device_name(state: &AppState, source_device_id: &str) -> Option<String> {
    match state
        .device_repository
        .get_by_device_id(source_device_id)
        .await
    {
        Ok(device) => Some(device.name),
        Err(e) => {
            tracing::warn!(
                "Could not resolve the name of source device {}: {:?}",
                source_device_id,
                e
            );
            None
        }
    }
}

/// Convert a share to a `SharedFileResponse` that includes the sending device name
///
/// ### Arguments
/// - `state`: The state of the application
/// - `share`: The share to convert
///
/// ### Returns
/// - `SharedFileResponse`: The response, with `source_device_name` set when the sender is known
async fn shared_file_response(state: &AppState, share: Share) -> SharedFileResponse {
    let source_device_name = resolve_source_device_name(state, &share.source_device_id).await;
    SharedFileResponse {
        source_device_name,
        ..SharedFileResponse::from(share)
    }
}

/// Convert shares to `SharedFileResponse`s, resolving each distinct sending device once
///
/// ### Arguments
/// - `state`: The state of the application
/// - `shares`: The shares to convert
///
/// ### Returns
/// - `Vec<SharedFileResponse>`: The responses, in the same order as `shares`
async fn shared_file_responses(state: &AppState, shares: Vec<Share>) -> Vec<SharedFileResponse> {
    let mut names: HashMap<String, Option<String>> = HashMap::new();
    let mut responses = Vec::with_capacity(shares.len());
    for share in shares {
        let source_device_name = if let Some(name) = names.get(&share.source_device_id) {
            name.clone()
        } else {
            let name = resolve_source_device_name(state, &share.source_device_id).await;
            names.insert(share.source_device_id.clone(), name.clone());
            name
        };
        responses.push(SharedFileResponse {
            source_device_name,
            ..SharedFileResponse::from(share)
        });
    }
    responses
}

/// GET /api/shares - Returns all pending shares for the authenticated device
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
///
/// ### Returns
/// - `Ok(Json(Vec<SharedFileResponse>))`: The response containing the shares
/// - `Err((StatusCode, Json(ErrorResponse)))`: The error response if the shares retrieval fails
pub async fn get_shares(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
) -> Result<Json<Vec<SharedFileResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match state
        .share_repository
        .consume_shares_for_device(&auth_user.device_id)
        .await
    {
        Ok(shares) => {
            tracing::info!(
                "Retrieved {} shares for device {} (user: {})",
                shares.len(),
                auth_user.device_id,
                auth_user.user.id
            );
            let share_infos = shared_file_responses(&state, shares).await;
            Ok(Json(share_infos))
        }
        Err(e) => {
            tracing::error!("Error getting shares for device: {:?}", e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to retrieve shares".to_string(),
                }),
            ))
        }
    }
}

/// GET /api/shares/:id - Retrieve a single pending share by ID for the authenticated device and delete it
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `id`: The share ID (from the URL path)
///
/// ### Returns
/// - `Ok(Json(SharedFileResponse))`: The share content
/// - `Err((StatusCode::NOT_FOUND, ...))`: No matching non-expired share for this device
/// - `Err((StatusCode::INTERNAL_SERVER_ERROR, ...))`: Database error
pub async fn get_share(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(id): Path<String>,
) -> Result<Json<SharedFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state
        .share_repository
        .consume_share_for_device(&id, &auth_user.device_id)
        .await
    {
        Ok(Some(share)) => {
            tracing::info!(
                "Retrieved share {} for device {} (user: {})",
                share.id,
                auth_user.device_id,
                auth_user.user.id
            );
            Ok(Json(shared_file_response(&state, share).await))
        }
        Ok(None) => {
            tracing::warn!(
                "Share {} not found for device {} (user: {})",
                id,
                auth_user.device_id,
                auth_user.user.id
            );
            Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Share not found".to_string(),
                }),
            ))
        }
        Err(e) => {
            tracing::error!("Error getting share {}: {:?}", id, e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to retrieve share".to_string(),
                }),
            ))
        }
    }
}

/// GET /api/v2/shares/:id - Retrieve a single available share by ID
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `id`: The share ID (from the URL path)
///
/// ### Returns
/// - `Ok(Json(SharedFileResponse))`: The share content, left intact server-side
/// - `Err((StatusCode::NOT_FOUND, ...))`: No matching available share for this device
/// - `Err((StatusCode::INTERNAL_SERVER_ERROR, ...))`: Database error
pub async fn get_share_v2(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(id): Path<String>,
) -> Result<Json<SharedFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state
        .share_repository
        .peek_available_share_for_device(&id, &auth_user.device_id)
        .await
    {
        Ok(Some(share)) => {
            tracing::info!(
                "Served share {} (without consuming) for device {} (user: {})",
                share.id,
                auth_user.device_id,
                auth_user.user.id
            );
            Ok(Json(shared_file_response(&state, share).await))
        }
        Ok(None) => {
            tracing::warn!(
                "Share {} not found for device {} (user: {})",
                id,
                auth_user.device_id,
                auth_user.user.id
            );
            Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Share not found".to_string(),
                }),
            ))
        }
        Err(e) => {
            tracing::error!("Error getting share {}: {:?}", id, e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to retrieve share".to_string(),
                }),
            ))
        }
    }
}

/// POST /api/v2/shares/:id/successful - Acknowledge a successful download and consume the share
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `id`: The share ID (from the URL path)
///
/// ### Returns
/// - `Ok(StatusCode::NO_CONTENT)`: The share was marked as downloaded
/// - `Err((StatusCode::NOT_FOUND, ...))`: No matching available share for this device
/// - `Err((StatusCode::INTERNAL_SERVER_ERROR, ...))`: Database error
pub async fn share_successful(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state
        .share_repository
        .mark_downloaded(&id, &auth_user.device_id)
        .await
    {
        Ok(true) => {
            tracing::info!(
                "Share {} acknowledged as downloaded by device {} (user: {})",
                id,
                auth_user.device_id,
                auth_user.user.id
            );
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => {
            tracing::warn!(
                "Share {} not available to acknowledge for device {} (user: {})",
                id,
                auth_user.device_id,
                auth_user.user.id
            );
            Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Share not found".to_string(),
                }),
            ))
        }
        Err(e) => {
            tracing::error!("Error acknowledging share {}: {:?}", id, e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to acknowledge share".to_string(),
                }),
            ))
        }
    }
}

/// Validate and store the calling device's age public key, if the client sent one
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user owning the device
/// - `public_key`: The uploaded age recipient (empty means "no update")
///
/// ### Returns
/// - `Ok(())`: The key was empty, or valid and stored
/// - `Err((StatusCode::BAD_REQUEST, _))`: The key is not a supported age recipient
/// - `Err((StatusCode::INTERNAL_SERVER_ERROR, _))`: The key could not be stored
async fn store_device_public_key(
    state: &AppState,
    auth_user: &AuthenticatedUser,
    public_key: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if public_key.is_empty() {
        return Ok(());
    }
    let kind = validate_age_recipient(public_key).map_err(|reason| {
        tracing::warn!(
            device_id = %auth_user.device_id,
            user_id = auth_user.user.id,
            key_len = public_key.len(),
            "Rejected device public key: {reason}"
        );
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid public key: expected an age X25519 (age1...) or post-quantum hybrid (age1pq1...) recipient".to_string(),
            }),
        )
    })?;
    if let Err(e) = state
        .device_repository
        .update_public_key(&auth_user.device_id, public_key.to_string())
        .await
    {
        tracing::error!(
            "Failed to update public key for device {}: {}",
            auth_user.device_id,
            e
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to update public key".to_string(),
            }),
        ));
    }
    tracing::debug!(
        "Updated {:?} public key for device {} (user: {})",
        kind,
        auth_user.device_id,
        auth_user.user.id
    );
    Ok(())
}

/// POST /api/begin - Initial synchronization endpoint that updates the device's age public key and returns pending shares
///
/// ### Deprecated
/// Use `POST /api/v2/begin` instead.
///
/// ### Description
/// This endpoint is called during app startup to:
/// 1. Update the device's age public key (if provided)
/// 2. Update user's last activity timestamp
/// 3. Return pending shares for the device
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `payload`: The initial synchronization payload containing the device's age public key
///
/// ### Returns
/// - `Ok(Json(BeginResponse))`: The response containing the device name and pending shares
/// - `Err((StatusCode, Json(ErrorResponse)))`: The error response if the operation fails
#[deprecated(
    note = "Use `begin_v2` (POST /api/v2/begin) instead. This endpoint will be removed in a future release."
)]
pub async fn begin(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Json(payload): Json<InitialSynchronizationPayload>,
) -> Result<Json<BeginResponse>, (StatusCode, Json<ErrorResponse>)> {
    tracing::warn!(
        device_id = %auth_user.device_id,
        user_id = auth_user.user.id,
        "Deprecated endpoint POST /api/begin called; client should migrate to POST /api/v2/begin"
    );
    store_device_public_key(&state, &auth_user, &payload.public_key).await?;
    if let Err(e) = state
        .user_repository
        .update_last_activity(auth_user.user.id)
        .await
    {
        tracing::error!("Failed to update last_activity: {}", e);
    }
    let shares: Vec<SharedFileResponse> = match state
        .share_repository
        .consume_shares_for_device(&auth_user.device_id)
        .await
    {
        Ok(shares) => shares.into_iter().map(SharedFileResponse::from).collect(),
        Err(e) => {
            tracing::error!("Error getting shares for device: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to retrieve shares".to_string(),
                }),
            ));
        }
    };
    tracing::info!(
        "Begin session for device {}: {} pending shares",
        auth_user.device_id,
        shares.len()
    );
    let max_file_size_bytes = *state.max_file_size_bytes.read().await;
    Ok(Json(BeginResponse {
        device_name: auth_user.device_name,
        shares,
        max_file_size_bytes,
    }))
}

/// POST /api/v2/begin - Initial synchronization endpoint (v2) that signals pending share availability
///
/// ### Description
/// Variant of `/api/begin` that does not return share payloads. It performs the same
/// session warm-up as v1:
/// 1. Update the device's age public key (if provided)
/// 2. Update the user's last activity timestamp
/// 3. Return the IDs of pending non-expired shares for the device, without deleting them
///
/// The client is expected to call `GET /api/shares` to actually retrieve and consume the shares
/// when `share_ids` is non-empty (or when an SSE share notification arrives).
///
/// ### Arguments
/// - `state`: The state of the application
/// - `auth_user`: The authenticated user
/// - `payload`: The initial synchronization payload containing the device's age public key
///
/// ### Returns
/// - `Ok(Json(BeginV2Response))`: The device name, pending share IDs, and max file size
/// - `Err((StatusCode, Json(ErrorResponse)))`: The error response if the operation fails
pub async fn begin_v2(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Json(payload): Json<InitialSynchronizationPayload>,
) -> Result<Json<BeginV2Response>, (StatusCode, Json<ErrorResponse>)> {
    store_device_public_key(&state, &auth_user, &payload.public_key).await?;
    if let Err(e) = state
        .user_repository
        .update_last_activity(auth_user.user.id)
        .await
    {
        tracing::error!("Failed to update last_activity: {}", e);
    }
    let share_ids = match state
        .share_repository
        .list_share_ids_for_device(&auth_user.device_id)
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!("Error listing share ids for device: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to retrieve share ids".to_string(),
                }),
            ));
        }
    };
    tracing::info!(
        "Begin v2 session for device {}: {} pending shares",
        auth_user.device_id,
        share_ids.len()
    );
    let max_file_size_bytes = *state.max_file_size_bytes.read().await;
    Ok(Json(BeginV2Response {
        device_name: auth_user.device_name,
        share_ids,
        max_file_size_bytes,
        min_fulgur_version: Some(crate::MIN_FULGUR_VERSION.to_string()),
    }))
}

/// POST /api/token - Obtain a JWT access token using device key
///
/// ### Arguments
/// - `state`: The state of the application
/// - `headers`: Request headers containing email (`X-User-Email`) and device key (`Authorization`)
///
/// ### Returns
/// - `Ok(Json(AccessTokenResponse))`: The JWT access token with expiry information
/// - `Err((StatusCode, Json(ErrorResponse)))`: Authentication error or server error
pub async fn obtain_access_token(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<AccessTokenResponse>, (StatusCode, Json<ErrorResponse>)> {
    let email = headers
        .get("X-User-Email")
        .and_then(|v| v.to_str().ok())
        .map(normalize_email)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Missing X-User-Email header".to_string(),
                }),
            )
        })?;
    let auth_header = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Missing Authorization header".to_string(),
                }),
            )
        })?;
    let device_key = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Invalid Authorization header format. Expected: Bearer <device_key>"
                        .to_string(),
                }),
            )
        })?
        .trim();
    let user = match state.user_repository.get_by_email(email.clone()).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            tracing::warn!("Token request for non-existent user");
            crate::api_key::dummy_verify_api_key().await;
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Invalid credentials".to_string(),
                }),
            ));
        }
        Err(e) => {
            tracing::error!("Database error getting user for token: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ));
        }
    };

    let fast_hash = crate::api_key::hash_api_key_fast(device_key);
    let mut authenticated_device = None;
    match state.device_repository.get_by_fast_hash(&fast_hash).await {
        Ok(Some(device)) => {
            match crate::api_key::verify_api_key(device_key, &device.device_key).await {
                Ok(true) if device.user_id == user.id => {
                    authenticated_device = Some((device.device_id.clone(), device.name.clone()));
                    tracing::debug!(
                        "Access token requested for user {} with device {} (fast path)",
                        user.id,
                        device.device_id
                    );
                }
                Ok(true) => {
                    tracing::warn!(
                        "Fast hash matched but user_id mismatch: device user {}, requesting user {}",
                        device.user_id,
                        user.id
                    );
                }
                Ok(false) => {
                    tracing::warn!("Fast hash matched but Argon2 failed - possible hash collision");
                }
                Err(e) => {
                    tracing::error!("Error verifying device key after fast hash match: {:?}", e);
                }
            }
        }
        Ok(None) => {
            tracing::debug!("No fast hash match for user {} - trying slow path", user.id);
            let devices = match state.device_repository.get_all_for_user(user.id).await {
                Ok(devices) => devices,
                Err(e) => {
                    tracing::error!("Database error getting devices: {:?}", e);
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Internal server error".to_string(),
                        }),
                    ));
                }
            };
            // Devices with a fast hash would have matched above, so only legacy rows can
            // still hold this key. A dummy verification keeps the cost constant when there are none.
            let legacy_devices: Vec<_> = devices
                .iter()
                .filter(|device| device.device_key_fast_hash.is_none())
                .collect();
            if legacy_devices.is_empty() {
                crate::api_key::dummy_verify_api_key().await;
            }
            for device in legacy_devices {
                match crate::api_key::verify_api_key(device_key, &device.device_key).await {
                    Ok(true) => {
                        authenticated_device =
                            Some((device.device_id.clone(), device.name.clone()));
                        tracing::info!(
                            "Access token for user {} device {} (slow path - populating fast hash)",
                            user.id,
                            device.device_id
                        );
                        if let Err(e) = state
                            .device_repository
                            .update_fast_hash(device.id, fast_hash.clone())
                            .await
                        {
                            tracing::error!(
                                "Failed to populate fast hash for device {}: {:?}",
                                device.id,
                                e
                            );
                        } else {
                            tracing::info!("Populated fast hash for device {}", device.id);
                        }
                        break;
                    }
                    Ok(false) => (),
                    Err(e) => {
                        tracing::error!("Error verifying device key: {:?}", e);
                    }
                }
            }
        }
        Err(e) => {
            tracing::error!("Database error looking up device by fast hash: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ));
        }
    }
    let (device_id, device_name) = authenticated_device.ok_or_else(|| {
        tracing::warn!("Invalid device key for user {}", user.id);
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid credentials".to_string(),
            }),
        )
    })?;

    if !user.email_verified {
        tracing::warn!("Token request for unverified user {}", user.id);
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Email not verified".to_string(),
            }),
        ));
    }
    let access_token = match crate::access_token::generate_access_token(
        user.id,
        device_id.clone(),
        device_name.clone(),
        &state.jwt_secret,
        state.jwt_expiry_seconds,
    ) {
        Ok(token) => token,
        Err(e) => {
            tracing::error!("Failed to generate access token: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to generate access token".to_string(),
                }),
            ));
        }
    };
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(state.jwt_expiry_seconds);
    let expires_at_str = expires_at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    tracing::info!(
        "Access token issued for user {} (device: {}, expires: {})",
        user.id,
        device_id,
        expires_at_str
    );
    Ok(Json(AccessTokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.jwt_expiry_seconds,
        expires_at: expires_at_str,
    }))
}
