use crate::{
    devices::Device,
    settings::{ABSOLUTE_MAX_FILE_SIZE_BYTES, effective_max_file_size},
    shares::DisplayShare,
    users::{DisplayUser, User},
    utils::format_bytes,
};
use askama::Template;

/// User context for templates - represents the authenticated user (if any)
#[derive(Debug, Clone)]
pub struct UserContext {
    pub user_id: i32,
    pub first_name: String,
    pub role: String,
    pub shares: i32,
}

impl UserContext {
    /// Create a new `UserContext`
    ///
    /// ### Arguments
    /// - `user_id`: The ID of the user
    /// - `first_name`: The first name of the user
    /// - `role`: The role of the user
    ///
    /// ### Returns
    /// - `UserContext`: The `UserContext`
    pub fn new(user_id: i32, first_name: String, role: String, shares: i32) -> Self {
        Self {
            user_id,
            first_name,
            role,
            shares,
        }
    }

    /// Check if the user is an admin
    ///
    /// ### Returns
    /// - `True` if the user is an admin, `False` otherwise
    pub fn is_admin(&self) -> bool {
        self.role == "Admin"
    }
}

impl From<&User> for UserContext {
    /// Convert a User reference into a `UserContext`
    ///
    /// ### Arguments
    /// - `user`: The User to convert
    ///
    /// ### Returns
    /// - `UserContext`: The `UserContext`
    fn from(user: &User) -> Self {
        Self::new(
            user.id,
            user.first_name.clone(),
            user.role.clone(),
            user.shares,
        )
    }
}

/// Main page template
#[derive(Template)]
#[template(path = "index.html")]
pub struct IndexTemplate {
    pub devices: Vec<Device>,
    pub max_devices_per_user: Option<i32>,
    pub shares: Vec<DisplayShare>,
    pub user: UserContext,
    pub csrf_token: String,
}

/// New share page template: send a file from the browser to a device
#[derive(Template)]
#[template(path = "new_share.html")]
pub struct NewShareTemplate {
    pub devices: Vec<Device>,
    /// Effective server share size limit in bytes
    pub max_file_size_bytes: u64,
    /// Human-readable form of `max_file_size_bytes`
    pub max_file_size_display: String,
    pub share_validity_days: i64,
    pub user: UserContext,
    pub csrf_token: String,
}

/// Individual device row template (for HTMX updates)
#[derive(Template)]
#[template(path = "partials/devices/device_row.html")]
pub struct DeviceRowTemplate {
    pub device: Device,
}

/// Error message template
#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorTemplate {
    pub title: String,
    pub message: String,
    pub link: Option<String>,
    pub link_text: Option<String>,
}

/// Edit form template (for HTMX inline editing)
#[derive(Template)]
#[template(path = "partials/devices/device_edit_form.html")]
pub struct DeviceEditFormTemplate {
    pub device: Device,
}

/// Inline edit form template (for HTMX inline editing)
#[derive(Template)]
#[template(path = "partials/devices/inline_edit_form.html")]
pub struct InlineEditFormTemplate {
    pub device: Device,
}

/// Inline renew form template (for HTMX inline renewing)
#[derive(Template)]
#[template(path = "partials/devices/inline_renew_form.html")]
pub struct InlineRenewFormTemplate {
    pub device: Device,
}

/// Device row edit response template (device row + OOB delete of inline edit form)
#[derive(Template)]
#[template(path = "partials/devices/device_row_edit_response.html")]
pub struct DeviceRowEditResponseTemplate {
    pub device: Device,
}

/// Device row renew response template (device row + OOB delete of inline renew form)
#[derive(Template)]
#[template(path = "partials/devices/device_row_renew_response.html")]
pub struct DeviceRowRenewResponseTemplate {
    pub device: Device,
}

/// Empty state template
#[derive(Template)]
#[template(path = "partials/devices/empty_state.html")]
pub struct DeviceEmptyStateTemplate;

/// Empty state row template (for table row with colspan)
#[derive(Template)]
#[template(path = "partials/devices/empty_state_row.html")]
pub struct DeviceEmptyStateRowTemplate;

/// Error message template
#[derive(Template)]
#[template(path = "partials/error_message.html")]
pub struct ErrorMessageTemplate {
    pub message: String,
}

/// Device creation response template (includes device row and API key panel)
#[derive(Template)]
#[template(path = "partials/devices/device_creation_response.html")]
pub struct DeviceCreationResponseTemplate {
    pub device: Device,
    pub api_key: String,
}

/// Logout page template
#[derive(Template)]
#[template(path = "logout.html")]
pub struct LogoutTemplate {}

/// 404 Not Found page template
#[derive(Template)]
#[template(path = "404.html")]
pub struct NotFoundTemplate {}

/// Login page template
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub can_register: bool,
    pub csrf_token: String,
}

/// Register template
#[derive(Template)]
#[template(path = "register.html")]
pub struct RegisterTemplate {
    pub error_message: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub csrf_token: String,
}

/// Register step 2 template
#[derive(Template)]
#[template(path = "partials/auth/registration_step_1.html")]
pub struct RegisterStep1Template {
    pub error_message: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
}

/// Register step 2 template
#[derive(Template)]
#[template(path = "partials/auth/registration_step_2.html")]
pub struct RegisterStep2Template {
    pub email: String,
    pub error_message: String,
}

/// Registration step 3 template
#[derive(Template)]
#[template(path = "partials/auth/registration_step_3.html")]
pub struct RegisterStep3Template {
    pub first_name: String,
}

/// Values shown by the maximum share file size form
pub struct MaxFileSizeContext {
    /// Whether the recommended size applies because no explicit size is configured
    pub is_automatic: bool,
    /// Enforced size in KB
    pub current_kb: u64,
    pub recommended_kb: u64,
    pub recommended_display: String,
    pub absolute_kb: u64,
    pub absolute_display: String,
}

impl MaxFileSizeContext {
    /// Build the form values from the admin setting and the recommended size
    ///
    /// ### Arguments
    /// - `configured`: The admin-configured limit in bytes, or `None` for the automatic limit
    /// - `recommended`: The recommended maximum in bytes
    ///
    /// ### Returns
    /// - `MaxFileSizeContext`: The values to render
    pub fn new(configured: Option<u64>, recommended: u64) -> Self {
        Self {
            is_automatic: configured.is_none(),
            current_kb: effective_max_file_size(configured, recommended) / 1024,
            recommended_kb: recommended / 1024,
            recommended_display: format_bytes(recommended),
            absolute_kb: ABSOLUTE_MAX_FILE_SIZE_BYTES / 1024,
            absolute_display: format_bytes(ABSOLUTE_MAX_FILE_SIZE_BYTES),
        }
    }

    /// Check whether the enforced size is above the recommended one
    ///
    /// ### Returns
    /// - `true` if large uploads may exhaust the server's memory, `false` otherwise
    pub fn exceeds_recommended(&self) -> bool {
        self.current_kb > self.recommended_kb
    }
}

/// Settings page template
#[derive(Template)]
#[template(path = "settings.html")]
pub struct SettingsTemplate {
    pub user: UserContext,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub csrf_token: String,
    pub max_file_size: MaxFileSizeContext,
}

/// Update name success message template
#[derive(Template)]
#[template(path = "partials/settings/update_name_success.html")]
pub struct UpdateNameSuccessTemplate {
    pub first_name: String,
    pub last_name: String,
}

/// Email change step 1 template (new email and current password entry)
#[derive(Template)]
#[template(path = "partials/settings/email_change_step_1.html")]
pub struct EmailChangeStep1Template {
    pub email: String,
    pub error_message: String,
}

/// Email change step 2 template (verification code entry)
#[derive(Template)]
#[template(path = "partials/settings/email_change_step_2.html")]
pub struct EmailChangeStep2Template {
    pub new_email: String,
    pub error_message: String,
}

/// Email change success template
#[derive(Template)]
#[template(path = "partials/settings/email_change_success.html")]
pub struct EmailChangeSuccessTemplate {
    pub email: String,
}

/// Sign-out-everywhere success template
#[derive(Template)]
#[template(path = "partials/settings/sign_out_everywhere_success.html")]
pub struct SignOutEverywhereSuccessTemplate {
    pub revoked: i64,
}

/// Forgot password step 1 template (full page)
#[derive(Template)]
#[template(path = "forgot_password.html")]
pub struct ForgotPasswordStep1Template {
    pub error_message: String,
    pub email: String,
    pub csrf_token: String,
}

/// Forgot password step 2 template (verification code)
#[derive(Template)]
#[template(path = "partials/auth/forgot_password_step_2.html")]
pub struct ForgotPasswordStep2Template {
    pub email: String,
    pub error_message: String,
    pub success_message: String,
}

/// Forgot password step 3 template (new password)
#[derive(Template)]
#[template(path = "partials/auth/forgot_password_step_3.html")]
pub struct ForgotPasswordStep3Template {
    pub email: String,
    pub error_message: String,
}

/// Forgot password success template
#[derive(Template)]
#[template(path = "partials/auth/forgot_password_success.html")]
pub struct ForgotPasswordSuccessTemplate {}

/// Force password update page template (full page)
#[derive(Template)]
#[template(path = "force_password_update.html")]
pub struct ForcePasswordUpdateTemplate {
    pub csrf_token: String,
    pub error_message: String,
}

/// Force password update form partial template (for HTMX re-render on validation error)
#[derive(Template)]
#[template(path = "partials/auth/force_password_update_form.html")]
pub struct ForcePasswordUpdateFormTemplate {
    pub error_message: String,
}

/// Initial setup template (create first admin user)
#[derive(Template)]
#[template(path = "setup.html")]
pub struct SetupTemplate {
    pub error_message: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub csrf_token: String,
}

/// Setup form partial template (for HTMX responses)
#[derive(Template)]
#[template(path = "partials/setup_form.html")]
pub struct SetupFormTemplate {
    pub error_message: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub csrf_token: String,
}

/// Admin page template
#[derive(Template)]
#[template(path = "admin.html")]
pub struct AdminTemplate {
    pub user: UserContext,
    pub users: Vec<DisplayUser>,
    pub total_users: i32,
    pub page: i32,
    pub total_pages: i32,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub role: Option<String>,
    pub csrf_token: String,
}

/// Admin user list partial template (for search results)
#[derive(Template)]
#[template(path = "partials/admin/user_list.html")]
pub struct AdminUserListTemplate {
    pub user: UserContext,
    pub users: Vec<DisplayUser>,
    pub page: i32,
    pub total_pages: i32,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub role: Option<String>,
}

/// Role change success message template
#[derive(Template)]
#[template(path = "partials/admin/role_change_success.html")]
pub struct RoleChangeSuccessTemplate {
    pub display_user: crate::users::DisplayUser,
    pub user: UserContext,
}

/// Delete user success message template
#[derive(Template)]
#[template(path = "partials/admin/user_delete_success.html")]
pub struct DeleteUserSuccessTemplate {
    pub first_name: String,
    pub last_name: String,
}

/// User creation response template (includes user row and password display)
#[derive(Template)]
#[template(path = "partials/admin/user_creation_response.html")]
pub struct UserCreationResponseTemplate {
    pub display_user: crate::users::DisplayUser,
    pub user: UserContext,
}

/// User row template (for HTMX updates)
#[derive(Template)]
#[template(path = "partials/admin/user_row.html")]
pub struct UserRowTemplate {
    pub display_user: crate::users::DisplayUser,
    pub user: UserContext,
}

/// Max file size update success partial template (for HTMX updates).
#[derive(Template)]
#[template(path = "partials/admin/max_file_size_success.html")]
pub struct MaxFileSizeUpdateSuccessTemplate {
    pub max_file_size: MaxFileSizeContext,
}
