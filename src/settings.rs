use crate::db::DbPool;

/// Absolute maximum for the encoded content of a single share, whatever the admin setting.
///
/// Kept well below the roughly 1 GB that `SQLite` and `PostgreSQL` can store in a single value.
pub const ABSOLUTE_MAX_FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;

/// Recommended maximum when the server runs without a detectable memory limit.
pub const DEFAULT_RECOMMENDED_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Share of the memory limit that a single upload may represent. A share is held in memory
/// several times over while it is received and stored, and the server needs room of its own.
const MEMORY_LIMIT_DIVISOR: u64 = 8;

/// Memory limit files of cgroup v2 and v1, as seen from inside a container.
const CGROUP_MEMORY_LIMIT_PATHS: [&str; 2] = [
    "/sys/fs/cgroup/memory.max",
    "/sys/fs/cgroup/memory/memory.limit_in_bytes",
];

/// cgroup v1 reports "unlimited" as a number close to `i64::MAX`; anything this large is no limit.
const CGROUP_UNLIMITED_THRESHOLD_BYTES: u64 = 1 << 60;

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Parse the content of a cgroup memory limit file.
///
/// ### Arguments
/// - `content`: The raw file content, a byte count or `max`
///
/// ### Returns
/// - `Some(u64)`: The memory limit in bytes
/// - `None`: No limit is set, or the content is not a byte count
fn parse_cgroup_memory_limit(content: &str) -> Option<u64> {
    content
        .trim()
        .parse()
        .ok()
        .filter(|limit| *limit < CGROUP_UNLIMITED_THRESHOLD_BYTES)
}

/// Detect the memory limit applied to the container running the server.
///
/// ### Returns
/// - `Some(u64)`: The memory limit in bytes
/// - `None`: No limit is set, or the platform has no cgroups
pub fn detect_memory_limit_bytes() -> Option<u64> {
    CGROUP_MEMORY_LIMIT_PATHS
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .find_map(|content| parse_cgroup_memory_limit(&content))
}

/// Compute the recommended maximum share size for a memory limit.
///
/// ### Arguments
/// - `memory_limit_bytes`: The memory limit of the server, or `None` when there is none
///
/// ### Returns
/// - `u64`: The recommended size in bytes, a whole number of MiB between 1 MiB and the absolute maximum
pub fn recommended_max_file_size(memory_limit_bytes: Option<u64>) -> u64 {
    memory_limit_bytes.map_or(DEFAULT_RECOMMENDED_MAX_FILE_SIZE_BYTES, |limit| {
        let whole_mib = limit / MEMORY_LIMIT_DIVISOR / BYTES_PER_MIB * BYTES_PER_MIB;
        whole_mib.clamp(BYTES_PER_MIB, ABSOLUTE_MAX_FILE_SIZE_BYTES)
    })
}

/// Resolve the admin setting into the limit that is actually enforced.
///
/// ### Arguments
/// - `configured`: The admin-configured limit in bytes, or `None` for the automatic limit
/// - `recommended`: The recommended maximum in bytes, used as the automatic limit
///
/// ### Returns
/// - `u64`: The enforced limit, never above `ABSOLUTE_MAX_FILE_SIZE_BYTES`
pub fn effective_max_file_size(configured: Option<u64>, recommended: u64) -> u64 {
    configured
        .unwrap_or(recommended)
        .min(ABSOLUTE_MAX_FILE_SIZE_BYTES)
}

/// Repository for admin-configurable server settings stored in the `server_settings` table.
#[derive(Clone)]
pub struct SettingsRepository {
    pool: DbPool,
}

impl SettingsRepository {
    /// Create a new `SettingsRepository`
    ///
    /// ### Arguments
    /// - `pool`: The database connection pool
    ///
    /// ### Returns
    /// - `Self`: The new repository
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }

    /// Retrieve the admin-configured maximum share file size.
    ///
    /// ### Returns
    /// - `Ok(None)`: The automatic (recommended) limit applies
    /// - `Ok(Some(n))`: Files are limited to `n` bytes
    /// - `Err(sqlx::Error)`: Database error
    pub async fn get_max_file_size_bytes(&self) -> Result<Option<u64>, sqlx::Error> {
        let value: Option<Option<i64>> = match &self.pool {
            DbPool::Sqlite(pool) => {
                sqlx::query_scalar("SELECT max_file_size_bytes FROM server_settings WHERE id = 1")
                    .fetch_optional(pool)
                    .await?
            }
            DbPool::Postgres(pool) => {
                sqlx::query_scalar("SELECT max_file_size_bytes FROM server_settings WHERE id = 1")
                    .fetch_optional(pool)
                    .await?
            }
        };
        Ok(value.flatten().map(|v| v as u64))
    }

    /// Update the maximum share file size.
    ///
    /// ### Arguments
    /// - `value`: `None` for the automatic limit, `Some(n)` for a limit of `n` bytes (minimum 1024)
    ///
    /// ### Returns
    /// - `Ok(())`: Success
    /// - `Err(sqlx::Error)`: Database error
    pub async fn update_max_file_size_bytes(&self, value: Option<u64>) -> Result<(), sqlx::Error> {
        let db_value: Option<i64> = value.map(|v| v as i64);
        match &self.pool {
            DbPool::Sqlite(pool) => {
                sqlx::query("UPDATE server_settings SET max_file_size_bytes = ? WHERE id = 1")
                    .bind(db_value)
                    .execute(pool)
                    .await?;
            }
            DbPool::Postgres(pool) => {
                sqlx::query("UPDATE server_settings SET max_file_size_bytes = $1 WHERE id = 1")
                    .bind(db_value)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cgroup_memory_limit() {
        assert_eq!(parse_cgroup_memory_limit("536870912\n"), Some(536_870_912));
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
    }

    #[test]
    fn test_recommended_max_file_size_follows_memory_limit() {
        assert_eq!(
            recommended_max_file_size(Some(512 * BYTES_PER_MIB)),
            64 * BYTES_PER_MIB
        );
        assert_eq!(
            recommended_max_file_size(Some(2048 * BYTES_PER_MIB)),
            256 * BYTES_PER_MIB
        );
    }

    #[test]
    fn test_recommended_max_file_size_stays_within_bounds() {
        assert_eq!(recommended_max_file_size(Some(1024)), BYTES_PER_MIB);
        assert_eq!(
            recommended_max_file_size(Some(64 * 1024 * BYTES_PER_MIB)),
            ABSOLUTE_MAX_FILE_SIZE_BYTES
        );
    }

    #[test]
    fn test_recommended_max_file_size_without_memory_limit() {
        assert_eq!(
            recommended_max_file_size(None),
            DEFAULT_RECOMMENDED_MAX_FILE_SIZE_BYTES
        );
    }

    #[test]
    fn test_effective_max_file_size() {
        let recommended = 64 * BYTES_PER_MIB;
        assert_eq!(effective_max_file_size(None, recommended), recommended);
        assert_eq!(
            effective_max_file_size(Some(100 * BYTES_PER_MIB), recommended),
            100 * BYTES_PER_MIB
        );
        assert_eq!(
            effective_max_file_size(Some(10 * 1024 * BYTES_PER_MIB), recommended),
            ABSOLUTE_MAX_FILE_SIZE_BYTES
        );
    }
}
