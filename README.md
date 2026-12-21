# Fulgurant

Backend API server for [Fulgur](https://github.com/fulgur-app/fulgur), a multiplatform text editor. Enables file synchronization between devices with end-to-end encryption. Self-hostable to keep user data private.

Despite already having all the needed features to be perfectly effective together with Fulgur, **this server is still in active development and is not yet recommended for production.** There's still some work to be done (which may imply breaking changes), and more testing, for Fulgurant to be given the green light for production with a direct, public access. If you want to test Fulgurant, please run it in a private environment not facing the wild internet yet.

The main dashboard (for all users): allows to manage the user's devices and ongoing shares, refresh the API keys' validity.

![Fulgurant Dashboard](assets/fulgurant_dashboard.png)

The Admin dashboard (for Admin users only): allows to manage the users (edit the role, deletion).

![Fulgurant Admin](assets/fulgurant_admin.png)

## Warning

Version 0.5.0 introduces a breaking change in the communication with Fulgur. Make sure you update Fulgur to version 0.6.0+.

Version 0.6.0 allows to set the maximum share file size from the UI and sends this information to the Fulgur client. Make sure to update Fulgur to 0.7.0+ to beneficiate from this feature. The linter `cargo clippy` now runs only in `pedantic` mode by default, making it stricter and more reliable.

Version 0.7.0 brings a faster, more secure and more resilient communication with Fulgur 0.8.0+. In order to extend Fulgurant's set of features in next releases, Fulgurant now supports user sessions for a more practical experience.

## Features

- User authentication with email verification
- Device management and API key generation
- End-to-end encrypted file sharing (AES-256-GCM)
- Automatic share expiration and cleanup
- Admin and User type accounts
- Web interface for profile, shares and device management
- Web interface for Admin users for user management
- SQLite and PostgreSQL database support
- REST API for desktop app integration
- SSE support for notifying a Fulgur instance of available shares

## In the backlog

* More polished Admin interface (stats,...)
* ~~Docker image~~ DONE in v0.4.0 [Dockerhub](https://hub.docker.com/r/fulgurapp/fulgurant/tags)

## Requirements

- Rust 1.100 or later

## Build and Run

Build the project:

```bash
cargo build --release
```

Run the server:

```bash
cargo run
```

The server starts by default on `http://127.0.0.1:3000` (see *Optional settings* to change this behaviour)

Run tests:

```bash
cargo test
```

## Configuration

Create a `.env` file in the project root. Use `.env.example` as a starting point.

### Authentication flow configuration

Fulgurant uses:
- **Device key** (`fulgur_...`) only for `POST /api/token`
- **JWT access token** for all other `/api/*` calls

### Environment variables (authoritative)

| Variable | Required | Default | Description |
|---|---|---|---|
| `DATABASE_URL` | No | `sqlite:data/database.db` | Database connection string. SQLite: `sqlite:data/database.db`. PostgreSQL: `postgresql://user:pass@host:5432/db` |
| `JWT_SECRET` | Yes | - | JWT signing secret (minimum 32 characters) |
| `JWT_EXPIRY_SECONDS` | No | `900` | JWT access token lifetime in seconds (60-86400) |
| `IS_PROD` | No | `true` | Enables production mode (SMTP required when `true`) |
| `CAN_REGISTER` | No | `false` | Enable public self-registration |
| `SHARE_VALIDITY_DAYS` | No | `3` | Share expiry in days (1-30) |
| `MAX_DEVICES_PER_USER` | No | `99` | Max devices per user (0-10000) |
| `SSE_HEARTBEAT_SECONDS` | No | `30` | SSE heartbeat interval in seconds (5-300) |
| `BIND_HOST` | No | `127.0.0.1` | Bind address: IP or hostname (`0.0.0.0` for external access) |
| `BIND_PORT` | No | `3000` | Bind port |
| `TRUST_PROXY_HEADERS` | No | `false` | Key rate limiters on `X-Forwarded-For` (rightmost entry) / `X-Real-Ip` instead of the peer address. Enable only behind a reverse proxy that sets these headers, with Fulgurant unreachable directly |
| `RUST_LOG` | No | `debug` (dev), `info` (prod) | Log filter |
| `LOG_FOLDER` | No | `logs` | Log directory |
| `DAILY_DATABASE_BACKUP` | No | `false` | Enable daily SQLite backup task (true/false, 1/0, yes/no, on/off) |
| `BACKUP_FOLDER` | No | `backups` | Backup output directory |
| `SMTP_HOST` | Yes if `IS_PROD=true` | - | SMTP host |
| `SMTP_LOGIN` | Yes if `IS_PROD=true` | - | SMTP username/login |
| `SMTP_PASSWORD` | Yes if `IS_PROD=true` | - | SMTP password |
| `SMTP_PORT` | No | `587` | SMTP port |

### Minimal local development example

```env
DATABASE_URL=sqlite:./data/fulgurant.db
JWT_SECRET='replace_with_at_least_32_characters'
IS_PROD=true
CAN_REGISTER=true
```

## Running with Docker
### Steps
1. **Download docker-compose.yml** 

2. **Edit docker-compose.yml** with your configuration:
   ```yaml
   environment:
     - SMTP_HOST=your-smtp-server.com
     - SMTP_LOGIN=your-email@example.com
     - SMTP_PASSWORD=your-password
     - CAN_REGISTER=false  # Set to true to allow user registration
   ```

3. **Create the data directory**:
   ```bash
   mkdir -p data
   ```

4. **Start the container**:
   ```bash
   docker-compose up -d
   ```

5. **Create the first admin user**:
   - Navigate to `http://localhost:3000/setup`
   - Follow the setup wizard

6. **View logs**:
   ```bash
   docker-compose logs -f fulgurant
   ```

### Configuration
#### Required Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `SMTP_HOST` | SMTP server hostname | `smtp.mail.ovh.net` |
| `SMTP_PORT` | SMTP server port | `587` |
| `SMTP_LOGIN` | SMTP username | `mail@example.com` |
| `SMTP_PASSWORD` | SMTP password | `your_password` |

#### Optional Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `sqlite:data/database.db` | Database connection string (SQLite or PostgreSQL) |
| `BIND_HOST` | `0.0.0.0` | Bind address (0.0.0.0 for all interfaces) |
| `BIND_PORT` | `3000` | Port to listen on |
| `TRUST_PROXY_HEADERS` | `true` | Rate limit on the client IP forwarded by the reverse proxy (the compose file publishes the port on `127.0.0.1` only) |
| `IS_PROD` | `true` | Production mode (true/false) |
| `CAN_REGISTER` | `false` | Allow user registration |
| `MAX_DEVICES_PER_USER` | `99` | Maximum devices per user |
| `SHARE_VALIDITY_DAYS` | `3` | Days until shares expire |
| `SSE_HEARTBEAT_SECONDS` | `30` | SSE keep-alive interval |
| `RUST_LOG` | `debug` | Log level (trace, debug, info, warn, error) |
| `LOG_FOLDER` | `logs` | Log file directory |
| `PUID` | `1000` | User ID for file permissions |
| `PGID` | `1000` | Group ID for file permissions |

### Maximum share size

Administrators can set the maximum share size in **Settings > Server Settings**. The default is 1 MB.

With **Automatic (recommended)**, Fulgurant uses 1/8 of the container's memory limit, detected at startup:

| Container memory limit | Recommended maximum |
|------------------------|---------------------|
| 256 MB | 32 MB |
| 512 MB (default) | 64 MB |
| 1 GB | 128 MB |
| 2 GB | 256 MB |
| 4 GB or more | 512 MB |
| No limit detected | 64 MB |

You can set a higher value, up to an absolute maximum of 512 MB, but large uploads may then exhaust the server's memory. Simultaneous large uploads add up, so leave some headroom on busy servers.

To raise the recommended maximum, increase `deploy.resources.limits.memory` in `docker-compose.yml` and recreate the container with `docker compose up -d`.

The limit applies to the encrypted content, whose size differs from the original file. If you use a reverse proxy, make sure its own body size limit is at least 1.4 times this value (for example `client_max_body_size` in nginx, 1 MB by default).

### HTTPS and post-quantum TLS

Fulgurant serves plain HTTP and relies on a reverse proxy for HTTPS, so the proxy alone decides whether API calls, SSE streams and web sessions get a post-quantum key exchange. The Fulgur client offers the hybrid `X25519MLKEM768` group first; a proxy that does not support it silently falls back to classical `X25519`, which is exposed to "harvest now, decrypt later" attacks.

Proxies that negotiate `X25519MLKEM768` by default:

- **Caddy 2.10+** (recommended, the `caddy:2` Docker image)
- **Traefik** built with Go 1.24+
- **nginx** and **HAProxy** only when linked against OpenSSL 3.5+ (check the distribution package or image)

A minimal Caddy configuration (`Caddyfile`), with the domain's DNS pointing to the host and ports 80 and 443 open:

```caddyfile
fulgurant.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

When Caddy runs in a container, `127.0.0.1` is the Caddy container itself: attach it to the same Docker network as Fulgurant and use `reverse_proxy fulgurant:3000` instead. Caddy obtains the certificate, sets `X-Forwarded-For` (used by `TRUST_PROXY_HEADERS=true`) and streams SSE responses without extra configuration.

To verify the handshake (requires a local OpenSSL 3.5+, e.g. `brew install openssl@3` on macOS, whose system `openssl` is LibreSSL):

```bash
openssl s_client -connect fulgurant.example.com:443 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i 'group'
```

The output should contain `Negotiated TLS1.3 group: X25519MLKEM768`. A handshake failure means the proxy does not support it.

## Database

### SQLite (default)

SQLite requires no external setup. Set `DATABASE_URL=sqlite:data/database.db` (or omit for the default).

### PostgreSQL

PostgreSQL is auto-detected when `DATABASE_URL` starts with `postgres://` or `postgresql://`. No migration from SQLite is supported, PostgreSQL is intended for new deployments.

**Local development with Docker:**

```bash
docker compose -f docker-compose.pg.yml up -d
```

Then set in `.env`:

```env
DATABASE_URL=postgresql://fulgurant:fulgurant@localhost:5432/fulgurant
```

**Notes:**

- Built-in database backup (`DAILY_DATABASE_BACKUP`) is SQLite only. For PostgreSQL, use `pg_dump`.
- All timestamps are stored as Unix epoch integers (`BIGINT`) in both backends for consistency.

### Migrations

Migrations run automatically on server startup.

- SQLite migration files: `data/migrations/`
- PostgreSQL migration files: `data/migrations_postgres/`

## Background Tasks

The server runs the following background tasks:

- **Share cleanup**: Runs every hour, removes expired shares
- **Verification code cleanup**: Runs every minute, removes expired verification codes
- **Database backup**: Runs every 24 hours when enabled via `DAILY_DATABASE_BACKUP=true`, creates timestamped backup files using SQLite's VACUUM INTO command (SQLite only). A backup is written as `<name>.db.partial` and renamed to `<name>.db` once complete, so a leftover `.partial` file is an interrupted backup and can be deleted. In production, a final backup runs on shutdown and the server waits up to 60 seconds for it, so give your process manager enough time before it force-kills the server (Docker defaults to 10 seconds, see `stop_grace_period`)

## Development vs Production

**Development mode** (`IS_PROD=false`):

- Verification codes printed to console instead of emailed
- Useful for testing without SMTP configuration

**Production mode** (`IS_PROD=true`):

- Emails sent via SMTP (requires email settings)
- Secure session cookies (expects HTTPS via reverse proxy, see [HTTPS and post-quantum TLS](#https-and-post-quantum-tls))

## License

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

[http://www.apache.org/licenses/LICENSE-2.0](https://http://www.apache.org/licenses/LICENSE-2.0)

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
