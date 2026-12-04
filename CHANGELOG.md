# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow semantic versioning.

## [2.0.0] - 2026-12-04

**This release is a full refactoring. The previous server no longer exists, so old client versions will not work with
this server.** Clients must be ETVaultGuard 10.0 or later. There is no upgrade path for old data or old clients.

### Changed
- The license is now the PolyForm Noncommercial License 1.0.0 (source-available; no commercial use or selling access).

- Complete rewrite as a Spring Boot 4 service (Java 25) with its own typed REST API under `/v1`, replacing the previous
  server and the clients' direct database access.
- New authentication: the client derives a key from the password (Argon2id, HKDF-SHA256) and sends only that. The server
  stores an Argon2id hash of the key and never sees the password. Sessions use hashed opaque tokens in place of the earlier
  scheme.
- The database schema is managed by Flyway migrations. Only the `migrate` command, using a separate privileged account,
  changes the schema; the service account has data rights only.

### Added

- Sign-in with uniform failure responses, per-address and global rate limits, progressive account lockout, session idle and
  absolute lifetimes, and keepalive.
- Roles: one SuperAdmin (enforced by the database), administrators and standard users.
- Attribute-based access control with built-in and custom permission sets, custom permissions, and per-user overrides.
- Account administration: create, list, change role or status, delete, rename, change password, password policy with
  expiry, switch user (SuperAdmin), deletion requests and messages.
- Self-registration, off by default, with `APPROVAL` and `OPEN` modes.
- Mandatory HTTPS with certificate reload, security headers, a 16 KiB request limit, and trusted-proxy support for
  `CF-Connecting-IP`.
- Command line modes: `migrate`, `create-superadmin`, `create-user`.
- An automated test suite (unit and Docker-based integration tests).

### Removed

- The previous server, its endpoints, authentication and wake-on-LAN support. None of it is carried over.
