# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

Flyspray is a PHP-based web bug and issue tracking system supporting MySQL and PostgreSQL databases.

## Dependencies

```bash
composer install
```

After updating dependencies, `composer.json` post-update scripts automatically patch vendor files (securimage config, ADOdb postgres datadict).

## Running Tests

Tests require a `flyspray_test` database to exist. Create it first:

```bash
# MySQL
mysql -e "CREATE DATABASE IF NOT EXISTS flyspray_test DEFAULT CHARSET=utf8mb4;"
phpunit --configuration phpunit_mysql.xml

# PostgreSQL
psql -c "CREATE DATABASE flyspray_test;" -U postgres
phpunit --configuration phpunit_pgsql.xml
```

Default test credentials: MySQL uses `root` with no password; PostgreSQL uses `postgres` with no password (see `phpunit_mysql.xml` / `phpunit_pgsql.xml` to change).

## Architecture

**Request flow:** `index.php` → `header.php` → dispatches to `scripts/<do>.php`

- `header.php` bootstraps the app: loads config (`flyspray.conf.php`), connects the database via `$db = new Database()`, initializes `$fs = new Flyspray()`, and sets up the global `$user`.
- `index.php` reads the `do` query parameter and includes the matching file from `scripts/` (e.g. `?do=details` → `scripts/details.php`).

**Key globals:** `$db` (ADOdb wrapper), `$fs` (app config/prefs), `$user` (current User), `$proj` (current Project).

**Core classes in `includes/`:**

| File | Purpose |
|------|---------|
| `class.database.php` | ADOdb wrapper; use `{tablename}` syntax for table prefix substitution |
| `class.flyspray.php` | App-level config, utility methods |
| `class.backend.php` | Business logic (task CRUD, notifications, etc.) |
| `class.user.php` | Auth, permissions |
| `class.tpl.php` | Template engine — templates live in `themes/<theme>/templates/` |
| `class.notify.php` | Email/Jabber notifications via SwiftMailer |
| `class.gpc.php` | GET/POST/Cookie input sanitization (`Get::val()`, `Post::val()`, etc.) |

**`src/` namespace (`Flyspray\`):** PSR-4 autoloaded, contains newer code such as OAuth providers.

**Templates:** `themes/CleanFS/templates/*.tpl` — PHP files rendered by `class.tpl.php`. Variables are assigned via `$tpl->assign('key', $value)` and accessed as `$key` in templates.

**Database queries:** Always use parameterized queries through `$db->query('SELECT ... WHERE x = ?', array($val))`. Table names use `{tablename}` syntax which the DB layer expands with the configured prefix.

**Language files:** `lang/<locale>.php` — define the `$strings` array. Accessed via the `L('key')` helper. The test suite validates PHP syntax of all language files.

## Configuration

`flyspray.conf.php` is the main config file (INI format, not tracked in git for production). The setup wizard at `setup/index.php` generates it. If it's missing, the app redirects to setup automatically.

## Current Branch Context

The `keycloak-sso` branch adds Keycloak/OIDC SSO support. OAuth provider logic lives in `includes/GithubProvider.php` and `src/` with `league/oauth2-client`.

---

## Current Development Goal: Keycloak SSO

This branch introduces **Keycloak OpenID Connect (OIDC) login support**.

Local development environment:

Flyspray
http://localhost:8080

Keycloak
http://localhost:8081

Realm
flyspray

Client ID
flyspray

### Objective

Allow users to authenticate via **Keycloak OIDC** and then establish a normal Flyspray login session.

Required login flow:

1. User clicks "Login with Keycloak"
2. Redirect to Keycloak Authorization Endpoint
3. User authenticates
4. Keycloak redirects back with authorization code
5. Flyspray exchanges code for tokens
6. ID token is validated
7. User is mapped or created
8. Normal Flyspray session is created

### Constraints

When modifying the codebase:

* Keep changes **minimal and isolated**
* Prefer extending existing OAuth login logic
* Avoid refactoring unrelated Flyspray components
* Do not replace Flyspray's authentication system
* Do not introduce additional frameworks

The goal is a **small, maintainable patch**.

### Security Requirements

OIDC implementation must validate:

* `state`
* `issuer`
* `audience`
* `exp`
* JWT signature using Keycloak JWKs

Never trust decoded tokens without verification.

### User Mapping

Login should map users in this order:

1. Keycloak `sub` (stable external ID)
2. email address

If no Flyspray user exists, create one automatically using Flyspray backend functions.

### Implementation Strategy

Prefer integrating Keycloak as an **OAuth provider** using the existing infrastructure.

Relevant areas of the codebase likely include:

* `scripts/oauth.php`
* `src/` OAuth provider classes
* `includes/class.user.php`
* login/session cookie logic

### Out of Scope (for now)

Do not implement yet:

* role or group mapping
* Keycloak logout integration
* token refresh handling
* admin UI for SSO configuration
