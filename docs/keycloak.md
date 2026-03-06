# Keycloak OIDC SSO

Flyspray supports logging in via Keycloak using the OpenID Connect authorization code flow. This plugs into the existing OAuth login infrastructure (`scripts/oauth.php`) without replacing Flyspray's own session system.

## How it works

1. User clicks "Sign in with Keycloak" on the login page.
2. Flyspray redirects to the Keycloak authorization endpoint.
3. User authenticates in Keycloak.
4. Keycloak redirects back with an authorization code.
5. Flyspray exchanges the code for tokens (no Guzzle; uses `file_get_contents`).
6. The OIDC `id_token` is validated: issuer, audience, expiry, and RS256 signature against Keycloak's JWKS.
7. User is mapped by Keycloak `sub` (stable ID). If none found, existing Flyspray accounts are linked by email address on first login. If still no match, a new Flyspray account is created automatically.
8. A normal Flyspray cookie session is established.

## Configuration

Add the following to the `[oauth]` section of `flyspray.conf.php`:

```ini
keycloak_id     = "flyspray"                                          ; Keycloak client ID
keycloak_secret = "your-client-secret"                               ; Keycloak client secret
keycloak_redirect = "https://your-flyspray/index.php?do=oauth&provider=keycloak"  ; Must match the redirect URI registered in Keycloak
keycloak_issuer = "https://your-keycloak/realms/your-realm"          ; Keycloak realm base URL (no trailing slash)
keycloak_token_auth = "basic"                                        ; "basic" (client_secret_basic) or "post" (client_secret_post)
```

`keycloak_token_auth` controls how credentials are sent to the token endpoint. Use `"basic"` (the default) unless your Keycloak client is explicitly configured for `client_secret_post`.

## Enabling in the admin panel

Go to **Admin → General Preferences → OAuth** and move `keycloak` to the active providers list.

## Forcing direct SSO login (skip native login form)

By default, clicking the Login button opens a popup with the native username/password form and OAuth buttons. You can configure Flyspray to skip the popup entirely and redirect the user straight to a specific OAuth provider.

Set the `force_login_provider` preference in the database:

```sql
INSERT INTO flyspray_prefs (pref_name, pref_value)
VALUES ('force_login_provider', 'keycloak');
```

When set, the login button becomes a direct link to `?do=oauth&provider=keycloak`. The native login form is no longer shown via the button. To disable, delete the row or set `pref_value` to an empty string.

> **Note:** Admin UI for this setting is not yet implemented. Configuration must be done directly in the database.

## Keycloak client settings

- **Client authentication**: enabled (confidential client)
- **Valid redirect URIs**: must include the value of `keycloak_redirect`
- **Standard flow**: enabled
- Scopes `openid`, `email`, and `profile` must be available (they are by default)
