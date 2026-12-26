# 23Pass™ Australian Identity Guard — WordPress & WooCommerce Plugin

Official zero-DNS **Site Guard** (**Route Guard** middleware + **Action Guard**) and **23Pass™ Login** (`"Continue with 23Pass™"` OIDC + PKCE) plugin for **[23Pass™](https://23pass.com.au)** on WordPress and WooCommerce.

## Features

- **Zero DNS changes:** Protects `/wp-admin/*`, `/wp-login.php`, WooCommerce checkout, or any custom route without touching nameservers or reverse-proxying traffic.
- **23Pass™ Login (OIDC + PKCE `S256`):** Includes `[pass23_login_button]` shortcode plus `pass23_generate_pkce_pair()`, `pass23_build_login_url()`, `pass23_verify_login_id_token()`, `pass23_exchange_login_code()`, and `pass23_fetch_login_userinfo()` helpers for passwordless Australian sign-in with pairwise `sub`, optional FIDO2 `require_hardware_key` (AAL3 / 4FA), `records_match_status`, and optional verified `email` scope.
- **Live Dashboard route sync:** Caches `GET /api/v1/policy` in WordPress transients (60 s TTL) with `If-None-Match` (`ETag` / `304`) support and stale-forever outage fallback (`pass23_policy_last_good`).
- **Sub-millisecond local sessions:** Post-quantum-safe 256-bit `AES-256-GCM` sealed cookies (`v3wp.`, HKDF-SHA-256 per-host key + AAD binding) with monotonic identity strength enforcement (`lite < standard < strong`), composable FIDO2 hardware key enforcement (`require_hardware_key`), `0`-day action-only step-up sessions, configurable age checks (`18+` / custom + `+ID`), 1-time admin break-glass links, and instant geo-jump / AU VPN ASN revocation.
- **Works on any host or CDN (privacy-preserving regional & VPN detection):** Evaluates truncated IPv4 `/24` and IPv6 `/48` prefixes cached for 15 minutes in a MySQL-safe bounded transient ring (raw visitor IPs are never transmitted for regional checks, and public pages trigger zero lookups). Optionally pin your provider via `PASS23_TRUSTED_GEO_PROVIDER` (`'auto'`, `'edge'`, `'cloudflare'`, `'vercel'`, `'cloudfront'`, `'gcp'`, or `'none'`).
- **Action Guard shortcode:** Drop `[pass23_widget]` into any form and verify `$_POST['23pass_token']` via `pass23_verify_token_remote()`.
- **Live Integration Status & Signed Probes:** Sends `X-23Pass-SDK: 23pass-wordpress/2.4.0` on policy sync and answers HMAC-SHA256 authenticated `X-23Pass-Probe` challenges on `GET /__23pass/callback` for the 23Pass Dashboard **Status** tab (silently ignoring unauthenticated probes).

## Installation

1. Download `23pass-wordpress.zip` from [GitHub Releases](https://github.com/23Step/23pass-wordpress/releases) (or from your 23Pass Dashboard Quick Start tab).
2. Upload via **WP Admin → Plugins → Add New → Upload Plugin** and activate, or install via WP-CLI:
   ```bash
   wp plugin install 23pass-wordpress.zip --activate
   ```
3. Add your keys in `wp-config.php` (never commit `PASS23_SECRET_KEY`):
   ```php
   define('PASS23_SITE_KEY', 'pk_live_...');
   define('PASS23_SECRET_KEY', getenv('PASS23_SECRET_KEY') ?: 'sk_live_...');
   define('PASS23_AUTH_ORIGIN', 'https://auth.23pass.com');
   // Recommended: pin your geo provider ('edge' for bare hosting, or 'cloudflare', 'vercel', 'cloudfront', 'gcp', 'auto', 'none')
   define('PASS23_TRUSTED_GEO_PROVIDER', 'auto');
   ```
4. Configure your protected routes live in the [23Pass Dashboard](https://app.23pass.com.au).

## Action Guard Verification Example

Place `[pass23_widget]` inside any WordPress or WooCommerce form, then verify on submission:

```php
add_filter('authenticate', function ($user, $username, $password) {
    if (empty($_POST['23pass_token'])) {
        return new WP_Error('pass23_required', 'Please complete 23Pass verification.');
    }
    $check = pass23_verify_token_remote(sanitize_text_field($_POST['23pass_token']), '', 'standard');
    if (empty($check['valid'])) {
        return new WP_Error('pass23_invalid', '23Pass verification failed.');
    }
    return $user;
}, 25, 3);
```

## 23Pass™ Login ("Continue with 23Pass™" — OIDC + PKCE)

Render a branded `"Continue with 23Pass"` button via `[pass23_login_button href="/23pass/login"]`, then start and finish the PKCE `S256` OIDC flow using the built-in helpers:

```php
// 1. Login start endpoint (/23pass/login)
$pkce = pass23_generate_pkce_pair();
$state = bin2hex(random_bytes(16));
$nonce = bin2hex(random_bytes(16));
// Store $pkce['code_verifier'], $state, and $nonce in a short-lived transient/httpOnly cookie
wp_redirect(pass23_build_login_url([
    'client_id' => PASS23_CLIENT_ID, // p23oidc_...
    'redirect_uri' => home_url('/23pass/callback'),
    'code_challenge' => $pkce['code_challenge'],
    'state' => $state,
    'nonce' => $nonce,
    'scope' => 'openid profile email pass23:assurance', // include `email` only if needed
    'min_strength' => 'standard', // 'lite' | 'standard' | 'strong'
    'require_hardware_key' => false, // set true for FIDO2 USB/NFC security key (AAL3 / 4FA)
]));
exit;

// 2. Callback endpoint (/23pass/callback) — after verifying $_GET['state']
$result = pass23_exchange_login_code([
    'client_id' => PASS23_CLIENT_ID,
    'client_secret' => defined('PASS23_CLIENT_SECRET') ? PASS23_CLIENT_SECRET : '',
    'code' => sanitize_text_field($_GET['code'] ?? ''),
    'redirect_uri' => home_url('/23pass/callback'),
    'code_verifier' => $saved_code_verifier,
    'expected_nonce' => $saved_nonce,
    'min_strength' => 'standard',
    'require_hardware_key' => false,
]);
// $result['claims']['sub'] -> privacy-preserving pairwise Australian user ID
```

## Running Tests

```bash
php -l 23pass-guard.php
php tests/Pass23GuardTest.php
```

## Security & License

- Responsible disclosure: see [SECURITY.md](./SECURITY.md)
- License: [GPLv2 or later](./LICENSE)
