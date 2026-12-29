=== 23Pass™ Australian Identity Guard ===
Contributors: 23pass, 23step
Tags: security, australia, identity, passkey, woocommerce
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 2.6.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Zero-DNS Site Guard (Route Guard middleware & Action Guard) and 23Pass™ Login (OIDC + PKCE) for WordPress and WooCommerce, synced live with the 23Pass Dashboard.

== Description ==

Protect `/wp-admin`, `/wp-login.php`, WooCommerce checkout, or any custom route with verified Australian human identity — with zero DNS changes and zero reverse-proxy cutover.

* **Route Guard:** Live ETag policy sync every 60 seconds with stale-forever outage fallback.
* **Sub-millisecond local sessions:** Post-quantum-safe `AES-256-GCM` sealed cookies (`v3wp.`) verified locally with instant geo-jump & AU VPN ASN revocation.
* **Action Guard shortcode:** Drop `[pass23_widget]` into any form and verify `$_POST['23pass_token']` using `pass23_verify_token_remote()`.
* **23Pass™ Login (OIDC + PKCE):** Drop `[pass23_login_button]` onto login pages and use `pass23_generate_pkce_pair()`, `pass23_build_login_url()`, `pass23_verify_login_id_token()`, `pass23_exchange_login_code()`, and `pass23_fetch_login_userinfo()`.

== Installation ==

1. Upload `23pass-wordpress.zip` in **WP Admin → Plugins → Add New → Upload Plugin** and activate it.
2. Add your keys to `wp-config.php` (never commit `PASS23_SECRET_KEY` to git):

```php
define('PASS23_SITE_KEY', 'pk_live_...');
define('PASS23_SECRET_KEY', 'sk_live_...');
// Optional: pin your CDN geo header provider ('cloudflare', 'vercel', 'cloudfront', 'gcp', 'auto', or 'none')
define('PASS23_TRUSTED_GEO_PROVIDER', 'cloudflare');
```

3. Manage protected routes (`/wp-admin/*`, `/wp-login.php`, `/checkout/*`) live in your 23Pass Dashboard.

== Changelog ==

= 2.6.0 =
* Added separate physical IP (`allowed_physical_countries`) and document (`allowed_countries`) country filter enforcement with fail-closed disjoint rule intersection.
* Standardized `default_id_biometric` and `allow_biometric` (replacing legacy `default_id_hardened` / `allow_id_only_hardened`).
* Security hardening: preserved Cloudflare Tor sentinel `T1` in geo-jump revocation, pinned `X-Forwarded-Host` against registered policy hostname/subdomains, failed closed on missing callback state cookies before remote `/api/v1/verify` calls, and enforced valid `user_id` callback checks.

= 2.5.0 =
* Restored end-to-end route/action metrics reporting (`POST /api/v1/sdk/metrics`) and aligned Site Guard (Route Guard & Action Guard) terminology.
* Fixed `missing_callback_state` on mobile handoffs and strict cross-site POST browsers, added opt-in Biometric ID + Face Only mode (`allow_biometric`), and defaulted fail-open during Monitor Mode onboarding until Enforce.
* Applied security audit remediations across callback state enforcement, path canonicalization, and geo/host header validation.

= 2.4.0 =
* Added `require_hardware_key` (FIDO2 / AAL3 / 4FA), `hardware_key_verified`, `records_match_status`, and verified `email` / `email_verified` claims support to **23Pass™ Login** OIDC helpers.
* Hardened routing and geo security: leading multi-slash `REQUEST_URI` parsing (`pass23_split_request_uri`), POST body `rest_route` and `pagename` enforcement, unpinned `CF-Connecting-IP` anti-spoofing, rightmost `X-Forwarded-Host`/`Proto` resolution, `%25`/`%00` path rejection, edge `X-23Pass-CF-AU-VPN` detection, and opt-in `fail_closed_on_geo_lookup_error`.

= 2.3.0 =
* Added composable **Physical Security Key (FIDO2 / AAL3)** and **4FA** route enforcement parity (`require_hardware_key`, `hwk` session claim).
* Replaced regex glob matching with a linear-time NFA route matcher (eliminating double-wildcard bugs and ReDoS), hardened localhost dev-header activation, and fixed query-string/array routing edge cases.
* Added MySQL-safe bounded GeoIP transient ring caching and outage backoff for high-traffic WordPress & WooCommerce sites.

= 2.2.0 =
* Added **23Pass Login** (`"Continue with 23Pass"` OIDC + PKCE `S256`) helpers (`pass23_generate_pkce_pair`, `pass23_build_login_url`, `pass23_exchange_login_code`, `pass23_fetch_login_userinfo`) and `[pass23_login_button]` shortcode.
* Migrated default auth origin to `https://auth.23pass.com`.
* Hardened session cookies with 256-bit HKDF-derived `AES-256-GCM` sealing (`v3wp.`), cookie login CSRF defense, dev-cookie gating, audience isolation, 120 s handoff TTL, geo-bound session cookies, scoped session revocation on profile clear, `0`-day action-only session TTL, configurable age checks (`18+` / custom + `+ID`), and 1-time admin break-glass links.

= 2.1.0 =
* Added privacy-preserving `/24` & `/48` edge geo subnet caching, HMAC-SHA256 signed integration probe support, and `X-23Pass-SDK` telemetry headers.

= 2.0.0 =
* Full Route Guard enforcement engine with live ETag policy sync, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense, AU VPN ASN detection, geo-jump cookie revocation, monotonic identity strength enforcement (`lite < standard < strong`), and `[pass23_widget]` Action Widget shortcode.
