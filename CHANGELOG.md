# Changelog

## 2.6.0 — 2026-12-29

- **Separate Physical IP & Document Country Filters:** Added `allowed_physical_countries` route/site enforcement separated from `allowed_countries` (document issuing countries), failing closed on empty or disjoint rule intersections.
- **Biometric Standardization:** Standardized `default_id_biometric` and `allow_biometric` (replacing legacy `default_id_hardened` / `allow_id_only_hardened`).
- **Security hardening (Internal Pentest #1 & #2):** Preserved Cloudflare Tor sentinel `'T1'` in geo-jump revocation, enforced `X-Forwarded-Host` pinning against the site's registered policy hostname/subdomains even when `trust_forwarded_host` is enabled, failed closed on missing callback state cookies before calling `/api/v1/verify`, and rejected callback responses missing a valid `user_id`.

## 2.5.0 — 2026-12-26

- Added privacy-preserving batched route/action metrics reporting (`POST /api/v1/sdk/metrics`) and aligned Site Guard (Route Guard & Action Guard) terminology.
- Added opt-in **Hardened ID + Face Only** mode (`allow_id_only_hardened`) and defaulted fail-open during Monitor Mode onboarding until Enforce.
- Fixed `missing_callback_state` on mobile handoffs and strict cross-site POST browsers, and applied white-box security audit remediations across callback state enforcement, matrix-parameter/encoded-dot route matching, and auto-mode fail-closed geo handling.

## 2.4.0 — 2026-12-21

- Added `require_hardware_key` (FIDO2 / AAL3 / 4FA) support to 23Pass Login helpers (`pass23_build_login_url`, `pass23_validate_login_id_token_claims`, `pass23_exchange_login_code`) plus `hardware_key_verified`, `email`, `email_verified`, and `records_match_status` claim validation.
- Added edge `X-23Pass-CF-AU-VPN` header handling, opt-in `fail_closed_on_geo_lookup_error` enforcement, and WordPress routing bypass hardening (`POST` `rest_route`/`pagename`, leading-slash `REQUEST_URI`, unpinned `CF-Connecting-IP` anti-spoofing).

## 2.3.0 — 2026-12-18

- Added composable **Physical Security Key (FIDO2 / AAL3)** and **4FA** route enforcement parity (`require_hardware_key`, `hwk` session claim).
- Replaced regex glob matching with a linear-time NFA route matcher (eliminating double-wildcard bugs and ReDoS), hardened localhost dev-header activation, and fixed array/routing edge cases.
- Added MySQL-safe bounded GeoIP transient ring caching and outage backoff for high-traffic WordPress & WooCommerce deployments.

## 2.2.0 — 2026-12-17

- Added **23Pass Login** (`"Continue with 23Pass"` OIDC + PKCE `S256`) helpers (`pass23_generate_pkce_pair`, `pass23_build_login_url`, `pass23_validate_login_id_token_claims`, `pass23_exchange_login_code`, `pass23_fetch_login_userinfo`) and `[pass23_login_button]` shortcode.
- Migrated default `PASS23_DEFAULT_AUTH_ORIGIN` to `https://auth.23pass.com`.
- Hardened session cookies & callbacks: 256-bit HKDF-derived `AES-256-GCM` sealing (`v3wp.`), cookie login CSRF defense, dev-cookie gating, audience isolation, 120 s handoff TTL, geo-bound session cookies, scoped session revocation on full profile clear, and `0`-day action-only session TTL support.
- Added configurable age checking (`16+` / `18+` / `21+` / custom + `+ID` verification) and 1-time admin break-glass access links.

## 2.1.0 — 2026-12-14

- Added privacy-preserving `/24` (IPv4) & `/48` (IPv6) edge regional & AU VPN subnet caching in WordPress transients with real peer IP anti-spoofing (`PASS23_TRUSTED_GEO_PROVIDER`).
- Added HMAC-SHA256 authenticated integration probe support (`X-23Pass-Probe` on `GET /__23pass/callback`) for cryptographic verification from the 23Pass Dashboard Status tab.
- Added `X-23Pass-SDK` client header on `GET /api/v1/policy` syncs for live Dashboard Status telemetry.

## 2.0.0 — 2026-12-14

- Initial open-source release of `23pass-wordpress` (GPLv2 or later).
- Complete zero-DNS Route Guard enforcement middleware for WordPress & WooCommerce with live ETag policy sync, stale-forever outage fallback, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense, AU VPN ASN detection, geo-jump cookie revocation, and monotonic identity strength checks.
- Action Widget `[pass23_widget]` shortcode and `pass23_verify_token_remote()` helper.
