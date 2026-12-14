# Changelog

## 2.1.0 — 2026-12-14

- Added privacy-preserving `/24` (IPv4) & `/48` (IPv6) edge regional & AU VPN subnet caching in WordPress transients with real peer IP anti-spoofing (`PASS23_TRUSTED_GEO_PROVIDER`).
- Added HMAC-SHA256 authenticated integration probe support (`X-23Pass-Probe` on `GET /__23pass/callback`) for cryptographic verification from the 23Pass Dashboard Status tab.
- Added `X-23Pass-SDK` client header on `GET /api/v1/policy` syncs for live Dashboard Status telemetry.

## 2.0.0 — 2026-12-14

- Initial open-source release of `23pass-wordpress` (GPLv2 or later).
- Complete zero-DNS Route Guard enforcement middleware for WordPress & WooCommerce with live ETag policy sync, stale-forever outage fallback, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense, AU VPN ASN detection, geo-jump cookie revocation, and monotonic identity strength checks.
- Action Widget `[pass23_widget]` shortcode and `pass23_verify_token_remote()` helper.
