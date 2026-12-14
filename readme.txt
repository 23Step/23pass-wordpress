=== 23Pass Australian Identity Guard ===
Contributors: 23pass, 23step
Tags: security, australia, identity, passkey, woocommerce
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 2.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Zero-DNS Route Guard middleware and Action Widget for WordPress and WooCommerce, synced live with the 23Pass Dashboard.

== Description ==

Protect `/wp-admin`, `/wp-login.php`, WooCommerce checkout, or any custom route with verified Australian human identity — with zero DNS changes and zero reverse-proxy cutover.

* **Route Guard:** Live ETag policy sync every 60 seconds with stale-forever outage fallback.
* **Sub-millisecond local sessions:** HMAC-SHA256 signed cookies (`v2wp.`) verified locally with instant geo-jump & AU VPN ASN revocation.
* **Action Widget shortcode:** Drop `[pass23_widget]` into any form and verify `$_POST['23pass_token']` using `pass23_verify_token_remote()`.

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

= 2.0.0 =
* Full Route Guard enforcement engine with live ETag policy sync, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense, AU VPN ASN detection, geo-jump cookie revocation, monotonic identity strength enforcement (`lite < standard < strong`), and `[pass23_widget]` Action Widget shortcode.
