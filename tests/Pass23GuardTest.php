<?php
declare(strict_types=1);

define('PASS23_TESTING', true);
require_once __DIR__ . '/../23pass-guard.php';

function assert_same($expected, $actual, string $label): void {
    if ($expected !== $actual) {
        fwrite(STDERR, "FAIL [{$label}]: expected " . var_export($expected, true) . ", got " . var_export($actual, true) . "\n");
        exit(1);
    }
}

function assert_true($cond, string $label): void {
    if (!$cond) {
        fwrite(STDERR, "FAIL [{$label}]: expected truthy value\n");
        exit(1);
    }
}

function assert_contains(string $needle, $haystack, string $label): void {
    if (!is_string($haystack) || strpos($haystack, $needle) === false) {
        fwrite(STDERR, "FAIL [{$label}]: expected " . var_export($haystack, true) . " to contain " . var_export($needle, true) . "\n");
        exit(1);
    }
}

// 1. Pathname canonicalization defeats percent-encoding, double-encoding, and traversal
assert_same('/admin/users', pass23_canonicalize_pathname('/%61dmin/users'), 'single percent decode');
assert_same('/admin/users', pass23_canonicalize_pathname('/%2561dmin/users'), 'double percent decode');
assert_same('/wp-admin', pass23_canonicalize_pathname('/public/../wp-admin//'), 'traversal & double slash');
assert_same('/wp-admin/options.php', pass23_canonicalize_pathname('\\wp-admin\\options.php'), 'backslash normalization');

// 2. Sanitize next path blocks open redirects
assert_same('/wp-admin', pass23_sanitize_next_path('/wp-admin'), 'valid relative path');
assert_same('/', pass23_sanitize_next_path('//evil.example/phish'), 'protocol-relative blocked');
assert_same('/', pass23_sanitize_next_path('/\\evil.example'), 'backslash redirect blocked');

// 3. IPv4 exact & CIDR allowlist
assert_true(pass23_is_ip_in_allowlist('203.0.113.42', ['203.0.113.0/24']), 'CIDR match');
assert_true(!pass23_is_ip_in_allowlist('198.51.100.1', ['203.0.113.0/24']), 'CIDR mismatch');

$policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp',
    'hostname' => 'shop.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'protected_routes' => [
        ['pattern' => '/wp-admin/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'auto'],
        ['pattern' => '/lite/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'lite', 'unauth_action' => 'redirect'],
        ['pattern' => '/checkout/*', 'methods' => ['GET'], 'gate_policy' => 'foreign_only', 'unauth_action' => 'redirect'],
        ['pattern' => '/wp-json/shop/*', 'methods' => ['POST'], 'gate_policy' => 'foreign_only', 'unauth_action' => 'json_401'],
    ],
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'session_ttl_days' => 30,
    'block_au_vpns' => true,
    'fail_open' => false,
    'bypass_paths' => ['/health'],
    'ip_allowlist' => ['203.0.113.0/24'],
    'auth_origin' => 'https://auth.23pass.com.au',
    'au_vpn_asns' => [9009],
];

$config = [
    'site_key' => 'pk_live_wp',
    'secret_key' => 'sk_live_wp_secret_123456',
    'auth_origin' => 'https://auth.23pass.com.au',
    'trusted_geo_provider' => 'auto',
    'now' => 1700000000,
];

// 4. Unmatched public route passes through
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/about',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'text/html'],
], $policy, $config);
assert_same('allow', $res['action'], 'public allow');
assert_same('unmatched_passthrough', $res['context']['decision'], 'public decision');

// 5. Domestic AU residential visitor on foreign_only /checkout/* passes silently (pinned Cloudflare provider)
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('allow', $res['action'], 'AU fastpath allow');
assert_same('domestic_fastpath', $res['context']['decision'], 'AU fastpath decision');

// 5b. Unpinned auto mode without edge geo refuses spoofed CF-IPCountry: AU (MED-09)
$res_auto_spoof = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $policy, $config);
assert_same('respond', $res_auto_spoof['action'], 'auto mode without edge geo refuses spoofed CF-IPCountry: AU');
assert_contains('reason=geo_unverified', $res_auto_spoof['headers']['Location'], 'auto mode without edge geo sets reason=geo_unverified');

// 6. Cross-CDN geo spoofing (forged CF-IPCountry: AU + X-Vercel-IP-Country: US) fails closed
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'X-Vercel-IP-Country' => 'US', 'Accept' => 'text/html'],
], $policy, $config);
assert_same('respond', $res['action'], 'cross-CDN conflict blocked');
assert_same(302, $res['status'], 'cross-CDN conflict redirect');

// 7. AU VPN ASN blocked on pinned Cloudflare provider behind trusted 23Pass Worker hop
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'X-23Pass-CF-ASN' => '9009', 'Accept' => 'text/html'],
], $policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare', 'trust_23pass_worker_headers' => true]));
assert_same('respond', $res['action'], 'VPN blocked');
assert_true(strpos($res['headers']['Location'], 'reason=au_vpn') !== false, 'VPN reason in redirect');

// 8. REST API POST returns 401 JSON (never 302)
$res = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/wp-json/shop/order',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $res['action'], 'API blocked');
assert_same(401, $res['status'], 'API 401 JSON');

// 9. Callback rejects domestic_fastpath and sdk_action tokens with zero cookie
$res = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'post' => ['pass_token' => 'tok_fast', 'next' => '/wp-admin/index.php'],
], $policy, $config, function () {
    return ['valid' => true, 'user_id' => 'au_domestic_fastpath', 'country' => 'AU', 'kyc_lane' => 'domestic_fastpath', 'token_use' => 'sdk_action'];
});
assert_same(403, $res['status'], 'silent token rejected at callback');
assert_same(null, $res['cookie'], 'no cookie for silent token');

// 10. Callback requires valid HMAC-signed __Host-23pass_cb_state cookie, seals valid cookie, allows /wp-admin/*, and revokes on overseas geo-jump
$cb_no_state = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'post' => ['pass_token' => 'tok_human', 'next' => '/wp-admin/index.php'],
], $policy, $config, function () {
    return ['valid' => true, 'user_id' => 'usr_wp_1', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard'];
});
assert_same(403, $cb_no_state['status'], 'callback without state cookie rejected 403 (Login CSRF defense)');
assert_same(null, $cb_no_state['cookie'], 'no cookie issued without callback state');

$gate_redir = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $policy, $config);
assert_same(302, $gate_redir['status'], 'gated admin redirect 302');
assert_true(!empty($gate_redir['extra_cookies'][0]['name']), '302 redirect issues callback state cookie');
$wp_state_cookies = [$gate_redir['extra_cookies'][0]['name'] => $gate_redir['extra_cookies'][0]['value']];
$wp_state_hash = pass23_compute_callback_state_hash(explode('.', $gate_redir['extra_cookies'][0]['value'])[1]);

$cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'cookies' => $wp_state_cookies,
    'post' => ['pass_token' => 'tok_human', 'next' => '/wp-admin/index.php'],
], $policy, $config, function ($tok, $host, $req_strength) use ($wp_state_hash) {
    assert_same('lite', $req_strength, 'callback passes required_strength=lite');
    return ['valid' => true, 'user_id' => 'usr_wp_1', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard', 'token_use' => 'callback', 'cb_state_hash' => $wp_state_hash];
});
assert_same(303, $cb['status'], 'callback 303 redirect');
assert_same('/wp-admin/index.php', $cb['headers']['Location'], 'callback redirect target');
$expected_prefix = pass23_wp_aes_gcm_available() ? 'v3wp.' : 'v2wp.';
assert_true(strpos($cb['cookie']['value'], $expected_prefix) === 0, 'sealed cookie uses expected v3wp AES-256-GCM prefix');

$cookie_jar = [$cb['cookie']['name'] => $cb['cookie']['value']];
$ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
    'cookies' => $cookie_jar,
], $policy, $config);
assert_same('allow', $ok['action'], 'valid cookie allowed');
assert_same('verified_cookie', $ok['context']['decision'], 'verified_cookie decision');
assert_same('usr_wp_1', $ok['context']['user_id'], 'verified user_id');

$revoked = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'RU', 'Accept' => 'text/html'],
    'cookies' => $cookie_jar,
], $policy, $config);
assert_same('respond', $revoked['action'], 'geo-jump revoked');
assert_same(302, $revoked['status'], 'geo-jump redirect');

// 11. lite_bank cookie passes /lite/*, is denied on standard /wp-admin/*, and forged strength is rejected
$lite_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'usr_lite_bank',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'lite_bank',
    'strength' => 'lite',
    'exp' => 1700003600,
], $config['secret_key']);

$lite_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/lite/feed',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $lite_cookie],
], $policy, $config);
assert_same('allow', $lite_ok['action'], 'lite_bank passes /lite/*');

$lite_blocked = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $lite_cookie],
], $policy, $config);
assert_same('respond', $lite_blocked['action'], 'lite_bank blocked on standard /wp-admin/*');

$forged_lite = pass23_sign_cookie_value([
    'sub' => 'usr_forged',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'lite_bank',
    'strength' => 'standard',
    'exp' => 1700003600,
], $config['secret_key']);
assert_same(null, pass23_verify_cookie_value($forged_lite, $config['secret_key'], 'shop.example.com.au', 1700000000), 'forged lite_bank strength rejected');

// 12. Spoofed X-Forwarded-Host is ignored in redirect return_to
$spoofed = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['X-Forwarded-Host' => 'evil.attacker.example', 'Accept' => 'text/html'],
], $policy, $config);
assert_true(strpos($spoofed['headers']['Location'], 'evil.attacker.example') === false, 'spoofed host ignored');
assert_true(strpos($spoofed['headers']['Location'], 'shop.example.com.au') !== false, 'canonical host preserved');

// 13. Edge /api/v1/geo lookup defeats forged CF-IPCountry: AU and catches AU VPN on pinned Vercel
$policy_with_geo = array_merge($policy, ['geo_token' => 'g1.eyJzayI6InBrX2xpdmVfd3AifQ.wp-test-sig-123456']);
$geo_calls = [];
$geo_lookup = function ($prefix, $token, $origin) use (&$geo_calls) {
    $geo_calls[] = [$prefix, $token, $origin];
    if ($prefix === '1.128.42.0/24') {
        return ['prefix' => $prefix, 'country' => 'AU', 'asn' => 1221, 'is_au_vpn' => false];
    }
    if ($prefix === '45.134.212.0/24') {
        return ['prefix' => $prefix, 'country' => 'AU', 'asn' => 9009, 'is_au_vpn' => true];
    }
    if ($prefix === '8.8.8.0/24') {
        return ['prefix' => $prefix, 'country' => 'US', 'asn' => 15169, 'is_au_vpn' => false];
    }
    return ['prefix' => $prefix, 'country' => 'XX', 'asn' => null, 'is_au_vpn' => false];
};

$spoof_origin = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'peer_ip' => '::ffff:8.8.8.8',
    'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => '1.128.42.10', 'Accept' => 'text/html'],
], $policy_with_geo, $config, null, $geo_lookup);
assert_same('respond', $spoof_origin['action'], 'forged CF-IPCountry overridden by edge geo');
assert_same(302, $spoof_origin['status'], 'forged CF-IPCountry redirected');
assert_same('8.8.8.0/24', $geo_calls[0][0], 'edge geo queried real peer /24 prefix');

$au_bare = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'peer_ip' => '1.128.42.99',
    'headers' => ['Accept' => 'text/html'],
], $policy_with_geo, $config, null, $geo_lookup);
assert_same('allow', $au_bare['action'], 'genuine AU bare server allowed');
assert_same('domestic_fastpath', $au_bare['context']['decision'], 'genuine AU fastpath');
assert_same(1221, $au_bare['context']['asn'], 'genuine AU ASN populated');

$vercel_vpn = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['X-Vercel-IP-Country' => 'AU', 'X-Vercel-Forwarded-For' => '45.134.212.5', 'Accept' => 'text/html'],
], $policy_with_geo, array_merge($config, ['trusted_geo_provider' => 'vercel']), null, $geo_lookup);
assert_same('respond', $vercel_vpn['action'], 'Vercel AU VPN caught by edge geo enrichment');
assert_true(strpos($vercel_vpn['headers']['Location'], 'reason=au_vpn') !== false, 'Vercel AU VPN reason');

// 14. Signed integration probe on /__23pass/callback (valid returns 200 proof, forged falls through)
$probe_now = 1760000000;
$probe_nonce = 'wp_probe_nonce_1234567890';
$probe_sig = rtrim(strtr(base64_encode(hash_hmac('sha256', '23pass-probe:v1:req:' . $probe_now . ':' . $probe_nonce, $config['secret_key'], true)), '+/', '-_'), '=');
$probe_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['X-23Pass-Probe' => 'v1.' . $probe_now . '.' . $probe_nonce . '.' . $probe_sig],
], $policy, array_merge($config, ['now' => $probe_now, 'policy_etag' => '"wp-etag-1"']));
assert_same('respond', $probe_ok['action'], 'signed probe responded');
assert_same(200, $probe_ok['status'], 'signed probe HTTP 200');
$probe_body = json_decode($probe_ok['body'], true);
assert_same(true, $probe_body['ok'], 'signed probe ok');
assert_same('23pass-wordpress', $probe_body['sdk'], 'signed probe sdk name');
$expected_wp_proof = rtrim(strtr(base64_encode(hash_hmac('sha256', '23pass-probe:v1:res:' . $probe_now . ':' . $probe_nonce . ':' . $config['site_key'] . ':enforce:"wp-etag-1"', $config['secret_key'], true)), '+/', '-_'), '=');
assert_same($expected_wp_proof, $probe_body['proof'], 'signed probe HMAC proof matches');

$forged_sig = rtrim(strtr(base64_encode(hash_hmac('sha256', '23pass-probe:v1:req:' . $probe_now . ':' . $probe_nonce, 'wrong-secret', true)), '+/', '-_'), '=');
$probe_bad = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['X-23Pass-Probe' => 'v1.' . $probe_now . '.' . $probe_nonce . '.' . $forged_sig],
], $policy, array_merge($config, ['now' => $probe_now]));
assert_same(405, $probe_bad['status'], 'forged probe on GET falls through to 405 callback_post_required');

// 15. Route Guard Break-Glass Passes (ID-checked + No-ID TTL cap, route scoping, statutory age block, and revocation)
$bg_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_bg',
    'hostname' => 'shop.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'protected_routes' => [
        ['pattern' => '/wp-admin/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'strong', 'unauth_action' => 'json_401'],
        ['pattern' => '/billing/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'json_401'],
        ['pattern' => '/alcohol/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'min_identity_strength' => 'standard', 'required_scopes' => ['age:18+'], 'unauth_action' => 'json_401'],
    ],
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'session_ttl_days' => 30,
    'block_au_vpns' => true,
    'fail_open' => false,
];
$bg_now = 1760000000;
$bg_cfg = array_merge($config, ['now' => $bg_now, 'trusted_geo_provider' => 'cloudflare', 'geo_lookup' => false]);

$bg_cb_id = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US'],
    'post' => ['pass_token' => 'tok_wp_bg_id', 'next' => '/wp-admin/index.php'],
], $bg_policy, $bg_cfg, function ($tok) {
    return [
        'valid' => true,
        'user_id' => 'pass:bgp_wp_1',
        'country' => 'US',
        'kyc_verified' => true,
        'kyc_lane' => 'break_glass_id',
        'kyc_strength' => 'standard',
        'scopes' => ['au_human', 'age:18+'],
        'session_max_age' => 1800,
        'allowed_routes' => ['/wp-admin/*'],
        'break_glass_code' => 'BG-WPID-1111',
        'token_use' => 'callback',
    ];
});
assert_same(303, $bg_cb_id['status'], 'WP break-glass ID callback redirects 303');
assert_same(1800, $bg_cb_id['cookie']['max_age'], 'WP break-glass cookie TTL hard-capped to 1800s');
$wp_bg_id_cookie = $bg_cb_id['cookie']['value'];

$wp_bg_admin_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_bg_id_cookie],
], $bg_policy, $bg_cfg);
assert_same('allow', $wp_bg_admin_ok['action'], 'WP break-glass ID allowed on /wp-admin/*');
assert_same(true, $wp_bg_admin_ok['context']['verified'], 'WP break-glass ID marks verified=true');
assert_same('break_glass_id', $wp_bg_admin_ok['context']['decision'], 'WP break-glass ID decision');
assert_same('BG-WPID-1111', $wp_bg_admin_ok['context']['break_glass_code'], 'WP break-glass code surfaced');

$wp_bg_billing_denied = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/billing/orders',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_bg_id_cookie],
], $bg_policy, $bg_cfg);
assert_same('respond', $wp_bg_billing_denied['action'], 'WP break-glass ID denied outside allowed_routes');

// Revoked via revoked_users -> rejected immediately
$bg_policy_revoked = array_merge($bg_policy, ['revoked_users' => ['pass:bgp_wp_1' => $bg_now + 5]]);
$wp_bg_revoked = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_bg_id_cookie],
], $bg_policy_revoked, array_merge($bg_cfg, ['now' => $bg_now + 10]));
assert_same('respond', $wp_bg_revoked['action'], 'WP revoked break-glass session rejected');

// No-ID break-glass unlocks /wp-admin/* (verified=false) but NEVER bypasses /alcohol/* (age:18+)
$bg_cb_noid = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US'],
    'post' => ['pass_token' => 'tok_wp_bg_noid', 'next' => '/wp-admin/index.php'],
], $bg_policy, $bg_cfg, function ($tok) {
    return [
        'valid' => true,
        'user_id' => 'pass:bgp_wp_2',
        'country' => 'US',
        'kyc_verified' => false,
        'kyc_lane' => 'break_glass_unverified',
        'session_max_age' => 900,
        'allowed_routes' => ['/*'],
        'break_glass_code' => 'BG-WPNO-2222',
        'token_use' => 'callback',
    ];
});
assert_same(900, $bg_cb_noid['cookie']['max_age'], 'WP no-ID break-glass cookie capped to 900s');
$wp_bg_noid_cookie = $bg_cb_noid['cookie']['value'];

$wp_noid_admin = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_bg_noid_cookie],
], $bg_policy, $bg_cfg);
assert_same('allow', $wp_noid_admin['action'], 'WP no-ID break-glass allowed on /wp-admin/*');
assert_same(false, $wp_noid_admin['context']['verified'], 'WP no-ID break-glass marks verified=false');
assert_same('break_glass_unverified', $wp_noid_admin['context']['decision'], 'WP no-ID break-glass decision');

$wp_noid_age = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/alcohol/wine',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_bg_noid_cookie],
], $bg_policy, $bg_cfg);
assert_same('respond', $wp_noid_age['action'], 'WP no-ID break-glass NEVER bypasses statutory age:18+ route');

// 16. Reject unprefixed 23pass_session dev cookie on HTTPS prod (subdomain cookie tossing defense)
$dev_gate_cfg = [
    'site_key' => 'pk_live_wp_dev_gate',
    'secret_key' => 'sk_live_wp_dev_gate_secret',
    'trusted_geo_provider' => 'cloudflare',
    'allow_insecure_local_cookie' => false,
];
$dev_gate_policy = [
    'hostname' => 'shop.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'all_traffic',
    'min_identity_strength' => 'standard',
    'protected_routes' => [
        ['pattern' => '/wp-admin/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'unauth_action' => 'auto'],
    ],
    'bypass_paths' => [],
    'ip_allowlist' => [],
    'au_vpn_asns' => [9009],
];
$tossed_val = pass23_sign_cookie_value([
    'iss' => PASS23_DEFAULT_AUTH_ORIGIN,
    'sub' => 'usr-wp-tossed',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'iat' => time(),
    'exp' => time() + 3600,
], $dev_gate_cfg['secret_key']);
$wp_tossed_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_DEV_SESSION_COOKIE_NAME => $tossed_val],
], $dev_gate_policy, $dev_gate_cfg);
assert_same('respond', $wp_tossed_res['action'], 'WP rejects unprefixed 23pass_session cookie on HTTPS prod');

$wp_host_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/index.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $tossed_val],
], $dev_gate_policy, $dev_gate_cfg);
assert_same('allow', $wp_host_ok['action'], 'WP accepts __Host-23pass_session cookie on HTTPS prod');

// 17. Post-quantum AES-256-GCM cookie confidentiality, cross-host AAD binding, tampering & legacy v2wp rejection
if (pass23_wp_aes_gcm_available()) {
    assert_true(strpos($tossed_val, 'v3wp.') === 0, 'WP cookie sealed with v3wp AES-256-GCM');
    $v3_parts = explode('.', $tossed_val);
    assert_same(3, count($v3_parts), 'v3wp cookie has 3 segments');
    $raw_ct = base64_decode(strtr($v3_parts[2] . str_repeat('=', (4 - (strlen($v3_parts[2]) % 4)) % 4), '-_', '+/'), true);
    assert_true(is_string($raw_ct) && strpos($raw_ct, 'usr-wp-tossed') === false, 'v3wp cookie ciphertext hides sub claim');
    assert_true(strpos($raw_ct, 'shop.example.com.au') === false, 'v3wp cookie ciphertext hides aud claim');

    // Cross-host transplant MUST fail HKDF + AEAD AAD authentication
    assert_same(null, pass23_verify_cookie_value($tossed_val, $dev_gate_cfg['secret_key'], 'other.example.com.au'), 'v3wp rejects cross-host transplant');

    // Tampered tag/ciphertext MUST fail authentication
    $tampered_v3 = $v3_parts[0] . '.' . $v3_parts[1] . '.' . substr($v3_parts[2], 0, -4) . 'AAAA';
    assert_same(null, pass23_verify_cookie_value($tampered_v3, $dev_gate_cfg['secret_key'], 'shop.example.com.au'), 'v3wp rejects tampered ciphertext');

    // Legacy unencrypted v2wp HMAC cookie MUST be rejected when AES-256-GCM is available
    $legacy_json = json_encode([
        'sub' => 'usr-legacy-wp',
        'aud' => 'shop.example.com.au',
        'country' => 'AU',
        'lane' => 'default_id_sms',
        'strength' => 'standard',
        'exp' => time() + 3600,
    ], JSON_UNESCAPED_SLASHES);
    $legacy_b64 = rtrim(strtr(base64_encode($legacy_json), '+/', '-_'), '=');
    $legacy_sig = hash_hmac('sha256', $legacy_b64, $dev_gate_cfg['secret_key']);
    assert_same(null, pass23_verify_cookie_value('v2wp.' . $legacy_b64 . '.' . $legacy_sig, $dev_gate_cfg['secret_key'], 'shop.example.com.au'), 'legacy unencrypted v2wp cookie rejected when AES-256-GCM is available');
}

// 18. session_ttl_days = 0 -> non-persistent browser session cookie (expires=0, max_age=null) + configurable step-up exp
$zero_now = 1765005000;
$zero_policy = array_merge($bg_policy, ['session_ttl_days' => 0]);
$zero_cfg = array_merge($bg_cfg, ['now' => $zero_now]);
$zero_state_val = pass23_sign_callback_state_cookie($zero_cfg['secret_key'], 'shop.example.com.au', $zero_now);
$zero_state_parts = explode('.', $zero_state_val);
$zero_cb_hash = pass23_compute_callback_state_hash($zero_state_parts[1]);
$zero_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $zero_state_val],
    'post' => ['pass_token' => 'tok_wp_zero', 'next' => '/wp-admin/index.php'],
], $zero_policy, $zero_cfg, function ($tok) use ($zero_cb_hash) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_zero_1',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'strong_id_sms_bank',
        'kyc_strength' => 'strong',
        'token_use' => 'callback',
        'cb_state_hash' => $zero_cb_hash,
    ];
});
assert_same(0, $zero_cb['cookie']['expires'], 'WP session_ttl_days=0 emits non-persistent browser session cookie (expires=0)');
assert_same(null, $zero_cb['cookie']['max_age'], 'WP session_ttl_days=0 omits persistent max_age');
$zero_claims = pass23_verify_cookie_value($zero_cb['cookie']['value'], $zero_cfg['secret_key'], 'shop.example.com.au', $zero_now, $zero_cfg['auth_origin']);
assert_same($zero_now + 900, $zero_claims['exp'], 'WP session_ttl_days=0 defaults cryptographic exp to 900s (15 min)');

$zero_custom_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $zero_state_val],
    'post' => ['pass_token' => 'tok_wp_zero_custom', 'next' => '/wp-admin/index.php'],
], array_merge($bg_policy, ['session_ttl_days' => 30]), array_merge($zero_cfg, ['session_days' => 0, 'action_session_ttl_seconds' => 300]), function ($tok) use ($zero_cb_hash) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_zero_2',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'strong_id_sms_bank',
        'kyc_strength' => 'strong',
        'token_use' => 'callback',
        'cb_state_hash' => $zero_cb_hash,
    ];
});
assert_same(0, $zero_custom_cb['cookie']['expires'], 'WP session_days=0 override emits browser session cookie');
$zero_custom_claims = pass23_verify_cookie_value($zero_custom_cb['cookie']['value'], $zero_cfg['secret_key'], 'shop.example.com.au', $zero_now, $zero_cfg['auth_origin']);
assert_same($zero_now + 300, $zero_custom_claims['exp'], 'WP action_session_ttl_seconds=300 sets 5-minute cryptographic exp');

// 19. 23Pass Login (OIDC + PKCE S256) helpers
$pkce = pass23_generate_pkce_pair();
assert_same('S256', $pkce['code_challenge_method'], 'PKCE method is S256');
assert_true(strlen($pkce['code_verifier']) >= 43, 'PKCE verifier has >= 43 chars');
assert_same(43, strlen($pkce['code_challenge']), 'PKCE SHA-256 base64url challenge is 43 chars');

$login_url = pass23_build_login_url([
    'client_id' => 'p23oidc_wp_shop',
    'redirect_uri' => 'https://shop.example.com.au/23pass/callback',
    'code_challenge' => $pkce['code_challenge'],
    'state' => 'wp_state_1',
    'nonce' => 'wp_nonce_1',
    'min_strength' => 'standard',
]);
assert_true(strpos($login_url, 'https://auth.23pass.com/oidc/authorize?') === 0, 'Login URL targets auth.23pass.com/oidc/authorize');
assert_true(strpos($login_url, 'acr_values=urn%3A23pass%3Astrength%3Astandard') !== false, 'Login URL includes acr_values strength floor');
assert_true(strpos($login_url, 'code_challenge_method=S256') !== false, 'Login URL includes S256 PKCE');

$login_now = 1765006000;
$test_rsa_key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$test_rsa_details = openssl_pkey_get_details($test_rsa_key);
$test_jwks = [
    'keys' => [
        [
            'kty' => 'RSA',
            'kid' => 'oidc-1',
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => pass23_base64url_encode($test_rsa_details['rsa']['n']),
            'e' => pass23_base64url_encode($test_rsa_details['rsa']['e']),
        ],
    ],
];
$sign_rs256 = function (array $header, array $payload) use ($test_rsa_key): string {
    $input = pass23_base64url_encode(json_encode($header)) . '.' . pass23_base64url_encode(json_encode($payload));
    $sig = '';
    openssl_sign($input, $sig, $test_rsa_key, OPENSSL_ALGO_SHA256);
    return $input . '.' . pass23_base64url_encode($sig);
};
$base_login_claims = [
    'iss' => 'https://auth.23pass.com',
    'sub' => 'p23_wp_pairwise_1',
    'aud' => 'p23oidc_wp_shop',
    'iat' => $login_now,
    'exp' => $login_now + 3600,
    'nonce' => 'wp_nonce_1',
    'acr' => 'urn:23pass:strength:standard',
    'amr' => ['hwk', 'sms', 'idv'],
    'kyc_verified' => true,
    'kyc_strength' => 'standard',
    'kyc_lane' => 'default_id_sms',
    'country' => 'AU',
    'verified_factors' => ['passkey', 'sms', 'au_id'],
];
$signed_id_token = $sign_rs256(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'oidc-1'], $base_login_claims);

pass23_clear_login_jwks_cache();
$jwks_get_fn = function ($url, $headers) use ($test_jwks) {
    assert_same('https://auth.23pass.com/.well-known/oidc-jwks.json', $url, 'JWKS fetch calls /.well-known/oidc-jwks.json');
    return ['status' => 200, 'body' => json_encode($test_jwks)];
};

$seen_basic = '';
$exchanged = pass23_exchange_login_code([
    'client_id' => 'p23oidc_wp_shop',
    'client_secret' => 'p23sec_wp',
    'code' => 'wp_code_1',
    'redirect_uri' => 'https://shop.example.com.au/23pass/callback',
    'code_verifier' => $pkce['code_verifier'],
    'expected_nonce' => 'wp_nonce_1',
    'min_strength' => 'standard',
    'now' => $login_now,
], function ($url, $headers, $body) use ($signed_id_token, &$seen_basic) {
    assert_same('https://auth.23pass.com/oidc/token', $url, 'Token exchange calls /oidc/token');
    $seen_basic = $headers['Authorization'] ?? '';
    return [
        'status' => 200,
        'body' => json_encode([
            'access_token' => 'p23at_wp_1',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'id_token' => $signed_id_token,
            'scope' => 'openid profile pass23:assurance',
        ]),
    ];
}, $jwks_get_fn);
assert_true($exchanged['valid'], '23Pass Login code exchange with RS256 JWKS verification succeeds');
assert_same('Basic ' . base64_encode('p23oidc_wp_shop:p23sec_wp'), $seen_basic, 'Confidential client sends Basic auth');
assert_same('p23_wp_pairwise_1', $exchanged['claims']['sub'], 'Pairwise sub decoded cleanly');

// Forged RS256 signature is rejected
$id_parts = explode('.', $signed_id_token);
$forged_sig_res = pass23_verify_login_id_token(
    $id_parts[0] . '.' . $id_parts[1] . '.AAAA',
    ['client_id' => 'p23oidc_wp_shop', 'now' => $login_now, 'jwks' => $test_jwks]
);
assert_same(false, $forged_sig_res['valid'], 'Forged RS256 signature rejected');
assert_same('invalid_id_token_signature', $forged_sig_res['error'], 'Error reports invalid_id_token_signature');

// Future nbf and multi-aud missing azp rejected
$nbf_tok = $sign_rs256(['alg' => 'RS256', 'kid' => 'oidc-1'], array_merge($base_login_claims, ['nbf' => $login_now + 120]));
$nbf_res = pass23_verify_login_id_token($nbf_tok, ['client_id' => 'p23oidc_wp_shop', 'now' => $login_now, 'jwks' => $test_jwks]);
assert_same(false, $nbf_res['valid'], 'Future nbf rejected');
assert_same('id_token_not_yet_valid', $nbf_res['error'], 'Error reports id_token_not_yet_valid');

$multi_aud_tok = $sign_rs256(['alg' => 'RS256', 'kid' => 'oidc-1'], array_merge($base_login_claims, ['aud' => ['p23oidc_wp_shop', 'other_client']]));
$multi_aud_res = pass23_verify_login_id_token($multi_aud_tok, ['client_id' => 'p23oidc_wp_shop', 'now' => $login_now, 'jwks' => $test_jwks]);
assert_same(false, $multi_aud_res['valid'], 'Multi-audience without azp rejected');
assert_same('azp_mismatch', $multi_aud_res['error'], 'Error reports azp_mismatch');

// Non-HTTPS auth_origin rejected
$unsafe_origin_res = pass23_exchange_login_code([
    'client_id' => 'p23oidc_wp_shop',
    'code' => 'c',
    'redirect_uri' => 'https://shop.example.com.au/cb',
    'code_verifier' => 'v',
    'auth_origin' => 'http://evil.example.com',
]);
assert_same(false, $unsafe_origin_res['valid'], 'Non-HTTPS auth_origin rejected');
assert_same('unsafe_auth_origin', $unsafe_origin_res['error'], 'Error reports unsafe_auth_origin');

$too_weak = pass23_verify_login_id_token($signed_id_token, [
    'client_id' => 'p23oidc_wp_shop',
    'expected_nonce' => 'wp_nonce_1',
    'min_strength' => 'strong',
    'now' => $login_now,
    'jwks' => $test_jwks,
]);
assert_same(false, $too_weak['valid'], 'Strong strength check rejects standard id_token');
assert_same('insufficient_kyc_strength', $too_weak['error'], 'Error reports insufficient_kyc_strength');

$bad_nonce = pass23_verify_login_id_token($signed_id_token, [
    'client_id' => 'p23oidc_wp_shop',
    'expected_nonce' => 'wrong_nonce',
    'min_strength' => 'lite',
    'now' => $login_now,
    'jwks' => $test_jwks,
]);
assert_same(false, $bad_nonce['valid'], 'Nonce mismatch rejected');

$userinfo = pass23_fetch_login_userinfo('p23at_wp_1', '', function ($url, $headers) {
    assert_same('https://auth.23pass.com/oidc/userinfo', $url, 'UserInfo calls /oidc/userinfo');
    assert_same('Bearer p23at_wp_1', $headers['Authorization'] ?? '', 'UserInfo passes Bearer token');
    return ['status' => 200, 'body' => json_encode(['sub' => 'p23_wp_pairwise_1', 'kyc_verified' => true])];
});
assert_true($userinfo['valid'], 'UserInfo fetch succeeds');
assert_same('p23_wp_pairwise_1', $userinfo['userinfo']['sub'], 'UserInfo returns sub');

// 20. Security hardening: pass23_parse_bool, callback geo-lookup string origin, and no localhost auto dev-headers
assert_same(false, pass23_parse_bool('false', true), 'string "false" parses to boolean false');
assert_same(false, pass23_parse_bool('0', true), 'string "0" parses to boolean false');
assert_same(true, pass23_parse_bool('true', false), 'string "true" parses to boolean true');

$cb_geo_origins = [];
pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'peer_ip' => '1.128.42.10',
    'cookies' => $wp_state_cookies,
    'post' => ['pass_token' => 'tok_cb_geo', 'next' => '/wp-admin'],
], $policy_with_geo, $config, function () use ($wp_state_hash) {
    return ['valid' => true, 'user_id' => 'usr_cb_geo', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard', 'token_use' => 'callback', 'cb_state_hash' => $wp_state_hash];
}, function ($prefix, $token, $origin) use (&$cb_geo_origins) {
    $cb_geo_origins[] = $origin;
    return ['prefix' => $prefix, 'country' => 'AU', 'asn' => 1221, 'is_au_vpn' => false];
});
assert_same(1, count($cb_geo_origins), 'callback geo lookup fired once');
assert_same('https://auth.23pass.com.au', $cb_geo_origins[0], 'callback geo lookup passes origin string (not $policy array)');

$localhost_dev_spoof = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'localhost',
    'headers' => ['X-23Pass-Dev-Country' => 'AU', 'CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, array_merge($config, ['allow_insecure_local_cookie' => false]));
assert_same('respond', $localhost_dev_spoof['action'], 'localhost Host header alone does NOT enable X-23Pass-Dev-* headers');

// 21. WordPress routing bypasses (?rest_route=, /index.php/, ?wc-ajax=, ?pagename=, case-insensitivity, bypass traversal)
$wp_rest_route = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/',
    'query_string' => 'rest_route=/shop/order',
    'query' => ['rest_route' => '/shop/order'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_rest_route['action'], '?rest_route=/shop/order caught by /wp-json/shop/* rule');

$wp_rest_bypass_try = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/health',
    'query_string' => 'rest_route=/shop/order',
    'query' => ['rest_route' => '/shop/order'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_rest_bypass_try['action'], '/health?rest_route=/shop/order cannot abuse bypass_paths');

$wp_index_php = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/index.php/wp-json/shop/order',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_index_php['action'], '/index.php/ prefix caught by /wp-json/shop/* rule');

$wp_wc_ajax = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/',
    'query_string' => 'wc-ajax=checkout',
    'query' => ['wc-ajax' => 'checkout'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_wc_ajax['action'], '?wc-ajax=checkout caught by /checkout/* rule');

$wp_pagename = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/',
    'query_string' => 'pagename=checkout',
    'query' => ['pagename' => 'checkout'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_pagename['action'], '?pagename=checkout caught by /checkout/* rule');

$wp_uppercase = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/WP-ADMIN/options.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_uppercase['action'], 'Uppercase /WP-ADMIN/options.php matched case-insensitively');

// 22. Hardware key (require_hardware_key / hwk) enforcement & IPv6 CIDR allowlist
$hwk_policy = array_merge($policy, [
    'protected_routes' => [
        ['pattern' => '/vault/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'require_hardware_key' => true, 'unauth_action' => 'json_401'],
    ],
]);
$hwk_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => $wp_state_cookies,
    'post' => ['pass_token' => 'tok_hwk', 'next' => '/vault/keys'],
], $hwk_policy, $config, function () use ($wp_state_hash) {
    return ['valid' => true, 'user_id' => 'usr_hwk', 'country' => 'AU', 'kyc_lane' => 'strong_id_sms_bank', 'kyc_strength' => 'strong', 'hardware_key_verified' => true, 'token_use' => 'callback', 'cb_state_hash' => $wp_state_hash];
});
$hwk_cookie = $hwk_cb['cookie']['value'];

$no_hwk_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/vault/keys',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => $cookie_jar,
], $hwk_policy, $config);
assert_same('respond', $no_hwk_res['action'], 'Session without hwk rejected on require_hardware_key route');
$no_hwk_body = json_decode($no_hwk_res['body'], true);
assert_same('23pass_hardware_key_required', $no_hwk_body['error'], 'HWK error code returned');
assert_same(true, $no_hwk_body['require_hardware_key'], 'require_hardware_key flag returned');
assert_true(strpos($no_hwk_body['verify_url'], 'require_hwk=1') !== false, 'verify_url includes require_hwk=1');

$with_hwk_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/vault/keys',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $hwk_cookie],
], $hwk_policy, $config);
assert_same('allow', $with_hwk_res['action'], 'Session with hwk=true allowed on require_hardware_key route');
assert_same(true, $with_hwk_res['context']['hardware_key_verified'], 'Context surfaces hardware_key_verified=true');

assert_true(pass23_is_ip_in_allowlist('2001:db8:abcd::42', ['2001:db8:abcd::/48']), 'IPv6 CIDR match');
assert_true(!pass23_is_ip_in_allowlist('2001:db8:abce::42', ['2001:db8:abcd::/48']), 'IPv6 CIDR mismatch');

// 23. Leading-slash REQUEST_URI parsing, POST rest_route/pagename, and unpinned CF-Connecting-IP anti-spoofing
list($split_path_2, $split_qs_2) = pass23_split_request_uri('//wp-json/shop/order?foo=1');
assert_same('//wp-json/shop/order', $split_path_2, 'Double-slash REQUEST_URI preserves full path');
assert_same('foo=1', $split_qs_2, 'Double-slash REQUEST_URI preserves query string');
list($split_path_3, $split_qs_3) = pass23_split_request_uri('///checkout/cart#frag');
assert_same('///checkout/cart', $split_path_3, 'Triple-slash REQUEST_URI does not collapse to /');
assert_same('', $split_qs_3, 'Fragment stripped cleanly');

$wp_post_rest = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/',
    'post' => ['rest_route' => '/shop/order'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_post_rest['action'], 'POST body rest_route=/shop/order caught by /wp-json/shop/* rule');

$wp_post_page = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/',
    'post' => ['pagename' => 'lite/secret'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_post_page['action'], 'POST body pagename=lite/secret caught by /lite/* rule');

$wp_spoof_cf_allowlist = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/options.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-Connecting-IP' => '203.0.113.42', 'Accept' => 'application/json'],
], $policy, $config);
assert_same('respond', $wp_spoof_cf_allowlist['action'], 'Spoofed CF-Connecting-IP rejected for ip_allowlist on unpinned auto provider');

// 24. Edge X-23Pass-CF-AU-VPN header and opt-in fail_closed_on_geo_lookup_error
$cf_config = array_merge($config, [
    'trusted_geo_provider' => 'cloudflare',
    'trust_23pass_worker_headers' => true,
    'geo_lookup_fn' => function () {
        return null; // Simulate /api/v1/geo outage
    },
]);
$cf_policy_geo = array_merge($policy, [
    'geo_token' => 'g1.wp.test',
    'fail_open' => false,
]);
$wp_edge_vpn_hdr = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/pay',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'CF-Connecting-IP' => '103.216.220.102',
        'X-23Pass-CF-AU-VPN' => '1',
        'Accept' => 'text/html',
    ],
], $cf_policy_geo, $cf_config);
assert_same('respond', $wp_edge_vpn_hdr['action'], 'X-23Pass-CF-AU-VPN: 1 forces verification');
assert_contains('reason=au_vpn', $wp_edge_vpn_hdr['headers']['Location'], 'Redirect reason is au_vpn for edge VPN header');

$cf_config_strict = array_merge($cf_config, ['fail_closed_on_geo_lookup_error' => true]);
$wp_geo_fc = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/pay',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'CF-Connecting-IP' => '1.128.0.1',
        'Accept' => 'text/html',
    ],
], $cf_policy_geo, $cf_config_strict);
assert_same('respond', $wp_geo_fc['action'], 'Opt-in fail_closed_on_geo_lookup_error gates AU when geo lookup fails');
assert_contains('reason=geo_unverified', $wp_geo_fc['headers']['Location'], 'Redirect reason is geo_unverified when pinned CDN fails closed');

// 25. 23Pass Login require_hardware_key (AAL3 / 4FA), email scope, and records_match_status claims
$wp_login_hwk_url = pass23_build_login_url([
    'client_id' => 'p23oidc_wp_4fa',
    'redirect_uri' => 'https://shop.example.com.au/23pass/callback',
    'code_challenge' => 'chal_wp_4fa',
    'state' => 'st_wp_4fa',
    'scope' => 'openid profile email pass23:assurance',
    'min_strength' => 'strong',
    'require_hardware_key' => true,
]);
assert_contains('acr_values=urn%3A23pass%3Astrength%3Astrong%3Ahwk', $wp_login_hwk_url, 'Login URL encodes strong:hwk acr_values');
assert_contains('scope=openid%20profile%20email%20pass23%3Aassurance', $wp_login_hwk_url, 'Login URL includes email scope');

$wp_login_aal3_url = pass23_build_login_url([
    'client_id' => 'p23oidc_wp_4fa',
    'redirect_uri' => 'https://shop.example.com.au/23pass/callback',
    'code_challenge' => 'chal_wp_4fa',
    'state' => 'st_wp_4fa',
    'require_hardware_key' => true,
]);
assert_contains('acr_values=urn%3A23pass%3Aaal%3A3', $wp_login_aal3_url, 'Login URL encodes urn:23pass:aal:3 when only require_hardware_key is set');

$wp_now = time();
$wp_no_hwk_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256'])) . '.' .
    pass23_base64url_encode(json_encode([
        'iss' => 'https://auth.23pass.com',
        'sub' => 'p23_wp_u1',
        'aud' => 'p23oidc_wp_4fa',
        'iat' => $wp_now,
        'exp' => $wp_now + 600,
        'kyc_verified' => true,
        'kyc_strength' => 'strong',
        'hardware_key_verified' => false,
    ])) . '.sig';
$wp_no_hwk_res = pass23_validate_login_id_token_claims(
    $wp_no_hwk_jwt,
    'https://auth.23pass.com',
    'p23oidc_wp_4fa',
    null,
    'strong',
    $wp_now,
    true
);
assert_true(empty($wp_no_hwk_res['valid']), 'Rejects id_token missing hardware_key_verified when require_hardware_key=true');
assert_same('hardware_key_required', $wp_no_hwk_res['error'], 'Error code is hardware_key_required');

$wp_hwk_email_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256'])) . '.' .
    pass23_base64url_encode(json_encode([
        'iss' => 'https://auth.23pass.com',
        'sub' => 'p23_wp_u2',
        'aud' => 'p23oidc_wp_4fa',
        'iat' => $wp_now,
        'exp' => $wp_now + 600,
        'kyc_verified' => true,
        'kyc_strength' => 'strong',
        'hardware_key_verified' => true,
        'records_match_status' => 'match',
        'email' => 'alice@shop.example.com.au',
        'email_verified' => true,
    ])) . '.sig';
$wp_hwk_email_res = pass23_validate_login_id_token_claims(
    $wp_hwk_email_jwt,
    'https://auth.23pass.com',
    'p23oidc_wp_4fa',
    null,
    'strong',
    $wp_now,
    true
);
assert_true(!empty($wp_hwk_email_res['valid']), 'Accepts id_token with hardware_key_verified=true');
assert_true($wp_hwk_email_res['claims']['hardware_key_verified'] === true, 'Preserves hardware_key_verified claim');
assert_same('match', $wp_hwk_email_res['claims']['records_match_status'], 'Preserves records_match_status claim');
assert_same('alice@shop.example.com.au', $wp_hwk_email_res['claims']['email'], 'Preserves email claim');
assert_true($wp_hwk_email_res['claims']['email_verified'] === true, 'Preserves email_verified claim');

// 26. MED-07: Tightened JSON callback Sec-Fetch-Site / Origin check
$cb_verifier_ok = function () {
    return ['valid' => true, 'user_id' => 'usr_wp_med07', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard'];
};
$wp_cb_samesite = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/json',
        'Sec-Fetch-Site' => 'same-site',
        'Origin' => 'https://sub.shop.example.com.au',
    ],
    'body' => json_encode(['pass_token' => 'tok_ss', 'next' => '/wp-admin']),
], $policy, $config, $cb_verifier_ok);
assert_same(403, $wp_cb_samesite['status'], 'MED-07: same-site subdomain JSON callback without state cookie rejected 403');

$wp_cb_bare_json = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['Content-Type' => 'application/json'],
    'body' => json_encode(['pass_token' => 'tok_bare', 'next' => '/wp-admin']),
], $policy, $config, $cb_verifier_ok);
assert_same(403, $wp_cb_bare_json['status'], 'MED-07: JSON callback missing Sec-Fetch-Site & Origin rejected 403');

$wp_cb_same_origin = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['Content-Type' => 'application/json', 'Sec-Fetch-Site' => 'same-origin'],
    'body' => json_encode(['pass_token' => 'tok_so', 'next' => '/wp-admin']),
], $policy, $config, $cb_verifier_ok);
assert_same(303, $wp_cb_same_origin['status'], 'MED-07: Sec-Fetch-Site: same-origin JSON callback succeeds');

$wp_cb_origin_match = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['Content-Type' => 'application/json', 'Origin' => 'https://shop.example.com.au'],
    'body' => json_encode(['pass_token' => 'tok_orig', 'next' => '/wp-admin']),
], $policy, $config, $cb_verifier_ok);
assert_same(303, $wp_cb_origin_match['status'], 'MED-07: absent Sec-Fetch-Site with exact canonical Origin succeeds');

// 27. MED-08: Uncollapsed matrix-param & encoded dot-segment matching on protect_listed
assert_same('/wp-admin/..;x/options.php', pass23_normalize_uncollapsed_pathname('/wp-admin/..;x/options.php/'), 'MED-08 uncollapsed matrix path');
$wp_matrix_bypass = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-admin/..;x/options.php',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('respond', $wp_matrix_bypass['action'], 'MED-08: /wp-admin/..;x/options.php still matches /wp-admin/*');

$wp_encoded_dot = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/wp-json/shop/%2e%2e/order',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
], $policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('respond', $wp_encoded_dot['action'], 'MED-08: /wp-json/shop/%2e%2e/order still matches /wp-json/shop/*');

// 28. MED-09: auto mode under fail_open=true + geo lookup outage & callback geo outage
$policy_med09 = array_merge($policy_with_geo, ['fail_open' => true]);
$null_geo_fn = function () {
    return null;
};
$wp_auto_fo = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'peer_ip' => '1.128.42.19',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $policy_med09, array_merge($config, ['fail_open' => true]), null, $null_geo_fn);
assert_same('respond', $wp_auto_fo['action'], 'MED-09: auto mode with fail_open=true does not forge domestic_fastpath on geo outage');
assert_contains('reason=geo_unverified', $wp_auto_fo['headers']['Location'], 'MED-09: redirect carries reason=geo_unverified');

$wp_cb_geo_outage = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'peer_ip' => '1.128.42.19',
    'headers' => ['Content-Type' => 'application/json', 'Sec-Fetch-Site' => 'same-origin', 'CF-IPCountry' => 'AU'],
    'body' => json_encode(['pass_token' => 'tok_cb_outage', 'next' => '/wp-admin']),
], $policy_with_geo, $config, $cb_verifier_ok, $null_geo_fn);
assert_same(303, $wp_cb_geo_outage['status'], 'MED-09: callback completes during geo outage');
$cb_outage_claims = pass23_verify_cookie_value($wp_cb_geo_outage['cookie']['value'], $config['secret_key'], 'shop.example.com.au', $config['now'], $config['auth_origin']);
assert_true(is_array($cb_outage_claims) && !isset($cb_outage_claims['session_country']), 'MED-09: callback resets cb_country=XX on geo outage (no spoofed session_country=AU)');

// 29. MED-10: WordPress REST API HTTP method override (?_method= & X-HTTP-Method-Override) on POST
$method_policy = array_merge($policy, [
    'protected_routes' => [
        ['pattern' => '/wp-json/wp/v2/users/*', 'methods' => ['DELETE', 'PUT'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'strong', 'unauth_action' => 'block_403'],
    ],
]);
$wp_override_qs = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/wp-json/wp/v2/users/1',
    'query_string' => '_method=DELETE',
    'query' => ['_method' => 'DELETE'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $method_policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('respond', $wp_override_qs['action'], 'MED-10: POST ?_method=DELETE caught by DELETE rule');
assert_same(403, $wp_override_qs['status'], 'MED-10: POST ?_method=DELETE enforces block_403');

$wp_override_hdr = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/wp-json/wp/v2/users/1',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'X-HTTP-Method-Override' => 'PUT', 'Accept' => 'application/json'],
], $method_policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('respond', $wp_override_hdr['action'], 'MED-10: POST X-HTTP-Method-Override: PUT caught by PUT rule');
assert_same(403, $wp_override_hdr['status'], 'MED-10: POST X-HTTP-Method-Override: PUT enforces block_403');

// 30. MED-11: Multi-rule strictest-wins merge (inherited min_identity_strength, min_age, block_403 rank)
$merge_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_merge',
    'hostname' => 'shop.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'strong',
    'min_age' => 18,
    'age_require_id' => true,
    'protected_routes' => [
        ['pattern' => '/public/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'min_identity_strength' => 'lite', 'min_age' => null, 'unauth_action' => 'redirect'],
        ['pattern' => '/wp-json/vip/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'unauth_action' => 'block_403'],
        ['pattern' => '/wp-json/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'min_age' => 21, 'unauth_action' => 'json_401'],
    ],
];
$merged_direct = pass23_merge_protected_route_rules($merge_policy['protected_routes'], $merge_policy);
assert_same('all_traffic', $merged_direct['gate_policy'], 'MED-11: merge preserves all_traffic');
assert_same('strong', $merged_direct['min_identity_strength'], 'MED-11: omitted rule strength resolves against policy strong (not lite)');
assert_same(21, $merged_direct['min_age'], 'MED-11: min_age merges max non-null (21 beats null and site 18)');
assert_same('block_403', $merged_direct['unauth_action'], 'MED-11: unauth_action ranks block_403 above json_401 and redirect');

// When one rule sets min_age => null and another omits min_age, omitted rule inherits site min_age => 18
$merged_inherit_age = pass23_merge_protected_route_rules([
    ['pattern' => '/a/*', 'min_age' => null, 'unauth_action' => 'auto'],
    ['pattern' => '/b/*', 'unauth_action' => 'auto'],
], $merge_policy);
assert_same(18, $merged_inherit_age['min_age'], 'MED-11: omitted min_age inherits policy min_age=18 over sibling null');

// Only when ALL matched rules explicitly set min_age => null does merged min_age stay null
$merged_all_null = pass23_merge_protected_route_rules([
    ['pattern' => '/a/*', 'min_age' => null, 'unauth_action' => 'auto'],
    ['pattern' => '/b/*', 'min_age' => null, 'unauth_action' => 'auto'],
], $merge_policy);
assert_same(null, $merged_all_null['min_age'], 'MED-11: min_age stays null when ALL matched rules set null');

// End-to-end WordPress multi-rule merge check via ?rest_route=/vip/items on /public/home
$wp_merge_e2e = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/public/home',
    'query_string' => 'rest_route=/vip/items',
    'query' => ['rest_route' => '/vip/items'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $merge_policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
assert_same('respond', $wp_merge_e2e['action'], 'MED-11 e2e: multi-rule request gated');
assert_same(403, $wp_merge_e2e['status'], 'MED-11 e2e: block_403 wins over redirect and json_401');
$wp_merge_body = json_decode($wp_merge_e2e['body'], true);
assert_same(21, $wp_merge_body['required_min_age'], 'MED-11 e2e: merged required_min_age=21 enforced');

// 31. Cross-site HTML callback same-origin retry (Brave iOS / Safari ITP) + 30m state TTL + Login CSRF defense
assert_same(1800, PASS23_CALLBACK_STATE_TTL_SECONDS, 'Callback state TTL is 1800 seconds (30 minutes)');
$wp_cb_state = pass23_sign_callback_state_cookie($config['secret_key'], 'shop.example.com.au', $config['now']);
$wp_cb_state_hash = pass23_compute_callback_state_hash(explode('.', $wp_cb_state)[1]);
$wp_cb_verify_calls = 0;
$wp_cb_verify_fn = function ($tok, $host, $strength) use (&$wp_cb_verify_calls, $wp_cb_state_hash) {
    $wp_cb_verify_calls += 1;
    return [
        'valid' => true,
        'user_id' => 'usr_wp_brave',
        'kyc_lane' => 'default_id_biometric',
        'kyc_strength' => 'standard',
        'country' => 'AU',
        'token_use' => 'callback',
        'cb_state_hash' => $wp_cb_state_hash,
    ];
};
$wp_cb_config = array_merge($config, ['trusted_geo_provider' => 'cloudflare']);
$wp_cb_jwt = 'eyJhbGciOiJFUzI1NiJ9.' . pass23_base64url_encode(json_encode([
    'kyc_lane' => 'default_id_biometric',
    'token_use' => 'callback',
    'cb_state_hash' => $wp_cb_state_hash,
])) . '.sig_wp_012345';
$wp_cb_bounce = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'post' => ['pass_token' => $wp_cb_jwt, 'next' => '/wp-admin/index.php'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/x-www-form-urlencoded',
        'Accept' => 'text/html',
        'Sec-Fetch-Site' => 'cross-site',
        'Sec-Fetch-Dest' => 'document',
        'CF-IPCountry' => 'AU',
    ],
], $policy, $wp_cb_config, $wp_cb_verify_fn);
assert_same(200, $wp_cb_bounce['status'], 'Cross-site HTML POST missing state cookie emits 200 same-origin retry');
assert_same(0, $wp_cb_verify_calls, 'Same-origin retry does NOT burn remote verify_token_fn JTI');
assert_contains('name="cb_retry" value="1"', $wp_cb_bounce['body'], 'Bounce form sets cb_retry=1');

$wp_cb_retry_ok = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'post' => ['pass_token' => $wp_cb_jwt, 'next' => '/wp-admin/index.php', 'cb_retry' => '1'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_cb_state],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/x-www-form-urlencoded',
        'Accept' => 'text/html',
        'Sec-Fetch-Site' => 'same-origin',
        'Sec-Fetch-Dest' => 'document',
        'CF-IPCountry' => 'AU',
    ],
], $policy, $wp_cb_config, $wp_cb_verify_fn);
assert_same(303, $wp_cb_retry_ok['status'], 'Same-origin retry with state cookie succeeds with 303');
assert_same(1, $wp_cb_verify_calls, 'Remote verify_token_fn called once on same-origin retry');

$wp_cb_csrf_fail = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'post' => ['pass_token' => $wp_cb_jwt, 'next' => '/wp-admin/index.php', 'cb_retry' => '1'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/x-www-form-urlencoded',
        'Accept' => 'text/html',
        'Sec-Fetch-Site' => 'same-origin',
        'Sec-Fetch-Dest' => 'document',
        'CF-IPCountry' => 'AU',
    ],
], $policy, $wp_cb_config, $wp_cb_verify_fn);
assert_same(403, $wp_cb_csrf_fail['status'], 'Same-origin retry STILL missing state cookie rejected 403');
assert_same(1, $wp_cb_verify_calls, 'Rejected CSRF probe without state cookie does NOT burn remote JTI');
assert_same(null, $wp_cb_csrf_fail['cookie'], 'Rejected callback sets zero session cookie');
assert_contains('href="/wp-admin/index.php"', $wp_cb_csrf_fail['body'], 'Browser HTML 403 offers recovery link to next path');

// 32. SDK parity: email_policy_hash, allowed_countries, biometric_only, and records_match_status
$wp_parity_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'lite',
    'block_au_vpns' => true,
    'au_vpn_asns' => [],
    'bypass_paths' => [],
    'ip_allowlist' => [],
    'protected_routes' => [
        [
            'pattern' => '/email-gated/*',
            'methods' => ['GET'],
            'gate_policy' => 'foreign_only',
            'email_policy_hash' => 'efh_wp_123',
            'unauth_action' => 'json_401',
        ],
        [
            'pattern' => '/nz-au-only/*',
            'methods' => ['GET'],
            'gate_policy' => 'all_traffic',
            'allowed_countries' => ['AU', 'NZ'],
            'unauth_action' => 'json_401',
        ],
        [
            'pattern' => '/bio-only/*',
            'methods' => ['GET'],
            'gate_policy' => 'all_traffic',
            'min_identity_strength' => 'lite',
            'biometric_only' => true,
            'unauth_action' => 'json_401',
        ],
    ],
];
$wp_parity_cfg = array_merge($config, ['trusted_geo_provider' => 'cloudflare']);

$wp_ef_fast = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/email-gated/docs',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_parity_policy, $wp_parity_cfg);
assert_same('respond', $wp_ef_fast['action'], 'Active Email Filter disables AU domestic fast-path');
assert_same(401, $wp_ef_fast['status'], 'Email Filter returns 401 for unverified AU visitor');

$wp_ef_cookie_ok = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_ef',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'email_policy_hash' => 'efh_wp_123',
    'records_match_status' => 'match',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_ef_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/email-gated/docs',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_ef_cookie_ok],
], $wp_parity_policy, $wp_parity_cfg);
assert_same('allow', $wp_ef_ok['action'], 'Matching email_policy_hash allows request');
assert_same('match', $wp_ef_ok['context']['records_match_status'] ?? null, 'records_match_status surfaced on WP context');

$wp_us_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_us',
    'aud' => 'shop.example.com.au',
    'country' => 'US',
    'lane' => 'default_id_biometric',
    'strength' => 'standard',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_us_denied = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/nz-au-only/apply',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_us_cookie],
], $wp_parity_policy, $wp_parity_cfg);
assert_same('respond', $wp_us_denied['action'], 'allowed_countries rejects US cookie on AU/NZ route');
assert_same(401, $wp_us_denied['status'], 'allowed_countries returns 401');

$wp_lite_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_lite',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'lite_sms',
    'strength' => 'lite',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_bio_denied = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/bio-only/vault',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_lite_cookie],
], $wp_parity_policy, $wp_parity_cfg);
assert_same('respond', $wp_bio_denied['action'], 'biometric_only upgrades lite -> standard and rejects lite_sms cookie');
assert_same(401, $wp_bio_denied['status'], 'biometric_only returns 401 for lite_sms cookie');

// 33. Internal Pentest #3 (HIGH-14 & MED-18): disjoint allowed_countries, explicit empty [] site/rule arrays, and conflicting email_policy_hash fail closed
$wp_disjoint_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'all_traffic',
    'min_identity_strength' => 'standard',
    'allowed_countries' => ['AU', 'NZ'],
    'protected_routes' => [
        ['pattern' => '/secure/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'allowed_countries' => ['AU'], 'unauth_action' => 'json_401'],
        ['pattern' => '/secure/vip/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'allowed_countries' => ['NZ'], 'unauth_action' => 'json_401'],
    ],
];
$wp_au_cookie_disjoint = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_au_disjoint',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_disjoint_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/secure/vip/panel',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_au_cookie_disjoint],
], $wp_disjoint_policy, $wp_parity_cfg);
assert_same('respond', $wp_disjoint_res['action'], 'HIGH-14: disjoint allowed_countries ([AU] vs [NZ]) fails closed and rejects AU cookie');
assert_same(401, $wp_disjoint_res['status'], 'HIGH-14: disjoint allowed_countries returns 401');

// Site-level explicit empty allowed_physical_countries => [] and invalid-only allowed_countries => ['  '] fail closed
$wp_empty_phys_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'allowed_physical_countries' => [],
    'protected_routes' => [
        ['pattern' => '/geo/*', 'methods' => [], 'gate_policy' => 'foreign_only'],
        ['pattern' => '/geo/sub/*', 'methods' => [], 'gate_policy' => 'foreign_only'],
    ],
];
$wp_empty_phys_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/geo/sub/item',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_empty_phys_policy, $wp_parity_cfg);
assert_same('respond', $wp_empty_phys_res['action'], 'HIGH-14: site-level allowed_physical_countries=[] fails closed');
assert_same(403, $wp_empty_phys_res['status'], 'HIGH-14: site-level allowed_physical_countries=[] returns 403');
$wp_empty_phys_body = json_decode($wp_empty_phys_res['body'], true);
assert_same('physical_country_not_allowed', $wp_empty_phys_body['error'] ?? null, 'HIGH-14: physical_country_not_allowed error code');

$wp_empty_doc_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_all',
    'gate_policy' => 'all_traffic',
    'allowed_countries' => ['   '],
];
$wp_empty_doc_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/members/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_au_cookie_disjoint],
], $wp_empty_doc_policy, $wp_parity_cfg);
assert_same('respond', $wp_empty_doc_res['action'], 'HIGH-14: site-level all-invalid allowed_countries fails closed (never falls back to [AU])');
assert_same(401, $wp_empty_doc_res['status'], 'HIGH-14: site-level all-invalid allowed_countries returns 401');

// MED-18: Conflicting email_policy_hash across overlapping protected routes fails closed; identical hashes deduplicate cleanly
$wp_hash_a = str_repeat('a', 64);
$wp_hash_b = str_repeat('b', 64);
$wp_email_conflict_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'protected_routes' => [
        ['pattern' => '/docs/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'email_policy_hash' => $wp_hash_a, 'unauth_action' => 'json_401'],
        ['pattern' => '/docs/fin/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'email_policy_hash' => $wp_hash_b, 'unauth_action' => 'json_401'],
        ['pattern' => '/docs/same/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'email_policy_hash' => $wp_hash_a, 'unauth_action' => 'json_401'],
    ],
];
$wp_merged_conflict = pass23_merge_protected_route_rules([
    $wp_email_conflict_policy['protected_routes'][0],
    $wp_email_conflict_policy['protected_routes'][1],
], $wp_email_conflict_policy);
assert_same('__pass23_conflicting_email_policy__', $wp_merged_conflict['email_policy_hash'], 'MED-18: conflicting email_policy_hash sets unsatisfiable sentinel');

$wp_cookie_hash_a = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_em_a',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'email_policy_hash' => $wp_hash_a,
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_cookie_hash_b = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_em_b',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'email_policy_hash' => $wp_hash_b,
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);

$wp_conflict_a = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/docs/fin/q4',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_cookie_hash_a],
], $wp_email_conflict_policy, $wp_parity_cfg);
assert_same('respond', $wp_conflict_a['action'], 'MED-18: conflicting email_policy_hash rejects hash A cookie');
assert_same(401, $wp_conflict_a['status'], 'MED-18: conflicting email_policy_hash returns 401 for hash A');

$wp_conflict_b = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/docs/fin/q4',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_cookie_hash_b],
], $wp_email_conflict_policy, $wp_parity_cfg);
assert_same('respond', $wp_conflict_b['action'], 'MED-18: conflicting email_policy_hash rejects hash B cookie');
assert_same(401, $wp_conflict_b['status'], 'MED-18: conflicting email_policy_hash returns 401 for hash B');

$wp_same_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/docs/same/memo',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_cookie_hash_a],
], $wp_email_conflict_policy, $wp_parity_cfg);
assert_same('allow', $wp_same_ok['action'], 'MED-18: identical overlapping email_policy_hash deduplicates cleanly and allows matching cookie');

// 34. Internal Pentest #4 (MED-05 & MED-10): biometric_only/allowed_countries domestic_fastpath guard,
//     #503 edge latency anomaly, authoritative /api/v1/geo ASN preference, cookie iss & strong records_match_status,
//     bidirectional scope aliasing, and OIDC iat skew + Enterprise SSO claims
$lat_clean = pass23_evaluate_edge_latency_anomaly('AU', 1221, 18, 'SYD');
assert_same('none', $lat_clean['latency_anomaly'], 'MED-10a: SYD 18ms is none');
assert_same(false, $lat_clean['suspected_stealth_vpn'], 'MED-10a: SYD 18ms is not stealth VPN');

$lat_nz = pass23_evaluate_edge_latency_anomaly('AU', 1221, 40, 'AKL');
assert_same('elevated', $lat_nz['latency_anomaly'], 'MED-10a: AKL trans-Tasman is elevated');
assert_same(false, $lat_nz['suspected_stealth_vpn'], 'MED-10a: AKL trans-Tasman does not demote fastpath');

$lat_lhr = pass23_evaluate_edge_latency_anomaly('AU', 1221, 195, 'LHR');
assert_same('non_au_colo', $lat_lhr['latency_anomaly'], 'MED-10a: LHR on AU IP is non_au_colo');
assert_same(true, $lat_lhr['suspected_stealth_vpn'], 'MED-10a: LHR on AU IP triggers suspected_stealth_vpn');

$lat_sat = pass23_evaluate_edge_latency_anomaly('AU', 38285, 600, 'SYD');
assert_same('none', $lat_sat['latency_anomaly'], 'MED-10a: AU geo-satellite ASN exempts high RTT');
assert_same(false, $lat_sat['suspected_stealth_vpn'], 'MED-10a: AU geo-satellite ASN is not stealth VPN');

// MED-05: domestic_fastpath disabled for biometric_only=true and non-AU allowed_countries
$wp_p4_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'block_au_vpns' => true,
    'au_vpn_asns' => [9009],
    'protected_routes' => [
        ['pattern' => '/bio-fast/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'biometric_only' => true, 'unauth_action' => 'json_401'],
        ['pattern' => '/nz-fast/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'allowed_countries' => ['NZ'], 'unauth_action' => 'json_401'],
        ['pattern' => '/fast-ok/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'unauth_action' => 'json_401'],
        ['pattern' => '/scope-au/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'allowed_countries' => ['*'], 'required_scopes' => ['au_human'], 'unauth_action' => 'json_401'],
        ['pattern' => '/scope-global/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'allowed_countries' => ['*'], 'required_scopes' => ['verified_human', 'country:AU'], 'unauth_action' => 'json_401'],
    ],
];
$wp_p4_bio = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/bio-fast/doc',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('respond', $wp_p4_bio['action'], 'MED-05: biometric_only disables domestic_fastpath');
assert_same(401, $wp_p4_bio['status'], 'MED-05: biometric_only returns 401');

$wp_p4_nz = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/nz-fast/doc',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('respond', $wp_p4_nz['action'], 'MED-05: non-AU allowed_countries disables domestic_fastpath');
assert_same(401, $wp_p4_nz['status'], 'MED-05: non-AU allowed_countries returns 401');

// MED-10a: Untrusted X-23Pass-CF-TCP-RTT/Colo ignored by default; honored with trust_23pass_worker_headers=true
$wp_p4_spoof_cf = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/fast-ok/item',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'X-23Pass-CF-TCP-RTT' => '210',
        'X-23Pass-CF-Colo' => 'LHR',
        'X-23Pass-CF-ASN' => '9009',
        'Accept' => 'application/json',
    ],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('allow', $wp_p4_spoof_cf['action'], 'MED-04: untrusted X-23Pass-CF-* headers ignored by default');
assert_same('domestic_fastpath', $wp_p4_spoof_cf['context']['decision'], 'MED-04: clean AU passes domestic_fastpath when X-23Pass-CF-* untrusted');

$wp_p4_worker_cfg = array_merge($wp_parity_cfg, ['trust_23pass_worker_headers' => true]);
$wp_p4_stealth = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/fast-ok/item',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'X-23Pass-CF-TCP-RTT' => '200',
        'X-23Pass-CF-Colo' => 'LHR',
        'Accept' => 'application/json',
    ],
], $wp_p4_policy, $wp_p4_worker_cfg);
assert_same('respond', $wp_p4_stealth['action'], 'MED-10a: trusted worker LHR colo demotes AU domestic_fastpath');
assert_same(401, $wp_p4_stealth['status'], 'MED-10a: stealth VPN demote returns 401');

// MED-10b: Authoritative /api/v1/geo ASN overrides spoofed geo-satellite header ASN (38285)
$wp_p4_geo_policy = array_merge($wp_p4_policy, ['geo_token' => 'g1.wp.sat.test']);
$wp_p4_sat_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/fast-ok/item',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'CF-Connecting-IP' => '1.128.0.10',
        'X-23Pass-CF-ASN' => '38285',
        'X-23Pass-CF-TCP-RTT' => '210',
        'X-23Pass-CF-Colo' => 'SYD',
        'Accept' => 'application/json',
    ],
], $wp_p4_geo_policy, $wp_p4_worker_cfg, null, function () {
    return ['prefix' => '1.128.0.0/24', 'country' => 'AU', 'asn' => 1221, 'is_au_vpn' => false];
});
assert_same('respond', $wp_p4_sat_res['action'], 'MED-10b: authoritative /api/v1/geo ASN (1221) overrides spoofed geo-sat ASN (38285)');
assert_same(401, $wp_p4_sat_res['status'], 'MED-10b: high RTT on non-sat authoritative ASN returns 401');

// MED-10c: Cookie iss validation, session_country='XX' rejection, and strong records_match_status enforcement
$wp_wrong_iss_cookie = pass23_sign_cookie_value([
    'iss' => 'https://evil.example.com',
    'sub' => 'u_wp_iss',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
assert_same(
    null,
    pass23_verify_cookie_value($wp_wrong_iss_cookie, $config['secret_key'], 'shop.example.com.au', $config['now'], $config['auth_origin']),
    'MED-10c: mismatched iss rejected'
);

$wp_bad_strong_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_strong_bad',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'strong_id_sms_bank',
    'strength' => 'strong',
    'records_match_status' => 'no_match',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
assert_same(
    null,
    pass23_verify_cookie_value($wp_bad_strong_cookie, $config['secret_key'], 'shop.example.com.au', $config['now'], $config['auth_origin']),
    'MED-10c: strong cookie with records_match_status=no_match rejected'
);

$wp_xx_sc_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_xx',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'XX',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
assert_same(
    null,
    pass23_verify_cookie_value($wp_xx_sc_cookie, $config['secret_key'], 'shop.example.com.au', $config['now'], $config['auth_origin']),
    'MED-10c: session_country=XX rejected'
);

// MED-10e: Bidirectional scope aliasing matches cross-SDK scope aliasing
$wp_comb_au_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_comb_au',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'scopes' => ['verified_human', 'country:AU'],
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_gb_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_gb',
    'aud' => 'shop.example.com.au',
    'country' => 'GB',
    'session_country' => 'AU',
    'lane' => 'default_id_biometric',
    'strength' => 'standard',
    'scopes' => ['verified_human', 'country:GB'],
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);
$wp_au_human_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_auh',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'scopes' => ['au_human'],
    'iat' => $config['now'],
    'exp' => $config['now'] + 3600,
], $config['secret_key']);

$wp_alias_1 = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/scope-au/doc',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_comb_au_cookie],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('allow', $wp_alias_1['action'], 'MED-10e: verified_human + country:AU satisfies au_human');

$wp_alias_gb = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/scope-au/doc',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_gb_cookie],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('respond', $wp_alias_gb['action'], 'MED-10e: verified_human + country:GB does NOT satisfy au_human');

$wp_alias_2 = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/scope-global/doc',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_au_human_cookie],
], $wp_p4_policy, $wp_parity_cfg);
assert_same('allow', $wp_alias_2['action'], 'MED-10e: au_human satisfies verified_human + country:AU');

// MED-10f: OIDC iat clock-skew rejection & Enterprise SSO claims
$wp_future_iat_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256'])) . '.' .
    pass23_base64url_encode(json_encode([
        'iss' => 'https://auth.23pass.com',
        'sub' => 'p23_wp_iat',
        'aud' => 'p23oidc_wp_sso',
        'iat' => $wp_now + 120,
        'exp' => $wp_now + 600,
        'kyc_verified' => true,
        'kyc_strength' => 'standard',
    ])) . '.sig';
$wp_future_iat_res = pass23_validate_login_id_token_claims(
    $wp_future_iat_jwt,
    'https://auth.23pass.com',
    'p23oidc_wp_sso',
    null,
    '',
    $wp_now
);
assert_same(false, $wp_future_iat_res['valid'], 'MED-10f: future iat beyond 30s skew rejected');
assert_same('invalid_iat', $wp_future_iat_res['error'], 'MED-10f: future iat error code is invalid_iat');

$wp_sso_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256'])) . '.' .
    pass23_base64url_encode(json_encode([
        'iss' => 'https://auth.23pass.com',
        'sub' => 'p23_wp_sso_1',
        'aud' => 'p23oidc_wp_sso',
        'iat' => $wp_now,
        'exp' => $wp_now + 600,
        'kyc_verified' => false,
        'kyc_strength' => 'none',
        'name' => 'Alice Staff',
        'sso_authenticated' => true,
        'org_id' => 'corg_acme',
        'external_org_id' => 'ext_acme_1',
        'org_name' => 'Acme Pty Ltd',
        'org_slug' => 'acme',
        'org_verification_tier' => 'kyb_verified',
        'idp_provider' => 'entra',
        'idp_protocol' => 'oidc',
        'groups' => ['Engineering', 'Admins'],
        'roles' => ['admin', 'member'],
    ])) . '.sig';
$wp_sso_denied = pass23_validate_login_id_token_claims(
    $wp_sso_jwt,
    'https://auth.23pass.com',
    'p23oidc_wp_sso',
    null,
    '',
    $wp_now,
    false,
    false
);
assert_same(false, $wp_sso_denied['valid'], 'MED-10f: IdP-only SSO rejected unless allow_idp_only_sso=true');

$wp_sso_ok = pass23_validate_login_id_token_claims(
    $wp_sso_jwt,
    'https://auth.23pass.com',
    'p23oidc_wp_sso',
    null,
    '',
    $wp_now,
    false,
    true
);
assert_true(!empty($wp_sso_ok['valid']), 'MED-10f: IdP-only SSO accepted with allow_idp_only_sso=true');
assert_same(true, $wp_sso_ok['claims']['sso_authenticated'], 'MED-10f: preserves sso_authenticated');
assert_same('corg_acme', $wp_sso_ok['claims']['org_id'], 'MED-10f: preserves org_id');
assert_same('acme', $wp_sso_ok['claims']['org_slug'], 'MED-10f: preserves org_slug');
assert_same('entra', $wp_sso_ok['claims']['idp_provider'], 'MED-10f: preserves idp_provider');
assert_same(['admin', 'member'], $wp_sso_ok['claims']['org_roles'], 'MED-10f: preserves org_roles');
assert_same('admin', $wp_sso_ok['claims']['org_role'], 'MED-10f: preserves org_role');
assert_same(['Engineering', 'Admins'], $wp_sso_ok['claims']['idp_groups'], 'MED-10f: preserves idp_groups');

$wp_sso_url = pass23_build_login_url([
    'client_id' => 'p23oidc_wp_sso',
    'redirect_uri' => 'https://shop.example.com.au/23pass/callback',
    'code_challenge' => 'chal_sso',
    'state' => 'st_sso',
    'organization' => 'acme',
    'login_hint' => 'alice@acme.com.au',
]);
assert_contains('organization=acme', $wp_sso_url, 'MED-10f: build_login_url forwards organization');
assert_contains('login_hint=alice%40acme.com.au', $wp_sso_url, 'MED-10f: build_login_url forwards login_hint');

// 35. Internal Pentest #5 (Track D): HIGH-09, HIGH-04, MED-11, MED-12, MED-14, MED-15, LOW-12
$wp_p5_now = 1768000000;
$wp_p5_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_p5',
    'hostname' => 'shop.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'protected_routes' => [
        ['pattern' => '/admin/*', 'methods' => ['GET'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'auto'],
        ['pattern' => '/wp-json/wp/v2/users/*', 'methods' => ['DELETE', 'PUT'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'strong', 'unauth_action' => 'block_403'],
        ['pattern' => '/orgs/*/admin/**', 'methods' => ['GET'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'json_401'],
        ['pattern' => '/trailing//*/panel/', 'methods' => ['GET'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'json_401'],
    ],
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'session_ttl_days' => 30,
    'block_au_vpns' => true,
    'fail_open' => false,
    'auth_origin' => 'https://auth.23pass.com.au',
    'revoked_users' => ['usr_wp_p5_revoked' => $wp_p5_now - 60],
];
$wp_p5_cfg = array_merge($config, ['now' => $wp_p5_now, 'trusted_geo_provider' => 'cloudflare', 'geo_lookup' => false]);

// HIGH-09: Method overrides via ?_method= and X-HTTP-Method-Override / X-Method-Override / X-HTTP-Method evaluated across ALL HTTP verbs (GET, PUT, DELETE, etc.)
foreach (['GET', 'HEAD', 'PATCH', 'POST'] as $verb) {
    $ov_qs = pass23_evaluate_request([
        'method' => $verb,
        'path' => '/wp-json/wp/v2/users/42',
        'query_string' => '_method=DELETE',
        'query' => ['_method' => 'DELETE'],
        'scheme' => 'https',
        'host' => 'shop.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    ], $wp_p5_policy, $wp_p5_cfg);
    assert_same(403, $ov_qs['status'], "HIGH-09: {$verb} ?_method=DELETE caught by DELETE rule");
}
foreach ([
    ['X-HTTP-Method-Override', 'DELETE'],
    ['X-Method-Override', 'PUT'],
    ['X-HTTP-Method', 'DELETE'],
] as $ov_pair) {
    $ov_hdr = pass23_evaluate_request([
        'method' => 'GET',
        'path' => '/wp-json/wp/v2/users/42',
        'scheme' => 'https',
        'host' => 'shop.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json', $ov_pair[0] => $ov_pair[1]],
    ], $wp_p5_policy, $wp_p5_cfg);
    assert_same(403, $ov_hdr['status'], "HIGH-09: GET {$ov_pair[0]}: {$ov_pair[1]} caught additively");
}
// Additive: GET /admin/home with X-HTTP-Method-Override: POST cannot downgrade GET rule
$wp_no_downgrade = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json', 'X-HTTP-Method-Override' => 'POST'],
], $wp_p5_policy, $wp_p5_cfg);
assert_same('respond', $wp_no_downgrade['action'], 'HIGH-09: method override never downgrades wire method rule');

// MED-11: 302 redirect sets cb_state_hash + X-Frame-Options: DENY + CSP frame-ancestors 'none'
$wp_p5_gate = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $wp_p5_policy, $wp_p5_cfg);
assert_same(302, $wp_p5_gate['status'], 'MED-11: gated redirect 302');
assert_same('DENY', $wp_p5_gate['headers']['X-Frame-Options'] ?? null, 'MED-11: 302 sets X-Frame-Options: DENY');
assert_same("frame-ancestors 'none'", $wp_p5_gate['headers']['Content-Security-Policy'] ?? null, 'MED-11: 302 sets CSP frame-ancestors none');
$wp_p5_state_val = $wp_p5_gate['extra_cookies'][0]['value'];
$wp_p5_nonce = explode('.', $wp_p5_state_val)[1];
$wp_p5_expected_hash = pass23_compute_callback_state_hash($wp_p5_nonce);
assert_contains('cb_state_hash=' . rawurlencode($wp_p5_expected_hash), $wp_p5_gate['headers']['Location'], 'MED-11: 302 includes matching cb_state_hash');

// MED-11: GET /__23pass/callback?pass_token=... returns 405 callback_post_required
$wp_get_cb = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/__23pass/callback',
    'query_string' => 'pass_token=tok_get_wp&next=%2Fadmin%2Fhome',
    'query' => ['pass_token' => 'tok_get_wp', 'next' => '/admin/home'],
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_p5_state_val],
], $wp_p5_policy, $wp_p5_cfg);
assert_same(405, $wp_get_cb['status'], 'MED-11: GET callback returns 405');
assert_same('POST', $wp_get_cb['headers']['Allow'] ?? null, 'MED-11: 405 includes Allow: POST');
assert_same('callback_post_required', json_decode($wp_get_cb['body'], true)['code'] ?? null, 'MED-11: 405 code is callback_post_required');

// MED-11 + HIGH-04: Pre-verify mismatch/stripped cb_state_hash rejects 403 without burning JTI; matching passes expected_token_use='callback'
$wp_p5_verify_calls = 0;
$wp_p5_seen_token_use = null;
$wp_p5_verifier = function ($tok, $host, $req_strength, $allow_dev = false, $dev_secret = '', $origin = null, $expected_token_use = null) use (&$wp_p5_verify_calls, &$wp_p5_seen_token_use, $wp_p5_expected_hash, $wp_p5_now) {
    $wp_p5_verify_calls++;
    $wp_p5_seen_token_use = $expected_token_use;
    return [
        'valid' => true,
        'user_id' => 'usr_wp_p5_ok',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'default_id_sms',
        'kyc_strength' => 'standard',
        'token_use' => 'callback',
        'cb_state_hash' => $wp_p5_expected_hash,
        'issued_at' => gmdate('Y-m-d\TH:i:s\Z', $wp_p5_now - 5),
    ];
};
$wp_bad_hash_jwt = 'eyJhbGciOiJNTExEU0E4NyJ9.' . pass23_base64url_encode(json_encode([
    'token_use' => 'callback',
    'cb_state_hash' => str_repeat('b', 43),
    'kyc_lane' => 'default_id_sms',
])) . '.sig_wp_p5';
$wp_mismatch_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_p5_state_val],
    'post' => ['pass_token' => $wp_bad_hash_jwt, 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, $wp_p5_verifier);
assert_same(403, $wp_mismatch_cb['status'], 'MED-11: mismatched cb_state_hash rejected 403');
assert_same('callback_state_mismatch', json_decode($wp_mismatch_cb['body'], true)['code'] ?? null, 'MED-11: mismatch code is callback_state_mismatch');
assert_same(0, $wp_p5_verify_calls, 'MED-11: pre-verify cb_state_hash mismatch does NOT burn remote JTI');

$wp_good_hash_jwt = 'eyJhbGciOiJNTExEU0E4NyJ9.' . pass23_base64url_encode(json_encode([
    'token_use' => 'callback',
    'cb_state_hash' => $wp_p5_expected_hash,
    'kyc_lane' => 'default_id_sms',
])) . '.sig_wp_p5';
$wp_matched_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_p5_state_val],
    'post' => ['pass_token' => $wp_good_hash_jwt, 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, $wp_p5_verifier);
assert_same(303, $wp_matched_cb['status'], 'MED-11: matching cb_state_hash succeeds with 303');
assert_same(1, $wp_p5_verify_calls, 'MED-11: remote verify called once');
assert_same('callback', $wp_p5_seen_token_use, 'HIGH-04: callback passes expected_token_use=callback');

// LOW-12: Remote callback parses issued_at into iat and enforces revoked_users
$wp_revoked_iat_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_p5_state_val],
    'post' => ['pass_token' => $wp_good_hash_jwt, 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, function () use ($wp_p5_expected_hash, $wp_p5_now) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_p5_revoked',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'default_id_sms',
        'kyc_strength' => 'standard',
        'token_use' => 'callback',
        'cb_state_hash' => $wp_p5_expected_hash,
        'issued_at' => gmdate('Y-m-d\TH:i:s\Z', $wp_p5_now - 300),
    ];
});
assert_same(403, $wp_revoked_iat_cb['status'], 'LOW-12: callback with pre-revocation issued_at rejected 403');
assert_same('session_revoked', json_decode($wp_revoked_iat_cb['body'], true)['code'] ?? null, 'LOW-12: callback revocation code is session_revoked');

// MED-12: HEAD matches methods: ['GET']
$wp_head_res = pass23_evaluate_request([
    'method' => 'HEAD',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_p5_policy, $wp_p5_cfg);
assert_same('respond', $wp_head_res['action'], 'MED-12: HEAD matches GET protected route');

// MED-14: Wildcard /** base path & trailing/repeated slashes match
foreach (['/orgs/acme/admin', '/orgs/acme/admin/keys', '/trailing/v1/panel', '/trailing/v1/panel/'] as $glob_path) {
    $wp_glob_res = pass23_evaluate_request([
        'method' => 'GET',
        'path' => $glob_path,
        'scheme' => 'https',
        'host' => 'shop.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    ], $wp_p5_policy, $wp_p5_cfg);
    assert_same(401, $wp_glob_res['status'], "MED-14: {$glob_path} matched protected wildcard rule");
}

// MED-15 & LOW-12: IdP-only SSO defaults missing kyc_lane to 'none'; non-JWT typ rejected
assert_same('none', $wp_sso_ok['claims']['kyc_lane'], 'MED-15: missing kyc_lane on IdP-only SSO defaults to none');
foreach (['at+jwt', '23pass+sd-jwt', 'dpop+jwt'] as $bad_typ) {
    $wp_bad_typ_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256', 'typ' => $bad_typ])) . '.' .
        pass23_base64url_encode(json_encode([
            'iss' => 'https://auth.23pass.com',
            'sub' => 'p23_wp_badtyp',
            'aud' => 'p23oidc_wp_sso',
            'iat' => $wp_now,
            'exp' => $wp_now + 600,
            'kyc_verified' => true,
            'kyc_strength' => 'standard',
        ])) . '.sig';
    $wp_bad_typ_res = pass23_validate_login_id_token_claims(
        $wp_bad_typ_jwt,
        'https://auth.23pass.com',
        'p23oidc_wp_sso',
        null,
        '',
        $wp_now
    );
    assert_same(false, $wp_bad_typ_res['valid'], "LOW-12: non-JWT typ {$bad_typ} rejected");
    assert_same('unexpected_id_token_typ', $wp_bad_typ_res['error'], "LOW-12: non-JWT typ {$bad_typ} error code is unexpected_id_token_typ");
}

// LOW-12: v3wp AES-256-GCM AAD cryptographically binds $iss
$wp_iss_bound = pass23_sign_cookie_value([
    'iss' => 'https://auth.23pass.com.au',
    'sub' => 'u_wp_aad_iss',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'iat' => $wp_p5_now,
    'exp' => $wp_p5_now + 3600,
], $config['secret_key']);
assert_true(
    is_array(pass23_verify_cookie_value($wp_iss_bound, $config['secret_key'], 'shop.example.com.au', $wp_p5_now, 'https://auth.23pass.com.au')),
    'LOW-12: v3wp cookie verifies with matching issuer AAD'
);
assert_same(
    null,
    pass23_verify_cookie_value($wp_iss_bound, $config['secret_key'], 'shop.example.com.au', $wp_p5_now, 'https://other-auth.example.com'),
    'LOW-12: v3wp cookie fails AAD decryption when verified against a different issuer'
);

// 36. Internal Pentest #6 (MED-01, MED-09, LOW-06, LOW-07): unconditional cb_state_hash,
//     host/proto hardening, break-glass exp-iat <= 86460s cap, and init PHP_INT_MIN + wp_unslash
$wp_p6_nohash_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $wp_p5_state_val],
    'post' => ['pass_token' => 'opaque_p6_nohash', 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, function () {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_p6_nohash',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'default_id_sms',
        'kyc_strength' => 'standard',
        'token_use' => 'session',
    ];
});
assert_same(403, $wp_p6_nohash_cb['status'], 'MED-01: callback omitting cb_state_hash rejected 403 even with token_use=session');
assert_same('callback_state_mismatch', json_decode($wp_p6_nohash_cb['body'], true)['code'] ?? null, 'MED-01: omission error code is callback_state_mismatch');

$wp_p6_host_proto = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'Accept' => 'text/html',
        'X-Forwarded-Host' => 'evil.shop.example.com.au',
        'X-Forwarded-Proto' => 'http',
    ],
], $wp_p5_policy, array_merge($wp_p5_cfg, ['trust_forwarded_host' => false]));
assert_same(302, $wp_p6_host_proto['status'], 'MED-09: untrusted subdomain host still redirects');
assert_contains(
    'return_to=https%3A%2F%2Fshop.example.com.au%2Fadmin%2Fhome',
    $wp_p6_host_proto['headers']['Location'],
    'MED-09: untrusted subdomain falls back to policy hostname and blocks https->http proto downgrade'
);

$wp_p6_overlong_bg = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'pass:bgp_wp_overlong',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'lane' => 'break_glass_id',
    'strength' => 'standard',
    'allowed_routes' => ['/admin/*'],
    'iat' => $wp_p5_now,
    'exp' => $wp_p5_now + 200000,
], $config['secret_key']);
assert_same(
    null,
    pass23_verify_cookie_value($wp_p6_overlong_bg, $config['secret_key'], 'shop.example.com.au', $wp_p5_now, $config['auth_origin']),
    'LOW-07: break-glass cookie with exp - iat > 86460s rejected'
);

$wp_guard_source = file_get_contents(__DIR__ . '/../23pass-guard.php');
assert_contains("add_action('init', 'pass23_wp_handle_request', PHP_INT_MIN);", $wp_guard_source, 'LOW-06: WordPress hook runs on init at PHP_INT_MIN');
assert_contains('wp_unslash', $wp_guard_source, 'LOW-06: WordPress superglobals are unslashed before validation');

// 37. Internal Pentest #7 (MED-05, LOW-05, INFO-01, INFO-02): fail-closed expected_nonce on
//     false/null/empty, first-wins duplicate Cookie header parsing, strict callback token_use,
//     and 24h break-glass cookie exp capped to session_iat + 86400
$wp_p7_nonce_jwt = pass23_base64url_encode(json_encode(['alg' => 'RS256', 'typ' => 'JWT'])) . '.' .
    pass23_base64url_encode(json_encode([
        'iss' => 'https://auth.23pass.com',
        'sub' => 'p23_wp_nonce',
        'aud' => 'p23oidc_wp_nonce',
        'iat' => $wp_now,
        'exp' => $wp_now + 600,
        'nonce' => 'real-nonce-123',
        'kyc_verified' => true,
        'kyc_strength' => 'standard',
    ])) . '.sig';
foreach ([false, ''] as $bad_nonce_val) {
    $wp_p7_nonce_res = pass23_validate_login_id_token_claims(
        $wp_p7_nonce_jwt,
        'https://auth.23pass.com',
        'p23oidc_wp_nonce',
        $bad_nonce_val,
        '',
        $wp_now
    );
    assert_same(false, $wp_p7_nonce_res['valid'], 'MED-05: explicit false/empty expected_nonce fails closed');
    assert_same('nonce_mismatch', $wp_p7_nonce_res['error'], 'MED-05: error code is nonce_mismatch');
}
$wp_p7_parsed_cookies = pass23_parse_cookie_header('__Host-23pass_session=first_val; __Host-23pass_session=second_val');
assert_same('first_val', $wp_p7_parsed_cookies['__Host-23pass_session'] ?? null, 'LOW-05: pass23_parse_cookie_header uses RFC 6265 first-wins');

$wp_p7_now = $wp_p5_now;
$wp_p7_bg_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Origin' => 'https://shop.example.com.au',
        'CF-IPCountry' => 'AU',
    ],
    'post' => ['pass_token' => 'bg_tok_24h', 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, function () use ($wp_p7_now) {
    return [
        'valid' => true,
        'user_id' => 'pass:bgp_wp_24h',
        'kyc_verified' => true,
        'kyc_lane' => 'break_glass_id',
        'kyc_strength' => 'standard',
        'country' => 'AU',
        'session_max_age' => 86400,
        'allowed_routes' => ['/admin/*'],
        'issued_at' => gmdate('c', $wp_p7_now - 180),
        'token_use' => 'callback',
    ];
});
assert_same(303, $wp_p7_bg_cb['status'], 'INFO-02: 24h break-glass token redeemed 180s after iat succeeds with 303');
$wp_p7_verified_bg = pass23_verify_cookie_value(
    $wp_p7_bg_cb['cookie']['value'] ?? '',
    $wp_p5_cfg['secret_key'],
    'shop.example.com.au',
    $wp_p7_now,
    $wp_p5_cfg['auth_origin']
);
assert_true(
    is_array($wp_p7_verified_bg),
    'INFO-02: issued 24h break-glass session cookie passes its own exp - iat <= 86460 guard'
);
assert_true(
    is_array($wp_p7_verified_bg) && ((int) $wp_p7_verified_bg['exp'] - (int) $wp_p7_verified_bg['iat']) <= 86400,
    'INFO-02: break-glass cookie exp is capped to session_iat + 86400'
);

// INFO-01: remote callback rejects non-'callback' token_use allowlist (e.g. 'custom_lane')
$wp_p7_bad_lane = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Origin' => 'https://shop.example.com.au',
        'CF-IPCountry' => 'AU',
    ],
    'post' => ['pass_token' => 'bad_lane_tok', 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, function () use ($wp_p7_now) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_bad_lane',
        'kyc_verified' => true,
        'kyc_lane' => 'default_id_sms',
        'kyc_strength' => 'standard',
        'country' => 'AU',
        'issued_at' => gmdate('c', $wp_p7_now),
        'token_use' => 'custom_lane',
    ];
});
assert_same(403, $wp_p7_bad_lane['status'], 'INFO-01: remote callback rejects non-callback token_use');

// 38. Internal Pentest #8 (HIGH-05 & LOW-03): converse cb_state_hash enforcement on missing
//     state cookie (same-origin JSON POST & require_callback_state=false) AND live RFC 6265
//     first-wins Cookie header precedence over PHP last-wins $_COOKIE array.
$wp_p8_verify_calls = 0;
$wp_p8_remote_hash = $wp_p5_expected_hash;
$wp_p8_verify_fn = function () use (&$wp_p8_verify_calls, &$wp_p8_remote_hash, $wp_p7_now) {
    $wp_p8_verify_calls += 1;
    $res = [
        'valid' => true,
        'user_id' => 'usr_wp_p8',
        'kyc_verified' => true,
        'kyc_lane' => 'default_id_sms',
        'kyc_strength' => 'standard',
        'country' => 'AU',
        'issued_at' => gmdate('c', $wp_p7_now),
        'token_use' => 'callback',
    ];
    if ($wp_p8_remote_hash !== null) {
        $res['cb_state_hash'] = $wp_p8_remote_hash;
    }
    return $res;
};
$wp_p8_bound_jwt = pass23_base64url_encode(json_encode(['alg' => 'ML-DSA-87', 'typ' => 'JWT'])) . '.' .
    pass23_base64url_encode(json_encode([
        'token_use' => 'callback',
        'kyc_lane' => 'default_id_sms',
        'cb_state_hash' => $wp_p5_expected_hash,
    ])) . '.sig';

// HIGH-05a: Same-origin JSON POST without state cookie rejects cb_state_hash-bound JWT BEFORE calling verify (0 calls)
$wp_p8_so_json = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/json',
        'Origin' => 'https://shop.example.com.au',
        'Sec-Fetch-Site' => 'same-origin',
        'CF-IPCountry' => 'AU',
    ],
    'body' => json_encode(['pass_token' => $wp_p8_bound_jwt, 'next' => '/admin/home']),
], $wp_p5_policy, $wp_p5_cfg, $wp_p8_verify_fn);
assert_same(403, $wp_p8_so_json['status'], 'HIGH-05: same-origin JSON POST without state cookie rejects cb_state_hash-bound JWT');
assert_same('callback_state_mismatch', json_decode($wp_p8_so_json['body'], true)['code'] ?? null, 'HIGH-05: error code is callback_state_mismatch');
assert_same(null, $wp_p8_so_json['cookie'], 'HIGH-05: no session cookie issued on missing state cookie');
assert_same(0, $wp_p8_verify_calls, 'HIGH-05: pre-verify cb_state_hash check does not burn remote JTI');

// HIGH-05b: require_callback_state=false STILL rejects cb_state_hash-bound JWT without state cookie (0 calls)
$wp_p8_noreq = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'post' => ['pass_token' => $wp_p8_bound_jwt, 'next' => '/admin/home'],
], $wp_p5_policy, array_merge($wp_p5_cfg, ['require_callback_state' => false]), $wp_p8_verify_fn);
assert_same(403, $wp_p8_noreq['status'], 'HIGH-05: require_callback_state=false still enforces cb_state_hash when claim is present');
assert_same('callback_state_mismatch', json_decode($wp_p8_noreq['body'], true)['code'] ?? null, 'HIGH-05: require_callback_state=false returns callback_state_mismatch');
assert_same(0, $wp_p8_verify_calls, 'HIGH-05: require_callback_state=false pre-verify does not burn remote JTI');

// HIGH-05c: Opaque token returning cb_state_hash from remote verify without state cookie rejected 403 post-verify
$wp_p8_opaque = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'Content-Type' => 'application/json',
        'Origin' => 'https://shop.example.com.au',
        'Sec-Fetch-Site' => 'same-origin',
        'CF-IPCountry' => 'AU',
    ],
    'body' => json_encode(['pass_token' => 'opaque_p8_bound', 'next' => '/admin/home']),
], $wp_p5_policy, $wp_p5_cfg, $wp_p8_verify_fn);
assert_same(403, $wp_p8_opaque['status'], 'HIGH-05: opaque token with remote cb_state_hash and missing cookie rejected 403');
assert_same('callback_state_mismatch', json_decode($wp_p8_opaque['body'], true)['code'] ?? null, 'HIGH-05: opaque post-verify error code is callback_state_mismatch');
assert_same(null, $wp_p8_opaque['cookie'], 'HIGH-05: opaque post-verify issues no session cookie');
assert_same(1, $wp_p8_verify_calls, 'HIGH-05: opaque token checked once remotely');

// LOW-03a: Raw Cookie header first-wins overrides PHP last-wins $_COOKIE array for callback state cookie
$wp_p8_dup_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'Cookie' => PASS23_CALLBACK_STATE_COOKIE_NAME . '=' . $wp_p5_state_val . '; ' . PASS23_CALLBACK_STATE_COOKIE_NAME . '=corrupt_last_wins',
    ],
    // Simulate PHP's last-wins $_COOKIE population
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => 'corrupt_last_wins'],
    'post' => ['pass_token' => $wp_p8_bound_jwt, 'next' => '/admin/home'],
], $wp_p5_policy, $wp_p5_cfg, $wp_p8_verify_fn);
assert_same(303, $wp_p8_dup_cb['status'], 'LOW-03: raw Cookie header first-wins overrides last-wins $_COOKIE for callback state');
$wp_p8_valid_session = $wp_p8_dup_cb['cookie']['value'] ?? '';
assert_true($wp_p8_valid_session !== '', 'LOW-03: callback issued valid session cookie');

// LOW-03b: Raw Cookie header first-wins overrides PHP last-wins $_COOKIE array for session cookie (valid first -> allow)
$wp_p8_sess_first_valid = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'Accept' => 'application/json',
        'Cookie' => PASS23_SESSION_COOKIE_NAME . '=' . $wp_p8_valid_session . '; ' . PASS23_SESSION_COOKIE_NAME . '=corrupt_second_val',
    ],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => 'corrupt_second_val'],
], $wp_p5_policy, $wp_p5_cfg);
assert_same('allow', $wp_p8_sess_first_valid['action'], 'LOW-03: raw Cookie header first-wins valid session overrides corrupt $_COOKIE');

// LOW-03c: Conversely, corrupt first cookie in raw Cookie header overrides valid second cookie in $_COOKIE -> gated
$wp_p8_sess_first_corrupt = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/admin/home',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => [
        'CF-IPCountry' => 'AU',
        'Accept' => 'application/json',
        'Cookie' => PASS23_SESSION_COOKIE_NAME . '=corrupt_first_val; ' . PASS23_SESSION_COOKIE_NAME . '=' . $wp_p8_valid_session,
    ],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p8_valid_session],
], $wp_p5_policy, $wp_p5_cfg);
assert_same('respond', $wp_p8_sess_first_corrupt['action'], 'LOW-03: corrupt first cookie in raw Cookie header wins over valid second cookie in $_COOKIE');
assert_same(401, $wp_p8_sess_first_corrupt['status'], 'LOW-03: corrupt first session cookie fails closed with 401');

// 39. Internal Pentest #9 (HIGH-05 & HIGH-06): require_medicare, biometric_only / allow_biometric: false, and restrictive-AND / conflict fail-closed merge
$wp_p9_now = $config['now'];
$wp_p9_cfg = array_merge($config, ['trusted_geo_provider' => 'cloudflare']);
$wp_p9_site_med_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_all',
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'require_medicare' => true,
    'block_au_vpns' => true,
    'au_vpn_asns' => [],
    'bypass_paths' => [],
    'ip_allowlist' => [],
];

$wp_p9_no_med_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_p9_nomed',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'scopes' => ['au_human'],
    'iat' => $wp_p9_now,
    'exp' => $wp_p9_now + 3600,
], $config['secret_key']);
$wp_p9_med_ok_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_p9_medok',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_sms',
    'strength' => 'standard',
    'scopes' => ['au_human', 'au_medicare'],
    'iat' => $wp_p9_now,
    'exp' => $wp_p9_now + 3600,
], $config['secret_key']);
$wp_p9_bg_unverified_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'pass:bgp_wp_p9',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'break_glass_unverified',
    'allowed_routes' => ['/*'],
    'session_max_age' => 1800,
    'break_glass_code' => 'BG-WP-P9',
    'iat' => $wp_p9_now,
    'exp' => $wp_p9_now + 1800,
], $config['secret_key']);

// HIGH-05 site-level: blocks domestic_fastpath, break_glass_unverified, and non-Medicare cookie; allows Medicare cookie
$wp_p9_site_fast = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/claim',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $wp_p9_site_med_policy, $wp_p9_cfg);
assert_same('respond', $wp_p9_site_fast['action'], 'HIGH-05: site-level require_medicare blocks domestic_fastpath');
assert_same(302, $wp_p9_site_fast['status'], 'HIGH-05: site-level require_medicare redirects browser');
assert_contains('au_medicare', $wp_p9_site_fast['headers']['Location'] ?? '', 'HIGH-05: redirect includes au_medicare required_scopes');

$wp_p9_site_bg = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/claim',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bg_unverified_cookie],
], $wp_p9_site_med_policy, $wp_p9_cfg);
assert_same('respond', $wp_p9_site_bg['action'], 'HIGH-05: site-level require_medicare blocks break_glass_unverified');
assert_same(401, $wp_p9_site_bg['status'], 'HIGH-05: break_glass_unverified rejected 401');

$wp_p9_site_nomed = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/claim',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_no_med_cookie],
], $wp_p9_site_med_policy, $wp_p9_cfg);
assert_same('respond', $wp_p9_site_nomed['action'], 'HIGH-05: site-level require_medicare blocks non-Medicare session');
assert_same(401, $wp_p9_site_nomed['status'], 'HIGH-05: non-Medicare session rejected 401');

$wp_p9_site_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/claim',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_med_ok_cookie],
], $wp_p9_site_med_policy, $wp_p9_cfg);
assert_same('allow', $wp_p9_site_ok['action'], 'HIGH-05: session with au_medicare allowed');
assert_same('verified_cookie', $wp_p9_site_ok['context']['decision'], 'HIGH-05: verified_cookie decision');

// Route-level HIGH-05 + HIGH-06
$wp_p9_routes_policy = [
    'hostname' => 'shop.example.com.au',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'all_traffic',
    'min_identity_strength' => 'standard',
    'allow_biometric' => false,
    'block_au_vpns' => true,
    'au_vpn_asns' => [],
    'bypass_paths' => [],
    'ip_allowlist' => [],
    'protected_routes' => [
        ['pattern' => '/medicare-route/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'min_identity_strength' => 'standard', 'require_medicare' => true, 'unauth_action' => 'json_401'],
        ['pattern' => '/bio-only/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'biometric_only' => true, 'unauth_action' => 'json_401'],
        ['pattern' => '/no-bio/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'allow_biometric' => false, 'unauth_action' => 'json_401'],
        ['pattern' => '/overlap/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'allow_biometric' => true, 'unauth_action' => 'json_401'],
        ['pattern' => '/overlap/au-bank/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'allow_biometric' => false, 'unauth_action' => 'json_401'],
        ['pattern' => '/conflict/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'allow_biometric' => false, 'unauth_action' => 'json_401'],
        ['pattern' => '/conflict/bio/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'biometric_only' => true, 'unauth_action' => 'json_401'],
    ],
];

$wp_p9_sms_cookie = $wp_p9_no_med_cookie;
$wp_p9_strong_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_p9_strong',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'strong_id_sms_bank',
    'strength' => 'strong',
    'records_match_status' => 'match',
    'scopes' => ['au_human'],
    'iat' => $wp_p9_now,
    'exp' => $wp_p9_now + 3600,
], $config['secret_key']);
$wp_p9_bio_cookie = pass23_sign_cookie_value([
    'iss' => $config['auth_origin'],
    'sub' => 'u_wp_p9_bio',
    'aud' => 'shop.example.com.au',
    'country' => 'AU',
    'session_country' => 'AU',
    'lane' => 'default_id_biometric',
    'strength' => 'standard',
    'scopes' => ['au_human'],
    'iat' => $wp_p9_now,
    'exp' => $wp_p9_now + 3600,
], $config['secret_key']);

// Route-level require_medicare
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/medicare-route/rx', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-05: route-level require_medicare blocks domestic_fastpath');
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/medicare-route/rx', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bg_unverified_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-05: route-level require_medicare blocks break_glass_unverified');
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/medicare-route/rx', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_no_med_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-05: route-level require_medicare blocks non-Medicare cookie');
assert_same('allow', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/medicare-route/rx', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_med_ok_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-05: route-level require_medicare allows Medicare cookie');

// HIGH-06a: biometric_only: true rejects default_id_sms & strong_id_sms_bank, accepts default_id_biometric
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/bio-only/check', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_sms_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: biometric_only rejects default_id_sms');
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/bio-only/check', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_strong_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: biometric_only rejects strong_id_sms_bank');
assert_same('allow', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/bio-only/check', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bio_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: biometric_only accepts default_id_biometric');

// HIGH-06b: allow_biometric: false rejects default_id_biometric, accepts default_id_sms
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/no-bio/check', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bio_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: allow_biometric: false rejects default_id_biometric');
assert_same('allow', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/no-bio/check', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_sms_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: allow_biometric: false accepts default_id_sms');

// HIGH-06c: Overlapping /* (allow_biometric: true) + /au-bank/* (allow_biometric: false) merges restrictive-AND
$wp_p9_merged_restrictive = pass23_merge_protected_route_rules(
    [['pattern' => '/*', 'allow_biometric' => true], ['pattern' => '/au-bank/*', 'allow_biometric' => false]],
    ['min_identity_strength' => 'standard', 'allow_biometric' => false]
);
assert_same(false, $wp_p9_merged_restrictive['allow_biometric'], 'HIGH-06: merged allow_biometric is false');
assert_same(false, $wp_p9_merged_restrictive['biometric_only'], 'HIGH-06: merged biometric_only is false');
assert_same(['AU'], $wp_p9_merged_restrictive['allowed_countries'], 'HIGH-06: merged allowed_countries is [AU]');

assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/overlap/au-bank/wire', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bio_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: overlapping restrictive-AND rejects default_id_biometric');
assert_same('allow', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/overlap/au-bank/wire', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_sms_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: overlapping restrictive-AND accepts default_id_sms');

// HIGH-06d: Conflicting allow_biometric: false + biometric_only: true fails closed with allowed_countries: []
$wp_p9_merged_conflict = pass23_merge_protected_route_rules(
    [['pattern' => '/*', 'allow_biometric' => false], ['pattern' => '/bio/*', 'biometric_only' => true]],
    ['min_identity_strength' => 'standard', 'allow_biometric' => false]
);
assert_same(false, $wp_p9_merged_conflict['allow_biometric'], 'HIGH-06: conflict allow_biometric is false');
assert_same(true, $wp_p9_merged_conflict['biometric_only'], 'HIGH-06: conflict biometric_only is true');
assert_same([], $wp_p9_merged_conflict['allowed_countries'], 'HIGH-06: conflict fails closed with allowed_countries: []');

assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/conflict/bio/step', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_bio_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: conflicting rules fail closed for biometric cookie');
assert_same('respond', pass23_evaluate_request([
    'method' => 'GET', 'path' => '/conflict/bio/step', 'scheme' => 'https', 'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => $wp_p9_sms_cookie],
], $wp_p9_routes_policy, $wp_p9_cfg)['action'], 'HIGH-06: conflicting rules fail closed for SMS cookie');

// 40. Internal Pentest #10 (LOW-03 & INFO-01):
//     - LOW-03: Reject RFC 7515 `crit` and RFC 7797 non-true `b64` protected headers in Login ID Tokens
//     - INFO-01: Never copy `hwk => true` into sealed cookie for `break_glass_unverified` callbacks
foreach ([['exp'], [], null] as $wp_p10_crit) {
    $wp_p10_crit_tok = $sign_rs256(
        ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'oidc-1', 'crit' => $wp_p10_crit],
        $base_login_claims
    );
    $wp_p10_crit_verify = pass23_verify_login_id_token($wp_p10_crit_tok, [
        'client_id' => 'p23oidc_wp_shop',
        'now' => $login_now,
        'jwks' => $test_jwks,
    ]);
    assert_same(false, $wp_p10_crit_verify['valid'], 'LOW-03: verify_login_id_token rejects crit header');
    assert_same('unsupported_id_token_crit', $wp_p10_crit_verify['error'], 'LOW-03: verify_login_id_token crit error');

    $wp_p10_crit_claims = pass23_validate_login_id_token_claims(
        $wp_p10_crit_tok,
        'https://auth.23pass.com',
        'p23oidc_wp_shop',
        null,
        '',
        $login_now
    );
    assert_same(false, $wp_p10_crit_claims['valid'], 'LOW-03: validate_login_id_token_claims rejects crit header');
    assert_same('unsupported_id_token_crit', $wp_p10_crit_claims['error'], 'LOW-03: validate_login_id_token_claims crit error');
}

foreach ([false, null, 'true', 1, 0] as $wp_p10_b64) {
    $wp_p10_b64_tok = $sign_rs256(
        ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'oidc-1', 'b64' => $wp_p10_b64],
        $base_login_claims
    );
    $wp_p10_b64_verify = pass23_verify_login_id_token($wp_p10_b64_tok, [
        'client_id' => 'p23oidc_wp_shop',
        'now' => $login_now,
        'jwks' => $test_jwks,
    ]);
    assert_same(false, $wp_p10_b64_verify['valid'], 'LOW-03: verify_login_id_token rejects non-true b64 header');
    assert_same('unsupported_id_token_b64', $wp_p10_b64_verify['error'], 'LOW-03: verify_login_id_token b64 error');

    $wp_p10_b64_claims = pass23_validate_login_id_token_claims(
        $wp_p10_b64_tok,
        'https://auth.23pass.com',
        'p23oidc_wp_shop',
        null,
        '',
        $login_now
    );
    assert_same(false, $wp_p10_b64_claims['valid'], 'LOW-03: validate_login_id_token_claims rejects non-true b64 header');
    assert_same('unsupported_id_token_b64', $wp_p10_b64_claims['error'], 'LOW-03: validate_login_id_token_claims b64 error');
}

$wp_p10_b64_true_tok = $sign_rs256(
    ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'oidc-1', 'b64' => true],
    $base_login_claims
);
$wp_p10_b64_true_res = pass23_verify_login_id_token($wp_p10_b64_true_tok, [
    'client_id' => 'p23oidc_wp_shop',
    'now' => $login_now,
    'jwks' => $test_jwks,
]);
assert_same(true, $wp_p10_b64_true_res['valid'], 'LOW-03: verify_login_id_token accepts explicit boolean b64: true');

// INFO-01: break_glass_unverified callback with hardware_key_verified=true MUST NOT copy hwk=true into cookie
$wp_p10_bg_hwk_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'US'],
    'post' => ['pass_token' => 'tok_wp_p10_bg_hwk', 'next' => '/wp-admin/index.php'],
], $bg_policy, $bg_cfg, function ($tok) {
    return [
        'valid' => true,
        'user_id' => 'pass:bgp_wp_p10_hwk',
        'country' => 'US',
        'kyc_verified' => false,
        'kyc_lane' => 'break_glass_unverified',
        'hardware_key_verified' => true,
        'session_max_age' => 900,
        'allowed_routes' => ['/*'],
        'break_glass_code' => 'BG-WP10-HWK',
        'token_use' => 'callback',
    ];
});
assert_same(303, $wp_p10_bg_hwk_cb['status'], 'INFO-01: break_glass_unverified callback completes');
$wp_p10_bg_decoded = pass23_verify_cookie_value(
    $wp_p10_bg_hwk_cb['cookie']['value'],
    $config['secret_key'],
    'shop.example.com.au',
    $bg_now,
    $config['auth_origin']
);
assert_true(is_array($wp_p10_bg_decoded), 'INFO-01: sealed cookie decodes cleanly');
assert_same(false, array_key_exists('hwk', $wp_p10_bg_decoded), 'INFO-01: break_glass_unverified omits hwk claim');

// -----------------------------------------------------------------------------
// 41. Internal Pentest #12 (MED-13): allow_idp_only_sso + min_strength MUST enforce min_strength
// -----------------------------------------------------------------------------
$wp_p11_idp_only_claims = [
    'iss' => 'https://auth.23pass.com',
    'sub' => 'p23_wp_p11_idp_only',
    'aud' => 'p23oidc_wp_shop',
    'iat' => $login_now,
    'exp' => $login_now + 600,
    'kyc_verified' => false,
    'kyc_strength' => 'none',
    'kyc_lane' => 'none',
    'sso_authenticated' => true,
    'sso_provider' => 'okta',
];
$wp_p11_idp_only_tok = $sign_rs256(
    ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'oidc-1'],
    $wp_p11_idp_only_claims
);
$wp_p11_allowed_no_min = pass23_verify_login_id_token($wp_p11_idp_only_tok, [
    'client_id' => 'p23oidc_wp_shop',
    'allow_idp_only_sso' => true,
    'now' => $login_now,
    'jwks' => $test_jwks,
]);
assert_same(true, $wp_p11_allowed_no_min['valid'], 'MED-13: allow_idp_only_sso without min_strength accepts IdP-only SSO');

$wp_p11_rejected_with_min = pass23_verify_login_id_token($wp_p11_idp_only_tok, [
    'client_id' => 'p23oidc_wp_shop',
    'allow_idp_only_sso' => true,
    'min_strength' => 'standard',
    'now' => $login_now,
    'jwks' => $test_jwks,
]);
assert_same(false, $wp_p11_rejected_with_min['valid'], 'MED-13: allow_idp_only_sso with min_strength rejects unverified IdP-only SSO');
assert_same('insufficient_kyc_strength', $wp_p11_rejected_with_min['error'], 'MED-13: returns insufficient_kyc_strength error');

// -----------------------------------------------------------------------------
// 42. Internal Pentest #11 (HIGH-02): Suspicious raw paths canonicalizing to `/__23pass/callback`
//     MUST NOT enter signed probe or callback redemption and must fall through to route protection.
// -----------------------------------------------------------------------------
$wp_p11_policy = array_merge($policy, [
    'route_strategy' => 'protect_listed',
    'protected_routes' => [
        ['pattern' => '/admin/*', 'methods' => [], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'json_401'],
    ],
]);
$wp_p11_probe_now = 1760000100;
$wp_p11_probe_nonce = 'wp_p11_probe_nonce_999';
$wp_p11_probe_sig = rtrim(strtr(base64_encode(hash_hmac('sha256', '23pass-probe:v1:req:' . $wp_p11_probe_now . ':' . $wp_p11_probe_nonce, $config['secret_key'], true)), '+/', '-_'), '=');
$wp_p11_probe_hdr = 'v1.' . $wp_p11_probe_now . '.' . $wp_p11_probe_nonce . '.' . $wp_p11_probe_sig;
$wp_p11_cfg = array_merge($config, ['now' => $wp_p11_probe_now, 'policy_etag' => '"wp-etag-p11"']);

foreach (['/admin/../__23pass/callback', '/admin/%2e%2e/__23pass/callback', '/admin/..;x/__23pass/callback'] as $wp_p11_tricky) {
    $wp_p11_probe_res = pass23_evaluate_request([
        'method' => 'GET',
        'path' => $wp_p11_tricky,
        'scheme' => 'https',
        'host' => 'shop.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json', 'X-23Pass-Probe' => $wp_p11_probe_hdr],
    ], $wp_p11_policy, $wp_p11_cfg);
    assert_same('respond', $wp_p11_probe_res['action'], 'HIGH-02: suspicious probe path must respond: ' . $wp_p11_tricky);
    assert_same(401, $wp_p11_probe_res['status'], 'HIGH-02: suspicious probe path must fall through to 401 gate: ' . $wp_p11_tricky);

    $wp_p11_cb_res = pass23_evaluate_request([
        'method' => 'POST',
        'path' => $wp_p11_tricky,
        'scheme' => 'https',
        'host' => 'shop.example.com.au',
        'headers' => [
            'CF-IPCountry' => 'AU',
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'Sec-Fetch-Site' => 'same-origin',
        ],
        'body' => json_encode(['pass_token' => 'tok_wp_p11_tricky', 'next' => '/admin/panel']),
    ], $wp_p11_policy, $wp_p11_cfg, function () {
        return [
            'valid' => true,
            'user_id' => 'usr_wp_p11',
            'country' => 'AU',
            'kyc_verified' => true,
            'kyc_lane' => 'default_id_sms',
            'kyc_strength' => 'standard',
            'token_use' => 'callback',
        ];
    });
    assert_same('respond', $wp_p11_cb_res['action'], 'HIGH-02: suspicious callback path must respond: ' . $wp_p11_tricky);
    assert_same(401, $wp_p11_cb_res['status'], 'HIGH-02: suspicious callback path must fall through to 401 gate: ' . $wp_p11_tricky);
}

// Clean `/__23pass/callback` signed probe continues to work
$wp_p11_clean_probe = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['X-23Pass-Probe' => $wp_p11_probe_hdr],
], $wp_p11_policy, $wp_p11_cfg);
assert_same(200, $wp_p11_clean_probe['status'], 'HIGH-02: clean signed probe still returns 200');

// -----------------------------------------------------------------------------
// 43. Internal Pentest #14 (P14-LOW-08): Strict canonical origin validation in
//     `pass23_validate_outbound_origin()` rejects path/query/fragment/invalid ports
//     and reconstructs canonical scheme://host[:port] (including bracketed IPv6).
// -----------------------------------------------------------------------------
assert_same('https://auth.23pass.com', pass23_validate_outbound_origin('https://auth.23pass.com'), 'P14-LOW-08: bare https origin accepted');
assert_same('https://auth.23pass.com', pass23_validate_outbound_origin('  HTTPS://AUTH.23PASS.COM/  '), 'P14-LOW-08: trailing slash & uppercase canonicalized');
assert_same('https://auth.23pass.com:8443', pass23_validate_outbound_origin('https://auth.23pass.com:8443/'), 'P14-LOW-08: valid port preserved');
assert_same('http://localhost:8788', pass23_validate_outbound_origin('http://localhost:8788/'), 'P14-LOW-08: http localhost with port accepted');
assert_same('http://127.0.0.1:8788', pass23_validate_outbound_origin('http://127.0.0.1:8788'), 'P14-LOW-08: http 127.0.0.1 accepted');
assert_same('http://[::1]:8788', pass23_validate_outbound_origin('http://[::1]:8788/'), 'P14-LOW-08: bracketed IPv6 loopback accepted');
assert_same('https://[::1]', pass23_validate_outbound_origin('https://[::1]/'), 'P14-LOW-08: https bracketed IPv6 canonicalized');

foreach ([
    'https://auth.23pass.com/extra/path',
    'https://auth.23pass.com/extra/',
    'https://auth.23pass.com//',
    'https://auth.23pass.com?foo=bar',
    'https://auth.23pass.com?',
    'https://auth.23pass.com#frag',
    'https://auth.23pass.com#',
    'https://user:pass@auth.23pass.com',
    'https://@auth.23pass.com',
    'https://auth.23pass.com:0',
    'https://auth.23pass.com:65536',
    'https://auth.23pass.com:99999',
    'https://auth.23pass.com:',
    'https://auth.23pass.com\\@evil.com',
    'http://auth.23pass.com',
    "https://auth.23pass.com\r\nX-Injected: 1",
    'javascript://auth.23pass.com',
    '',
] as $bad_origin) {
    assert_same(null, pass23_validate_outbound_origin($bad_origin), 'P14-LOW-08: rejected permissive/malformed origin: ' . $bad_origin);
}

// -----------------------------------------------------------------------------
// 44. Restrictive allowed_ip_ranges (site-level, per-route narrowing, disjoint
//     fail-closed intersection, explicit [], ip_allowlist bypass precedence,
//     IPv6 CIDR, zero CIDR disclosure, and monitor mode).
// -----------------------------------------------------------------------------
$wp_ipr_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_ipr',
    'hostname' => 'corp.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'allow_verified_bots' => true,
    'allowed_ip_ranges' => ['203.0.113.0/24', '2001:db8:abcd::/48'],
    'ip_allowlist' => ['198.51.100.99'],
    'protected_routes' => [
        ['pattern' => '/corp/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'unauth_action' => 'json_401'],
        ['pattern' => '/corp/narrow/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'allowed_ip_ranges' => ['203.0.113.128/25'], 'unauth_action' => 'json_401'],
        ['pattern' => '/corp/disjoint/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'allowed_ip_ranges' => ['203.0.113.0/25'], 'unauth_action' => 'json_401'],
        ['pattern' => '/corp/disjoint/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'allowed_ip_ranges' => ['203.0.113.128/25'], 'unauth_action' => 'json_401'],
        ['pattern' => '/corp/denyall/*', 'methods' => [], 'gate_policy' => 'foreign_only', 'allowed_ip_ranges' => [], 'unauth_action' => 'json_401'],
    ],
];
$wp_ipr_cfg = array_merge($config, ['trusted_geo_provider' => 'cloudflare', 'geo_lookup' => false]);

// Exact CIDR intersection sanity check
assert_same(['203.0.113.128/25'], pass23_intersect_ip_ranges(['203.0.113.0/24'], ['203.0.113.128/25']), 'IP ranges intersect narrows /24 to /25');
assert_same([], pass23_intersect_ip_ranges(['203.0.113.0/25'], ['203.0.113.128/25']), 'Disjoint IP ranges intersect to empty deny-all');

// Allowed IPv4, IPv4-mapped IPv6, and IPv6
foreach (['203.0.113.42', '::ffff:203.0.113.42', '2001:db8:abcd::1'] as $allowed_ip) {
    $wp_ipr_ok = pass23_evaluate_request([
        'method' => 'GET',
        'path' => '/corp/home',
        'scheme' => 'https',
        'host' => 'corp.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => $allowed_ip, 'Accept' => 'application/json'],
    ], $wp_ipr_policy, $wp_ipr_cfg);
    assert_same('allow', $wp_ipr_ok['action'], 'allowed_ip_ranges permits matching IP: ' . $allowed_ip);
}

// Non-matching IP returns 403 ip_range_not_allowed with X-23Pass-Block-Reason and ZERO CIDR disclosure
$wp_ipr_blk = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/corp/home',
    'scheme' => 'https',
    'host' => 'corp.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => '198.51.100.5', 'Accept' => 'application/json'],
], $wp_ipr_policy, $wp_ipr_cfg);
assert_same('respond', $wp_ipr_blk['action'], 'non-matching IP blocked');
assert_same(403, $wp_ipr_blk['status'], 'non-matching IP returns HTTP 403');
assert_same('ip_range_not_allowed', $wp_ipr_blk['headers']['X-23Pass-Block-Reason'], 'X-23Pass-Block-Reason header set');
assert_true(strpos($wp_ipr_blk['body'], 'ip_range_not_allowed') !== false, '403 body includes ip_range_not_allowed');
assert_true(strpos($wp_ipr_blk['body'], '203.0.113') === false && strpos($wp_ipr_blk['body'], '2001:db8') === false, '403 body never leaks allowed CIDRs');

// ip_allowlist bypasses allowed_ip_ranges (precedence)
$wp_ipr_bypass = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/corp/home',
    'scheme' => 'https',
    'host' => 'corp.example.com.au',
    'headers' => ['CF-IPCountry' => 'US', 'CF-Connecting-IP' => '198.51.100.99'],
], $wp_ipr_policy, $wp_ipr_cfg);
assert_same('allow', $wp_ipr_bypass['action'], 'ip_allowlist bypasses allowed_ip_ranges');
assert_same('ip_allowlist', $wp_ipr_bypass['context']['decision'], 'ip_allowlist decision is ip_allowlist');

// Per-route narrowing blocks lower half and permits upper half
$wp_ipr_narrow_blk = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/corp/narrow/a',
    'scheme' => 'https',
    'host' => 'corp.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => '203.0.113.10', 'Accept' => 'application/json'],
], $wp_ipr_policy, $wp_ipr_cfg);
assert_same(403, $wp_ipr_narrow_blk['status'], 'narrowed route blocks 203.0.113.10');

$wp_ipr_narrow_ok = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/corp/narrow/a',
    'scheme' => 'https',
    'host' => 'corp.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => '203.0.113.200', 'Accept' => 'application/json'],
], $wp_ipr_policy, $wp_ipr_cfg);
assert_same('allow', $wp_ipr_narrow_ok['action'], 'narrowed route permits 203.0.113.200');

// Disjoint overlapping rules & explicit [] fail closed
foreach ([['/corp/disjoint/x', '203.0.113.10'], ['/corp/disjoint/x', '203.0.113.200'], ['/corp/denyall/x', '203.0.113.42']] as $case) {
    $wp_fail_res = pass23_evaluate_request([
        'method' => 'GET',
        'path' => $case[0],
        'scheme' => 'https',
        'host' => 'corp.example.com.au',
        'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => $case[1], 'Accept' => 'application/json'],
    ], $wp_ipr_policy, $wp_ipr_cfg);
    assert_same(403, $wp_fail_res['status'], 'fail-closed deny-all on ' . $case[0]);
}

// Monitor mode allows non-matching IP with monitor_would_gate
$wp_ipr_mon = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/corp/home',
    'scheme' => 'https',
    'host' => 'corp.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'CF-Connecting-IP' => '198.51.100.5'],
], array_merge($wp_ipr_policy, ['mode' => 'monitor']), $wp_ipr_cfg);
assert_same('allow', $wp_ipr_mon['action'], 'monitor mode allows non-matching IP');
assert_same('monitor_would_gate', $wp_ipr_mon['context']['decision'], 'monitor mode reports monitor_would_gate');

// 45. Internal Pentest #16 (P16-HIGH-01, P16-MED-06, P16-MED-07, P16-LOW-05)
// P16-HIGH-01: IPv6->IPv4 family isolation, /0 runtime rejection, and ::ffff:v4/120 unwrap
assert_same(false, pass23_is_ip_in_allowlist('203.0.113.42', ['::/80']), 'P16-HIGH-01: ::/80 never matches IPv4');
assert_same(false, pass23_is_ip_in_allowlist('::ffff:203.0.113.42', ['::/80']), 'P16-HIGH-01: ::/80 never matches IPv4-mapped IPv6');
assert_same(false, pass23_is_ip_in_allowlist('203.0.113.42', ['0.0.0.0/0']), 'P16-HIGH-01: 0.0.0.0/0 rejected at runtime');
assert_same(false, pass23_is_ip_in_allowlist('2001:db8::1', ['::/0']), 'P16-HIGH-01: ::/0 rejected at runtime');
assert_same(false, pass23_is_ip_in_allowlist('192.0.2.5', ['::ffff:192.0.2.0/24']), 'P16-HIGH-01: malformed ::ffff:192.0.2.0/24 rejected');
assert_same(true, pass23_is_ip_in_allowlist('203.0.113.42', ['::ffff:203.0.113.0/120']), 'P16-HIGH-01: ::ffff:203.0.113.0/120 matches 203.0.113.42');
assert_same(false, pass23_is_ip_in_allowlist('198.51.100.42', ['::ffff:203.0.113.0/120']), 'P16-HIGH-01: ::ffff:203.0.113.0/120 rejects 198.51.100.42');

// P16-MED-06: Hop-bounded XFF stops leftward spoofing past CGNAT hop
$p16_xff_info = pass23_resolve_trusted_client_ip(
    ['x-forwarded-for' => '203.0.113.10, 100.64.12.34'],
    '10.0.0.5',
    'auto',
    false,
    1
);
assert_same('100.64.12.34', $p16_xff_info['ip'] ?? null, 'P16-MED-06: trusted_proxy_hops=1 picks rightmost CGNAT hop instead of spoofed client');

// P16-MED-07: Spoofable HTTP Remote-Addr header is ignored when socket peer_ip is absent
$p16_remote_addr = pass23_extract_client_geo(
    ['remote-addr' => '203.0.113.99', 'cf-ipcountry' => 'AU'],
    'auto',
    false,
    null,
    false,
    false
);
assert_same(null, $p16_remote_addr['client_ip'], 'P16-MED-07: spoofed HTTP Remote-Addr header ignored when peer_ip is null');

// P16-LOW-05: Strict Host header port validation
assert_same(true, pass23_is_safe_host_header('corp.example.com.au:443'), 'P16-LOW-05: valid host:port accepted');
assert_same(false, pass23_is_safe_host_header('corp.example.com.au:99999'), 'P16-LOW-05: out-of-range port 99999 rejected');
assert_same(false, pass23_is_safe_host_header('corp.example.com.au:0'), 'P16-LOW-05: port 0 rejected');

// 46. Internal Pentest #17 (P17-HIGH-02, P17-MED-09, P17-MED-10, P17-MED-11, P17-LOW-11)
// P17-HIGH-02: Unverified CDN country headers in auto mode cannot satisfy allowed_physical_countries
$p17_nz_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_p17',
    'hostname' => 'p17.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_all',
    'protected_routes' => [],
    'gate_policy' => 'all_traffic',
    'min_identity_strength' => 'standard',
    'allowed_physical_countries' => ['NZ'],
    'auth_origin' => 'https://auth.23pass.com.au',
];
$p17_auto_cfg = array_merge($config, ['trusted_geo_provider' => 'auto', 'geo_lookup' => false]);
$p17_auto_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/nz-only',
    'scheme' => 'https',
    'host' => 'p17.example.com.au',
    'headers' => ['CF-IPCountry' => 'NZ', 'Accept' => 'application/json'],
], $p17_nz_policy, $p17_auto_cfg);
assert_same('respond', $p17_auto_res['action'], 'P17-HIGH-02: unverified auto-mode NZ header responds');
assert_same(403, $p17_auto_res['status'], 'P17-HIGH-02: unverified auto-mode NZ header fails closed with 403');
assert_same('physical_country_not_allowed', $p17_auto_res['headers']['X-23Pass-Block-Reason'] ?? null, 'P17-HIGH-02: block reason is physical_country_not_allowed');

$p17_pin_cfg = array_merge($config, ['trusted_geo_provider' => 'cloudflare', 'geo_lookup' => false]);
$p17_pin_res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/nz-only',
    'scheme' => 'https',
    'host' => 'p17.example.com.au',
    'headers' => ['CF-IPCountry' => 'NZ', 'Accept' => 'application/json'],
], $p17_nz_policy, $p17_pin_cfg);
assert_same(401, $p17_pin_res['status'], 'P17-HIGH-02: pinned cloudflare NZ header passes country check to auth gate');

// P17-MED-09: No X-Real-IP fallback on gcp or when X-Forwarded-For is present & unparseable
$p17_gcp_ip = pass23_resolve_trusted_client_ip(
    ['x-real-ip' => '203.0.113.99'],
    '10.0.0.2',
    'gcp',
    false,
    1
);
assert_same('10.0.0.2', $p17_gcp_ip['ip'] ?? null, 'P17-MED-09: gcp mode ignores spoofable X-Real-IP and returns peer IP');

$p17_bad_xff = pass23_resolve_trusted_client_ip(
    ['x-forwarded-for' => 'not-an-ip', 'x-real-ip' => '203.0.113.99'],
    '10.0.0.2',
    'auto',
    false,
    1
);
assert_same('10.0.0.2', $p17_bad_xff['ip'] ?? null, 'P17-MED-09: unparseable XFF fails closed to peer IP without X-Real-IP fallback');

// P17-MED-10: Bracketed IPv6 in CIDR intersection & unsafe incoming Host fallback
$p17_v6_inter = pass23_intersect_ip_ranges(['[2001:db8::]/32'], ['[2001:db8:1::1]']);
assert_same(['2001:db8:1::1'], $p17_v6_inter, 'P17-MED-10: bracketed IPv6 CIDRs intersect cleanly');

$p17_eff = pass23_resolve_effective_scheme_and_host('https', 'evil.example:99999', [], 'p17.example.com.au', false);
assert_same('p17.example.com.au', $p17_eff[1] ?? null, 'P17-MED-10: unsafe Host header falls back to policy hostname');

// P17-LOW-11: Array-valued cookies/query/post do not throw TypeError, and leftmost .php PATH_INFO is caught
$p17_php_policy = [
    'version' => 1,
    'site_key' => 'pk_live_wp_p17_php',
    'hostname' => 'p17.example.com.au',
    'status' => 'active',
    'mode' => 'enforce',
    'route_strategy' => 'protect_listed',
    'protected_routes' => [
        ['pattern' => '/wp-login.php', 'methods' => ['GET', 'POST'], 'gate_policy' => 'all_traffic', 'min_identity_strength' => 'standard', 'unauth_action' => 'json_401'],
    ],
    'gate_policy' => 'foreign_only',
    'min_identity_strength' => 'standard',
    'auth_origin' => 'https://auth.23pass.com.au',
];
$p17_pathinfo = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/wp-login.php/decoy.php/extra',
    'scheme' => 'https',
    'host' => 'p17.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'application/json'],
    'cookies' => [PASS23_SESSION_COOKIE_NAME => ['nested_array_payload']],
    'query' => ['pass_token' => ['nested_array_payload']],
], $p17_php_policy, $p17_pin_cfg);
assert_same(401, $p17_pathinfo['status'], 'P17-LOW-11: leftmost .php PATH_INFO bypass blocked & array cookies ignored cleanly');

// P17-MED-11: WordPress transient persists 30s forced-refresh JWKS cooldown across PHP-FPM requests
$GLOBALS['__pass23_test_transients'] = [];
$GLOBALS['__pass23_test_wp_get_calls'] = 0;
if (!function_exists('get_transient')) {
    function get_transient($key) {
        return array_key_exists($key, $GLOBALS['__pass23_test_transients'])
            ? $GLOBALS['__pass23_test_transients'][$key]
            : false;
    }
}
if (!function_exists('set_transient')) {
    function set_transient($key, $value, $expiration = 0) {
        $GLOBALS['__pass23_test_transients'][$key] = $value;
        return true;
    }
}
if (!function_exists('is_wp_error')) {
    function is_wp_error($thing) {
        return false;
    }
}
if (!function_exists('wp_remote_get')) {
    function wp_remote_get($url, $args = []) {
        $GLOBALS['__pass23_test_wp_get_calls']++;
        return [
            'status' => 200,
            'body' => json_encode(['keys' => [['kid' => 'k' . $GLOBALS['__pass23_test_wp_get_calls'], 'kty' => 'RSA']]]),
        ];
    }
}
if (!function_exists('wp_remote_retrieve_response_code')) {
    function wp_remote_retrieve_response_code($resp) {
        return (int) ($resp['status'] ?? 0);
    }
}
if (!function_exists('wp_remote_retrieve_body')) {
    function wp_remote_retrieve_body($resp) {
        return (string) ($resp['body'] ?? '');
    }
}
pass23_clear_login_jwks_cache();
$p17_jwks_1 = pass23_fetch_login_jwks('https://auth.23pass.com', true, null);
assert_same(true, $p17_jwks_1['valid'], 'P17-MED-11: initial forced JWKS fetch succeeds');
assert_same(1, $GLOBALS['__pass23_test_wp_get_calls'], 'P17-MED-11: initial forced fetch hit upstream once');
// Simulate fresh PHP-FPM worker (empty static memory cache) within 30s cooldown
pass23_clear_login_jwks_cache();
$p17_jwks_2 = pass23_fetch_login_jwks('https://auth.23pass.com', true, null);
assert_same(true, $p17_jwks_2['valid'], 'P17-MED-11: second forced fetch served from transient during cooldown');
assert_same(1, $GLOBALS['__pass23_test_wp_get_calls'], 'P17-MED-11: transient cooldown prevents cross-worker JWKS storm');

echo "All 46 WordPress 23Pass Guard test groups passed!\n";
