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

// 7. AU VPN ASN blocked on pinned Cloudflare provider
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'X-23Pass-CF-ASN' => '9009', 'Accept' => 'text/html'],
], $policy, array_merge($config, ['trusted_geo_provider' => 'cloudflare']));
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

$cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'cookies' => $wp_state_cookies,
    'post' => ['pass_token' => 'tok_human', 'next' => '/wp-admin/index.php'],
], $policy, $config, function ($tok, $host, $req_strength) {
    assert_same('lite', $req_strength, 'callback passes required_strength=lite');
    return ['valid' => true, 'user_id' => 'usr_wp_1', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard'];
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
assert_same(400, $probe_bad['status'], 'forged probe falls through to 400 callback');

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
$zero_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $zero_state_val],
    'post' => ['pass_token' => 'tok_wp_zero', 'next' => '/wp-admin/index.php'],
], $zero_policy, $zero_cfg, function ($tok) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_zero_1',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'strong_id_sms_bank',
        'kyc_strength' => 'strong',
        'token_use' => 'callback',
    ];
});
assert_same(0, $zero_cb['cookie']['expires'], 'WP session_ttl_days=0 emits non-persistent browser session cookie (expires=0)');
assert_same(null, $zero_cb['cookie']['max_age'], 'WP session_ttl_days=0 omits persistent max_age');
$zero_claims = pass23_verify_cookie_value($zero_cb['cookie']['value'], $zero_cfg['secret_key'], 'shop.example.com.au', $zero_now);
assert_same($zero_now + 900, $zero_claims['exp'], 'WP session_ttl_days=0 defaults cryptographic exp to 900s (15 min)');

$zero_custom_cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU'],
    'cookies' => [PASS23_CALLBACK_STATE_COOKIE_NAME => $zero_state_val],
    'post' => ['pass_token' => 'tok_wp_zero_custom', 'next' => '/wp-admin/index.php'],
], array_merge($bg_policy, ['session_ttl_days' => 30]), array_merge($zero_cfg, ['session_days' => 0, 'action_session_ttl_seconds' => 300]), function ($tok) {
    return [
        'valid' => true,
        'user_id' => 'usr_wp_zero_2',
        'country' => 'AU',
        'kyc_verified' => true,
        'kyc_lane' => 'strong_id_sms_bank',
        'kyc_strength' => 'strong',
        'token_use' => 'callback',
    ];
});
assert_same(0, $zero_custom_cb['cookie']['expires'], 'WP session_days=0 override emits browser session cookie');
$zero_custom_claims = pass23_verify_cookie_value($zero_custom_cb['cookie']['value'], $zero_cfg['secret_key'], 'shop.example.com.au', $zero_now);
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
], $policy_with_geo, $config, function () {
    return ['valid' => true, 'user_id' => 'usr_cb_geo', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard'];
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
], $hwk_policy, $config, function () {
    return ['valid' => true, 'user_id' => 'usr_hwk', 'country' => 'AU', 'kyc_lane' => 'strong_id_sms_bank', 'kyc_strength' => 'strong', 'hardware_key_verified' => true];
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
    '',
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
    '',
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
$cb_outage_claims = pass23_verify_cookie_value($wp_cb_geo_outage['cookie']['value'], $config['secret_key'], 'shop.example.com.au', $config['now']);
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
$wp_cb_verify_calls = 0;
$wp_cb_verify_fn = function ($tok, $host, $strength) use (&$wp_cb_verify_calls) {
    $wp_cb_verify_calls += 1;
    return [
        'valid' => true,
        'user_id' => 'usr_wp_brave',
        'kyc_lane' => 'default_id_biometric',
        'kyc_strength' => 'standard',
        'country' => 'AU',
    ];
};
$wp_cb_config = array_merge($config, ['trusted_geo_provider' => 'cloudflare']);
$wp_cb_jwt = 'eyJhbGciOiJFUzI1NiJ9.' . pass23_base64url_encode(json_encode(['kyc_lane' => 'default_id_biometric'])) . '.sig_wp_012345';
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

$wp_cb_state = pass23_sign_callback_state_cookie($config['secret_key'], 'shop.example.com.au', $config['now']);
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

echo "All 33 WordPress 23Pass Guard test groups passed!\n";
