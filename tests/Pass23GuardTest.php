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

// 5. Domestic AU residential visitor on foreign_only /checkout/* passes silently
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'Accept' => 'text/html'],
], $policy, $config);
assert_same('allow', $res['action'], 'AU fastpath allow');
assert_same('domestic_fastpath', $res['context']['decision'], 'AU fastpath decision');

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

// 7. AU VPN ASN blocked even if benign header also sent
$res = pass23_evaluate_request([
    'method' => 'GET',
    'path' => '/checkout/cart',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'headers' => ['CF-IPCountry' => 'AU', 'X-23Pass-CF-ASN' => '1221', 'X-Client-ASN' => '9009', 'Accept' => 'text/html'],
], $policy, $config);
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

// 10. Callback seals valid cookie, allows /wp-admin/*, and revokes on overseas geo-jump
$cb = pass23_evaluate_request([
    'method' => 'POST',
    'path' => '/__23pass/callback',
    'scheme' => 'https',
    'host' => 'shop.example.com.au',
    'post' => ['pass_token' => 'tok_human', 'next' => '/wp-admin/index.php'],
], $policy, $config, function ($tok, $host, $req_strength) {
    assert_same('lite', $req_strength, 'callback passes required_strength=lite');
    return ['valid' => true, 'user_id' => 'usr_wp_1', 'country' => 'AU', 'kyc_lane' => 'default_id_sms', 'kyc_strength' => 'standard'];
});
assert_same(303, $cb['status'], 'callback 303 redirect');
assert_same('/wp-admin/index.php', $cb['headers']['Location'], 'callback redirect target');
assert_true(strpos($cb['cookie']['value'], 'v2wp.') === 0, 'signed v2wp cookie');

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

echo "All 14 WordPress 23Pass Guard test groups passed!\n";
