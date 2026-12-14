<?php
/**
 * Plugin Name: 23Pass Australian Identity Guard
 * Plugin URI: https://github.com/23Step/23pass-wordpress
 * Description: Zero-DNS Route Guard middleware & Action Widget for WordPress and WooCommerce, synced live with the 23Pass Dashboard.
 * Version: 2.1.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: 23Pass
 * Author URI: https://23pass.com.au
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if (!defined('ABSPATH') && !defined('PASS23_TESTING')) {
    exit;
}

if (!defined('PASS23_DEFAULT_AUTH_ORIGIN')) {
    define('PASS23_DEFAULT_AUTH_ORIGIN', 'https://auth.23pass.com.au');
}
if (!defined('PASS23_SESSION_COOKIE_NAME')) {
    define('PASS23_SESSION_COOKIE_NAME', '__Host-23pass_session');
}
if (!defined('PASS23_DEV_SESSION_COOKIE_NAME')) {
    define('PASS23_DEV_SESSION_COOKIE_NAME', '23pass_session');
}
if (!defined('PASS23_CALLBACK_PATH')) {
    define('PASS23_CALLBACK_PATH', '/__23pass/callback');
}
if (!defined('PASS23_SDK_VERSION')) {
    define('PASS23_SDK_VERSION', '2.1.0');
}

function pass23_get_config_value($const_name, $env_name, $default = '') {
    if (defined($const_name)) {
        $val = constant($const_name);
        if (is_bool($val) || is_int($val) || (is_string($val) && trim($val) !== '')) {
            return is_string($val) ? trim($val) : $val;
        }
    }
    $env = getenv($env_name);
    if (is_string($env) && trim($env) !== '') {
        return trim($env);
    }
    return $default;
}

function pass23_get_site_key() {
    return (string) pass23_get_config_value('PASS23_SITE_KEY', 'PASS23_SITE_KEY', '');
}

function pass23_get_secret_key() {
    return (string) pass23_get_config_value('PASS23_SECRET_KEY', 'PASS23_SECRET_KEY', '');
}

function pass23_get_cookie_secret() {
    $custom = (string) pass23_get_config_value('PASS23_COOKIE_SECRET', 'PASS23_COOKIE_SECRET', '');
    return $custom !== '' ? $custom : pass23_get_secret_key();
}

function pass23_get_auth_origin() {
    $origin = (string) pass23_get_config_value('PASS23_AUTH_ORIGIN', 'PASS23_AUTH_ORIGIN', PASS23_DEFAULT_AUTH_ORIGIN);
    return rtrim($origin !== '' ? $origin : PASS23_DEFAULT_AUTH_ORIGIN, '/');
}

function pass23_normalize_hostname($raw) {
    $trimmed = rtrim(strtolower(trim((string) $raw)), '.');
    if ($trimmed === '') {
        return '';
    }
    return preg_replace('/:(80|443)$/', '', $trimmed);
}

function pass23_is_local_hostname($host) {
    $lower = strtolower(trim((string) $host));
    return (
        $lower === 'localhost' ||
        strpos($lower, 'localhost:') === 0 ||
        $lower === '127.0.0.1' ||
        strpos($lower, '127.0.0.1:') === 0 ||
        $lower === '[::1]' ||
        strpos($lower, '[::1]:') === 0
    );
}

function pass23_is_safe_host_header($host) {
    $host = (string) $host;
    return strlen($host) > 0 && strlen($host) <= 255 && !preg_match('/[\s\/\\\\?#@]/', $host);
}

function pass23_canonicalize_pathname($raw_path) {
    $decoded = (is_string($raw_path) && $raw_path !== '') ? $raw_path : '/';
    for ($i = 0; $i < 2; $i++) {
        if (strpos($decoded, '%') === false) {
            break;
        }
        $next = rawurldecode($decoded);
        if ($next === $decoded) {
            break;
        }
        $decoded = $next;
    }
    $parts = explode('/', str_replace('\\', '/', $decoded));
    $stack = [];
    foreach ($parts as $part) {
        if ($part === '' || $part === '.') {
            continue;
        }
        if ($part === '..') {
            array_pop($stack);
        } else {
            $stack[] = $part;
        }
    }
    return '/' . implode('/', $stack);
}

function pass23_sanitize_next_path($raw_next) {
    if (!is_string($raw_next)) {
        return '/';
    }
    $trimmed = trim($raw_next);
    if (
        $trimmed === '' ||
        strpos($trimmed, '/') !== 0 ||
        strpos($trimmed, '//') === 0 ||
        strpos($trimmed, '/\\') === 0 ||
        strlen($trimmed) > 2048 ||
        preg_match('/[\x00-\x1f\x7f]/', $trimmed)
    ) {
        return '/';
    }
    return $trimmed;
}

function pass23_match_pattern($canonical_path, $pattern) {
    $trimmed = trim((string) $pattern);
    if ($trimmed === '') {
        return false;
    }
    $normalized = strpos($trimmed, '/') === 0 ? $trimmed : '/' . $trimmed;
    if ($normalized === '/*' || $normalized === '/**') {
        return true;
    }
    if (substr($normalized, -2) === '/*' && strpos(substr($normalized, 0, -2), '*') === false) {
        $base = pass23_canonicalize_pathname(substr($normalized, 0, -2));
        $prefix = $base === '/' ? '/' : $base . '/';
        return $prefix === '/' || $canonical_path === $base || strpos($canonical_path, $prefix) === 0;
    }
    if (strpos($normalized, '*') !== false) {
        $quoted = preg_quote($normalized, '#');
        $regex = '#^' . str_replace(['\\*\\*', '\\*'], ['.*', '[^/]*'], $quoted) . '$#';
        return (bool) preg_match($regex, $canonical_path);
    }
    return $canonical_path === pass23_canonicalize_pathname($normalized);
}

function pass23_is_ip_in_allowlist($client_ip, $allowlist) {
    if (!is_string($client_ip) || trim($client_ip) === '' || !is_array($allowlist) || empty($allowlist)) {
        return false;
    }
    $normalized_ip = strtolower(trim($client_ip));
    foreach ($allowlist as $raw_entry) {
        $entry = strtolower(trim((string) $raw_entry));
        if ($entry === '') {
            continue;
        }
        if (strpos($entry, '/') === false) {
            if ($normalized_ip === $entry) {
                return true;
            }
            continue;
        }
        $parts = explode('/', $entry, 2);
        $network = $parts[0];
        $prefix = (int) $parts[1];
        if (!ctype_digit((string) $parts[1]) || $prefix < 0 || $prefix > 32) {
            continue;
        }
        $ip_long = ip2long($normalized_ip);
        $net_long = ip2long($network);
        if ($ip_long === false || $net_long === false) {
            continue;
        }
        $mask = $prefix === 0 ? 0 : (~0 << (32 - $prefix)) & 0xFFFFFFFF;
        if ((($ip_long & 0xFFFFFFFF) & $mask) === (($net_long & 0xFFFFFFFF) & $mask)) {
            return true;
        }
    }
    return false;
}

function pass23_is_interactive_lane($lane) {
    return in_array(
        $lane,
        ['default_id_sms', 'default_id_bank', 'lite_sms', 'lite_bank', 'strong_id_sms_bank'],
        true
    );
}

function pass23_is_lite_lane($lane) {
    return $lane === 'lite_sms' || $lane === 'lite_bank';
}

function pass23_normalize_strength($raw, $fallback = 'standard') {
    if ($raw === 'lite' || $raw === 'standard' || $raw === 'strong') {
        return $raw;
    }
    return $fallback;
}

function pass23_infer_claim_strength($strength, $lane) {
    if ($strength === 'lite' || $strength === 'standard' || $strength === 'strong') {
        return $strength;
    }
    if ($lane === 'strong_id_sms_bank') {
        return 'strong';
    }
    if (pass23_is_lite_lane($lane)) {
        return 'lite';
    }
    return 'standard';
}

function pass23_satisfies_strength($actual, $required) {
    $ranks = ['lite' => 1, 'standard' => 2, 'strong' => 3];
    $req = pass23_normalize_strength($required, 'standard');
    if (!is_string($actual) || !isset($ranks[$actual])) {
        return false;
    }
    return $ranks[$actual] >= $ranks[$req];
}

function pass23_read_valid_iso_country($raw) {
    if (!is_string($raw)) {
        return null;
    }
    $val = strtoupper(trim($raw));
    return preg_match('/^[A-Z]{2}$/', $val) ? $val : null;
}

function pass23_parse_positive_int($raw) {
    if (is_int($raw)) {
        return $raw > 0 ? $raw : null;
    }
    if (is_string($raw)) {
        $trimmed = trim($raw);
        if ($trimmed !== '' && ctype_digit($trimmed)) {
            $val = (int) $trimmed;
            return $val > 0 ? $val : null;
        }
    }
    return null;
}

function pass23_normalize_ip_to_geo_prefix($raw) {
    if (!is_string($raw)) {
        return null;
    }
    $s = trim($raw);
    if ($s === '') {
        return null;
    }
    $slash = strpos($s, '/');
    if ($slash !== false) {
        $s = trim(substr($s, 0, $slash));
    }
    if (strpos($s, '[') === 0) {
        $close = strpos($s, ']');
        if ($close !== false) {
            $s = substr($s, 1, $close - 1);
        }
    } elseif (substr_count($s, ':') === 1 && strpos($s, '.') !== false) {
        $s = substr($s, 0, strpos($s, ':'));
    }
    $pct = strpos($s, '%');
    if ($pct !== false) {
        $s = substr($s, 0, $pct);
    }

    $bin = @inet_pton($s);
    if ($bin === false) {
        return null;
    }

    // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if (strlen($bin) === 16 && substr($bin, 0, 12) === str_repeat(chr(0), 10) . chr(255) . chr(255)) {
        $bin = substr($bin, 12, 4);
    }

    if (strlen($bin) === 4) {
        $b = unpack('C4', $bin);
        $b1 = $b[1];
        $b2 = $b[2];
        $b3 = $b[3];
        $b4 = $b[4];
        $is_private = (
            $b1 === 0 ||
            $b1 === 10 ||
            ($b1 === 100 && $b2 >= 64 && $b2 <= 127) ||
            $b1 === 127 ||
            ($b1 === 169 && $b2 === 254) ||
            ($b1 === 172 && $b2 >= 16 && $b2 <= 31) ||
            ($b1 === 192 && $b2 === 168) ||
            $b1 >= 224
        );
        return [
            'ip' => $b1 . '.' . $b2 . '.' . $b3 . '.' . $b4,
            'prefix' => $b1 . '.' . $b2 . '.' . $b3 . '.0/24',
            'is_private' => $is_private,
        ];
    }

    if (strlen($bin) === 16) {
        $h = unpack('n8', $bin);
        $is_private = (
            ($h[1] === 0 && $h[2] === 0 && $h[3] === 0 && $h[4] === 0 && $h[5] === 0 && $h[6] === 0 && $h[7] === 0 && ($h[8] === 0 || $h[8] === 1)) ||
            (($h[1] & 0xFE00) === 0xFC00) ||
            (($h[1] & 0xFFC0) === 0xFE80) ||
            (($h[1] & 0xFF00) === 0xFF00)
        );
        return [
            'ip' => inet_ntop($bin),
            'prefix' => dechex($h[1]) . ':' . dechex($h[2]) . ':' . dechex($h[3]) . '::/48',
            'is_private' => $is_private,
        ];
    }

    return null;
}

function pass23_pick_rightmost_public_from_chain($header_val) {
    if (!is_string($header_val) || trim($header_val) === '') {
        return null;
    }
    $parts = array_reverse(explode(',', $header_val));
    $fallback = null;
    foreach ($parts as $part) {
        $parsed = pass23_normalize_ip_to_geo_prefix($part);
        if ($parsed === null) {
            continue;
        }
        if (!$parsed['is_private']) {
            return $parsed;
        }
        if ($fallback === null) {
            $fallback = $parsed;
        }
    }
    return $fallback;
}

function pass23_resolve_trusted_client_ip($lower_headers, $peer_ip, $trusted_geo_provider = 'auto') {
    $provider = strtolower(trim((string) $trusted_geo_provider));
    if ($provider === '') {
        $provider = 'auto';
    }
    $parsed_peer = pass23_normalize_ip_to_geo_prefix($peer_ip);

    if ($provider === 'cloudflare') {
        $cf = pass23_normalize_ip_to_geo_prefix($lower_headers['cf-connecting-ip'] ?? null);
        if ($cf !== null) return $cf;
        if ($parsed_peer !== null) return $parsed_peer;
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        return $real !== null ? $real : pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
    }
    if ($provider === 'vercel') {
        $vff = pass23_pick_rightmost_public_from_chain($lower_headers['x-vercel-forwarded-for'] ?? null);
        if ($vff !== null) return $vff;
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        if ($real !== null) return $real;
        $xff = pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
        return $xff !== null ? $xff : $parsed_peer;
    }
    if ($provider === 'cloudfront') {
        $cfv = pass23_normalize_ip_to_geo_prefix($lower_headers['cloudfront-viewer-address'] ?? null);
        if ($cfv !== null) return $cfv;
        $xff = pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
        return $xff !== null ? $xff : $parsed_peer;
    }
    if ($provider === 'gcp') {
        $xff = pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
        if ($xff !== null) return $xff;
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        return $real !== null ? $real : $parsed_peer;
    }

    if ($parsed_peer !== null) {
        if (!$parsed_peer['is_private']) {
            return $parsed_peer;
        }
        $xff = pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
        if ($xff !== null && !$xff['is_private']) {
            return $xff;
        }
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        if ($real !== null && !$real['is_private']) {
            return $real;
        }
        return $parsed_peer;
    }

    $cf = pass23_normalize_ip_to_geo_prefix($lower_headers['cf-connecting-ip'] ?? null);
    if ($cf !== null) return $cf;
    $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
    if ($real !== null) return $real;
    return pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
}

function pass23_extract_client_geo($lower_headers, $trusted_geo_provider = 'auto', $allow_dev_headers = false, $peer_ip = null) {
    $provider = strtolower(trim((string) $trusted_geo_provider));
    if ($provider === '') {
        $provider = 'auto';
    }
    $dev_country = $allow_dev_headers
        ? pass23_read_valid_iso_country($lower_headers['x-23pass-dev-country'] ?? null)
        : null;

    $country = 'XX';
    $geo_conflict = false;

    if ($dev_country !== null) {
        $country = $dev_country;
    } elseif ($provider === 'none' || $provider === 'edge') {
        $country = 'XX';
    } else {
        if ($provider === 'cloudflare') {
            $country_headers = ['cf-ipcountry', 'x-23pass-cf-country'];
        } elseif ($provider === 'vercel') {
            $country_headers = ['x-vercel-ip-country'];
        } elseif ($provider === 'cloudfront') {
            $country_headers = ['cloudfront-viewer-country'];
        } elseif ($provider === 'gcp') {
            $country_headers = ['x-client-geo-country', 'x-appengine-country'];
        } else {
            $country_headers = [
                'cf-ipcountry',
                'x-23pass-cf-country',
                'x-vercel-ip-country',
                'cloudfront-viewer-country',
                'x-client-geo-country',
                'x-appengine-country',
            ];
        }

        $distinct = [];
        foreach ($country_headers as $hdr) {
            $val = pass23_read_valid_iso_country($lower_headers[$hdr] ?? null);
            if ($val !== null && !in_array($val, $distinct, true)) {
                $distinct[] = $val;
            }
        }
        if (count($distinct) === 1) {
            $country = $distinct[0];
        } elseif (count($distinct) > 1) {
            $geo_conflict = true;
            $non_au = null;
            foreach ($distinct as $code) {
                if ($code !== 'AU' && $code !== 'XX') {
                    $non_au = $code;
                    break;
                }
            }
            $country = $non_au !== null ? $non_au : 'XX';
        }
    }

    $asns = [];
    $dev_asn = $allow_dev_headers
        ? pass23_parse_positive_int($lower_headers['x-23pass-dev-asn'] ?? null)
        : null;
    if ($dev_asn !== null) {
        $asns[] = $dev_asn;
    } elseif ($provider !== 'none' && $provider !== 'edge') {
        if ($provider === 'cloudflare') {
            $asn_headers = ['x-23pass-cf-asn'];
        } elseif (in_array($provider, ['vercel', 'cloudfront', 'gcp'], true)) {
            $asn_headers = ['x-client-asn'];
        } else {
            $asn_headers = ['x-23pass-cf-asn', 'x-client-asn'];
        }
        foreach ($asn_headers as $hdr) {
            $parsed = pass23_parse_positive_int($lower_headers[$hdr] ?? null);
            if ($parsed !== null && !in_array($parsed, $asns, true)) {
                $asns[] = $parsed;
            }
        }
    }

    $effective_peer = $peer_ip !== null && $peer_ip !== ''
        ? (string) $peer_ip
        : (isset($lower_headers['remote-addr']) ? (string) $lower_headers['remote-addr'] : null);
    $client_ip_info = pass23_resolve_trusted_client_ip($lower_headers, $effective_peer, $provider);

    return [
        'country' => $country,
        'asn' => !empty($asns) ? $asns[0] : null,
        'asns' => $asns,
        'geo_conflict' => $geo_conflict,
        'client_ip' => $client_ip_info !== null ? $client_ip_info['ip'] : null,
        'client_ip_info' => $client_ip_info,
        'used_dev_header' => ($dev_country !== null || $dev_asn !== null),
    ];
}

function pass23_resolve_effective_scheme_and_host(
    $scheme,
    $host,
    $lower_headers,
    $policy_hostname = null,
    $trust_forwarded_host = false
) {
    $eff_scheme = strtolower((string) ($scheme ?: 'https'));
    $eff_host = (string) ($host ?: 'localhost');

    $raw_fwd_host = '';
    if (!empty($lower_headers['x-forwarded-host'])) {
        $parts = explode(',', (string) $lower_headers['x-forwarded-host']);
        $raw_fwd_host = trim($parts[0]);
    }
    $raw_fwd_proto = '';
    if (!empty($lower_headers['x-forwarded-proto'])) {
        $parts = explode(',', (string) $lower_headers['x-forwarded-proto']);
        $raw_fwd_proto = strtolower(trim($parts[0]));
    }

    $trusted_host_applied = false;
    if ($raw_fwd_host !== '' && pass23_is_safe_host_header($raw_fwd_host)) {
        if ($trust_forwarded_host) {
            $eff_host = $raw_fwd_host;
            $trusted_host_applied = true;
        } elseif (is_string($policy_hostname) && $policy_hostname !== '') {
            $norm_fwd = pass23_normalize_hostname($raw_fwd_host);
            $norm_policy = pass23_normalize_hostname($policy_hostname);
            $bare_fwd = preg_replace('/^www\./', '', $norm_fwd);
            $bare_policy = preg_replace('/^www\./', '', $norm_policy);
            if ($norm_fwd === $norm_policy || $bare_fwd === $bare_policy) {
                $eff_host = $raw_fwd_host;
                $trusted_host_applied = true;
            }
        }
    }

    if ($raw_fwd_proto === 'https' || $raw_fwd_proto === 'http') {
        if (
            $trust_forwarded_host ||
            $trusted_host_applied ||
            ($eff_scheme === 'http' && $raw_fwd_proto === 'https' && !pass23_is_local_hostname($eff_host))
        ) {
            $eff_scheme = $raw_fwd_proto;
        }
    }

    return [$eff_scheme, $eff_host];
}

function pass23_sign_cookie_value($claims, $secret) {
    $json = json_encode($claims, JSON_UNESCAPED_SLASHES);
    $payload_b64 = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
    $sig = hash_hmac('sha256', $payload_b64, (string) $secret);
    return 'v2wp.' . $payload_b64 . '.' . $sig;
}

function pass23_verify_cookie_value($raw_cookie, $secret, $expected_host, $now = null) {
    if (!is_string($raw_cookie) || $raw_cookie === '' || (string) $secret === '') {
        return null;
    }
    $parts = explode('.', $raw_cookie);
    if (count($parts) !== 3 || $parts[0] !== 'v2wp') {
        return null;
    }
    list(, $payload_b64, $sig) = $parts;
    $expected_sig = hash_hmac('sha256', $payload_b64, (string) $secret);
    if (!hash_equals($expected_sig, $sig)) {
        return null;
    }
    $padded = $payload_b64 . str_repeat('=', (4 - (strlen($payload_b64) % 4)) % 4);
    $decoded_raw = base64_decode(strtr($padded, '-_', '+/'), true);
    if ($decoded_raw === false) {
        return null;
    }
    $claims = json_decode($decoded_raw, true);
    if (!is_array($claims)) {
        return null;
    }
    $current_time = $now !== null ? (int) $now : time();
    if (empty($claims['exp']) || (int) $claims['exp'] < $current_time) {
        return null;
    }
    if (pass23_normalize_hostname($claims['aud'] ?? '') !== pass23_normalize_hostname($expected_host)) {
        return null;
    }
    $lane = $claims['lane'] ?? '';
    if (!pass23_is_interactive_lane($lane)) {
        return null;
    }
    $strength = $claims['strength'] ?? null;
    if (pass23_is_lite_lane($lane) && $strength !== null && $strength !== 'lite') {
        return null;
    }
    return $claims;
}

/**
 * Pure request evaluation engine matching @23pass/node and pass23 (Python).
 *
 * Returns:
 * - ['action' => 'allow', 'context' => [...]]
 * - ['action' => 'respond', 'status' => int, 'headers' => [...], 'body' => string, 'cookie' => array|null]
 */
function pass23_handle_signed_probe($lower_headers, $policy, $config, $now) {
    $probe_header = trim((string) ($lower_headers['x-23pass-probe'] ?? ''));
    $secret_key = (string) ($config['secret_key'] ?? '');
    if ($probe_header === '' || $secret_key === '') {
        return null;
    }
    $parts = explode('.', $probe_header);
    if (count($parts) !== 4 || $parts[0] !== 'v1') {
        return null;
    }
    $ts_raw = $parts[1];
    $nonce = $parts[2];
    $sig_raw = $parts[3];
    if (
        !preg_match('/^\d{9,12}$/', $ts_raw) ||
        !preg_match('/^[A-Za-z0-9_-]{16,64}$/', $nonce) ||
        !preg_match('/^[A-Za-z0-9_-]{32,64}$/', $sig_raw)
    ) {
        return null;
    }
    $ts_sec = (int) $ts_raw;
    if (abs(((int) $now) - $ts_sec) > 300) {
        return null;
    }
    $expected_req_sig = rtrim(
        strtr(
            base64_encode(hash_hmac('sha256', '23pass-probe:v1:req:' . $ts_sec . ':' . $nonce, $secret_key, true)),
            '+/',
            '-_'
        ),
        '='
    );
    if (!hash_equals($expected_req_sig, $sig_raw)) {
        return null;
    }

    $has_policy = is_array($policy);
    $site_key = (string) ($config['site_key'] ?? '');
    $mode = $has_policy ? (string) ($policy['mode'] ?? 'enforce') : 'unknown';
    $policy_etag = (string) ($config['policy_etag'] ?? '');
    $proof = rtrim(
        strtr(
            base64_encode(
                hash_hmac(
                    'sha256',
                    '23pass-probe:v1:res:' . $ts_sec . ':' . $nonce . ':' . $site_key . ':' . $mode . ':' . $policy_etag,
                    $secret_key,
                    true
                )
            ),
            '+/',
            '-_'
        ),
        '='
    );

    $routes = ($has_policy && isset($policy['protected_routes']) && is_array($policy['protected_routes']))
        ? $policy['protected_routes']
        : [];

    return [
        'action' => 'respond',
        'status' => 200,
        'headers' => [
            'Content-Type' => 'application/json',
            'Cache-Control' => 'no-store',
        ],
        'body' => json_encode([
            'ok' => true,
            'probe_version' => 1,
            'nonce' => $nonce,
            'sdk' => '23pass-wordpress',
            'sdk_version' => PASS23_SDK_VERSION,
            'site_key' => $site_key,
            'hostname' => $has_policy ? (string) ($policy['hostname'] ?? '') : '',
            'status' => $has_policy ? (string) ($policy['status'] ?? 'active') : 'policy_unavailable',
            'mode' => $mode,
            'route_strategy' => $has_policy ? ($policy['route_strategy'] ?? null) : null,
            'protected_routes_count' => count($routes),
            'gate_policy' => $has_policy ? ($policy['gate_policy'] ?? null) : null,
            'policy_etag' => $policy_etag !== '' ? $policy_etag : null,
            'policy_synced' => $has_policy,
            'local_only' => false,
            'trusted_geo_provider' => (string) ($config['trusted_geo_provider'] ?? 'auto'),
            'geo_lookup_enabled' => $has_policy && !empty($policy['geo_token']),
            'proof' => $proof,
        ]),
        'cookie' => null,
    ];
}

function pass23_evaluate_request($request, $policy, $config, $verify_token_fn = null, $geo_lookup_fn = null) {
    $method = strtoupper((string) ($request['method'] ?? 'GET'));
    $path = (string) ($request['path'] ?? '/');
    $query_string = (string) ($request['query_string'] ?? '');
    $scheme = (string) ($request['scheme'] ?? 'https');
    $host = (string) ($request['host'] ?? 'localhost');
    $raw_headers = is_array($request['headers'] ?? null) ? $request['headers'] : [];
    $cookies = is_array($request['cookies'] ?? null) ? $request['cookies'] : [];
    $post_params = is_array($request['post'] ?? null) ? $request['post'] : [];
    $query_params = is_array($request['query'] ?? null) ? $request['query'] : [];
    $raw_body = (string) ($request['body'] ?? '');
    $peer_ip = isset($request['peer_ip']) ? (string) $request['peer_ip'] : null;

    $lower_headers = [];
    foreach ($raw_headers as $k => $v) {
        $lower_headers[strtolower((string) $k)] = (string) $v;
    }

    $site_key = (string) ($config['site_key'] ?? '');
    $secret_key = (string) ($config['secret_key'] ?? '');
    $cookie_secret = (string) (($config['cookie_secret'] ?? '') !== '' ? $config['cookie_secret'] : $secret_key);
    $auth_origin = rtrim((string) ($config['auth_origin'] ?? PASS23_DEFAULT_AUTH_ORIGIN), '/');
    $trusted_geo_provider = (string) ($config['trusted_geo_provider'] ?? 'auto');
    $trust_forwarded_host = !empty($config['trust_forwarded_host']);
    $allow_dev_headers = !empty($config['allow_insecure_local_cookie']) || pass23_is_local_hostname($host);
    $now = isset($config['now']) ? (int) $config['now'] : time();

    $fail_open = isset($config['fail_open']) && $config['fail_open'] !== null
        ? (bool) $config['fail_open']
        : !empty($policy['fail_open']);

    $geo = pass23_extract_client_geo($lower_headers, $trusted_geo_provider, $allow_dev_headers, $peer_ip);
    $canonical = pass23_canonicalize_pathname($path);

    // 0. Authenticated 23Pass integration probe (unauthenticated/invalid probes silently fall through)
    if ($method === 'GET' && $canonical === PASS23_CALLBACK_PATH) {
        $probe_res = pass23_handle_signed_probe($lower_headers, $policy, $config, $now);
        if (is_array($probe_res)) {
            return $probe_res;
        }
    }

    if (!is_array($policy)) {
        if ($fail_open) {
            return [
                'action' => 'allow',
                'context' => [
                    'verified' => false,
                    'decision' => 'fail_open',
                    'country' => $geo['country'],
                    'asn' => $geo['asn'],
                    'route' => '/*',
                ],
            ];
        }
        return [
            'action' => 'respond',
            'status' => 503,
            'headers' => [
                'Content-Type' => 'application/json',
                'Cache-Control' => 'no-store',
            ],
            'body' => json_encode(['error' => '23pass_policy_unavailable']),
            'cookie' => null,
        ];
    }

    if (($policy['status'] ?? 'active') === 'disabled') {
        return [
            'action' => 'allow',
            'context' => [
                'verified' => false,
                'decision' => 'unmatched_passthrough',
                'country' => $geo['country'],
                'asn' => $geo['asn'],
                'route' => 'disabled',
            ],
        ];
    }

    $expected_host = pass23_normalize_hostname((string) ($policy['hostname'] ?? $host));
    list($eff_scheme, $eff_host) = pass23_resolve_effective_scheme_and_host(
        $scheme,
        $host,
        $lower_headers,
        $expected_host,
        $trust_forwarded_host
    );

    // 1. Dedicated callback redemption (`/__23pass/callback`)
    if ($canonical === PASS23_CALLBACK_PATH) {
        $token = trim((string) ($query_params['pass_token'] ?? ''));
        $next_path = pass23_sanitize_next_path($query_params['next'] ?? '/');

        if ($method === 'POST') {
            if (!empty($post_params['pass_token'])) {
                $token = trim((string) $post_params['pass_token']);
            }
            if (!empty($post_params['next'])) {
                $next_path = pass23_sanitize_next_path($post_params['next']);
            }
            $ct = strtolower((string) ($lower_headers['content-type'] ?? ''));
            if (strpos($ct, 'application/json') !== false && $raw_body !== '') {
                $jbody = json_decode($raw_body, true);
                if (is_array($jbody)) {
                    if (!empty($jbody['pass_token'])) {
                        $token = trim((string) $jbody['pass_token']);
                    }
                    if (!empty($jbody['next'])) {
                        $next_path = pass23_sanitize_next_path($jbody['next']);
                    }
                }
            }
        }

        if ($token === '') {
            return [
                'action' => 'respond',
                'status' => 400,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode(['error' => 'Missing pass_token']),
                'cookie' => null,
            ];
        }

        $check = is_callable($verify_token_fn)
            ? call_user_func($verify_token_fn, $token, $expected_host, 'lite')
            : ['valid' => false, 'code' => 'no_verifier', 'error' => 'Token verifier unavailable'];

        if (empty($check['valid'])) {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => $check['error'] ?? 'Invalid or expired 23Pass verification token',
                    'code' => $check['code'] ?? 'invalid_token',
                ]),
                'cookie' => null,
            ];
        }

        $lane = (string) ($check['kyc_lane'] ?? '');
        if (!pass23_is_interactive_lane($lane) || (($check['token_use'] ?? '') === 'sdk_action')) {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => 'Only interactive 23Pass verification tokens can establish a session cookie',
                    'code' => 'invalid_token_lane',
                ]),
                'cookie' => null,
            ];
        }

        $configured_days = isset($config['session_days']) && $config['session_days'] !== null
            ? (int) $config['session_days']
            : (int) ($policy['session_ttl_days'] ?? 30);
        $days = max(1, min(90, $configured_days));
        $max_age = $days * 86400;
        $exp = $now + $max_age;

        $session_strength = pass23_is_lite_lane($lane)
            ? 'lite'
            : ($lane === 'strong_id_sms_bank'
                ? 'strong'
                : pass23_normalize_strength($check['kyc_strength'] ?? null, 'standard'));

        $sealed = pass23_sign_cookie_value(
            [
                'sub' => (string) ($check['user_id'] ?? 'verified'),
                'aud' => $expected_host,
                'country' => (string) ($check['country'] ?? 'AU'),
                'lane' => $lane,
                'strength' => $session_strength,
                'exp' => $exp,
            ],
            $cookie_secret
        );

        $is_local = !empty($config['allow_insecure_local_cookie']) ||
            ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host));
        $cookie_name = $is_local ? PASS23_DEV_SESSION_COOKIE_NAME : PASS23_SESSION_COOKIE_NAME;

        return [
            'action' => 'respond',
            'status' => $method === 'POST' ? 303 : 302,
            'headers' => [
                'Location' => $next_path,
                'Cache-Control' => 'no-store',
            ],
            'body' => '',
            'cookie' => [
                'name' => $cookie_name,
                'value' => $sealed,
                'expires' => $exp,
                'max_age' => $max_age,
                'path' => '/',
                'secure' => !$is_local,
                'httponly' => true,
                'samesite' => 'Lax',
            ],
        ];
    }

    // 2. Selective route matching
    $matched_rule = null;
    $route_strategy = (string) ($policy['route_strategy'] ?? 'protect_listed');
    if ($route_strategy === 'protect_listed') {
        $rules = is_array($policy['protected_routes'] ?? null) ? $policy['protected_routes'] : [];
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $methods = is_array($rule['methods'] ?? null) ? array_map('strtoupper', $rule['methods']) : [];
            if (!empty($methods) && !in_array($method, $methods, true)) {
                continue;
            }
            if (pass23_match_pattern($canonical, (string) ($rule['pattern'] ?? ''))) {
                $matched_rule = $rule;
                break;
            }
        }
        if ($matched_rule === null) {
            return [
                'action' => 'allow',
                'context' => [
                    'verified' => false,
                    'decision' => 'unmatched_passthrough',
                    'country' => $geo['country'],
                    'asn' => $geo['asn'],
                    'route' => 'public',
                ],
            ];
        }
    }
    $route_label = is_array($matched_rule) && !empty($matched_rule['pattern'])
        ? (string) $matched_rule['pattern']
        : '/*';

    // 3. Bypass paths & IP allowlist
    foreach ((array) ($policy['bypass_paths'] ?? []) as $bp) {
        if (pass23_match_pattern($canonical, (string) $bp)) {
            return [
                'action' => 'allow',
                'context' => [
                    'verified' => false,
                    'decision' => 'bypass_path',
                    'country' => $geo['country'],
                    'asn' => $geo['asn'],
                    'route' => $route_label,
                ],
            ];
        }
    }

    if (pass23_is_ip_in_allowlist($geo['client_ip'], (array) ($policy['ip_allowlist'] ?? []))) {
        return [
            'action' => 'allow',
            'context' => [
                'verified' => false,
                'decision' => 'ip_allowlist',
                'country' => $geo['country'],
                'asn' => $geo['asn'],
                'route' => $route_label,
            ],
        ];
    }

    $gate_policy = (is_array($matched_rule) && !empty($matched_rule['gate_policy']))
        ? (string) $matched_rule['gate_policy']
        : (string) ($policy['gate_policy'] ?? 'foreign_only');
    $required_strength = pass23_normalize_strength(
        (is_array($matched_rule) && !empty($matched_rule['min_identity_strength']))
            ? $matched_rule['min_identity_strength']
            : ($policy['min_identity_strength'] ?? 'standard'),
        'standard'
    );

    $provider_norm = strtolower(trim($trusted_geo_provider));
    if ($provider_norm === '') {
        $provider_norm = 'auto';
    }
    $resolved_country = $geo['country'];
    $resolved_geo_conflict = $geo['geo_conflict'];
    $resolved_asns = $geo['asns'];
    $edge_is_au_vpn = false;
    $block_au_vpns = array_key_exists('block_au_vpns', $policy) ? (bool) $policy['block_au_vpns'] : true;
    $geo_token = trim((string) ($policy['geo_token'] ?? ''));
    $geo_lookup_enabled = !isset($config['geo_lookup']) || !empty($config['geo_lookup']);
    $is_pinned_cdn = in_array($provider_norm, ['cloudflare', 'vercel', 'cloudfront', 'gcp'], true);
    $ip_info = $geo['client_ip_info'];
    $public_prefix = (is_array($ip_info) && empty($ip_info['is_private'])) ? (string) $ip_info['prefix'] : null;

    $needs_edge_lookup = (
        $geo_lookup_enabled &&
        is_callable($geo_lookup_fn) &&
        $geo_token !== '' &&
        empty($geo['used_dev_header']) &&
        $provider_norm !== 'none' &&
        $public_prefix !== null &&
        (
            $provider_norm === 'edge' ||
            $provider_norm === 'auto' ||
            ($is_pinned_cdn && $resolved_country === 'AU' && $block_au_vpns && empty($resolved_asns))
        )
    );

    if ($needs_edge_lookup) {
        $lookup_origin = rtrim((string) ($policy['auth_origin'] ?? $auth_origin), '/');
        $edge_hit = call_user_func($geo_lookup_fn, $public_prefix, $geo_token, $lookup_origin);
        if (is_array($edge_hit)) {
            $edge_country = pass23_read_valid_iso_country($edge_hit['country'] ?? null);
            $edge_asn = pass23_parse_positive_int($edge_hit['asn'] ?? null);
            if ($provider_norm === 'edge' || $provider_norm === 'auto') {
                $resolved_country = $edge_country !== null ? $edge_country : 'XX';
                $resolved_geo_conflict = false;
                $resolved_asns = [];
            }
            if ($edge_asn !== null && !in_array($edge_asn, $resolved_asns, true)) {
                $resolved_asns[] = $edge_asn;
            }
            $edge_is_au_vpn = !empty($edge_hit['is_au_vpn']);
        } elseif ($provider_norm === 'edge' || ($provider_norm === 'auto' && !$fail_open)) {
            $resolved_country = 'XX';
        }
    }

    $au_vpn_asns = [];
    foreach ((array) ($policy['au_vpn_asns'] ?? []) as $vpn_asn) {
        $au_vpn_asns[(int) $vpn_asn] = true;
    }
    $matched_vpn_asn = null;
    foreach ($resolved_asns as $candidate_asn) {
        if (isset($au_vpn_asns[(int) $candidate_asn])) {
            $matched_vpn_asn = (int) $candidate_asn;
            break;
        }
    }
    $effective_asn = $matched_vpn_asn !== null ? $matched_vpn_asn : (!empty($resolved_asns) ? $resolved_asns[0] : null);
    $is_au_vpn = $resolved_country === 'AU' && $block_au_vpns && ($edge_is_au_vpn || $matched_vpn_asn !== null);

    // 4. Local signed session cookie (<0.1 ms) with geo-jump revocation & monotonic strength enforcement
    $raw_cookie = (string) ($cookies[PASS23_SESSION_COOKIE_NAME] ?? ($cookies[PASS23_DEV_SESSION_COOKIE_NAME] ?? ''));
    if ($raw_cookie !== '') {
        $claims = pass23_verify_cookie_value($raw_cookie, $cookie_secret, $expected_host, $now);
        if (is_array($claims)) {
            $jumped = (($claims['country'] ?? '') === 'AU') && (
                $resolved_geo_conflict ||
                ($resolved_country !== 'XX' && $resolved_country !== 'AU') ||
                $is_au_vpn
            );
            $claim_strength = pass23_infer_claim_strength($claims['strength'] ?? null, $claims['lane'] ?? null);
            if (!$jumped && pass23_satisfies_strength($claim_strength, $required_strength)) {
                return [
                    'action' => 'allow',
                    'context' => [
                        'verified' => true,
                        'decision' => 'verified_cookie',
                        'country' => (string) ($claims['country'] ?? 'AU'),
                        'asn' => $effective_asn,
                        'route' => $route_label,
                        'lane' => (string) ($claims['lane'] ?? 'default_id_sms'),
                        'strength' => $claim_strength,
                        'user_id' => (string) ($claims['sub'] ?? ''),
                    ],
                ];
            }
        }
    }

    // 5. Domestic Australian residential fast-path
    if ($gate_policy === 'foreign_only' && !$resolved_geo_conflict && $resolved_country === 'AU' && !$is_au_vpn) {
        return [
            'action' => 'allow',
            'context' => [
                'verified' => false,
                'decision' => 'domestic_fastpath',
                'country' => 'AU',
                'asn' => $effective_asn,
                'route' => $route_label,
            ],
        ];
    }

    // 6. Monitor Mode: observe without blocking
    if (($policy['mode'] ?? 'enforce') === 'monitor') {
        return [
            'action' => 'allow',
            'context' => [
                'verified' => false,
                'decision' => 'monitor_would_gate',
                'country' => $resolved_country,
                'asn' => $effective_asn,
                'route' => $route_label,
            ],
        ];
    }

    // 7. Enforce: method-aware browser redirect vs API JSON 401/403
    $full_url = $eff_scheme . '://' . $eff_host . $path . ($query_string !== '' ? '?' . $query_string : '');
    $verify_origin = rtrim((string) ($policy['auth_origin'] ?? $auth_origin), '/');
    $verify_params = [
        'return_to' => $full_url,
        'site_key' => (string) ($policy['site_key'] ?? $site_key),
    ];
    if ($resolved_country !== '' && $resolved_country !== 'XX') {
        $verify_params['country'] = $resolved_country;
    }
    $verify_params['reason'] = $is_au_vpn
        ? 'au_vpn'
        : ($gate_policy === 'all_traffic' ? 'all_traffic' : 'foreign_ip');
    $verify_url = $verify_origin . '/verify?' . http_build_query($verify_params);

    $accept = strtolower((string) ($lower_headers['accept'] ?? ''));
    $sec_fetch_mode = strtolower((string) ($lower_headers['sec-fetch-mode'] ?? ''));
    $is_nav = ($method === 'GET' || $method === 'HEAD') && (
        $sec_fetch_mode === 'navigate' || strpos($accept, 'text/html') !== false
    );
    $unauth_action = (is_array($matched_rule) && !empty($matched_rule['unauth_action']))
        ? (string) $matched_rule['unauth_action']
        : 'auto';

    if ($unauth_action === 'redirect' || ($unauth_action === 'auto' && $is_nav)) {
        return [
            'action' => 'respond',
            'status' => 302,
            'headers' => [
                'Location' => $verify_url,
                'Cache-Control' => 'no-store',
            ],
            'body' => '',
            'cookie' => null,
        ];
    }

    $status = $unauth_action === 'block_403' ? 403 : 401;
    return [
        'action' => 'respond',
        'status' => $status,
        'headers' => [
            'Content-Type' => 'application/json',
            'Cache-Control' => 'no-store',
        ],
        'body' => json_encode([
            'error' => '23pass_verification_required',
            'message' => '23Pass Australian identity verification is required for this endpoint.',
            'verify_url' => $verify_url,
            'route' => $route_label,
        ]),
        'cookie' => null,
    ];
}

// =========================================================================
// WordPress Runtime Integration
// =========================================================================

function pass23_lookup_edge_geo_cached($prefix, $geo_token, $auth_origin) {
    if (!is_string($prefix) || $prefix === '' || !is_string($geo_token) || $geo_token === '') {
        return null;
    }
    $cache_key = 'pass23_geo_' . substr(hash('sha256', $prefix), 0, 20);
    if (function_exists('get_transient')) {
        $cached = get_transient($cache_key);
        if (is_array($cached) && isset($cached['country'])) {
            return $cached;
        }
    }
    $res = wp_remote_post(rtrim((string) $auth_origin, '/') . '/api/v1/geo', [
        'timeout' => 0.8,
        'headers' => [
            'Authorization' => 'Bearer ' . $geo_token,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ],
        'body' => wp_json_encode(['prefix' => $prefix]),
    ]);
    if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
        return null;
    }
    $decoded = json_decode(wp_remote_retrieve_body($res), true);
    if (!is_array($decoded) || empty($decoded['country'])) {
        return null;
    }
    if (function_exists('set_transient')) {
        set_transient($cache_key, $decoded, 900);
    }
    return $decoded;
}

function pass23_verify_token_remote($token, $expected_hostname = '', $required_strength = null) {
    $secret = pass23_get_secret_key();
    if ($secret === '' || !is_string($token) || trim($token) === '') {
        return ['valid' => false, 'code' => 'missing_token', 'error' => 'Missing PASS23_SECRET_KEY or token'];
    }
    $body = [
        'token' => trim($token),
        'ip' => $_SERVER['REMOTE_ADDR'] ?? null,
    ];
    if ($expected_hostname !== '') {
        $body['expected_hostname'] = $expected_hostname;
    }
    if ($required_strength !== null && $required_strength !== '') {
        $body['required_strength'] = $required_strength;
    }
    $res = wp_remote_post(pass23_get_auth_origin() . '/api/v1/verify', [
        'timeout' => 3,
        'headers' => [
            'Authorization' => 'Bearer ' . $secret,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ],
        'body' => wp_json_encode($body),
    ]);
    if (is_wp_error($res)) {
        return ['valid' => false, 'code' => 'network_error', 'error' => $res->get_error_message()];
    }
    $decoded = json_decode(wp_remote_retrieve_body($res), true);
    return is_array($decoded) ? $decoded : ['valid' => false, 'code' => 'invalid_upstream_response', 'error' => 'Invalid response'];
}

function pass23_fetch_policy_cached() {
    $secret = pass23_get_secret_key();
    if ($secret === '') {
        return null;
    }
    $cached = get_transient('pass23_policy_snapshot_v1');
    if (is_array($cached)) {
        return $cached;
    }
    $headers = [
        'Authorization' => 'Bearer ' . $secret,
        'Accept' => 'application/json',
        'X-23Pass-SDK' => '23pass-wordpress/' . PASS23_SDK_VERSION,
    ];
    $last_etag = get_option('pass23_policy_etag', '');
    if (is_string($last_etag) && $last_etag !== '') {
        $headers['If-None-Match'] = $last_etag;
    }
    $res = wp_remote_get(pass23_get_auth_origin() . '/api/v1/policy', [
        'timeout' => 2,
        'headers' => $headers,
    ]);
    if (is_wp_error($res)) {
        return get_option('pass23_policy_last_good', null);
    }
    $code = (int) wp_remote_retrieve_response_code($res);
    if ($code === 304) {
        $last_good = get_option('pass23_policy_last_good', null);
        if (is_array($last_good)) {
            set_transient('pass23_policy_snapshot_v1', $last_good, 60);
            return $last_good;
        }
    }
    if ($code !== 200) {
        return get_option('pass23_policy_last_good', null);
    }
    $policy = json_decode(wp_remote_retrieve_body($res), true);
    if (is_array($policy)) {
        set_transient('pass23_policy_snapshot_v1', $policy, 60);
        update_option('pass23_policy_last_good', $policy, false);
        $etag = wp_remote_retrieve_header($res, 'etag');
        if (is_string($etag) && $etag !== '') {
            update_option('pass23_policy_etag', $etag, false);
        }
        return $policy;
    }
    return get_option('pass23_policy_last_good', null);
}

function pass23_collect_server_headers() {
    $headers = [];
    foreach ($_SERVER as $key => $value) {
        if (strpos($key, 'HTTP_') === 0) {
            $name = str_replace('_', '-', strtolower(substr($key, 5)));
            $headers[$name] = (string) $value;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE'])) {
        $headers['content-type'] = (string) $_SERVER['CONTENT_TYPE'];
    }
    if (isset($_SERVER['REMOTE_ADDR'])) {
        $headers['remote-addr'] = (string) $_SERVER['REMOTE_ADDR'];
    }
    return $headers;
}

function pass23_wp_handle_request() {
    if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
        return;
    }
    $secret = pass23_get_secret_key();
    $site_key = pass23_get_site_key();
    if ($secret === '' || $site_key === '') {
        return;
    }

    $req_uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    $path = parse_url($req_uri, PHP_URL_PATH);
    if (!is_string($path) || $path === '') {
        $path = '/';
    }
    $query_string = (string) (parse_url($req_uri, PHP_URL_QUERY) ?? '');
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $raw_body = '';
    if ($method === 'POST' && pass23_canonicalize_pathname($path) === PASS23_CALLBACK_PATH) {
        $raw_body = (string) file_get_contents('php://input');
    }

    $policy = pass23_fetch_policy_cached();
    $fail_open_override = defined('PASS23_FAIL_OPEN') ? (bool) PASS23_FAIL_OPEN : null;
    $session_days_override = defined('PASS23_SESSION_DAYS') ? (int) PASS23_SESSION_DAYS : null;

    $outcome = pass23_evaluate_request(
        [
            'method' => $method,
            'path' => $path,
            'query_string' => $query_string,
            'scheme' => is_ssl() ? 'https' : 'http',
            'host' => (string) ($_SERVER['HTTP_HOST'] ?? 'localhost'),
            'headers' => pass23_collect_server_headers(),
            'cookies' => $_COOKIE,
            'post' => $_POST,
            'query' => $_GET,
            'body' => $raw_body,
            'peer_ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
        ],
        $policy,
        [
            'site_key' => $site_key,
            'secret_key' => $secret,
            'cookie_secret' => pass23_get_cookie_secret(),
            'auth_origin' => pass23_get_auth_origin(),
            'session_days' => $session_days_override,
            'fail_open' => $fail_open_override,
            'trusted_geo_provider' => (string) pass23_get_config_value('PASS23_TRUSTED_GEO_PROVIDER', 'PASS23_TRUSTED_GEO_PROVIDER', 'auto'),
            'trust_forwarded_host' => (bool) pass23_get_config_value('PASS23_TRUST_FORWARDED_HOST', 'PASS23_TRUST_FORWARDED_HOST', false),
            'allow_insecure_local_cookie' => (bool) pass23_get_config_value('PASS23_ALLOW_INSECURE_LOCAL_COOKIE', 'PASS23_ALLOW_INSECURE_LOCAL_COOKIE', false),
            'policy_etag' => (string) get_option('pass23_policy_etag', ''),
        ],
        'pass23_verify_token_remote',
        'pass23_lookup_edge_geo_cached'
    );

    if ($outcome['action'] === 'allow') {
        $GLOBALS['pass23_request_context'] = $outcome['context'];
        return;
    }

    if (!empty($outcome['cookie'])) {
        $c = $outcome['cookie'];
        setcookie($c['name'], $c['value'], [
            'expires' => $c['expires'],
            'path' => $c['path'],
            'secure' => $c['secure'],
            'httponly' => $c['httponly'],
            'samesite' => $c['samesite'],
        ]);
    }

    status_header((int) $outcome['status']);
    foreach ($outcome['headers'] as $hdr_name => $hdr_val) {
        header($hdr_name . ': ' . $hdr_val);
    }
    echo $outcome['body'];
    exit;
}

if (function_exists('add_action')) {
    add_action('init', 'pass23_wp_handle_request', 1);
}

if (function_exists('add_shortcode')) {
    add_shortcode('pass23_widget', function ($atts = []) {
        $a = shortcode_atts(['site' => pass23_get_site_key()], $atts);
        $sdk = esc_url(pass23_get_auth_origin() . '/sdk.js');
        $site = esc_attr($a['site']);
        return '<script src="' . $sdk . '" async defer></script><div class="pass23-widget" data-site="' . $site . '"></div>';
    });
}
