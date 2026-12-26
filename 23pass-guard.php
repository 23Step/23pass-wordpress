<?php
/**
 * Plugin Name: 23Pass™ Australian Identity Guard
 * Plugin URI: https://github.com/23Step/23pass-wordpress
 * Description: Zero-DNS Site Guard (Route Guard middleware & Action Guard) + 23Pass™ Login (OIDC + PKCE) for WordPress and WooCommerce, synced live with the 23Pass Dashboard.
 * Version: 2.4.0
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
    define('PASS23_DEFAULT_AUTH_ORIGIN', 'https://auth.23pass.com');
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
    define('PASS23_SDK_VERSION', '2.4.0');
}
if (!defined('PASS23_DEFAULT_ACTION_SESSION_TTL_SECONDS')) {
    define('PASS23_DEFAULT_ACTION_SESSION_TTL_SECONDS', 900);
}
if (!defined('PASS23_MIN_ACTION_SESSION_TTL_SECONDS')) {
    define('PASS23_MIN_ACTION_SESSION_TTL_SECONDS', 60);
}
if (!defined('PASS23_MAX_ACTION_SESSION_TTL_SECONDS')) {
    define('PASS23_MAX_ACTION_SESSION_TTL_SECONDS', 3600);
}
if (!defined('PASS23_MAX_CALLBACK_BODY_BYTES')) {
    define('PASS23_MAX_CALLBACK_BODY_BYTES', 65536);
}
if (!defined('PASS23_GEO_RING_MAX_ENTRIES')) {
    define('PASS23_GEO_RING_MAX_ENTRIES', 512);
}
if (!defined('PASS23_GEO_NEGATIVE_TTL_SECONDS')) {
    define('PASS23_GEO_NEGATIVE_TTL_SECONDS', 60);
}
if (!defined('PASS23_POLICY_LOCK_TTL_SECONDS')) {
    define('PASS23_POLICY_LOCK_TTL_SECONDS', 10);
}
if (!defined('PASS23_POLICY_BACKOFF_TTL_SECONDS')) {
    define('PASS23_POLICY_BACKOFF_TTL_SECONDS', 30);
}

function pass23_parse_bool($val, $default = false) {
    if (is_bool($val)) {
        return $val;
    }
    if (is_int($val)) {
        return $val !== 0;
    }
    if (is_string($val)) {
        $parsed = filter_var(trim($val), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($parsed !== null) {
            return $parsed;
        }
    }
    return (bool) $default;
}

function pass23_validate_outbound_origin($raw_origin) {
    $cleaned = rtrim(trim((string) $raw_origin), '/');
    if ($cleaned === '' || preg_match('/[\x00-\x1f\x7f]/', $cleaned) === 1) {
        return null;
    }
    $parts = parse_url($cleaned);
    if (!is_array($parts)) {
        return null;
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    $host = strtolower((string) ($parts['host'] ?? ''));
    if ($host === '' || isset($parts['user']) || isset($parts['pass'])) {
        return null;
    }
    $is_local = ($host === 'localhost' || $host === '127.0.0.1' || $host === '::1' || $host === '[::1]');
    if ($scheme === 'https' || ($scheme === 'http' && $is_local)) {
        return $cleaned;
    }
    return null;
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

function pass23_has_suspicious_raw_path_syntax($raw_path) {
    if (!is_string($raw_path) || $raw_path === '') {
        return false;
    }
    return preg_match('/\.\.|\\\\|%25|%2e|%2f|%5c|%00|\x00|;/i', $raw_path) === 1;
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
        $semi = strpos($part, ';');
        if ($semi !== false) {
            $part = substr($part, 0, $semi);
        }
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

function pass23_match_glob_pattern($pattern, $target) {
    $tokens = [];
    $plen = strlen($pattern);
    $i = 0;
    while ($i < $plen) {
        if ($pattern[$i] === '*') {
            $stars = 0;
            while ($i < $plen && $pattern[$i] === '*') {
                $stars++;
                $i++;
            }
            if ($stars >= 2) {
                if ($i < $plen && $pattern[$i] === '/') {
                    $tokens[] = ['globstar_slash', ''];
                    $i++;
                } else {
                    $tokens[] = ['double_star', ''];
                }
            } else {
                $tokens[] = ['single_star', ''];
            }
        } else {
            $tokens[] = ['literal', $pattern[$i]];
            $i++;
        }
    }

    $m = count($tokens);
    $state_count = 2 * $m + 1;
    $accept = 2 * $m;
    $cur = array_fill(0, $state_count, false);
    $cur[0] = true;

    $close_eps = function (&$states) use ($tokens, $m) {
        $changed = true;
        while ($changed) {
            $changed = false;
            for ($t = 0; $t < $m; $t++) {
                if (!$states[2 * $t]) {
                    continue;
                }
                $kind = $tokens[$t][0];
                if ($kind === 'single_star' || $kind === 'double_star' || $kind === 'globstar_slash') {
                    if (!$states[2 * ($t + 1)]) {
                        $states[2 * ($t + 1)] = true;
                        $changed = true;
                    }
                }
            }
        }
    };

    $close_eps($cur);
    $tlen = strlen($target);
    for ($idx = 0; $idx < $tlen; $idx++) {
        $ch = $target[$idx];
        $nxt = array_fill(0, $state_count, false);
        $any_active = false;
        for ($t = 0; $t < $m; $t++) {
            $kind = $tokens[$t][0];
            $lit = $tokens[$t][1];
            $main_s = 2 * $t;
            $in_s = $main_s + 1;
            $next_main = 2 * ($t + 1);
            if ($cur[$main_s]) {
                if ($kind === 'literal') {
                    if ($ch === $lit) {
                        $nxt[$next_main] = true;
                        $any_active = true;
                    }
                } elseif ($kind === 'single_star') {
                    if ($ch !== '/') {
                        $nxt[$main_s] = true;
                        $any_active = true;
                    }
                } elseif ($kind === 'double_star') {
                    $nxt[$main_s] = true;
                    $any_active = true;
                } elseif ($kind === 'globstar_slash') {
                    $nxt[$in_s] = true;
                    if ($ch === '/') {
                        $nxt[$next_main] = true;
                    }
                    $any_active = true;
                }
            }
            if ($kind === 'globstar_slash' && $cur[$in_s]) {
                $nxt[$in_s] = true;
                if ($ch === '/') {
                    $nxt[$next_main] = true;
                }
                $any_active = true;
            }
        }
        if (!$any_active) {
            return false;
        }
        $close_eps($nxt);
        $cur = $nxt;
    }

    return $cur[$accept];
}

function pass23_match_pattern($canonical_path, $pattern, $case_insensitive = true) {
    $trimmed = trim((string) $pattern);
    if ($trimmed === '') {
        return false;
    }
    $normalized = strpos($trimmed, '/') === 0 ? $trimmed : '/' . $trimmed;
    $cand_path = $case_insensitive ? strtolower((string) $canonical_path) : (string) $canonical_path;
    if ($normalized === '/*' || $normalized === '/**') {
        return true;
    }
    if (substr($normalized, -2) === '/*' && strpos(substr($normalized, 0, -2), '*') === false) {
        $base = pass23_canonicalize_pathname(substr($normalized, 0, -2));
        if ($case_insensitive) {
            $base = strtolower($base);
        }
        $prefix = $base === '/' ? '/' : $base . '/';
        return $prefix === '/' || $cand_path === $base || strpos($cand_path, $prefix) === 0;
    }
    if (substr($normalized, -3) === '/**' && strpos(substr($normalized, 0, -3), '*') === false) {
        $base = pass23_canonicalize_pathname(substr($normalized, 0, -3));
        if ($case_insensitive) {
            $base = strtolower($base);
        }
        $prefix = $base === '/' ? '/' : $base . '/';
        return $prefix === '/' || $cand_path === $base || strpos($cand_path, $prefix) === 0;
    }
    if (strpos($normalized, '*') !== false) {
        $pat_glob = $case_insensitive ? strtolower($normalized) : $normalized;
        return pass23_match_glob_pattern($pat_glob, $cand_path);
    }
    $exact = pass23_canonicalize_pathname($normalized);
    if ($case_insensitive) {
        $exact = strtolower($exact);
    }
    return $cand_path === $exact;
}

function pass23_unwrap_ipv4_mapped_bin($bin) {
    if (is_string($bin) && strlen($bin) === 16 && substr($bin, 0, 12) === str_repeat(chr(0), 10) . chr(255) . chr(255)) {
        return substr($bin, 12, 4);
    }
    return $bin;
}

function pass23_is_ip_in_allowlist($client_ip, $allowlist) {
    if (!is_string($client_ip) || trim($client_ip) === '' || !is_array($allowlist) || empty($allowlist)) {
        return false;
    }
    $normalized_ip = strtolower(trim($client_ip));
    $ip_bin_raw = @inet_pton($normalized_ip);
    $ip_bin = $ip_bin_raw !== false ? pass23_unwrap_ipv4_mapped_bin($ip_bin_raw) : false;

    foreach ($allowlist as $raw_entry) {
        $entry = strtolower(trim((string) $raw_entry));
        if ($entry === '') {
            continue;
        }
        if (strpos($entry, '/') === false) {
            if ($normalized_ip === $entry) {
                return true;
            }
            if ($ip_bin !== false) {
                $entry_bin_raw = @inet_pton($entry);
                if ($entry_bin_raw !== false && pass23_unwrap_ipv4_mapped_bin($entry_bin_raw) === $ip_bin) {
                    return true;
                }
            }
            continue;
        }
        if ($ip_bin === false) {
            continue;
        }
        $parts = explode('/', $entry, 2);
        $network = trim($parts[0]);
        $prefix_str = trim((string) $parts[1]);
        if ($prefix_str === '' || !ctype_digit($prefix_str)) {
            continue;
        }
        $net_bin_raw = @inet_pton($network);
        if ($net_bin_raw === false) {
            continue;
        }
        $net_bin = pass23_unwrap_ipv4_mapped_bin($net_bin_raw);
        if (strlen($net_bin) !== strlen($ip_bin)) {
            continue;
        }
        $max_bits = strlen($ip_bin) * 8;
        $prefix = (int) $prefix_str;
        if ($prefix < 0 || $prefix > $max_bits) {
            continue;
        }
        $full_bytes = intdiv($prefix, 8);
        $rem_bits = $prefix % 8;
        $matched = true;
        for ($b = 0; $b < $full_bytes; $b++) {
            if ($ip_bin[$b] !== $net_bin[$b]) {
                $matched = false;
                break;
            }
        }
        if ($matched && $rem_bits > 0) {
            $mask = (0xFF << (8 - $rem_bits)) & 0xFF;
            if ((ord($ip_bin[$full_bytes]) & $mask) !== (ord($net_bin[$full_bytes]) & $mask)) {
                $matched = false;
            }
        }
        if ($matched) {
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

function pass23_is_break_glass_lane($lane) {
    return $lane === 'break_glass_id' || $lane === 'break_glass_unverified';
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

    $xff = pass23_pick_rightmost_public_from_chain($lower_headers['x-forwarded-for'] ?? null);
    if ($xff !== null) return $xff;
    $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
    if ($real !== null) return $real;
    // Never trust unpinned cf-connecting-ip unless trusted_geo_provider === 'cloudflare'
    return null;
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

    $used_dev_header = ($dev_country !== null || $dev_asn !== null);
    $edge_header_au_vpn = (
        !$used_dev_header &&
        ($provider === 'cloudflare' || $provider === 'auto') &&
        trim((string) ($lower_headers['x-23pass-cf-au-vpn'] ?? '')) === '1'
    );

    return [
        'country' => $country,
        'asn' => !empty($asns) ? $asns[0] : null,
        'asns' => $asns,
        'geo_conflict' => $geo_conflict,
        'client_ip' => $client_ip_info !== null ? $client_ip_info['ip'] : null,
        'client_ip_info' => $client_ip_info,
        'used_dev_header' => $used_dev_header,
        'edge_header_au_vpn' => $edge_header_au_vpn,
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
        $parts = array_values(array_filter(array_map('trim', explode(',', (string) $lower_headers['x-forwarded-host'])), static function ($s) {
            return $s !== '';
        }));
        $raw_fwd_host = !empty($parts) ? $parts[count($parts) - 1] : '';
    }
    $raw_fwd_proto = '';
    if (!empty($lower_headers['x-forwarded-proto'])) {
        $parts = array_values(array_filter(array_map('trim', explode(',', (string) $lower_headers['x-forwarded-proto'])), static function ($s) {
            return $s !== '';
        }));
        $raw_fwd_proto = !empty($parts) ? strtolower($parts[count($parts) - 1]) : '';
    }
    $is_policy_non_local = is_string($policy_hostname) && $policy_hostname !== '' && !pass23_is_local_hostname($policy_hostname);

    $trusted_host_applied = false;
    if ($raw_fwd_host !== '' && pass23_is_safe_host_header($raw_fwd_host)) {
        if ($trust_forwarded_host) {
            if (!$is_policy_non_local || !pass23_is_local_hostname($raw_fwd_host)) {
                $eff_host = $raw_fwd_host;
                $trusted_host_applied = true;
            }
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

function pass23_wp_aes_gcm_available() {
    if (
        !function_exists('openssl_encrypt') ||
        !function_exists('openssl_decrypt') ||
        !function_exists('openssl_get_cipher_methods')
    ) {
        return false;
    }
    static $supported = null;
    if ($supported === null) {
        $methods = openssl_get_cipher_methods(true);
        $supported = is_array($methods) && in_array('aes-256-gcm', array_map('strtolower', $methods), true);
    }
    return $supported;
}

function pass23_derive_cookie_key($secret, $hostname) {
    $aud = pass23_normalize_hostname((string) $hostname);
    $info = '23pass:wp-session:v3:' . $aud;
    $salt = '23pass-pqc-wp-session-v3';
    if (function_exists('hash_hkdf')) {
        return hash_hkdf('sha256', (string) $secret, 32, $info, $salt);
    }
    // RFC 5869 HKDF-SHA-256 fallback (32 bytes = single HMAC block)
    $prk = hash_hmac('sha256', (string) $secret, $salt, true);
    return hash_hmac('sha256', $info . chr(1), $prk, true);
}

function pass23_sign_cookie_value($claims, $secret) {
    $json = json_encode($claims, JSON_UNESCAPED_SLASHES);
    if (!is_string($json)) {
        return '';
    }
    $aud = pass23_normalize_hostname((string) ($claims['aud'] ?? ''));
    if (pass23_wp_aes_gcm_available()) {
        $key = pass23_derive_cookie_key($secret, $aud);
        $iv = random_bytes(12);
        $tag = '';
        $aad = 'v3wp:' . $aud;
        $ciphertext = openssl_encrypt($json, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ciphertext !== false && strlen($tag) === 16) {
            $iv_b64 = rtrim(strtr(base64_encode($iv), '+/', '-_'), '=');
            $ct_b64 = rtrim(strtr(base64_encode($ciphertext . $tag), '+/', '-_'), '=');
            return 'v3wp.' . $iv_b64 . '.' . $ct_b64;
        }
    }
    $payload_b64 = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
    $key = pass23_derive_cookie_key($secret, $aud);
    $sig = hash_hmac('sha256', 'v2wp:' . $aud . ':' . $payload_b64, $key);
    return 'v2wp.' . $payload_b64 . '.' . $sig;
}

function pass23_verify_cookie_value($raw_cookie, $secret, $expected_host, $now = null) {
    if (!is_string($raw_cookie) || $raw_cookie === '' || (string) $secret === '') {
        return null;
    }
    $parts = explode('.', $raw_cookie);
    if (count($parts) !== 3) {
        return null;
    }
    $norm_host = pass23_normalize_hostname($expected_host);
    $decoded_raw = false;

    if ($parts[0] === 'v3wp') {
        if (!pass23_wp_aes_gcm_available()) {
            return null;
        }
        list(, $iv_b64, $ct_b64) = $parts;
        if ($iv_b64 === '' || $ct_b64 === '') {
            return null;
        }
        $iv_padded = $iv_b64 . str_repeat('=', (4 - (strlen($iv_b64) % 4)) % 4);
        $ct_padded = $ct_b64 . str_repeat('=', (4 - (strlen($ct_b64) % 4)) % 4);
        $iv = base64_decode(strtr($iv_padded, '-_', '+/'), true);
        $ct_with_tag = base64_decode(strtr($ct_padded, '-_', '+/'), true);
        if ($iv === false || $ct_with_tag === false || strlen($iv) !== 12 || strlen($ct_with_tag) < 17) {
            return null;
        }
        $ciphertext = substr($ct_with_tag, 0, -16);
        $tag = substr($ct_with_tag, -16);
        $key = pass23_derive_cookie_key($secret, $norm_host);
        $aad = 'v3wp:' . $norm_host;
        $decoded_raw = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    } elseif ($parts[0] === 'v2wp' && !pass23_wp_aes_gcm_available()) {
        // Fallback only on minimal PHP hosts without OpenSSL AES-256-GCM (prevents downgrade)
        list(, $payload_b64, $sig) = $parts;
        $key = pass23_derive_cookie_key($secret, $norm_host);
        $expected_sig = hash_hmac('sha256', 'v2wp:' . $norm_host . ':' . $payload_b64, $key);
        if (!hash_equals($expected_sig, $sig)) {
            return null;
        }
        $padded = $payload_b64 . str_repeat('=', (4 - (strlen($payload_b64) % 4)) % 4);
        $decoded_raw = base64_decode(strtr($padded, '-_', '+/'), true);
    } else {
        return null;
    }

    if ($decoded_raw === false || !is_string($decoded_raw)) {
        return null;
    }
    $claims = json_decode($decoded_raw, true);
    if (!is_array($claims)) {
        return null;
    }
    if (in_array((string) ($claims['token_use'] ?? ''), ['callback', 'sdk_action'], true)) {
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
    if (!pass23_is_interactive_lane($lane) && !pass23_is_break_glass_lane($lane)) {
        return null;
    }
    if (pass23_is_break_glass_lane($lane)) {
        $routes = $claims['allowed_routes'] ?? null;
        if (!is_array($routes) || empty($routes)) {
            return null;
        }
        if (((int) ($claims['exp'] ?? 0)) - ((int) ($claims['iat'] ?? 0)) > 86460) {
            return null;
        }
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
    if ($verify_token_fn === null && is_array($config) && isset($config['verify_token_fn']) && is_callable($config['verify_token_fn'])) {
        $verify_token_fn = $config['verify_token_fn'];
    }
    if ($geo_lookup_fn === null && is_array($config) && isset($config['geo_lookup_fn']) && is_callable($config['geo_lookup_fn'])) {
        $geo_lookup_fn = $config['geo_lookup_fn'];
    }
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
    $trust_forwarded_host = pass23_parse_bool($config['trust_forwarded_host'] ?? false, false);
    $allow_insecure_local = pass23_parse_bool($config['allow_insecure_local_cookie'] ?? false, false);
    // CRIT-10: Never auto-enable X-23Pass-Dev-* headers solely from HTTP_HOST=localhost;
    // require explicit allow_insecure_local_cookie or allow_dev_headers.
    $allow_dev_headers = pass23_parse_bool($config['allow_dev_headers'] ?? false, false) || $allow_insecure_local;
    $now = isset($config['now']) ? (int) $config['now'] : time();

    $fail_open = isset($config['fail_open']) && $config['fail_open'] !== null
        ? pass23_parse_bool($config['fail_open'], false)
        : !empty($policy['fail_open']);

    $parsed_qs = [];
    if ($query_string !== '') {
        parse_str($query_string, $parsed_qs);
        if (!is_array($parsed_qs)) {
            $parsed_qs = [];
        }
    }
    $effective_query = array_merge($parsed_qs, $query_params);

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
        $token = trim((string) ($effective_query['pass_token'] ?? ''));
        $next_path = pass23_sanitize_next_path($effective_query['next'] ?? '/');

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
            ? call_user_func($verify_token_fn, $token, $expected_host, 'lite', $geo['client_ip'])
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
        $is_break_glass = pass23_is_break_glass_lane($lane);
        if ((!pass23_is_interactive_lane($lane) && !$is_break_glass) || (($check['token_use'] ?? '') === 'sdk_action')) {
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

        $bg_max_age = isset($check['session_max_age']) && is_int($check['session_max_age'])
            ? $check['session_max_age']
            : null;
        $bg_allowed_routes = [];
        if (isset($check['allowed_routes']) && is_array($check['allowed_routes'])) {
            foreach ($check['allowed_routes'] as $r) {
                if (is_string($r) && strpos(trim($r), '/') === 0) {
                    $bg_allowed_routes[] = trim($r);
                }
            }
        }
        if ($is_break_glass && ($bg_max_age === null || $bg_max_age < 60 || $bg_max_age > 86400 || empty($bg_allowed_routes))) {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => 'Break-glass handoff token missing valid session_max_age or allowed_routes',
                    'code' => 'invalid_break_glass_claims',
                ]),
                'cookie' => null,
            ];
        }

        $raw_configured_days = isset($config['session_days']) && $config['session_days'] !== null
            ? (int) $config['session_days']
            : (int) ($policy['session_ttl_days'] ?? 30);
        $configured_days = max(0, min(90, $raw_configured_days));
        $is_action_only = !$is_break_glass && $configured_days === 0;
        $raw_action_ttl = isset($config['action_session_ttl_seconds']) && $config['action_session_ttl_seconds'] !== null
            ? (int) $config['action_session_ttl_seconds']
            : PASS23_DEFAULT_ACTION_SESSION_TTL_SECONDS;
        $action_ttl = max(
            PASS23_MIN_ACTION_SESSION_TTL_SECONDS,
            min(PASS23_MAX_ACTION_SESSION_TTL_SECONDS, $raw_action_ttl)
        );
        $default_max_age = $is_action_only ? $action_ttl : (max(1, $configured_days) * 86400);
        $max_age = $is_break_glass
            ? max(60, min(86400, $bg_max_age))
            : ($bg_max_age !== null && $bg_max_age >= 60 ? min($default_max_age, $bg_max_age) : $default_max_age);
        $exp = $now + $max_age;

        $session_strength = pass23_is_lite_lane($lane)
            ? 'lite'
            : ($lane === 'strong_id_sms_bank'
                ? 'strong'
                : pass23_normalize_strength($check['kyc_strength'] ?? null, 'standard'));

        $cb_provider_norm = strtolower(trim($trusted_geo_provider));
        if ($cb_provider_norm === '') {
            $cb_provider_norm = 'auto';
        }
        $cb_country = (string) $geo['country'];
        $cb_geo_conflict = !empty($geo['geo_conflict']);
        $cb_asns = (array) $geo['asns'];
        $cb_edge_is_au_vpn = !empty($geo['edge_header_au_vpn']);
        $cb_block_au_vpns = array_key_exists('block_au_vpns', $policy) ? (bool) $policy['block_au_vpns'] : true;
        $cb_geo_token = trim((string) ($policy['geo_token'] ?? ''));
        $cb_geo_lookup_enabled = !isset($config['geo_lookup']) || !empty($config['geo_lookup']);
        $cb_is_pinned_cdn = in_array($cb_provider_norm, ['cloudflare', 'vercel', 'cloudfront', 'gcp'], true);
        $cb_ip_info = $geo['client_ip_info'];
        $cb_public_prefix = (is_array($cb_ip_info) && empty($cb_ip_info['is_private'])) ? (string) $cb_ip_info['prefix'] : null;
        if (
            $cb_geo_lookup_enabled &&
            is_callable($geo_lookup_fn) &&
            $cb_geo_token !== '' &&
            empty($geo['used_dev_header']) &&
            $cb_provider_norm === 'auto' &&
            $cb_public_prefix === null &&
            $cb_country === 'AU'
        ) {
            $cb_country = 'XX';
        }
        if (
            $cb_geo_lookup_enabled &&
            is_callable($geo_lookup_fn) &&
            $cb_geo_token !== '' &&
            empty($geo['used_dev_header']) &&
            $cb_provider_norm !== 'none' &&
            $cb_public_prefix !== null &&
            (
                $cb_provider_norm === 'edge' ||
                $cb_provider_norm === 'auto' ||
                ($cb_is_pinned_cdn && $cb_country === 'AU' && $cb_block_au_vpns && !$cb_edge_is_au_vpn)
            )
        ) {
            $cb_lookup_origin = pass23_validate_outbound_origin((string) ($policy['auth_origin'] ?? $auth_origin));
            $cb_edge_hit = $cb_lookup_origin !== null
                ? call_user_func($geo_lookup_fn, $cb_public_prefix, $cb_geo_token, $cb_lookup_origin)
                : null;
            if (is_array($cb_edge_hit)) {
                $e_country = pass23_read_valid_iso_country($cb_edge_hit['country'] ?? null) ?? 'XX';
                $e_asn = pass23_parse_positive_int($cb_edge_hit['asn'] ?? null);
                if ($cb_provider_norm === 'edge' || $cb_provider_norm === 'auto') {
                    $cb_country = $e_country;
                    $cb_geo_conflict = false;
                    $cb_asns = [];
                }
                if ($e_asn !== null && !in_array($e_asn, $cb_asns, true)) {
                    $cb_asns[] = $e_asn;
                }
                $cb_edge_is_au_vpn = $cb_edge_is_au_vpn || !empty($cb_edge_hit['is_au_vpn']);
            }
        }
        $cb_au_vpn_asns = [];
        foreach ((array) ($policy['au_vpn_asns'] ?? []) as $vpn_asn) {
            $cb_au_vpn_asns[(int) $vpn_asn] = true;
        }
        $cb_matched_vpn = false;
        foreach ($cb_asns as $cand_asn) {
            if (isset($cb_au_vpn_asns[(int) $cand_asn])) {
                $cb_matched_vpn = true;
                break;
            }
        }
        $cb_is_au_vpn = $cb_country === 'AU' && $cb_block_au_vpns && ($cb_edge_is_au_vpn || $cb_matched_vpn);
        $cookie_claims = [
            'sub' => (string) ($check['user_id'] ?? 'verified'),
            'aud' => $expected_host,
            'country' => (string) ($check['country'] ?? 'AU'),
            'lane' => $lane,
            'strength' => $session_strength,
            'token_use' => 'session',
            'iat' => $now,
            'exp' => $exp,
        ];
        if (($check['hardware_key_verified'] ?? false) === true) {
            $cookie_claims['hwk'] = true;
        }
        if ($lane !== 'break_glass_unverified' && isset($check['scopes']) && is_array($check['scopes']) && !empty($check['scopes'])) {
            $clean_scopes = [];
            foreach ($check['scopes'] as $s) {
                if (is_string($s) && trim($s) !== '') {
                    $clean_scopes[] = trim($s);
                }
            }
            if (!empty($clean_scopes)) {
                $cookie_claims['scopes'] = $clean_scopes;
            }
        }
        if ($is_break_glass) {
            $cookie_claims['session_max_age'] = $max_age;
            $cookie_claims['allowed_routes'] = $bg_allowed_routes;
            if (!empty($check['break_glass_code']) && is_string($check['break_glass_code'])) {
                $cookie_claims['break_glass_code'] = trim($check['break_glass_code']);
            }
        }
        if (!$cb_geo_conflict && $cb_country !== 'XX' && preg_match('/^[A-Z]{2}$/', $cb_country) === 1) {
            $cookie_claims['session_country'] = $cb_country;
            if ($cb_country === 'AU' && $cb_is_au_vpn) {
                $cookie_claims['session_au_vpn'] = true;
            }
        }
        $sealed = pass23_sign_cookie_value($cookie_claims, $cookie_secret);

        $is_local = $allow_insecure_local ||
            ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host) && pass23_is_local_hostname($expected_host));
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
                'expires' => $is_action_only ? 0 : $exp,
                'max_age' => $is_action_only ? null : $max_age,
                'path' => '/',
                'secure' => !$is_local,
                'httponly' => true,
                'samesite' => 'Lax',
            ],
        ];
    }

    // 2. Selective route matching across WordPress canonical & alternate routing surfaces
    //    (PHP PATH_INFO /wp-login.php/*, SCRIPT_NAME, /index.php/*, ?rest_route=, ?wc-ajax=, ?pagename=, ?name=, ?page_id=, ?p=)
    $candidate_paths = [$canonical];
    $any_raw_suspicious = pass23_has_suspicious_raw_path_syntax($path);

    // Defeat Apache AcceptPathInfo / NGINX fastcgi_split_path_info bypasses (e.g. /wp-login.php/anything)
    if (preg_match('/^(.*\.php)\//i', $canonical, $php_path_match)) {
        $php_script_prefix = pass23_canonicalize_pathname($php_path_match[1]);
        if (!in_array($php_script_prefix, $candidate_paths, true)) {
            $candidate_paths[] = $php_script_prefix;
        }
    }
    $raw_script_name = isset($request['script_name']) && is_string($request['script_name']) ? trim($request['script_name']) : '';
    if ($raw_script_name !== '') {
        $script_canon = pass23_canonicalize_pathname($raw_script_name);
        if (strtolower($script_canon) !== '/index.php' && !in_array($script_canon, $candidate_paths, true)) {
            $candidate_paths[] = $script_canon;
        }
    }

    if (stripos($canonical, '/index.php/') === 0) {
        $stripped_index = pass23_canonicalize_pathname(substr($canonical, 10));
        if (!in_array($stripped_index, $candidate_paths, true)) {
            $candidate_paths[] = $stripped_index;
        }
    }
    foreach ([$effective_query, $post_params] as $alt_params) {
        if (isset($alt_params['rest_route']) && is_string($alt_params['rest_route'])) {
            $raw_rest_route = trim($alt_params['rest_route']);
            if ($raw_rest_route !== '') {
                if (pass23_has_suspicious_raw_path_syntax($raw_rest_route)) {
                    $any_raw_suspicious = true;
                }
                $rest_path = pass23_canonicalize_pathname('/wp-json/' . ltrim($raw_rest_route, '/'));
                if (!in_array($rest_path, $candidate_paths, true)) {
                    $candidate_paths[] = $rest_path;
                }
            }
        }
        if (isset($alt_params['wc-ajax']) && is_string($alt_params['wc-ajax'])) {
            $raw_wc_ajax = trim($alt_params['wc-ajax']);
            if ($raw_wc_ajax !== '') {
                if (pass23_has_suspicious_raw_path_syntax($raw_wc_ajax)) {
                    $any_raw_suspicious = true;
                }
                $wc_lower = strtolower($raw_wc_ajax);
                $wc_candidates = [
                    pass23_canonicalize_pathname('/wc-ajax/' . ltrim($raw_wc_ajax, '/')),
                    pass23_canonicalize_pathname('/' . ltrim($raw_wc_ajax, '/')),
                ];
                if (in_array($wc_lower, ['checkout', 'update_order_review', 'apply_coupon', 'remove_coupon', 'update_shipping_method'], true)) {
                    $wc_candidates[] = pass23_canonicalize_pathname('/checkout/' . $wc_lower);
                } elseif (in_array($wc_lower, ['add_to_cart', 'remove_from_cart', 'get_refreshed_fragments'], true)) {
                    $wc_candidates[] = pass23_canonicalize_pathname('/cart/' . $wc_lower);
                }
                foreach ($wc_candidates as $wc_cand) {
                    if (!in_array($wc_cand, $candidate_paths, true)) {
                        $candidate_paths[] = $wc_cand;
                    }
                }
            }
        }
        foreach (['pagename', 'name'] as $slug_key) {
            if (isset($alt_params[$slug_key]) && is_string($alt_params[$slug_key])) {
                $raw_pagename = trim($alt_params[$slug_key]);
                if ($raw_pagename !== '') {
                    if (pass23_has_suspicious_raw_path_syntax($raw_pagename)) {
                        $any_raw_suspicious = true;
                    }
                    $page_path = pass23_canonicalize_pathname('/' . ltrim($raw_pagename, '/'));
                    if (!in_array($page_path, $candidate_paths, true)) {
                        $candidate_paths[] = $page_path;
                    }
                }
            }
        }
        foreach (['page_id', 'p'] as $id_key) {
            if (isset($alt_params[$id_key]) && (is_string($alt_params[$id_key]) || is_int($alt_params[$id_key]))) {
                $target_id = (int) $alt_params[$id_key];
                if ($target_id > 0 && function_exists('get_permalink')) {
                    $target_permalink = get_permalink($target_id);
                    if (is_string($target_permalink) && $target_permalink !== '') {
                        $parsed_perm_path = function_exists('wp_parse_url')
                            ? wp_parse_url($target_permalink, PHP_URL_PATH)
                            : parse_url($target_permalink, PHP_URL_PATH);
                        if (is_string($parsed_perm_path) && $parsed_perm_path !== '') {
                            $perm_canon = pass23_canonicalize_pathname($parsed_perm_path);
                            if (!in_array($perm_canon, $candidate_paths, true)) {
                                $candidate_paths[] = $perm_canon;
                            }
                        }
                    }
                }
            }
        }
    }

    $matched_rule = null;
    $matched_candidate_path = $canonical;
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
            $rule_pattern = (string) ($rule['pattern'] ?? '');
            foreach ($candidate_paths as $cand_path) {
                if (pass23_match_pattern($cand_path, $rule_pattern, true)) {
                    $matched_rule = $rule;
                    $matched_candidate_path = $cand_path;
                    break 2;
                }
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

    // 3. Bypass paths & IP allowlist (refuse bypass on suspicious raw syntax or when any alt WP route is not bypassed)
    $bypass_paths = (array) ($policy['bypass_paths'] ?? []);
    if (!$any_raw_suspicious && !empty($bypass_paths)) {
        $all_candidates_bypassed = true;
        foreach ($candidate_paths as $cand_path) {
            $cand_bypassed = false;
            foreach ($bypass_paths as $bp) {
                if (pass23_match_pattern($cand_path, (string) $bp, false)) {
                    $cand_bypassed = true;
                    break;
                }
            }
            if (!$cand_bypassed) {
                $all_candidates_bypassed = false;
                break;
            }
        }
        if ($all_candidates_bypassed) {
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

    // Resolve effective route required_scopes + min_age (supports age:<1-120>+ and Lite age_declared:<1-120>+)
    $age_require_id = !empty($policy['age_require_id']);
    $raw_required_strength = pass23_normalize_strength(
        (is_array($matched_rule) && !empty($matched_rule['min_identity_strength']))
            ? $matched_rule['min_identity_strength']
            : ($policy['min_identity_strength'] ?? 'standard'),
        'standard'
    );
    $base_strength = ($age_require_id && $raw_required_strength === 'lite')
        ? 'standard'
        : $raw_required_strength;

    $required_scopes = [];
    $explicit_verified_rule_age = null;
    $explicit_declared_rule_age = null;
    if (is_array($matched_rule) && isset($matched_rule['required_scopes']) && is_array($matched_rule['required_scopes'])) {
        foreach ($matched_rule['required_scopes'] as $raw_scope) {
            if (!is_string($raw_scope)) {
                continue;
            }
            $clean_scope = trim($raw_scope);
            if ($clean_scope === '') {
                continue;
            }
            if (preg_match('/^age:([1-9]\d{0,2})\+$/', $clean_scope, $age_m) === 1) {
                $age_val = (int) $age_m[1];
                if ($age_val >= 1 && $age_val <= 120) {
                    if ($explicit_verified_rule_age === null || $age_val > $explicit_verified_rule_age) {
                        $explicit_verified_rule_age = $age_val;
                    }
                }
                continue;
            }
            if (preg_match('/^age_declared:([1-9]\d{0,2})\+$/', $clean_scope, $d_age_m) === 1) {
                $d_age_val = (int) $d_age_m[1];
                if ($d_age_val >= 1 && $d_age_val <= 120) {
                    if ($explicit_declared_rule_age === null || $d_age_val > $explicit_declared_rule_age) {
                        $explicit_declared_rule_age = $d_age_val;
                    }
                }
                continue;
            }
            if (!in_array($clean_scope, $required_scopes, true)) {
                $required_scopes[] = $clean_scope;
            }
        }
    }
    $explicit_any_rule_age = ($explicit_verified_rule_age !== null && $explicit_declared_rule_age !== null)
        ? max($explicit_verified_rule_age, $explicit_declared_rule_age)
        : ($explicit_verified_rule_age !== null ? $explicit_verified_rule_age : $explicit_declared_rule_age);

    $required_min_age = null;
    $rule_has_min_age = is_array($matched_rule) && array_key_exists('min_age', $matched_rule);
    $rule_min_age = (is_array($matched_rule) && isset($matched_rule['min_age']) && is_int($matched_rule['min_age']) && $matched_rule['min_age'] >= 1 && $matched_rule['min_age'] <= 120)
        ? $matched_rule['min_age']
        : null;
    $site_min_age = (isset($policy['min_age']) && is_int($policy['min_age']) && $policy['min_age'] >= 1 && $policy['min_age'] <= 120)
        ? $policy['min_age']
        : null;
    if ($rule_min_age !== null) {
        $required_min_age = $explicit_any_rule_age !== null ? max($rule_min_age, $explicit_any_rule_age) : $rule_min_age;
    } elseif ($rule_has_min_age && $matched_rule['min_age'] === null) {
        $required_min_age = $explicit_any_rule_age;
    } elseif ($explicit_any_rule_age !== null) {
        $required_min_age = $explicit_any_rule_age;
    } elseif ($site_min_age !== null) {
        $required_min_age = $site_min_age;
    }
    if ($required_min_age !== null) {
        $use_declared_age = (!$age_require_id && $base_strength === 'lite' && $explicit_verified_rule_age === null);
        $required_scopes[] = ($use_declared_age ? 'age_declared:' : 'age:') . $required_min_age . '+';
    }

    $requires_id_for_scopes = false;
    foreach ($required_scopes as $rs) {
        if (preg_match('/^age:([1-9]\d{0,2})\+$/', $rs) === 1 || strpos($rs, 'au_state:') === 0 || $rs === 'bank:name_matched') {
            $requires_id_for_scopes = true;
            break;
        }
    }
    $required_strength = ($requires_id_for_scopes && $base_strength === 'lite')
        ? 'standard'
        : $base_strength;
    $required_hardware_key = (is_array($matched_rule) && array_key_exists('require_hardware_key', $matched_rule) && $matched_rule['require_hardware_key'] !== null)
        ? (bool) $matched_rule['require_hardware_key']
        : !empty($policy['require_hardware_key']);

    $provider_norm = strtolower(trim($trusted_geo_provider));
    if ($provider_norm === '') {
        $provider_norm = 'auto';
    }
    $resolved_country = $geo['country'];
    $resolved_geo_conflict = $geo['geo_conflict'];
    $resolved_asns = $geo['asns'];
    $edge_is_au_vpn = !empty($geo['edge_header_au_vpn']);
    $geo_lookup_failed_closed = false;
    $fail_closed_on_geo_error = !empty($config['fail_closed_on_geo_lookup_error']);
    $block_au_vpns = array_key_exists('block_au_vpns', $policy) ? (bool) $policy['block_au_vpns'] : true;
    $geo_token = trim((string) ($policy['geo_token'] ?? ''));
    $geo_lookup_enabled = !isset($config['geo_lookup']) || !empty($config['geo_lookup']);
    $is_pinned_cdn = in_array($provider_norm, ['cloudflare', 'vercel', 'cloudfront', 'gcp'], true);
    $ip_info = $geo['client_ip_info'];
    $public_prefix = (is_array($ip_info) && empty($ip_info['is_private'])) ? (string) $ip_info['prefix'] : null;

    if (
        $geo_lookup_enabled &&
        is_callable($geo_lookup_fn) &&
        $geo_token !== '' &&
        empty($geo['used_dev_header']) &&
        $provider_norm === 'auto' &&
        $public_prefix === null &&
        $resolved_country === 'AU'
    ) {
        $resolved_country = 'XX';
        $geo_lookup_failed_closed = true;
    }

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
            ($is_pinned_cdn && $resolved_country === 'AU' && $block_au_vpns && !$edge_is_au_vpn)
        )
    );

    if ($needs_edge_lookup) {
        $lookup_origin = pass23_validate_outbound_origin((string) ($policy['auth_origin'] ?? $auth_origin));
        $edge_hit = $lookup_origin !== null
            ? call_user_func($geo_lookup_fn, $public_prefix, $geo_token, $lookup_origin)
            : null;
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
            $edge_is_au_vpn = $edge_is_au_vpn || !empty($edge_hit['is_au_vpn']);
        } elseif (
            $provider_norm === 'edge' ||
            ($provider_norm === 'auto' && !$fail_open) ||
            ($is_pinned_cdn && $fail_closed_on_geo_error && !$fail_open)
        ) {
            $resolved_country = 'XX';
            $geo_lookup_failed_closed = true;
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

    // 4. Local signed session cookie (<0.1 ms) with geo-jump revocation, policy revocation,
    //    monotonic strength & hardware-key enforcement
    $allow_dev_cookie = $allow_insecure_local ||
        ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host) && pass23_is_local_hostname($expected_host));
    $raw_cookie = (string) (
        $cookies[PASS23_SESSION_COOKIE_NAME]
        ?? ($allow_dev_cookie ? ($cookies[PASS23_DEV_SESSION_COOKIE_NAME] ?? '') : '')
    );
    $clear_cookie = null;
    $missing_scopes_from_session = [];
    $missing_hwk_from_session = false;
    if ($raw_cookie !== '') {
        $claims = pass23_verify_cookie_value($raw_cookie, $cookie_secret, $expected_host, $now);
        if (is_array($claims)) {
            $revoked_users = is_array($policy['revoked_users'] ?? null) ? $policy['revoked_users'] : [];
            $claim_sub = (string) ($claims['sub'] ?? '');
            $claim_iat = isset($claims['iat']) ? (int) $claims['iat'] : 0;
            $revoked_at = ($claim_sub !== '' && isset($revoked_users[$claim_sub]))
                ? (int) $revoked_users[$claim_sub]
                : 0;
            $is_revoked = ($revoked_at > 0 && $claim_iat <= $revoked_at);
            if ($is_revoked) {
                $cookie_name = isset($cookies[PASS23_SESSION_COOKIE_NAME])
                    ? PASS23_SESSION_COOKIE_NAME
                    : PASS23_DEV_SESSION_COOKIE_NAME;
                $clear_cookie = [
                    'name' => $cookie_name,
                    'value' => '',
                    'expires' => $now - 3600,
                    'max_age' => 0,
                    'path' => '/',
                    'secure' => ($cookie_name === PASS23_SESSION_COOKIE_NAME),
                    'httponly' => true,
                    'samesite' => 'Lax',
                ];
            }
            $bound_country = (string) ($claims['session_country'] ?? ($claims['country'] ?? 'AU'));
            $bound_on_au_vpn = !empty($claims['session_au_vpn']);
            if ($resolved_geo_conflict) {
                $jumped = true;
            } elseif ($bound_country === 'AU') {
                $jumped = ($resolved_country !== 'XX' && $resolved_country !== 'AU') || (!$bound_on_au_vpn && $is_au_vpn);
            } else {
                $jumped = (
                    $bound_country !== 'XX' &&
                    $resolved_country !== 'XX' &&
                    $resolved_country !== $bound_country &&
                    !($resolved_country === 'AU' && !$is_au_vpn)
                );
            }
            $claim_strength = pass23_infer_claim_strength($claims['strength'] ?? null, $claims['lane'] ?? null);
            $claim_scopes = is_array($claims['scopes'] ?? null) ? $claims['scopes'] : [];
            $max_granted_age = null;
            $max_declared_age = null;
            $granted_map = [];
            foreach ($claim_scopes as $cs) {
                if (!is_string($cs)) {
                    continue;
                }
                $cs_clean = trim($cs);
                $granted_map[$cs_clean] = true;
                if (preg_match('/^age:([1-9]\d{0,2})\+$/', $cs_clean, $cm) === 1) {
                    $g_age = (int) $cm[1];
                    if ($g_age >= 1 && $g_age <= 120) {
                        if ($max_granted_age === null || $g_age > $max_granted_age) {
                            $max_granted_age = $g_age;
                        }
                        if ($max_declared_age === null || $g_age > $max_declared_age) {
                            $max_declared_age = $g_age;
                        }
                    }
                } elseif (preg_match('/^age_declared:([1-9]\d{0,2})\+$/', $cs_clean, $dm) === 1) {
                    $d_age = (int) $dm[1];
                    if ($d_age >= 1 && $d_age <= 120 && ($max_declared_age === null || $d_age > $max_declared_age)) {
                        $max_declared_age = $d_age;
                    }
                }
            }
            $missing_for_route = [];
            foreach ($required_scopes as $req_s) {
                if (preg_match('/^age:([1-9]\d{0,2})\+$/', $req_s, $rm) === 1) {
                    $req_age = (int) $rm[1];
                    if ($max_granted_age === null || $max_granted_age < $req_age) {
                        $missing_for_route[] = $req_s;
                    }
                } elseif (preg_match('/^age_declared:([1-9]\d{0,2})\+$/', $req_s, $drm) === 1) {
                    $req_d_age = (int) $drm[1];
                    if ($max_declared_age === null || $max_declared_age < $req_d_age) {
                        $missing_for_route[] = $req_s;
                    }
                } elseif (!isset($granted_map[$req_s])) {
                    $missing_for_route[] = $req_s;
                }
            }
            if (!empty($missing_for_route)) {
                $missing_scopes_from_session = $missing_for_route;
            }
            $claim_lane = (string) ($claims['lane'] ?? 'default_id_sms');
            $claim_hwk = ($claims['hwk'] ?? false) === true;
            if (pass23_is_break_glass_lane($claim_lane)) {
                $allowed_routes = is_array($claims['allowed_routes'] ?? null) ? $claims['allowed_routes'] : [];
                $route_allowed = !$any_raw_suspicious;
                if ($route_allowed) {
                    $matched_bg = false;
                    foreach ($allowed_routes as $ar) {
                        if (is_string($ar) && pass23_match_pattern($matched_candidate_path, $ar, true)) {
                            $matched_bg = true;
                            break;
                        }
                    }
                    $route_allowed = $matched_bg;
                }
                if (!$is_revoked && !$jumped && $route_allowed) {
                    $bg_code = isset($claims['break_glass_code']) && is_string($claims['break_glass_code'])
                        ? $claims['break_glass_code']
                        : null;
                    if ($claim_lane === 'break_glass_unverified') {
                        if (!empty($required_scopes)) {
                            $missing_scopes_from_session = $required_scopes;
                        } else {
                            return [
                                'action' => 'allow',
                                'context' => [
                                    'verified' => false,
                                    'decision' => 'break_glass_unverified',
                                    'country' => $resolved_country !== 'XX' ? $resolved_country : (string) ($claims['country'] ?? 'AU'),
                                    'asn' => $effective_asn,
                                    'route' => $route_label,
                                    'lane' => 'break_glass_unverified',
                                    'user_id' => (string) ($claims['sub'] ?? ''),
                                    'break_glass_code' => $bg_code,
                                ],
                            ];
                        }
                    } elseif (empty($missing_for_route)) {
                        return [
                            'action' => 'allow',
                            'context' => [
                                'verified' => true,
                                'decision' => 'break_glass_id',
                                'country' => $resolved_country !== 'XX' ? $resolved_country : (string) ($claims['country'] ?? 'AU'),
                                'asn' => $effective_asn,
                                'route' => $route_label,
                                'lane' => 'break_glass_id',
                                'strength' => pass23_normalize_strength($claims['strength'] ?? null, 'standard'),
                                'scopes' => $claim_scopes,
                                'user_id' => (string) ($claims['sub'] ?? ''),
                                'break_glass_code' => $bg_code,
                            ],
                        ];
                    }
                }
            } else {
                if ($required_hardware_key && !$claim_hwk) {
                    $missing_hwk_from_session = true;
                }
                if (
                    !$is_revoked &&
                    !$jumped &&
                    pass23_satisfies_strength($claim_strength, $required_strength) &&
                    (!$required_hardware_key || $claim_hwk) &&
                    empty($missing_for_route)
                ) {
                    return [
                        'action' => 'allow',
                        'context' => [
                            'verified' => true,
                            'decision' => 'verified_cookie',
                            'country' => $resolved_country !== 'XX' ? $resolved_country : (string) ($claims['country'] ?? 'AU'),
                            'asn' => $effective_asn,
                            'route' => $route_label,
                            'lane' => (string) ($claims['lane'] ?? 'default_id_sms'),
                            'strength' => $claim_strength,
                            'hardware_key_verified' => $claim_hwk,
                            'scopes' => $claim_scopes,
                            'user_id' => (string) ($claims['sub'] ?? ''),
                        ],
                    ];
                }
            }
        }
    }

    // 5. Domestic Australian residential fast-path (disabled whenever age/identity scopes are required)
    if ($gate_policy === 'foreign_only' && empty($required_scopes) && !$resolved_geo_conflict && $resolved_country === 'AU' && !$is_au_vpn) {
        return [
            'action' => 'allow',
            'cookie' => $clear_cookie,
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
            'cookie' => $clear_cookie,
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
    $safe_host = preg_replace('/[\r\n\x00-\x1f\x7f]/', '', $eff_host);
    $safe_path = preg_replace('/[\r\n\x00-\x1f\x7f]/', '', $path);
    $safe_qs = preg_replace('/[\r\n\x00-\x1f\x7f]/', '', $query_string);
    $full_url = $eff_scheme . '://' . $safe_host . $safe_path . ($safe_qs !== '' ? '?' . $safe_qs : '');
    $verify_origin = pass23_validate_outbound_origin((string) ($policy['auth_origin'] ?? $auth_origin));
    if ($verify_origin === null) {
        $verify_origin = pass23_validate_outbound_origin($auth_origin) ?? PASS23_DEFAULT_AUTH_ORIGIN;
    }
    $verify_params = [
        'return_to' => $full_url,
        'site_key' => (string) ($policy['site_key'] ?? $site_key),
    ];
    if ($resolved_country !== '' && $resolved_country !== 'XX') {
        $verify_params['country'] = $resolved_country;
    }
    if (!empty($required_scopes)) {
        $verify_params['required_scopes'] = implode(',', $required_scopes);
    }
    if ($required_hardware_key) {
        $verify_params['require_hwk'] = '1';
    }
    $verify_params['reason'] = (!empty($missing_scopes_from_session) || !empty($required_scopes))
        ? 'scope_required'
        : ($gate_policy === 'all_traffic'
            ? 'all_traffic'
            : ($is_au_vpn ? 'au_vpn' : ($geo_lookup_failed_closed ? 'geo_unverified' : 'foreign_ip')));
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
            'cookie' => $clear_cookie,
        ];
    }

    $status = $unauth_action === 'block_403' ? 403 : 401;
    $err_payload = [
        'error' => $missing_hwk_from_session
            ? '23pass_hardware_key_required'
            : (!empty($missing_scopes_from_session) ? '23pass_scope_required' : '23pass_verification_required'),
        'message' => $missing_hwk_from_session
            ? 'A verified Physical Security Key (FIDO2 USB/NFC) is required for this endpoint.'
            : (!empty($missing_scopes_from_session)
                ? '23Pass verification with scope(s) ' . implode(', ', $missing_scopes_from_session) . ' is required for this endpoint.'
                : '23Pass Australian identity verification is required for this endpoint.'),
        'verify_url' => $verify_url,
        'route' => $route_label,
    ];
    if ($required_hardware_key) {
        $err_payload['require_hardware_key'] = true;
    }
    if (!empty($required_scopes)) {
        $err_payload['required_scopes'] = $required_scopes;
    }
    if ($required_min_age !== null) {
        $err_payload['required_min_age'] = $required_min_age;
    }
    if (!empty($missing_scopes_from_session)) {
        $err_payload['missing_scopes'] = $missing_scopes_from_session;
    }
    return [
        'action' => 'respond',
        'status' => $status,
        'headers' => [
            'Content-Type' => 'application/json',
            'Cache-Control' => 'no-store',
        ],
        'body' => json_encode($err_payload),
        'cookie' => $clear_cookie,
    ];
}

// =========================================================================
// WordPress Runtime Integration
// =========================================================================

function pass23_lookup_edge_geo_cached($prefix, $geo_token, $auth_origin) {
    if (!is_string($prefix) || $prefix === '' || !is_string($geo_token) || $geo_token === '') {
        return null;
    }
    $safe_origin = pass23_validate_outbound_origin($auth_origin);
    if ($safe_origin === null) {
        return null;
    }

    static $mem_cache = [];
    $now = time();
    if (isset($mem_cache[$prefix])) {
        if ($mem_cache[$prefix]['exp'] > $now) {
            return !empty($mem_cache[$prefix]['negative']) ? null : $mem_cache[$prefix]['data'];
        }
        unset($mem_cache[$prefix]);
    }

    $has_ext_cache = function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache();
    $cache_key = 'pass23_geo_' . substr(hash('sha256', $prefix), 0, 20);
    $ring = null;

    if ($has_ext_cache) {
        if (function_exists('get_transient')) {
            $cached = get_transient($cache_key);
            if (is_array($cached)) {
                if (!empty($cached['negative'])) {
                    $mem_cache[$prefix] = ['negative' => true, 'exp' => $now + PASS23_GEO_NEGATIVE_TTL_SECONDS];
                    return null;
                }
                if (isset($cached['country'])) {
                    $mem_cache[$prefix] = ['data' => $cached, 'exp' => $now + 900];
                    return $cached;
                }
            }
        }
    } elseif (function_exists('get_transient')) {
        // Without Redis/Memcached, store prefixes in a single bounded rolling map so wp_options
        // never bloats with thousands of individual _transient_pass23_geo_* rows.
        $ring = get_transient('pass23_geo_ring_v1');
        if (!is_array($ring)) {
            $ring = [];
        }
        if (isset($ring[$prefix]) && is_array($ring[$prefix])) {
            $entry = $ring[$prefix];
            $exp = isset($entry['exp']) ? (int) $entry['exp'] : 0;
            if ($exp > $now) {
                if (!empty($entry['negative'])) {
                    $mem_cache[$prefix] = ['negative' => true, 'exp' => $exp];
                    return null;
                }
                if (isset($entry['data']) && is_array($entry['data']) && isset($entry['data']['country'])) {
                    $mem_cache[$prefix] = ['data' => $entry['data'], 'exp' => $exp];
                    return $entry['data'];
                }
            }
            unset($ring[$prefix]);
        }
    }

    if (!function_exists('wp_remote_post')) {
        return null;
    }
    $res = wp_remote_post($safe_origin . '/api/v1/geo', [
        'timeout' => 0.8,
        'redirection' => 0,
        'headers' => [
            'Authorization' => 'Bearer ' . $geo_token,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ],
        'body' => wp_json_encode(['prefix' => $prefix]),
    ]);

    $decoded = null;
    if (!is_wp_error($res) && (int) wp_remote_retrieve_response_code($res) === 200) {
        $parsed = json_decode(wp_remote_retrieve_body($res), true);
        if (is_array($parsed) && !empty($parsed['country'])) {
            $decoded = $parsed;
        }
    }

    if (count($mem_cache) >= 256) {
        array_shift($mem_cache);
    }
    if ($decoded !== null) {
        $mem_cache[$prefix] = ['data' => $decoded, 'exp' => $now + 900];
    } else {
        $mem_cache[$prefix] = ['negative' => true, 'exp' => $now + PASS23_GEO_NEGATIVE_TTL_SECONDS];
    }

    if ($has_ext_cache) {
        if (function_exists('set_transient')) {
            if ($decoded !== null) {
                set_transient($cache_key, $decoded, 900);
            } else {
                set_transient($cache_key, ['negative' => true], PASS23_GEO_NEGATIVE_TTL_SECONDS);
            }
        }
    } elseif (function_exists('set_transient')) {
        if (!is_array($ring)) {
            $ring = [];
        }
        // Prune expired entries and enforce bounded capacity
        foreach ($ring as $k => $v) {
            if (!is_array($v) || ((int) ($v['exp'] ?? 0)) <= $now) {
                unset($ring[$k]);
            }
        }
        unset($ring[$prefix]);
        if ($decoded !== null) {
            $ring[$prefix] = ['data' => $decoded, 'exp' => $now + 900];
        } else {
            $ring[$prefix] = ['negative' => true, 'exp' => $now + PASS23_GEO_NEGATIVE_TTL_SECONDS];
        }
        if (count($ring) > PASS23_GEO_RING_MAX_ENTRIES) {
            $ring = array_slice($ring, -PASS23_GEO_RING_MAX_ENTRIES, null, true);
        }
        set_transient('pass23_geo_ring_v1', $ring, 900);
    }

    return $decoded;
}

function pass23_verify_token_remote($token, $expected_hostname = '', $required_strength = null, $client_ip = null, $require_hardware_key = false) {
    $secret = pass23_get_secret_key();
    if ($secret === '' || !is_string($token) || trim($token) === '') {
        return ['valid' => false, 'code' => 'missing_token', 'error' => 'Missing PASS23_SECRET_KEY or token'];
    }
    $safe_origin = pass23_validate_outbound_origin(pass23_get_auth_origin());
    if ($safe_origin === null) {
        return ['valid' => false, 'code' => 'invalid_origin', 'error' => 'Unsafe PASS23_AUTH_ORIGIN (https:// required)'];
    }
    $resolved_ip = null;
    if (is_string($client_ip) && trim($client_ip) !== '') {
        $resolved_ip = trim($client_ip);
    } else {
        $provider = (string) pass23_get_config_value('PASS23_TRUSTED_GEO_PROVIDER', 'PASS23_TRUSTED_GEO_PROVIDER', 'auto');
        $ip_info = pass23_resolve_trusted_client_ip(pass23_collect_server_headers(), $_SERVER['REMOTE_ADDR'] ?? null, $provider);
        $resolved_ip = $ip_info !== null ? $ip_info['ip'] : ($_SERVER['REMOTE_ADDR'] ?? null);
    }
    $body = [
        'token' => trim($token),
        'ip' => $resolved_ip,
    ];
    if ($expected_hostname !== '') {
        $body['expected_hostname'] = $expected_hostname;
    }
    if ($required_strength !== null && $required_strength !== '') {
        $body['required_strength'] = $required_strength;
    }
    if ($require_hardware_key) {
        $body['require_hardware_key'] = true;
    }
    $res = wp_remote_post($safe_origin . '/api/v1/verify', [
        'timeout' => 3,
        'redirection' => 0,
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

function pass23_is_valid_policy_document($policy) {
    if (!is_array($policy)) {
        return false;
    }
    if (isset($policy['auth_origin']) && pass23_validate_outbound_origin((string) $policy['auth_origin']) === null) {
        return false;
    }
    if (isset($policy['hostname']) && (!is_string($policy['hostname']) || !pass23_is_safe_host_header(trim($policy['hostname'])))) {
        return false;
    }
    if (isset($policy['protected_routes']) && !is_array($policy['protected_routes'])) {
        return false;
    }
    return true;
}

function pass23_fetch_policy_cached() {
    $secret = pass23_get_secret_key();
    if ($secret === '') {
        return null;
    }
    $safe_origin = pass23_validate_outbound_origin(pass23_get_auth_origin());
    if ($safe_origin === null) {
        return get_option('pass23_policy_last_good', null);
    }
    $cached = get_transient('pass23_policy_snapshot_v1');
    if (is_array($cached)) {
        // Support bundled {policy, etag} snapshot (avoids a separate uncached get_option per pageview)
        if (isset($cached['policy']) && is_array($cached['policy'])) {
            $GLOBALS['pass23_cached_policy_etag'] = (string) ($cached['etag'] ?? '');
            return $cached['policy'];
        }
        return $cached;
    }

    // Outage circuit-breaker & single-flight stampede lock so PHP-FPM workers never pile up
    $backoff = get_transient('pass23_policy_sync_backoff');
    if ($backoff || get_transient('pass23_policy_sync_lock')) {
        $last_good = get_option('pass23_policy_last_good', null);
        if (is_array($last_good)) {
            return $last_good;
        }
        if ($backoff) {
            return null;
        }
    }

    set_transient('pass23_policy_sync_lock', 1, PASS23_POLICY_LOCK_TTL_SECONDS);

    $headers = [
        'Authorization' => 'Bearer ' . $secret,
        'Accept' => 'application/json',
        'X-23Pass-SDK' => '23pass-wordpress/' . PASS23_SDK_VERSION,
    ];
    $last_etag = get_option('pass23_policy_etag', '');
    if (is_string($last_etag) && $last_etag !== '') {
        $headers['If-None-Match'] = $last_etag;
    }
    $res = wp_remote_get($safe_origin . '/api/v1/policy', [
        'timeout' => 2,
        'redirection' => 0,
        'headers' => $headers,
    ]);
    if (is_wp_error($res)) {
        set_transient('pass23_policy_sync_backoff', 1, PASS23_POLICY_BACKOFF_TTL_SECONDS);
        delete_transient('pass23_policy_sync_lock');
        $GLOBALS['pass23_cached_policy_etag'] = is_string($last_etag) ? $last_etag : '';
        return get_option('pass23_policy_last_good', null);
    }
    $code = (int) wp_remote_retrieve_response_code($res);
    if ($code === 304) {
        delete_transient('pass23_policy_sync_lock');
        $last_good = get_option('pass23_policy_last_good', null);
        if (is_array($last_good)) {
            $etag_str = is_string($last_etag) ? $last_etag : '';
            $GLOBALS['pass23_cached_policy_etag'] = $etag_str;
            set_transient('pass23_policy_snapshot_v1', ['policy' => $last_good, 'etag' => $etag_str], 60);
            return $last_good;
        }
    }
    if ($code !== 200) {
        set_transient('pass23_policy_sync_backoff', 1, PASS23_POLICY_BACKOFF_TTL_SECONDS);
        delete_transient('pass23_policy_sync_lock');
        $GLOBALS['pass23_cached_policy_etag'] = is_string($last_etag) ? $last_etag : '';
        return get_option('pass23_policy_last_good', null);
    }
    $policy = json_decode(wp_remote_retrieve_body($res), true);
    delete_transient('pass23_policy_sync_lock');
    if (pass23_is_valid_policy_document($policy)) {
        $etag = wp_remote_retrieve_header($res, 'etag');
        $etag_str = is_string($etag) ? $etag : (is_string($last_etag) ? $last_etag : '');
        $GLOBALS['pass23_cached_policy_etag'] = $etag_str;
        set_transient('pass23_policy_snapshot_v1', ['policy' => $policy, 'etag' => $etag_str], 60);
        update_option('pass23_policy_last_good', $policy, false);
        if (is_string($etag) && $etag !== '') {
            update_option('pass23_policy_etag', $etag, false);
        }
        return $policy;
    }
    set_transient('pass23_policy_sync_backoff', 1, PASS23_POLICY_BACKOFF_TTL_SECONDS);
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

function pass23_split_request_uri($req_uri) {
    $raw = (string) $req_uri;
    $hash_pos = strpos($raw, '#');
    if ($hash_pos !== false) {
        $raw = substr($raw, 0, $hash_pos);
    }
    $q_pos = strpos($raw, '?');
    if ($q_pos !== false) {
        $path = substr($raw, 0, $q_pos);
        $query_string = substr($raw, $q_pos + 1);
    } else {
        $path = $raw;
        $query_string = '';
    }
    if ($path === '') {
        $path = '/';
    } elseif ($path[0] !== '/') {
        $parsed_path = parse_url($raw, PHP_URL_PATH);
        $path = (is_string($parsed_path) && $parsed_path !== '') ? $parsed_path : ('/' . $path);
    }
    return [$path, $query_string];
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
    list($path, $query_string) = pass23_split_request_uri($req_uri);
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $raw_body = '';
    if ($method === 'POST' && pass23_canonicalize_pathname($path) === PASS23_CALLBACK_PATH) {
        $raw_body = (string) file_get_contents('php://input', false, null, 0, PASS23_MAX_CALLBACK_BODY_BYTES + 1);
        if (strlen($raw_body) > PASS23_MAX_CALLBACK_BODY_BYTES) {
            status_header(413);
            header('Content-Type: application/json');
            header('Cache-Control: no-store');
            echo json_encode(['error' => 'callback_payload_too_large']);
            exit;
        }
    }

    $policy = pass23_fetch_policy_cached();
    $policy_etag = isset($GLOBALS['pass23_cached_policy_etag'])
        ? (string) $GLOBALS['pass23_cached_policy_etag']
        : (string) get_option('pass23_policy_etag', '');
    $fail_open_override = defined('PASS23_FAIL_OPEN') ? pass23_parse_bool(PASS23_FAIL_OPEN, false) : null;
    $session_days_override = defined('PASS23_SESSION_DAYS') ? (int) PASS23_SESSION_DAYS : null;
    $action_ttl_override = defined('PASS23_ACTION_SESSION_TTL_SECONDS')
        ? (int) PASS23_ACTION_SESSION_TTL_SECONDS
        : null;

    $outcome = pass23_evaluate_request(
        [
            'method' => $method,
            'path' => $path,
            'script_name' => (string) ($_SERVER['SCRIPT_NAME'] ?? ''),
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
            'action_session_ttl_seconds' => $action_ttl_override,
            'fail_open' => $fail_open_override,
            'trusted_geo_provider' => (string) pass23_get_config_value('PASS23_TRUSTED_GEO_PROVIDER', 'PASS23_TRUSTED_GEO_PROVIDER', 'auto'),
            'trust_forwarded_host' => pass23_parse_bool(pass23_get_config_value('PASS23_TRUST_FORWARDED_HOST', 'PASS23_TRUST_FORWARDED_HOST', false), false),
            'allow_insecure_local_cookie' => pass23_parse_bool(pass23_get_config_value('PASS23_ALLOW_INSECURE_LOCAL_COOKIE', 'PASS23_ALLOW_INSECURE_LOCAL_COOKIE', false), false),
            'policy_etag' => $policy_etag,
        ],
        'pass23_verify_token_remote',
        'pass23_lookup_edge_geo_cached'
    );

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

    if ($outcome['action'] === 'allow') {
        $GLOBALS['pass23_request_context'] = $outcome['context'];
        return;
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

    add_shortcode('pass23_login_button', function ($atts = []) {
        $a = shortcode_atts([
            'href' => '/23pass/login',
            'label' => 'Continue with 23Pass™',
        ], $atts);
        $href = esc_url($a['href']);
        $label = esc_html($a['label']);
        return '<a href="' . $href . '" class="pass23-login-button" style="display:inline-flex;align-items:center;gap:10px;padding:11px 18px;border-radius:8px;background:#f47b25;color:#fff;font-weight:700;font-family:system-ui,sans-serif;text-decoration:none;">'
            . '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">'
            . '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
            . '<path d="m9 12 2 2 4-4"/>'
            . '</svg>'
            . $label
            . '</a>';
    });
}

// =============================================================================
// 23Pass Login ("Continue with 23Pass" — Standard OIDC + PKCE S256 + RS256 JWKS)
// =============================================================================

function pass23_base64url_encode($bytes) {
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

function pass23_base64url_decode_bytes($segment) {
    if (!is_string($segment) || $segment === '' || preg_match('/^[A-Za-z0-9_-]+$/', $segment) !== 1) {
        return false;
    }
    $pad = strlen($segment) % 4;
    if ($pad > 0) {
        $segment .= str_repeat('=', 4 - $pad);
    }
    return base64_decode(strtr($segment, '-_', '+/'), true);
}

function pass23_base64url_decode_json($segment) {
    $decoded = pass23_base64url_decode_bytes($segment);
    if ($decoded === false) {
        return null;
    }
    $parsed = json_decode($decoded, true);
    return is_array($parsed) ? $parsed : null;
}

function pass23_asn1_encode_length($length) {
    if ($length < 0x80) {
        return chr($length);
    }
    $bytes = '';
    $n = $length;
    while ($n > 0) {
        $bytes = chr($n & 0xFF) . $bytes;
        $n >>= 8;
    }
    return chr(0x80 | strlen($bytes)) . $bytes;
}

function pass23_asn1_encode_integer($bytes) {
    $len = strlen($bytes);
    $i = 0;
    while ($i < $len - 1 && ord($bytes[$i]) === 0) {
        $i++;
    }
    $trimmed = substr($bytes, $i);
    if ((ord($trimmed[0]) & 0x80) !== 0) {
        $trimmed = "\x00" . $trimmed;
    }
    return "\x02" . pass23_asn1_encode_length(strlen($trimmed)) . $trimmed;
}

function pass23_asn1_encode_sequence($content) {
    return "\x30" . pass23_asn1_encode_length(strlen($content)) . $content;
}

function pass23_asn1_encode_bit_string($content) {
    $inner = "\x00" . $content;
    return "\x03" . pass23_asn1_encode_length(strlen($inner)) . $inner;
}

function pass23_jwk_rsa_to_pem($jwk) {
    if (!is_array($jwk) || ($jwk['kty'] ?? '') !== 'RSA') {
        return null;
    }
    if (isset($jwk['use']) && $jwk['use'] !== 'sig') {
        return null;
    }
    if (isset($jwk['alg']) && $jwk['alg'] !== 'RS256') {
        return null;
    }
    $n_raw = pass23_base64url_decode_bytes((string) ($jwk['n'] ?? ''));
    $e_raw = pass23_base64url_decode_bytes((string) ($jwk['e'] ?? ''));
    if ($n_raw === false || $e_raw === false || $n_raw === '' || $e_raw === '') {
        return null;
    }
    $n_trimmed = ltrim($n_raw, "\x00");
    $e_trimmed = ltrim($e_raw, "\x00");
    // Enforce >= 2048-bit RSA modulus and valid odd public exponent >= 3
    if (strlen($n_trimmed) < 256 || $e_trimmed === '' || $e_trimmed === "\x01" || (ord($e_trimmed[strlen($e_trimmed) - 1]) & 1) === 0) {
        return null;
    }
    $rsa_pub = pass23_asn1_encode_sequence(
        pass23_asn1_encode_integer($n_trimmed) . pass23_asn1_encode_integer($e_trimmed)
    );
    // ASN.1 AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1) + NULL
    $rsa_alg_id = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    $spki = pass23_asn1_encode_sequence($rsa_alg_id . pass23_asn1_encode_bit_string($rsa_pub));
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

function pass23_verify_rs256_jwk($signing_input, $sig_bytes, $jwk) {
    if (!function_exists('openssl_pkey_get_public') || !function_exists('openssl_verify')) {
        return false;
    }
    $pem = pass23_jwk_rsa_to_pem($jwk);
    if ($pem === null) {
        return false;
    }
    $pub = @openssl_pkey_get_public($pem);
    if ($pub === false) {
        return false;
    }
    $verified = @openssl_verify($signing_input, $sig_bytes, $pub, OPENSSL_ALGO_SHA256) === 1;
    if (function_exists('openssl_free_key') && is_resource($pub)) {
        @openssl_free_key($pub);
    }
    return $verified;
}

function &pass23_login_jwks_static_cache() {
    static $cache = [];
    return $cache;
}

function pass23_clear_login_jwks_cache() {
    $cache = &pass23_login_jwks_static_cache();
    $cache = [];
}

function pass23_fetch_login_jwks($issuer, $force_refresh = false, $http_get_fn = null) {
    $safe_issuer = pass23_validate_outbound_origin($issuer);
    if ($safe_issuer === null) {
        return ['valid' => false, 'error' => 'unsafe_auth_origin'];
    }
    $now = time();
    $cache = &pass23_login_jwks_static_cache();
    if (isset($cache[$safe_issuer])) {
        $entry = $cache[$safe_issuer];
        if (!$force_refresh && ($now - $entry['fetched_at']) < 300) {
            return ['valid' => true, 'keys' => $entry['keys']];
        }
        if ($force_refresh && ($now - $entry['last_forced_at']) < 30) {
            return ['valid' => true, 'keys' => $entry['keys']];
        }
    }

    $transient_key = 'pass23_oidc_jwks_' . substr(hash('sha256', $safe_issuer), 0, 20);
    if (!$force_refresh && $http_get_fn === null && function_exists('get_transient')) {
        $cached_keys = get_transient($transient_key);
        if (is_array($cached_keys)) {
            $cache[$safe_issuer] = ['keys' => $cached_keys, 'fetched_at' => $now, 'last_forced_at' => 0];
            return ['valid' => true, 'keys' => $cached_keys];
        }
    }

    $jwks_url = $safe_issuer . '/.well-known/oidc-jwks.json';
    $headers = ['Accept' => 'application/json'];
    if (is_callable($http_get_fn)) {
        $resp = $http_get_fn($jwks_url, $headers);
        $status = (int) ($resp['status'] ?? 0);
        $raw_body = (string) ($resp['body'] ?? '');
    } else {
        if (!function_exists('wp_remote_get')) {
            return ['valid' => false, 'error' => 'wp_http_unavailable'];
        }
        $wp_res = wp_remote_get($jwks_url, [
            'timeout' => 5,
            'redirection' => 0,
            'headers' => $headers,
        ]);
        if (is_wp_error($wp_res)) {
            return ['valid' => false, 'error' => 'jwks_network_error'];
        }
        $status = (int) wp_remote_retrieve_response_code($wp_res);
        $raw_body = (string) wp_remote_retrieve_body($wp_res);
    }

    if ($status < 200 || $status >= 300) {
        return ['valid' => false, 'error' => 'jwks_http_' . $status];
    }
    $decoded = json_decode($raw_body, true);
    if (!is_array($decoded) || !isset($decoded['keys']) || !is_array($decoded['keys'])) {
        return ['valid' => false, 'error' => 'invalid_jwks_response'];
    }
    $keys = array_values(array_filter($decoded['keys'], 'is_array'));

    $prev_forced = isset($cache[$safe_issuer]) ? (int) $cache[$safe_issuer]['last_forced_at'] : 0;
    unset($cache[$safe_issuer]);
    $cache[$safe_issuer] = [
        'keys' => $keys,
        'fetched_at' => time(),
        'last_forced_at' => $force_refresh ? time() : $prev_forced,
    ];
    while (count($cache) > 32) {
        array_shift($cache);
    }
    if ($http_get_fn === null && function_exists('set_transient')) {
        set_transient($transient_key, $keys, 300);
    }
    return ['valid' => true, 'keys' => $keys];
}

/**
 * Generates an RFC 7636 PKCE S256 verifier/challenge pair.
 *
 * @return array{code_verifier: string, code_challenge: string, code_challenge_method: string}
 */
function pass23_generate_pkce_pair() {
    $verifier = pass23_base64url_encode(random_bytes(32));
    $challenge = pass23_base64url_encode(hash('sha256', $verifier, true));
    return [
        'code_verifier' => $verifier,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ];
}

/**
 * Builds a 23Pass Login ("Continue with 23Pass") OIDC authorization URL with PKCE S256.
 *
 * @param array $options Required: client_id, redirect_uri, code_challenge, state.
 *                       Optional: nonce, scope, min_strength ('lite'|'standard'|'strong'), prompt, auth_origin.
 * @return string
 */
function pass23_build_login_url($options) {
    $client_id = trim((string) ($options['client_id'] ?? ''));
    $redirect_uri = trim((string) ($options['redirect_uri'] ?? ''));
    $code_challenge = trim((string) ($options['code_challenge'] ?? ''));
    $state = trim((string) ($options['state'] ?? ''));
    if ($client_id === '' || $redirect_uri === '' || $code_challenge === '' || $state === '') {
        throw new InvalidArgumentException('23Pass Login requires client_id, redirect_uri, code_challenge, and state.');
    }

    $issuer = pass23_validate_outbound_origin((string) ($options['auth_origin'] ?? pass23_get_auth_origin()));
    if ($issuer === null) {
        throw new InvalidArgumentException('23Pass Login requires an https:// auth_origin (or http://localhost in dev).');
    }
    $raw_scope = trim((string) ($options['scope'] ?? 'openid profile pass23:assurance'));
    $scope_tokens = array_values(array_filter(preg_split('/\s+/', $raw_scope !== '' ? $raw_scope : 'openid')));
    if (!in_array('openid', $scope_tokens, true)) {
        array_unshift($scope_tokens, 'openid');
    }

    $params = [
        'response_type' => 'code',
        'client_id' => $client_id,
        'redirect_uri' => $redirect_uri,
        'scope' => implode(' ', $scope_tokens),
        'code_challenge' => $code_challenge,
        'code_challenge_method' => 'S256',
        'state' => $state,
    ];
    $nonce = trim((string) ($options['nonce'] ?? ''));
    if ($nonce !== '') {
        $params['nonce'] = $nonce;
    }
    $min_strength = trim((string) ($options['min_strength'] ?? ''));
    $require_hwk = !empty($options['require_hardware_key']);
    if ($min_strength !== '') {
        $norm_strength = pass23_normalize_strength($min_strength, 'lite');
        $params['acr_values'] = $require_hwk
            ? 'urn:23pass:strength:' . $norm_strength . ':hwk'
            : 'urn:23pass:strength:' . $norm_strength;
    } elseif ($require_hwk) {
        $params['acr_values'] = 'urn:23pass:aal:3';
    }
    $prompt = trim((string) ($options['prompt'] ?? ''));
    if ($prompt !== '') {
        $params['prompt'] = $prompt;
    }

    return $issuer . '/oidc/authorize?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
}

/**
 * Internal claim-only validation helper.
 *
 * @internal
 * @deprecated Call pass23_verify_login_id_token() instead — this helper does NOT verify the RS256 cryptographic signature.
 * @return array{valid: bool, claims?: array, error?: string}
 */
function pass23_validate_login_id_token_claims(
    $id_token,
    $expected_issuer,
    $expected_client_id,
    $expected_nonce = '',
    $min_strength = '',
    $now = null,
    $require_hardware_key = false
) {
    $parts = explode('.', trim((string) $id_token));
    if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
        return ['valid' => false, 'error' => 'invalid_id_token_format'];
    }
    $header = pass23_base64url_decode_json($parts[0]);
    $payload = pass23_base64url_decode_json($parts[1]);
    if (!is_array($header) || !is_array($payload)) {
        return ['valid' => false, 'error' => 'invalid_id_token_json'];
    }
    if (($header['alg'] ?? '') !== 'RS256') {
        return ['valid' => false, 'error' => 'unexpected_id_token_alg'];
    }
    $iss = rtrim((string) ($payload['iss'] ?? ''), '/');
    if ($iss !== rtrim((string) $expected_issuer, '/')) {
        return ['valid' => false, 'error' => 'issuer_mismatch'];
    }
    $aud_raw = $payload['aud'] ?? '';
    $multi_aud = false;
    if (is_array($aud_raw)) {
        $aud_ok = in_array($expected_client_id, $aud_raw, true);
        $multi_aud = count($aud_raw) > 1;
    } else {
        $aud_ok = ((string) $aud_raw === (string) $expected_client_id);
    }
    if (!$aud_ok) {
        return ['valid' => false, 'error' => 'audience_mismatch'];
    }
    $has_azp = array_key_exists('azp', $payload) && $payload['azp'] !== null;
    if ($multi_aud) {
        if (!$has_azp || !is_string($payload['azp']) || $payload['azp'] !== (string) $expected_client_id) {
            return ['valid' => false, 'error' => 'azp_mismatch'];
        }
    } elseif ($has_azp) {
        if (!is_string($payload['azp']) || $payload['azp'] !== (string) $expected_client_id) {
            return ['valid' => false, 'error' => 'azp_mismatch'];
        }
    }

    $ts = $now === null ? time() : (int) $now;
    $exp = (int) ($payload['exp'] ?? 0);
    if ($exp <= $ts - 30) {
        return ['valid' => false, 'error' => 'id_token_expired'];
    }
    if (array_key_exists('nbf', $payload) && $payload['nbf'] !== null) {
        if (is_bool($payload['nbf']) || (!is_int($payload['nbf']) && !is_float($payload['nbf']))) {
            return ['valid' => false, 'error' => 'invalid_nbf'];
        }
        if ((int) $payload['nbf'] > $ts + 30) {
            return ['valid' => false, 'error' => 'id_token_not_yet_valid'];
        }
    }
    $sub = trim((string) ($payload['sub'] ?? ''));
    if ($sub === '') {
        return ['valid' => false, 'error' => 'missing_sub'];
    }
    if ($expected_nonce !== '') {
        $actual_nonce = (string) ($payload['nonce'] ?? '');
        if ($actual_nonce === '' || !hash_equals((string) $expected_nonce, $actual_nonce)) {
            return ['valid' => false, 'error' => 'nonce_mismatch'];
        }
    }
    if (($payload['kyc_verified'] ?? false) !== true) {
        return ['valid' => false, 'error' => 'kyc_not_verified'];
    }
    $kyc_strength = pass23_normalize_strength($payload['kyc_strength'] ?? 'lite', 'lite');
    if ($min_strength !== '') {
        $req_strength = pass23_normalize_strength($min_strength, 'lite');
        if (!pass23_satisfies_strength($kyc_strength, $req_strength)) {
            return ['valid' => false, 'error' => 'insufficient_kyc_strength'];
        }
    }
    $hardware_key_verified = (($payload['hardware_key_verified'] ?? false) === true);
    if ($require_hardware_key && !$hardware_key_verified) {
        return ['valid' => false, 'error' => 'hardware_key_required'];
    }
    $raw_records_match = $payload['records_match_status'] ?? null;
    $records_match_status = in_array($raw_records_match, ['none', 'no_match', 'close_match', 'match'], true)
        ? $raw_records_match
        : null;
    $claims = [
        'sub' => $sub,
        'iss' => $iss,
        'aud' => $expected_client_id,
        'exp' => $exp,
        'iat' => (int) ($payload['iat'] ?? 0),
        'auth_time' => isset($payload['auth_time']) ? (int) $payload['auth_time'] : null,
        'nonce' => isset($payload['nonce']) ? (string) $payload['nonce'] : null,
        'acr' => isset($payload['acr']) ? (string) $payload['acr'] : null,
        'amr' => is_array($payload['amr'] ?? null) ? array_values($payload['amr']) : [],
        'kyc_verified' => true,
        'kyc_strength' => $kyc_strength,
        'hardware_key_verified' => $hardware_key_verified,
        'kyc_lane' => (string) ($payload['kyc_lane'] ?? 'default_id_sms'),
        'country' => (string) ($payload['country'] ?? 'AU'),
        'verified_factors' => is_array($payload['verified_factors'] ?? null) ? array_values($payload['verified_factors']) : [],
    ];
    if ($records_match_status !== null) {
        $claims['records_match_status'] = $records_match_status;
    }
    if (isset($payload['email']) && is_string($payload['email']) && trim($payload['email']) !== '') {
        $claims['email'] = trim($payload['email']);
    }
    if (array_key_exists('email_verified', $payload) && is_bool($payload['email_verified'])) {
        $claims['email_verified'] = $payload['email_verified'];
    }
    return [
        'valid' => true,
        'claims' => $claims,
    ];
}

/**
 * Cryptographically verifies a 23Pass Login RS256 ID Token via OpenSSL against /.well-known/oidc-jwks.json.
 *
 * @param string $id_token
 * @param array $options Required: client_id. Optional: auth_origin, expected_nonce, min_strength, now, jwks.
 * @param callable|null $http_get_fn Optional GET override for JWKS fetch: fn($url, $headers) => ['status'=>int, 'body'=>string]
 * @return array{valid: bool, claims?: array, error?: string}
 */
function pass23_verify_login_id_token($id_token, $options, $http_get_fn = null) {
    $client_id = trim((string) ($options['client_id'] ?? ''));
    if ($client_id === '') {
        return ['valid' => false, 'error' => 'missing_client_id'];
    }
    $issuer = pass23_validate_outbound_origin((string) ($options['auth_origin'] ?? pass23_get_auth_origin()));
    if ($issuer === null) {
        return ['valid' => false, 'error' => 'unsafe_auth_origin'];
    }

    $parts = explode('.', trim((string) $id_token));
    if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
        return ['valid' => false, 'error' => 'invalid_id_token_format'];
    }
    $header = pass23_base64url_decode_json($parts[0]);
    if (!is_array($header)) {
        return ['valid' => false, 'error' => 'invalid_id_token_json'];
    }
    if (($header['alg'] ?? '') !== 'RS256') {
        return ['valid' => false, 'error' => 'unexpected_id_token_alg'];
    }
    $sig_bytes = pass23_base64url_decode_bytes($parts[2]);
    if ($sig_bytes === false || $sig_bytes === '') {
        return ['valid' => false, 'error' => 'invalid_id_token_signature'];
    }
    $kid = isset($header['kid']) && is_string($header['kid']) && trim($header['kid']) !== ''
        ? trim($header['kid'])
        : null;

    $preloaded_jwks = isset($options['jwks']) && is_array($options['jwks']) ? $options['jwks'] : null;
    if ($preloaded_jwks !== null) {
        $keys = isset($preloaded_jwks['keys']) && is_array($preloaded_jwks['keys'])
            ? array_values(array_filter($preloaded_jwks['keys'], 'is_array'))
            : [];
    } else {
        $jwks_res = pass23_fetch_login_jwks($issuer, false, $http_get_fn);
        if (empty($jwks_res['valid'])) {
            return $jwks_res;
        }
        $keys = $jwks_res['keys'];
    }

    $select_keys = function ($key_list) use ($kid) {
        if ($kid === null) {
            return $key_list;
        }
        $matched = [];
        foreach ($key_list as $k) {
            if (($k['kid'] ?? null) === $kid) {
                $matched[] = $k;
            }
        }
        return $matched;
    };

    $candidates = $select_keys($keys);
    if (empty($candidates) && $preloaded_jwks === null) {
        $refreshed = pass23_fetch_login_jwks($issuer, true, $http_get_fn);
        if (!empty($refreshed['valid'])) {
            $candidates = $select_keys($refreshed['keys']);
        }
    }
    if (empty($candidates)) {
        return ['valid' => false, 'error' => 'unknown_jwks_kid'];
    }

    $signing_input = $parts[0] . '.' . $parts[1];
    $sig_ok = false;
    foreach ($candidates as $jwk) {
        if (pass23_verify_rs256_jwk($signing_input, $sig_bytes, $jwk)) {
            $sig_ok = true;
            break;
        }
    }
    if (!$sig_ok) {
        return ['valid' => false, 'error' => 'invalid_id_token_signature'];
    }

    return pass23_validate_login_id_token_claims(
        $id_token,
        $issuer,
        $client_id,
        (string) ($options['expected_nonce'] ?? ''),
        (string) ($options['min_strength'] ?? ''),
        $options['now'] ?? null,
        !empty($options['require_hardware_key'])
    );
}

/**
 * Exchanges a single-use 23Pass Login authorization code + PKCE verifier at POST /oidc/token
 * and cryptographically verifies the returned RS256 ID Token against /.well-known/oidc-jwks.json.
 *
 * @param array $options Required: client_id, code, redirect_uri, code_verifier.
 *                       Optional: client_secret, expected_nonce, min_strength, auth_origin, now, jwks.
 * @param callable|null $http_post_fn Optional POST transport override: fn($url, $headers, $body) => ['status'=>int, 'body'=>string]
 * @param callable|null $http_get_fn Optional GET transport override for JWKS fetch: fn($url, $headers) => ['status'=>int, 'body'=>string]
 * @return array{valid: bool, access_token?: string, id_token?: string, token_type?: string, expires_in?: int, scope?: string, claims?: array, error?: string}
 */
function pass23_exchange_login_code($options, $http_post_fn = null, $http_get_fn = null) {
    $client_id = trim((string) ($options['client_id'] ?? ''));
    $code = trim((string) ($options['code'] ?? ''));
    $redirect_uri = trim((string) ($options['redirect_uri'] ?? ''));
    $code_verifier = trim((string) ($options['code_verifier'] ?? ''));
    if ($client_id === '' || $code === '' || $redirect_uri === '' || $code_verifier === '') {
        return ['valid' => false, 'error' => 'missing_required_parameters'];
    }

    $issuer = pass23_validate_outbound_origin((string) ($options['auth_origin'] ?? pass23_get_auth_origin()));
    if ($issuer === null) {
        return ['valid' => false, 'error' => 'unsafe_auth_origin'];
    }
    $url = $issuer . '/oidc/token';
    $headers = [
        'Content-Type' => 'application/x-www-form-urlencoded',
        'Accept' => 'application/json',
    ];
    $client_secret = trim((string) ($options['client_secret'] ?? ''));
    if ($client_secret !== '') {
        $headers['Authorization'] = 'Basic ' . base64_encode($client_id . ':' . $client_secret);
    }
    $body_fields = [
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => $redirect_uri,
        'code_verifier' => $code_verifier,
        'client_id' => $client_id,
    ];

    if (is_callable($http_post_fn)) {
        $resp = $http_post_fn($url, $headers, http_build_query($body_fields, '', '&', PHP_QUERY_RFC3986));
        $status = (int) ($resp['status'] ?? 0);
        $raw_body = (string) ($resp['body'] ?? '');
    } else {
        if (!function_exists('wp_remote_post')) {
            return ['valid' => false, 'error' => 'wp_http_unavailable'];
        }
        $wp_res = wp_remote_post($url, [
            'timeout' => 8,
            'redirection' => 0,
            'headers' => $headers,
            'body' => $body_fields,
        ]);
        if (is_wp_error($wp_res)) {
            return ['valid' => false, 'error' => 'network_error'];
        }
        $status = (int) wp_remote_retrieve_response_code($wp_res);
        $raw_body = (string) wp_remote_retrieve_body($wp_res);
    }

    $json = json_decode($raw_body, true);
    if (!is_array($json)) {
        return ['valid' => false, 'error' => 'invalid_token_response'];
    }
    if ($status < 200 || $status >= 300) {
        return [
            'valid' => false,
            'error' => (string) ($json['error'] ?? ('http_' . $status)),
        ];
    }

    $access_token = (string) ($json['access_token'] ?? '');
    $id_token = (string) ($json['id_token'] ?? '');
    if ($access_token === '' || $id_token === '') {
        return ['valid' => false, 'error' => 'missing_tokens'];
    }

    $validated = pass23_verify_login_id_token(
        $id_token,
        [
            'client_id' => $client_id,
            'auth_origin' => $issuer,
            'expected_nonce' => (string) ($options['expected_nonce'] ?? ''),
            'min_strength' => (string) ($options['min_strength'] ?? ''),
            'require_hardware_key' => !empty($options['require_hardware_key']),
            'now' => $options['now'] ?? null,
            'jwks' => $options['jwks'] ?? null,
        ],
        $http_get_fn
    );
    if (empty($validated['valid'])) {
        return $validated;
    }

    return [
        'valid' => true,
        'access_token' => $access_token,
        'token_type' => (string) ($json['token_type'] ?? 'Bearer'),
        'expires_in' => (int) ($json['expires_in'] ?? 3600),
        'id_token' => $id_token,
        'scope' => (string) ($json['scope'] ?? 'openid'),
        'claims' => $validated['claims'],
    ];
}

/**
 * Fetches verified claims from GET /oidc/userinfo using a 23Pass Login Bearer access token.
 */
function pass23_fetch_login_userinfo($access_token, $auth_origin = '', $http_get_fn = null) {
    $token = trim((string) $access_token);
    if ($token === '') {
        return ['valid' => false, 'error' => 'missing_access_token'];
    }
    $issuer = pass23_validate_outbound_origin($auth_origin !== '' ? trim((string) $auth_origin) : pass23_get_auth_origin());
    if ($issuer === null) {
        return ['valid' => false, 'error' => 'unsafe_auth_origin'];
    }
    $url = $issuer . '/oidc/userinfo';
    $headers = [
        'Authorization' => 'Bearer ' . $token,
        'Accept' => 'application/json',
    ];
    if (is_callable($http_get_fn)) {
        $resp = $http_get_fn($url, $headers);
        $status = (int) ($resp['status'] ?? 0);
        $raw_body = (string) ($resp['body'] ?? '');
    } else {
        if (!function_exists('wp_remote_get')) {
            return ['valid' => false, 'error' => 'wp_http_unavailable'];
        }
        $wp_res = wp_remote_get($url, [
            'timeout' => 5,
            'redirection' => 0,
            'headers' => $headers,
        ]);
        if (is_wp_error($wp_res)) {
            return ['valid' => false, 'error' => 'network_error'];
        }
        $status = (int) wp_remote_retrieve_response_code($wp_res);
        $raw_body = (string) wp_remote_retrieve_body($wp_res);
    }

    $json = json_decode($raw_body, true);
    if ($status < 200 || $status >= 300 || !is_array($json) || empty($json['sub'])) {
        return ['valid' => false, 'error' => is_array($json) ? (string) ($json['error'] ?? ('http_' . $status)) : ('http_' . $status)];
    }
    return ['valid' => true, 'userinfo' => $json];
}
