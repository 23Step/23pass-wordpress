<?php
/**
 * Plugin Name: 23Pass™ Australian Identity Guard
 * Plugin URI: https://github.com/23Step/23pass-wordpress
 * Description: Zero-DNS Site Guard (Route Guard middleware & Action Guard) + 23Pass™ Login (OIDC + PKCE) for WordPress and WooCommerce, synced live with the 23Pass Dashboard.
 * Version: 2.6.0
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
if (!defined('PASS23_CALLBACK_STATE_COOKIE_NAME')) {
    define('PASS23_CALLBACK_STATE_COOKIE_NAME', '__Host-23pass_cb_state');
}
if (!defined('PASS23_DEV_CALLBACK_STATE_COOKIE_NAME')) {
    define('PASS23_DEV_CALLBACK_STATE_COOKIE_NAME', '23pass_cb_state');
}
if (!defined('PASS23_CALLBACK_STATE_TTL_SECONDS')) {
    define('PASS23_CALLBACK_STATE_TTL_SECONDS', 1800);
}
if (!defined('PASS23_CALLBACK_PATH')) {
    define('PASS23_CALLBACK_PATH', '/__23pass/callback');
}
if (!defined('PASS23_SDK_VERSION')) {
    define('PASS23_SDK_VERSION', '2.6.0');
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
    $trimmed = trim((string) $raw_origin);
    if (
        $trimmed === '' ||
        preg_match('/[\x00-\x1f\x7f\s\\\\]/', $trimmed) === 1 ||
        strpos($trimmed, '?') !== false ||
        strpos($trimmed, '#') !== false ||
        strpos($trimmed, '@') !== false ||
        preg_match('/:$/', rtrim($trimmed, '/')) === 1
    ) {
        return null;
    }
    $parts = parse_url($trimmed);
    if (!is_array($parts)) {
        return null;
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    $host = strtolower((string) ($parts['host'] ?? ''));
    if ($host === '' || isset($parts['user']) || isset($parts['pass'])) {
        return null;
    }
    if (
        isset($parts['query']) ||
        isset($parts['fragment']) ||
        (isset($parts['path']) && $parts['path'] !== '' && $parts['path'] !== '/')
    ) {
        return null;
    }
    $port = null;
    if (isset($parts['port'])) {
        $port = (int) $parts['port'];
        if ($port < 1 || $port > 65535) {
            return null;
        }
    }
    if (strpos($host, ':') !== false && ($host[0] !== '[' || substr($host, -1) !== ']')) {
        $host = '[' . $host . ']';
    }
    $is_valid_host = (
        preg_match('/^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?$/', $host) === 1 ||
        preg_match('/^\[[0-9a-f:]+\]$/', $host) === 1
    );
    if (!$is_valid_host) {
        return null;
    }
    $is_local = ($host === 'localhost' || $host === '127.0.0.1' || $host === '::1' || $host === '[::1]');
    if ($scheme === 'https' || ($scheme === 'http' && $is_local)) {
        return $scheme . '://' . $host . ($port !== null ? ':' . $port : '');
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
    if ($host === '' || strlen($host) > 255) {
        return false;
    }
    if (preg_match('/[\s\/\\\\?#@\x00-\x1f\x7f]/', $host) === 1) {
        return false;
    }
    if (preg_match('/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/', $host, $m) !== 1) {
        return false;
    }
    if (isset($m[1]) && $m[1] !== '') {
        $port = (int) $m[1];
        if ($port < 1 || $port > 65535) {
            return false;
        }
    }
    return true;
}

function pass23_normalize_origin_header($raw_origin) {
    if (!is_string($raw_origin)) {
        return null;
    }
    $trimmed = trim($raw_origin);
    if ($trimmed === '' || strtolower($trimmed) === 'null' || preg_match('/[\x00-\x1f\x7f\s]/', $trimmed) === 1) {
        return null;
    }
    $parts = parse_url($trimmed);
    if (!is_array($parts)) {
        return null;
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    $host = strtolower((string) ($parts['host'] ?? ''));
    if (($scheme !== 'http' && $scheme !== 'https') || $host === '' || isset($parts['user']) || isset($parts['pass'])) {
        return null;
    }
    $path = (string) ($parts['path'] ?? '');
    if (($path !== '' && $path !== '/') || isset($parts['query']) || isset($parts['fragment'])) {
        return null;
    }
    $host_port = $host . (isset($parts['port']) ? ':' . (int) $parts['port'] : '');
    $norm_host = pass23_normalize_hostname($host_port);
    if ($norm_host === '') {
        return null;
    }
    return $scheme . '://' . $norm_host;
}

function pass23_has_suspicious_raw_path_syntax($raw_path) {
    if (!is_string($raw_path) || $raw_path === '') {
        return false;
    }
    return preg_match('/\.\.|\\\\|%25|%2e|%2f|%5c|%3b|%00|\x00|;/i', $raw_path) === 1;
}

function pass23_decode_pathname_rounds($raw_path) {
    $decoded = (is_string($raw_path) && $raw_path !== '') ? str_replace("\0", '', $raw_path) : '/';
    for ($i = 0; $i < 3; $i++) {
        if (strpos($decoded, '%') === false) {
            break;
        }
        $next = str_replace("\0", '', rawurldecode($decoded));
        if ($next === $decoded) {
            break;
        }
        $decoded = $next;
    }
    return str_replace("\0", '', $decoded);
}

function pass23_canonicalize_pathname($raw_path) {
    $decoded = pass23_decode_pathname_rounds($raw_path);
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

/**
 * Normalizes a raw pathname WITHOUT stripping `;...` matrix parameters and WITHOUT collapsing
 * `..` segments. Used alongside `pass23_canonicalize_pathname` for `protect_listed` route matching
 * to close proxy/origin canonicalization discrepancies (MED-08). NEVER pass to `bypass_paths`.
 */
function pass23_normalize_uncollapsed_pathname($raw_path) {
    $cleaned = (is_string($raw_path) && $raw_path !== '')
        ? str_replace('\\', '/', str_replace("\0", '', $raw_path))
        : '/';
    $collapsed = preg_replace('/\/{2,}/', '/', $cleaned);
    if (!is_string($collapsed) || $collapsed === '') {
        return '/';
    }
    if ($collapsed[0] !== '/') {
        $collapsed = '/' . $collapsed;
    }
    if (strlen($collapsed) > 1 && substr($collapsed, -1) === '/') {
        $collapsed = substr($collapsed, 0, -1);
    }
    return $collapsed;
}

function pass23_append_uncollapsed_match_paths(&$protected_paths, $raw_path) {
    if (!is_string($raw_path) || $raw_path === '') {
        return;
    }
    $uncollapsed = pass23_normalize_uncollapsed_pathname($raw_path);
    if (!in_array($uncollapsed, $protected_paths, true)) {
        $protected_paths[] = $uncollapsed;
    }
    if (pass23_has_suspicious_raw_path_syntax($raw_path)) {
        $decoded = pass23_decode_pathname_rounds($raw_path);
        $decoded_uncollapsed = pass23_normalize_uncollapsed_pathname($decoded);
        if (!in_array($decoded_uncollapsed, $protected_paths, true)) {
            $protected_paths[] = $decoded_uncollapsed;
        }
        $raw_segs = explode('/', str_replace('\\', '/', $decoded));
        $no_matrix_segs = [];
        foreach ($raw_segs as $seg) {
            $semi = strpos($seg, ';');
            $clean_seg = ($semi !== false) ? substr($seg, 0, $semi) : $seg;
            if ($clean_seg !== '') {
                $no_matrix_segs[] = $clean_seg;
            }
        }
        $no_matrix_path = '/' . implode('/', $no_matrix_segs);
        if (!in_array($no_matrix_path, $protected_paths, true)) {
            $protected_paths[] = $no_matrix_path;
        }
    }
}

function pass23_normalize_allowed_countries_input($raw) {
    if (!is_array($raw)) {
        return ['AU'];
    }
    if (empty($raw)) {
        return [];
    }
    $cleaned = [];
    foreach ($raw as $item) {
        if (!is_string($item)) {
            continue;
        }
        $code = strtoupper(trim($item));
        if ($code === '*') {
            return ['*'];
        }
        if (preg_match('/^[A-Z]{2}$/', $code) === 1 && !in_array($code, $cleaned, true)) {
            $cleaned[] = $code;
        }
    }
    return $cleaned;
}

/**
 * Normalizes the 2-axis Assurance Level x Biometric & Country Filter policy invariant
 * (cross-SDK parity with `@23pass/node` and Python `pass23`), preserving explicit
 * empty deny-all `allowed_countries: []`.
 */
function pass23_resolve_biometric_and_country_policy($min_identity_strength, $allow_biometric, $biometric_only, $allowed_countries) {
    $raw_strength = pass23_normalize_strength($min_identity_strength, 'standard');
    $countries = pass23_normalize_allowed_countries_input($allowed_countries);
    $includes_au = in_array('*', $countries, true) || in_array('AU', $countries, true);
    $includes_non_au = in_array('*', $countries, true);
    if (!$includes_non_au) {
        foreach ($countries as $c) {
            if ($c !== 'AU') {
                $includes_non_au = true;
                break;
            }
        }
    }

    if ($raw_strength === 'strong') {
        if (empty($countries) || !$includes_au) {
            return [
                'min_identity_strength' => 'strong',
                'allow_biometric' => false,
                'biometric_only' => false,
                'allowed_countries' => [],
            ];
        }
        return [
            'min_identity_strength' => 'strong',
            'allow_biometric' => false,
            'biometric_only' => false,
            'allowed_countries' => ['AU'],
        ];
    }

    if (empty($countries)) {
        return [
            'min_identity_strength' => ($raw_strength === 'lite' && !empty($biometric_only)) ? 'standard' : $raw_strength,
            'allow_biometric' => !empty($allow_biometric),
            'biometric_only' => !empty($biometric_only),
            'allowed_countries' => [],
        ];
    }

    $bio_only = !$includes_au || !empty($biometric_only);
    $allow_bio = $bio_only || $includes_non_au || !empty($allow_biometric);
    $eff_strength = $bio_only ? 'standard' : $raw_strength;

    return [
        'min_identity_strength' => $eff_strength,
        'allow_biometric' => $allow_bio,
        'biometric_only' => $bio_only,
        'allowed_countries' => $countries,
    ];
}

/**
 * Merges multiple matched protected route rules with strictest-wins semantics (MED-11).
 */
function pass23_merge_protected_route_rules($matched_rules, $policy) {
    $matched_rule = $matched_rules[0];
    if (count($matched_rules) <= 1) {
        return $matched_rule;
    }

    $strength_rank = ['lite' => 1, 'standard' => 2, 'strong' => 3];
    $action_rank = ['auto' => 0, 'redirect' => 1, 'json_401' => 2, 'block_403' => 3];

    $policy_gate = (($policy['gate_policy'] ?? 'foreign_only') === 'all_traffic') ? 'all_traffic' : 'foreign_only';
    $policy_strength = pass23_normalize_strength($policy['min_identity_strength'] ?? 'standard', 'standard');
    $policy_hwk = !empty($policy['require_hardware_key']);
    $policy_require_medicare = !empty($policy['require_medicare']);
    $policy_allow_biometric = !empty($policy['allow_biometric']);
    $policy_biometric_only = !empty($policy['biometric_only']);
    $policy_countries = pass23_normalize_allowed_countries_input($policy['allowed_countries'] ?? null);
    $policy_physical_countries = (isset($policy['allowed_physical_countries']) && is_array($policy['allowed_physical_countries']))
        ? array_values(array_filter(array_map(function ($c) { return is_string($c) ? strtoupper(trim($c)) : ''; }, $policy['allowed_physical_countries'])))
        : ['*'];
    $policy_ip_ranges = (isset($policy['allowed_ip_ranges']) && is_array($policy['allowed_ip_ranges']))
        ? array_values(array_filter(array_map(function ($x) { return is_string($x) ? trim($x) : ''; }, $policy['allowed_ip_ranges'])))
        : ['*'];
    $policy_email_hash = (isset($policy['email_policy_hash']) && is_string($policy['email_policy_hash']) && trim($policy['email_policy_hash']) !== '')
        ? trim($policy['email_policy_hash'])
        : null;
    $policy_min_age = (isset($policy['min_age']) && is_int($policy['min_age']) && $policy['min_age'] >= 1 && $policy['min_age'] <= 120)
        ? $policy['min_age']
        : null;

    $merged_gate = 'foreign_only';
    $merged_strength = 'lite';
    $merged_strength_rank = 0;
    $merged_hwk = false;
    $merged_require_medicare = false;
    $merged_allow_biometric = true;
    $merged_biometric_only = false;
    $merged_countries = null;
    $merged_physical_countries = null;
    $merged_ip_ranges = null;
    $merged_email_hash = null;
    $merged_scopes = [];
    $max_min_age = null;
    $all_explicit_null_age = true;
    $merged_action = 'auto';
    $merged_action_rank = 0;

    foreach ($matched_rules as $r) {
        $eff_gate = !empty($r['gate_policy']) ? (string) $r['gate_policy'] : $policy_gate;
        if ($eff_gate === 'all_traffic') {
            $merged_gate = 'all_traffic';
        }

        $eff_strength_input = !empty($r['min_identity_strength'])
            ? pass23_normalize_strength($r['min_identity_strength'], $policy_strength)
            : $policy_strength;

        $eff_hwk = (array_key_exists('require_hardware_key', $r) && $r['require_hardware_key'] !== null)
            ? (bool) $r['require_hardware_key']
            : $policy_hwk;
        if ($eff_hwk) {
            $merged_hwk = true;
        }

        $eff_medicare = (array_key_exists('require_medicare', $r) && $r['require_medicare'] !== null)
            ? (bool) $r['require_medicare']
            : $policy_require_medicare;
        if ($eff_medicare) {
            $merged_require_medicare = true;
        }

        $eff_allow_bio_input = (array_key_exists('allow_biometric', $r) && $r['allow_biometric'] !== null)
            ? (bool) $r['allow_biometric']
            : $policy_allow_biometric;
        $eff_bio_only_input = (array_key_exists('biometric_only', $r) && $r['biometric_only'] !== null)
            ? (bool) $r['biometric_only']
            : $policy_biometric_only;
        $eff_countries_input = (isset($r['allowed_countries']) && is_array($r['allowed_countries']))
            ? pass23_normalize_allowed_countries_input($r['allowed_countries'])
            : $policy_countries;

        // HIGH-06 (Internal Pentest #9): Normalize each matched rule individually first, then
        // merge `allow_biometric` with restrictive-AND and `biometric_only` with OR.
        $rule_bio_policy = pass23_resolve_biometric_and_country_policy(
            $eff_strength_input,
            $eff_allow_bio_input,
            $eff_bio_only_input,
            $eff_countries_input
        );

        $r_strength_rank = $strength_rank[$rule_bio_policy['min_identity_strength']] ?? 0;
        if ($r_strength_rank > $merged_strength_rank) {
            $merged_strength_rank = $r_strength_rank;
            $merged_strength = $rule_bio_policy['min_identity_strength'];
        }

        if (!$rule_bio_policy['allow_biometric']) {
            $merged_allow_biometric = false;
        }
        if ($rule_bio_policy['biometric_only']) {
            $merged_biometric_only = true;
        }

        $eff_countries = $rule_bio_policy['allowed_countries'];
        if ($merged_countries === null) {
            $merged_countries = $eff_countries;
        } elseif (in_array('*', $merged_countries, true)) {
            $merged_countries = $eff_countries;
        } elseif (!in_array('*', $eff_countries, true)) {
            // HIGH-09: Preserve empty intersection [] (fail-closed deny-all) instead of falling back to ['AU'].
            $merged_countries = array_values(array_intersect($merged_countries, $eff_countries));
        }

        $eff_physical = (isset($r['allowed_physical_countries']) && is_array($r['allowed_physical_countries']))
            ? array_values(array_filter(array_map(function ($c) { return is_string($c) ? strtoupper(trim($c)) : ''; }, $r['allowed_physical_countries'])))
            : $policy_physical_countries;
        if ($merged_physical_countries === null) {
            $merged_physical_countries = $eff_physical;
        } elseif (in_array('*', $merged_physical_countries, true)) {
            $merged_physical_countries = $eff_physical;
        } elseif (!in_array('*', $eff_physical, true)) {
            $merged_physical_countries = array_values(array_intersect($merged_physical_countries, $eff_physical));
        }

        $eff_ip_ranges = (isset($r['allowed_ip_ranges']) && is_array($r['allowed_ip_ranges']))
            ? array_values(array_filter(array_map(function ($x) { return is_string($x) ? trim($x) : ''; }, $r['allowed_ip_ranges'])))
            : $policy_ip_ranges;
        if ($merged_ip_ranges === null) {
            $merged_ip_ranges = $eff_ip_ranges;
        } else {
            $merged_ip_ranges = pass23_intersect_ip_ranges($merged_ip_ranges, $eff_ip_ranges);
        }

        if (array_key_exists('email_policy_hash', $r)) {
            $eff_eh = (is_string($r['email_policy_hash']) && trim($r['email_policy_hash']) !== '')
                ? trim($r['email_policy_hash'])
                : null;
        } else {
            $eff_eh = $policy_email_hash;
        }
        if ($eff_eh !== null) {
            if ($merged_email_hash === null) {
                $merged_email_hash = $eff_eh;
            } elseif ($merged_email_hash !== $eff_eh) {
                // MED-18: Fail closed when overlapping matched rules carry distinct email_policy_hash digests.
                $merged_email_hash = '__pass23_conflicting_email_policy__';
            }
        }

        if (is_array($r['required_scopes'] ?? null)) {
            foreach ($r['required_scopes'] as $sc) {
                if (is_string($sc) && trim($sc) !== '' && !in_array(trim($sc), $merged_scopes, true)) {
                    $merged_scopes[] = trim($sc);
                }
            }
        }

        if (array_key_exists('min_age', $r)) {
            if ($r['min_age'] === null) {
                // Only exempts site min_age if ALL matched rules explicitly set min_age => null
            } elseif (is_int($r['min_age']) && $r['min_age'] >= 1 && $r['min_age'] <= 120) {
                $all_explicit_null_age = false;
                if ($max_min_age === null || $r['min_age'] > $max_min_age) {
                    $max_min_age = $r['min_age'];
                }
            } else {
                $all_explicit_null_age = false;
            }
        } else {
            $all_explicit_null_age = false;
            if ($policy_min_age !== null && ($max_min_age === null || $policy_min_age > $max_min_age)) {
                $max_min_age = $policy_min_age;
            }
        }

        $r_action = (isset($r['unauth_action']) && is_string($r['unauth_action'])) ? $r['unauth_action'] : 'auto';
        $r_act_rank = $action_rank[$r_action] ?? 0;
        if ($r_act_rank > $merged_action_rank) {
            $merged_action_rank = $r_act_rank;
            $merged_action = $r_action;
        }
    }

    if ($merged_strength === 'strong') {
        $merged_allow_biometric = false;
    }
    if (
        $merged_countries !== null &&
        !empty($merged_countries) &&
        !in_array('*', $merged_countries, true) &&
        !in_array('AU', $merged_countries, true)
    ) {
        $merged_biometric_only = true;
        if ($merged_strength === 'lite') {
            $merged_strength = 'standard';
        }
    }
    // HIGH-06 (Internal Pentest #9): Unsatisfiable overlapping-rule conflict
    // (one rule forbids biometric while another requires biometric-only) -> fail closed deny-all.
    if (!$merged_allow_biometric && $merged_biometric_only) {
        $merged_countries = [];
    }

    $matched_rule['gate_policy'] = $merged_gate;
    $matched_rule['min_identity_strength'] = $merged_strength;
    $matched_rule['require_hardware_key'] = $merged_hwk;
    $matched_rule['require_medicare'] = $merged_require_medicare;
    $matched_rule['allow_biometric'] = $merged_allow_biometric;
    $matched_rule['biometric_only'] = $merged_biometric_only;
    if ($merged_countries !== null) {
        $matched_rule['allowed_countries'] = $merged_countries;
    }
    if ($merged_physical_countries !== null) {
        $matched_rule['allowed_physical_countries'] = $merged_physical_countries;
    }
    if ($merged_ip_ranges !== null) {
        $matched_rule['allowed_ip_ranges'] = $merged_ip_ranges;
    }
    $matched_rule['email_policy_hash'] = $merged_email_hash;
    if (!empty($merged_scopes)) {
        $matched_rule['required_scopes'] = $merged_scopes;
    } else {
        unset($matched_rule['required_scopes']);
    }
    if ($max_min_age !== null) {
        $matched_rule['min_age'] = $max_min_age;
    } elseif ($all_explicit_null_age) {
        $matched_rule['min_age'] = null;
    } else {
        unset($matched_rule['min_age']);
    }
    $matched_rule['unauth_action'] = $merged_action;

    return $matched_rule;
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
    // MED-14: Collapse repeated slashes and strip trailing `/` (except `/`) before wildcard/prefix matching.
    $collapsed = preg_replace('/\/{2,}/', '/', $normalized);
    if (is_string($collapsed) && $collapsed !== '') {
        $normalized = $collapsed;
    }
    if (strlen($normalized) > 1 && substr($normalized, -1) === '/') {
        $normalized = rtrim($normalized, '/');
        if ($normalized === '') {
            $normalized = '/';
        }
    }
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
        if (pass23_match_glob_pattern($pat_glob, $cand_path)) {
            return true;
        }
        if (substr($pat_glob, -3) === '/**') {
            $base_glob = $pat_glob;
            while (substr($base_glob, -3) === '/**') {
                $base_glob = substr($base_glob, 0, -3);
            }
            $base_glob = rtrim($base_glob, '/');
            if ($base_glob === '') {
                $base_glob = '/';
            }
            if (pass23_match_glob_pattern($base_glob, $cand_path)) {
                return true;
            }
        }
        return false;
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

function pass23_parse_cidr_bounds($raw_entry) {
    if (!is_string($raw_entry)) {
        return null;
    }
    $entry = strtolower(trim($raw_entry));
    if ($entry === '') {
        return null;
    }
    if (strpos($entry, '/') === false) {
        if (strlen($entry) >= 2 && $entry[0] === '[' && substr($entry, -1) === ']') {
            $entry = substr($entry, 1, -1);
        }
        $raw_bin = @inet_pton($entry);
        if ($raw_bin === false) {
            return null;
        }
        $bin = pass23_unwrap_ipv4_mapped_bin($raw_bin);
        return [
            'len' => strlen($bin),
            'start' => $bin,
            'end' => $bin,
            'raw' => $entry,
        ];
    }
    $parts = explode('/', $entry, 2);
    $network = trim($parts[0]);
    if (strlen($network) >= 2 && $network[0] === '[' && substr($network, -1) === ']') {
        $network = substr($network, 1, -1);
    }
    $prefix_str = trim((string) $parts[1]);
    if ($network === '' || $prefix_str === '' || !ctype_digit($prefix_str)) {
        return null;
    }
    $raw_bin = @inet_pton($network);
    if ($raw_bin === false) {
        return null;
    }
    $prefix = (int) $prefix_str;
    $orig_len = strlen($raw_bin);
    $unwrapped = pass23_unwrap_ipv4_mapped_bin($raw_bin);
    if ($orig_len === 16 && strlen($unwrapped) === 4 && $prefix >= 96) {
        $prefix = $prefix - 96;
        $bin = $unwrapped;
    } else {
        $bin = $raw_bin;
    }
    $len = strlen($bin);
    $max_bits = $len * 8;
    if ($prefix < 1 || $prefix > $max_bits) {
        return null;
    }
    $full_bytes = intdiv($prefix, 8);
    $rem_bits = $prefix % 8;
    $mask = str_repeat("\xff", $full_bytes);
    if ($rem_bits > 0) {
        $mask .= chr((0xff << (8 - $rem_bits)) & 0xff);
    }
    $mask = str_pad($mask, $len, "\x00");
    $start = $bin & $mask;
    $end = $start | (~$mask);
    return [
        'len' => $len,
        'start' => $start,
        'end' => $end,
        'raw' => $entry,
    ];
}

function pass23_intersect_ip_ranges($a, $b) {
    if (!is_array($a) || !is_array($b) || empty($a) || empty($b)) {
        return [];
    }
    if (in_array('*', $a, true)) {
        return array_values($b);
    }
    if (in_array('*', $b, true)) {
        return array_values($a);
    }
    $parsed_a = [];
    foreach ($a as $item) {
        $p = pass23_parse_cidr_bounds($item);
        if ($p !== null) {
            $parsed_a[] = $p;
        }
    }
    $parsed_b = [];
    foreach ($b as $item) {
        $p = pass23_parse_cidr_bounds($item);
        if ($p !== null) {
            $parsed_b[] = $p;
        }
    }
    $seen = [];
    $out = [];
    foreach ($parsed_a as $pa) {
        foreach ($parsed_b as $pb) {
            if ($pa['len'] !== $pb['len']) {
                continue;
            }
            $winner = null;
            if (strcmp($pa['start'], $pb['start']) >= 0 && strcmp($pa['end'], $pb['end']) <= 0) {
                $winner = $pa;
            } elseif (strcmp($pb['start'], $pa['start']) >= 0 && strcmp($pb['end'], $pa['end']) <= 0) {
                $winner = $pb;
            }
            if ($winner !== null) {
                $key = $winner['len'] . ':' . bin2hex($winner['start']) . ':' . bin2hex($winner['end']);
                if (!isset($seen[$key])) {
                    $seen[$key] = true;
                    $out[] = $winner['raw'];
                }
            }
        }
    }
    return $out;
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
            $clean_entry = (strlen($entry) >= 2 && $entry[0] === '[' && substr($entry, -1) === ']')
                ? substr($entry, 1, -1)
                : $entry;
            if ($ip_bin !== false) {
                $entry_bin_raw = @inet_pton($clean_entry);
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
        if (strlen($network) >= 2 && $network[0] === '[' && substr($network, -1) === ']') {
            $network = substr($network, 1, -1);
        }
        $prefix_str = trim((string) $parts[1]);
        if ($prefix_str === '' || !ctype_digit($prefix_str)) {
            continue;
        }
        $net_bin_raw = @inet_pton($network);
        if ($net_bin_raw === false) {
            continue;
        }
        // P16-HIGH-01: Unwrap IPv4-mapped IPv6 CIDRs only when prefix >= 96 and subtract 96;
        // reject /0 catch-alls at runtime for both IPv4 and IPv6.
        $prefix = (int) $prefix_str;
        $unwrapped_net = pass23_unwrap_ipv4_mapped_bin($net_bin_raw);
        if (strlen($net_bin_raw) === 16 && strlen($unwrapped_net) === 4 && $prefix >= 96 && $prefix <= 128) {
            $net_bin = $unwrapped_net;
            $prefix = $prefix - 96;
        } else {
            $net_bin = $net_bin_raw;
        }
        if (strlen($net_bin) !== strlen($ip_bin)) {
            continue;
        }
        $max_bits = strlen($ip_bin) * 8;
        if ($prefix < 1 || $prefix > $max_bits) {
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
        ['default_id_sms', 'default_id_bank', 'default_id_biometric', 'lite_sms', 'lite_bank', 'strong_id_sms_bank'],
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
    // HIGH-06: Preserve Cloudflare Tor sentinel 'T1' so Tor replay triggers geo-jump revocation.
    return preg_match('/^(?:[A-Z]{2}|T1)$/', $val) ? $val : null;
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

function pass23_pick_trusted_hop_from_chain($header_val, $trusted_proxy_hops = 1) {
    if (!is_string($header_val) || trim($header_val) === '') {
        return null;
    }
    $parts = array_values(array_filter(array_map('trim', explode(',', $header_val)), static function ($p) {
        return $p !== '';
    }));
    if (empty($parts)) {
        return null;
    }
    $hops = (is_int($trusted_proxy_hops) || is_numeric($trusted_proxy_hops))
        ? max(1, min(10, (int) $trusted_proxy_hops))
        : 1;
    $idx = max(0, count($parts) - $hops);
    return pass23_normalize_ip_to_geo_prefix($parts[$idx]);
}

function pass23_pick_rightmost_public_from_chain($header_val, $trusted_proxy_hops = 1) {
    return pass23_pick_trusted_hop_from_chain($header_val, $trusted_proxy_hops);
}

function pass23_resolve_trusted_client_ip($lower_headers, $peer_ip, $trusted_geo_provider = 'auto', $trust_forwarded_without_peer_ip = false, $trusted_proxy_hops = 1) {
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
        return $real !== null ? $real : pass23_pick_trusted_hop_from_chain($lower_headers['x-forwarded-for'] ?? null, $trusted_proxy_hops);
    }
    if ($provider === 'vercel') {
        $vff = pass23_pick_trusted_hop_from_chain($lower_headers['x-vercel-forwarded-for'] ?? null, $trusted_proxy_hops);
        if ($vff !== null) return $vff;
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        if ($real !== null) return $real;
        $xff = pass23_pick_trusted_hop_from_chain($lower_headers['x-forwarded-for'] ?? null, $trusted_proxy_hops);
        return $xff !== null ? $xff : $parsed_peer;
    }
    if ($provider === 'cloudfront') {
        $cfv = pass23_normalize_ip_to_geo_prefix($lower_headers['cloudfront-viewer-address'] ?? null);
        if ($cfv !== null) return $cfv;
        $xff = pass23_pick_trusted_hop_from_chain($lower_headers['x-forwarded-for'] ?? null, $trusted_proxy_hops);
        return $xff !== null ? $xff : $parsed_peer;
    }
    if ($provider === 'gcp') {
        // P17-MED-09: GCP External HTTP(S) LB and Cloud Run set X-Forwarded-For and do NOT
        // strip client-supplied X-Real-IP — never fall back to X-Real-IP on GCP.
        $xff = pass23_pick_trusted_hop_from_chain($lower_headers['x-forwarded-for'] ?? null, $trusted_proxy_hops);
        return $xff !== null ? $xff : $parsed_peer;
    }

    if ($parsed_peer !== null) {
        if (!$parsed_peer['is_private']) {
            return $parsed_peer;
        }
        // P17-MED-09: If X-Forwarded-For is present and non-empty, fail closed to $parsed_peer
        // when the target hop fails to parse rather than falling back to spoofable X-Real-IP.
        $raw_xff = isset($lower_headers['x-forwarded-for']) && is_string($lower_headers['x-forwarded-for'])
            ? trim($lower_headers['x-forwarded-for'])
            : '';
        if ($raw_xff !== '') {
            $xff = pass23_pick_trusted_hop_from_chain($raw_xff, $trusted_proxy_hops);
            return $xff !== null ? $xff : $parsed_peer;
        }
        $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
        if ($real !== null) {
            return $real;
        }
        return $parsed_peer;
    }

    // Fail closed on unpinned origins when peer_ip is absent unless explicitly opted in
    if (!$trust_forwarded_without_peer_ip) {
        return null;
    }
    $raw_xff = isset($lower_headers['x-forwarded-for']) && is_string($lower_headers['x-forwarded-for'])
        ? trim($lower_headers['x-forwarded-for'])
        : '';
    if ($raw_xff !== '') {
        return pass23_pick_trusted_hop_from_chain($raw_xff, $trusted_proxy_hops);
    }
    $real = pass23_normalize_ip_to_geo_prefix($lower_headers['x-real-ip'] ?? null);
    if ($real !== null) return $real;
    // Never trust unpinned cf-connecting-ip unless trusted_geo_provider === 'cloudflare'
    return null;
}

function pass23_parse_bounded_rtt_ms($raw) {
    if ($raw === null || is_bool($raw)) {
        return null;
    }
    if (is_int($raw) || is_float($raw)) {
        $num = (float) $raw;
    } elseif (is_string($raw)) {
        $trimmed = trim($raw);
        if ($trimmed === '' || !is_numeric($trimmed)) {
            return null;
        }
        $num = (float) $trimmed;
    } else {
        return null;
    }
    if (!is_finite($num) || $num < 0 || $num > 60000) {
        return null;
    }
    return (int) round($num);
}

function pass23_normalize_edge_colo($raw) {
    if (!is_string($raw)) {
        return null;
    }
    $upper = strtoupper(trim($raw));
    return preg_match('/^[A-Z]{3}$/', $upper) === 1 ? $upper : null;
}

/**
 * #503: Classifies Cloudflare edge TCP RTT & PoP colo anomalies for AU stealth-VPN detection
 * (matching @23pass/node and pass23 Python SDK).
 *
 * @return array{latency_anomaly: string, suspected_stealth_vpn: bool}
 */
function pass23_evaluate_edge_latency_anomaly($country, $asn, $edge_tcp_rtt_ms, $edge_colo) {
    $au_colos = ['SYD', 'MEL', 'BNE', 'PER', 'ADL', 'CBR', 'HBA', 'DRW', 'OOL', 'CNS'];
    $trans_tasman_colos = ['AKL', 'CHC'];
    $au_geo_sat_asns = [38285, 132839, 23974, 133480, 131199, 135262];
    $rtt_elevated_ms = 90;
    $rtt_high_ms = 140;

    $is_au = ($country === 'AU');
    $is_geo_sat = ($asn !== null && in_array((int) $asn, $au_geo_sat_asns, true));
    $anomaly = 'none';

    if ($is_au) {
        if ($edge_colo !== null && !in_array($edge_colo, $au_colos, true)) {
            $anomaly = in_array($edge_colo, $trans_tasman_colos, true) ? 'elevated' : 'non_au_colo';
        }
        if (!$is_geo_sat && $edge_tcp_rtt_ms !== null) {
            if ($edge_tcp_rtt_ms >= $rtt_high_ms) {
                if ($anomaly !== 'non_au_colo') {
                    $anomaly = 'high_for_au';
                }
            } elseif ($edge_tcp_rtt_ms >= $rtt_elevated_ms && $anomaly === 'none') {
                $anomaly = 'elevated';
            }
        }
    } elseif ($edge_colo !== null && $edge_tcp_rtt_ms !== null && $edge_tcp_rtt_ms >= $rtt_high_ms) {
        $anomaly = 'elevated';
    }

    $suspected_stealth_vpn = (
        $is_au &&
        !$is_geo_sat &&
        ($anomaly === 'non_au_colo' || $anomaly === 'high_for_au')
    );

    return [
        'latency_anomaly' => $anomaly,
        'suspected_stealth_vpn' => $suspected_stealth_vpn,
    ];
}

function pass23_extract_client_geo($lower_headers, $trusted_geo_provider = 'auto', $allow_dev_headers = false, $peer_ip = null, $trust_forwarded_without_peer_ip = false, $trust_23pass_worker_headers = false, $trusted_proxy_hops = 1) {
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
            $country_headers = $trust_23pass_worker_headers
                ? ['cf-ipcountry', 'x-23pass-cf-country']
                : ['cf-ipcountry'];
        } elseif ($provider === 'vercel') {
            $country_headers = ['x-vercel-ip-country'];
        } elseif ($provider === 'cloudfront') {
            $country_headers = ['cloudfront-viewer-country'];
        } elseif ($provider === 'gcp') {
            $country_headers = ['x-client-geo-country', 'x-appengine-country'];
        } else {
            $country_headers = $trust_23pass_worker_headers
                ? [
                    'cf-ipcountry',
                    'x-23pass-cf-country',
                    'x-vercel-ip-country',
                    'cloudfront-viewer-country',
                    'x-client-geo-country',
                    'x-appengine-country',
                ]
                : [
                    'cf-ipcountry',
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
            // MED-04: Standard orange-cloud Cloudflare passes client-supplied X-23Pass-CF-ASN straight through;
            // only trust it when explicitly deployed behind an authenticated 23Pass Worker hop.
            $asn_headers = $trust_23pass_worker_headers ? ['x-23pass-cf-asn'] : [];
        } elseif (in_array($provider, ['vercel', 'cloudfront', 'gcp'], true)) {
            $asn_headers = ['x-client-asn'];
        } else {
            $asn_headers = $trust_23pass_worker_headers
                ? ['x-23pass-cf-asn', 'x-client-asn']
                : ['x-client-asn'];
        }
        foreach ($asn_headers as $hdr) {
            $parsed = pass23_parse_positive_int($lower_headers[$hdr] ?? null);
            if ($parsed !== null && !in_array($parsed, $asns, true)) {
                $asns[] = $parsed;
            }
        }
    }

    // P16-MED-07: Never fall back to client-spoofable HTTP `Remote-Addr` header as peer IP;
    // socket peer IP must be supplied exclusively via `$peer_ip` (`$_SERVER['REMOTE_ADDR']`).
    $effective_peer = ($peer_ip !== null && $peer_ip !== '') ? (string) $peer_ip : null;
    $client_ip_info = pass23_resolve_trusted_client_ip($lower_headers, $effective_peer, $provider, $trust_forwarded_without_peer_ip, $trusted_proxy_hops);

    $used_dev_header = ($dev_country !== null || $dev_asn !== null);
    $edge_header_au_vpn = (
        !$used_dev_header &&
        $trust_23pass_worker_headers &&
        ($provider === 'cloudflare' || $provider === 'auto') &&
        trim((string) ($lower_headers['x-23pass-cf-au-vpn'] ?? '')) === '1'
    );

    $dev_tcp_rtt = $allow_dev_headers
        ? pass23_parse_bounded_rtt_ms($lower_headers['x-23pass-dev-tcp-rtt'] ?? null)
        : null;
    $cf_tcp_rtt = ($trust_23pass_worker_headers && ($provider === 'cloudflare' || $provider === 'auto'))
        ? pass23_parse_bounded_rtt_ms($lower_headers['x-23pass-cf-tcp-rtt'] ?? null)
        : null;
    $edge_tcp_rtt_ms = $dev_tcp_rtt !== null ? $dev_tcp_rtt : $cf_tcp_rtt;

    $dev_colo = $allow_dev_headers
        ? pass23_normalize_edge_colo($lower_headers['x-23pass-dev-colo'] ?? null)
        : null;
    $cf_colo = ($trust_23pass_worker_headers && ($provider === 'cloudflare' || $provider === 'auto'))
        ? pass23_normalize_edge_colo($lower_headers['x-23pass-cf-colo'] ?? null)
        : null;
    $edge_colo = $dev_colo !== null ? $dev_colo : $cf_colo;

    return [
        'country' => $country,
        'asn' => !empty($asns) ? $asns[0] : null,
        'asns' => $asns,
        'geo_conflict' => $geo_conflict,
        'client_ip' => $client_ip_info !== null ? $client_ip_info['ip'] : null,
        'client_ip_info' => $client_ip_info,
        'used_dev_header' => $used_dev_header,
        'edge_header_au_vpn' => $edge_header_au_vpn,
        'edge_tcp_rtt_ms' => $edge_tcp_rtt_ms,
        'edge_colo' => $edge_colo,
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
    $raw_host = is_string($host) ? trim($host) : '';
    $fallback_host = (is_string($policy_hostname) && pass23_is_safe_host_header(trim($policy_hostname)))
        ? trim($policy_hostname)
        : 'localhost';
    $eff_host = ($raw_host !== '' && pass23_is_safe_host_header($raw_host)) ? $raw_host : $fallback_host;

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
        $matches_policy_or_subdomain = false;
        $matches_policy_exact_or_www = false;
        if (is_string($policy_hostname) && $policy_hostname !== '') {
            $norm_fwd = pass23_normalize_hostname($raw_fwd_host);
            $norm_policy = pass23_normalize_hostname($policy_hostname);
            $bare_fwd = preg_replace('/^www\./', '', $norm_fwd);
            $bare_policy = preg_replace('/^www\./', '', $norm_policy);
            $suffix = '.' . $bare_policy;
            $matches_policy_exact_or_www = ($norm_fwd === $norm_policy || $bare_fwd === $bare_policy);
            $matches_policy_or_subdomain = (
                $matches_policy_exact_or_www ||
                (strlen($norm_fwd) > strlen($suffix) && substr($norm_fwd, -strlen($suffix)) === $suffix)
            );
        }
        if ($trust_forwarded_host) {
            // MED-20: Even with trust_forwarded_host=true, reject spoofed X-Forwarded-Host
            // values outside the site's registered policy hostname / subdomains.
            if (
                (!is_string($policy_hostname) || $policy_hostname === '' || $matches_policy_or_subdomain) &&
                (!$is_policy_non_local || !pass23_is_local_hostname($raw_fwd_host))
            ) {
                $eff_host = $raw_fwd_host;
                $trusted_host_applied = true;
            }
        } elseif (is_string($policy_hostname) && $policy_hostname !== '' && $matches_policy_exact_or_www) {
            // MED-09 (Internal Pentest #6): When trust_forwarded_host=false, restrict to exact/www
            // matches only (matching @23pass/node); never honor arbitrary `*.policy` subdomains.
            $eff_host = $raw_fwd_host;
            $trusted_host_applied = true;
        }
    }

    if ($raw_fwd_proto === 'https' || $raw_fwd_proto === 'http') {
        if ($trust_forwarded_host) {
            if (!($eff_scheme === 'https' && $raw_fwd_proto === 'http' && !pass23_is_local_hostname($eff_host))) {
                $eff_scheme = $raw_fwd_proto;
            }
        } elseif ($raw_fwd_proto === 'https' && $eff_scheme === 'http' && ($trusted_host_applied || !pass23_is_local_hostname($eff_host))) {
            // MED-09 (Internal Pentest #6): Permit http -> https proxy upgrades only; never allow
            // untrusted X-Forwarded-Proto: http to downgrade an incoming https request.
            $eff_scheme = 'https';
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
    $iss = rtrim(trim((string) ($claims['iss'] ?? '')), '/');
    if (pass23_wp_aes_gcm_available()) {
        $key = pass23_derive_cookie_key($secret, $aud);
        $iv = random_bytes(12);
        $tag = '';
        $aad = 'v3wp:' . $aud . ':' . $iss;
        $ciphertext = openssl_encrypt($json, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ciphertext !== false && strlen($tag) === 16) {
            $iv_b64 = rtrim(strtr(base64_encode($iv), '+/', '-_'), '=');
            $ct_b64 = rtrim(strtr(base64_encode($ciphertext . $tag), '+/', '-_'), '=');
            return 'v3wp.' . $iv_b64 . '.' . $ct_b64;
        }
    }
    $payload_b64 = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
    $key = pass23_derive_cookie_key($secret, $aud);
    $sig = hash_hmac('sha256', 'v2wp:' . $aud . ':' . $iss . ':' . $payload_b64, $key);
    return 'v2wp.' . $payload_b64 . '.' . $sig;
}

function pass23_verify_cookie_value($raw_cookie, $secret, $expected_host, $now = null, $expected_issuer = null) {
    if (!is_string($raw_cookie) || $raw_cookie === '' || (string) $secret === '') {
        return null;
    }
    $parts = explode('.', $raw_cookie);
    if (count($parts) !== 3) {
        return null;
    }
    $norm_host = pass23_normalize_hostname($expected_host);
    $has_explicit_issuer = ($expected_issuer !== null && trim((string) $expected_issuer) !== '');
    $norm_expected_iss = $has_explicit_issuer ? rtrim(trim((string) $expected_issuer), '/') : '';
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
        if ($has_explicit_issuer) {
            $aad = 'v3wp:' . $norm_host . ':' . $norm_expected_iss;
            $decoded_raw = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        } else {
            // When caller omits $expected_issuer (e.g. direct helper calls), try configured default issuer AAD then empty-issuer AAD.
            $candidate_aads = array_values(array_unique([
                'v3wp:' . $norm_host . ':' . rtrim(pass23_get_auth_origin(), '/'),
                'v3wp:' . $norm_host . ':',
            ]));
            foreach ($candidate_aads as $cand_aad) {
                $try_plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $cand_aad);
                if ($try_plain !== false) {
                    $decoded_raw = $try_plain;
                    break;
                }
            }
        }
    } elseif ($parts[0] === 'v2wp' && !pass23_wp_aes_gcm_available()) {
        // Fallback only on minimal PHP hosts without OpenSSL AES-256-GCM (prevents downgrade)
        list(, $payload_b64, $sig) = $parts;
        $key = pass23_derive_cookie_key($secret, $norm_host);
        $sig_matched = false;
        if ($has_explicit_issuer) {
            $expected_sig = hash_hmac('sha256', 'v2wp:' . $norm_host . ':' . $norm_expected_iss . ':' . $payload_b64, $key);
            $sig_matched = hash_equals($expected_sig, $sig);
        } else {
            $candidate_prefixes = array_values(array_unique([
                'v2wp:' . $norm_host . ':' . rtrim(pass23_get_auth_origin(), '/') . ':',
                'v2wp:' . $norm_host . '::',
            ]));
            foreach ($candidate_prefixes as $pfx) {
                if (hash_equals(hash_hmac('sha256', $pfx . $payload_b64, $key), $sig)) {
                    $sig_matched = true;
                    break;
                }
            }
        }
        if (!$sig_matched) {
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
    if ($expected_issuer !== null && trim((string) $expected_issuer) !== '') {
        $norm_expected_iss = rtrim(trim((string) $expected_issuer), '/');
        $claim_iss = (isset($claims['iss']) && is_string($claims['iss'])) ? rtrim(trim($claims['iss']), '/') : '';
        if ($claim_iss === '' || $claim_iss !== $norm_expected_iss) {
            return null;
        }
    }
    if (pass23_normalize_hostname($claims['aud'] ?? '') !== pass23_normalize_hostname($expected_host)) {
        return null;
    }
    if (isset($claims['session_country']) && strtoupper(trim((string) $claims['session_country'])) === 'XX') {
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
    $raw_rms = $claims['records_match_status'] ?? null;
    if (
        ($lane === 'strong_id_sms_bank' || $strength === 'strong') &&
        $raw_rms !== null &&
        $raw_rms !== 'match' &&
        $raw_rms !== 'close_match'
    ) {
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

function pass23_sign_callback_state_cookie($secret, $expected_host, $now = null) {
    $ts = $now !== null ? (int) $now : time();
    $nonce = pass23_base64url_encode(random_bytes(16));
    $exp = $ts + PASS23_CALLBACK_STATE_TTL_SECONDS;
    $payload = 'v1.' . $nonce . '.' . $exp;
    $sig = pass23_base64url_encode(hash_hmac('sha256', 'cb_state:' . pass23_normalize_hostname($expected_host) . ':' . $payload, $secret, true));
    return $payload . '.' . $sig;
}

function pass23_compute_callback_state_hash($nonce) {
    return pass23_base64url_encode(hash('sha256', (string) $nonce, true));
}

function pass23_verify_callback_state_cookie($raw_value, $secret, $expected_host, $now = null) {
    $ts = $now !== null ? (int) $now : time();
    $parts = explode('.', trim((string) $raw_value));
    if (count($parts) !== 4 || $parts[0] !== 'v1') {
        return false;
    }
    $nonce = $parts[1];
    $exp_str = $parts[2];
    $sig = $parts[3];
    if ($nonce === '' || !ctype_digit($exp_str) || $sig === '') {
        return false;
    }
    $exp = (int) $exp_str;
    if ($exp < $ts || $exp > $ts + PASS23_CALLBACK_STATE_TTL_SECONDS + 60) {
        return false;
    }
    $expected = pass23_base64url_encode(
        hash_hmac('sha256', 'cb_state:' . pass23_normalize_hostname($expected_host) . ':v1.' . $nonce . '.' . $exp_str, $secret, true)
    );
    if (!hash_equals($expected, $sig)) {
        return false;
    }
    return $nonce;
}

function pass23_peek_unverified_jwt_payload($token) {
    $parts = explode('.', (string) $token);
    if (count($parts) !== 3 || $parts[1] === '') {
        return null;
    }
    $parsed = pass23_base64url_decode_json($parts[1]);
    return is_array($parsed) ? $parsed : null;
}

function pass23_peek_unverified_jwt_lane($token) {
    $parsed = pass23_peek_unverified_jwt_payload($token);
    if (!is_array($parsed) || !isset($parsed['kyc_lane']) || !is_string($parsed['kyc_lane'])) {
        return null;
    }
    return $parsed['kyc_lane'];
}

function pass23_is_compact_jwt_syntax($token) {
    if (!is_string($token) || $token === '' || strlen($token) > 16384) {
        return false;
    }
    return preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/', $token) === 1;
}

function pass23_is_html_browser_callback_nav($lower_headers) {
    $accept = strtolower((string) ($lower_headers['accept'] ?? ''));
    if (strpos($accept, 'text/html') === false) {
        return false;
    }
    $sec_fetch_dest = strtolower(trim((string) ($lower_headers['sec-fetch-dest'] ?? '')));
    return ($sec_fetch_dest === '' || $sec_fetch_dest === 'document');
}

function pass23_build_same_origin_callback_retry_response($token, $next_path) {
    $nonce = pass23_base64url_encode(random_bytes(16));
    $esc_token = htmlspecialchars((string) $token, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $esc_next = htmlspecialchars((string) $next_path, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $html = '<!doctype html>' . "\n"
        . '<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<title>Completing verification…</title>'
        . '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:380px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}p{margin:0 0 16px;font-size:14px;color:#475569}button{appearance:none;border:0;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 18px;cursor:pointer}</style>'
        . '</head><body><main><p>Completing your 23Pass verification…</p>'
        . '<form id="p23cb" method="POST" action="' . PASS23_CALLBACK_PATH . '">'
        . '<input type="hidden" name="pass_token" value="' . $esc_token . '">'
        . '<input type="hidden" name="next" value="' . $esc_next . '">'
        . '<input type="hidden" name="cb_retry" value="1">'
        . '<button type="submit">Continue</button></form></main>'
        . '<script nonce="' . $nonce . '">document.getElementById(\'p23cb\').submit();</script></body></html>';
    return [
        'action' => 'respond',
        'status' => 200,
        'headers' => [
            'Content-Type' => 'text/html; charset=utf-8',
            'Cache-Control' => 'no-store',
            'Referrer-Policy' => 'no-referrer',
            'X-Frame-Options' => 'DENY',
            'Content-Security-Policy' => "default-src 'none'; script-src 'nonce-" . $nonce . "'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ],
        'body' => $html,
        'cookie' => null,
        'metrics_meta' => ['skip' => true],
    ];
}

function pass23_build_callback_state_error_response($code, $error, $next_path, $expected_host, $is_html_browser, $extra_cookies = []) {
    if (!$is_html_browser) {
        $resp = [
            'action' => 'respond',
            'status' => 403,
            'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
            'body' => json_encode(['error' => $error, 'code' => $code]),
            'cookie' => null,
        ];
        if (!empty($extra_cookies)) {
            $resp['extra_cookies'] = $extra_cookies;
        }
        return $resp;
    }
    $safe_host = htmlspecialchars((string) $expected_host, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $safe_next = htmlspecialchars((string) $next_path, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $html = '<!doctype html>' . "\n"
        . '<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<title>Continue to ' . $safe_host . '</title>'
        . '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:420px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px 24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}h1{margin:0 0 10px;font-size:19px;line-height:1.3}p{margin:0 0 20px;font-size:14px;line-height:1.5;color:#475569}a{display:inline-block;text-decoration:none;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 20px}</style>'
        . '</head><body><main><h1>Continue from ' . $safe_host . '</h1>'
        . '<p>This browser did not have an active verification session for <strong>' . $safe_host . '</strong> (for example, if you verified on another device or your session timed out). Tap below to continue.</p>'
        . '<a href="' . $safe_next . '">Continue to ' . $safe_host . '</a></main></body></html>';
    $resp = [
        'action' => 'respond',
        'status' => 403,
        'headers' => [
            'Content-Type' => 'text/html; charset=utf-8',
            'Cache-Control' => 'no-store',
            'Referrer-Policy' => 'no-referrer',
            'X-Frame-Options' => 'DENY',
            'Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ],
        'body' => $html,
        'cookie' => null,
    ];
    if (!empty($extra_cookies)) {
        $resp['extra_cookies'] = $extra_cookies;
    }
    return $resp;
}

function pass23_parse_cookie_header($header_val) {
    $out = [];
    foreach (explode(';', (string) $header_val) as $part) {
        $eq = strpos($part, '=');
        if ($eq !== false) {
            $k = trim(substr($part, 0, $eq));
            $v = trim(substr($part, $eq + 1));
            // LOW-05 (Internal Pentest #7): Enforce RFC 6265 §5.4 first-wins duplicate cookie precedence.
            if ($k !== '' && !array_key_exists($k, $out)) {
                $out[$k] = $v;
            }
        }
    }
    return $out;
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
    // P17-LOW-11: Drop array-valued cookie entries (e.g. Cookie: name[0]=x) before merging parsed Cookie header.
    $clean_cookies = [];
    foreach ($cookies as $ck => $cv) {
        if (is_string($ck) && is_string($cv)) {
            $clean_cookies[$ck] = $cv;
        }
    }
    $cookies = $clean_cookies;
    // LOW-03 (Internal Pentest #8): When raw `Cookie` header is present, parse it with RFC 6265
    // first-wins precedence and prioritize over PHP's last-wins `$_COOKIE` array for both
    // callback state and session cookies (falling back to `$cookies` only when header is absent).
    if (!empty($lower_headers['cookie'])) {
        $cookies = array_merge($cookies, pass23_parse_cookie_header($lower_headers['cookie']));
    }

    $site_key = (string) ($config['site_key'] ?? '');
    $secret_key = (string) ($config['secret_key'] ?? '');
    $cookie_secret = (string) (($config['cookie_secret'] ?? '') !== '' ? $config['cookie_secret'] : $secret_key);
    $auth_origin = rtrim((string) ($config['auth_origin'] ?? PASS23_DEFAULT_AUTH_ORIGIN), '/');
    $trusted_geo_provider = (string) ($config['trusted_geo_provider'] ?? 'auto');
    $trust_forwarded_host = pass23_parse_bool($config['trust_forwarded_host'] ?? false, false);
    $trust_forwarded_without_peer_ip = pass23_parse_bool($config['trust_forwarded_headers_without_peer_ip'] ?? false, false);
    $trusted_proxy_hops = isset($config['trusted_proxy_hops']) && is_numeric($config['trusted_proxy_hops'])
        ? max(1, min(10, (int) $config['trusted_proxy_hops']))
        : 1;
    $trust_23pass_worker_headers = pass23_parse_bool($config['trust_23pass_worker_headers'] ?? false, false);
    $require_callback_state = pass23_parse_bool($config['require_callback_state'] ?? true, true);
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

    $geo = pass23_extract_client_geo($lower_headers, $trusted_geo_provider, $allow_dev_headers, $peer_ip, $trust_forwarded_without_peer_ip, $trust_23pass_worker_headers, $trusted_proxy_hops);
    $canonical = pass23_canonicalize_pathname($path);
    $raw_path_is_suspicious = pass23_has_suspicious_raw_path_syntax($path);

    // 0. Authenticated 23Pass integration probe (unauthenticated/invalid probes silently fall through)
    // HIGH-02: Refuse suspicious raw path syntax so traversal/matrix paths never hit probe/callback.
    if ($method === 'GET' && !$raw_path_is_suspicious && $canonical === PASS23_CALLBACK_PATH) {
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
    $expected_issuer = pass23_validate_outbound_origin((string) ($policy['auth_origin'] ?? $auth_origin));
    if ($expected_issuer === null) {
        $expected_issuer = pass23_validate_outbound_origin($auth_origin) ?? PASS23_DEFAULT_AUTH_ORIGIN;
    }
    list($eff_scheme, $eff_host) = pass23_resolve_effective_scheme_and_host(
        $scheme,
        $host,
        $lower_headers,
        $expected_host,
        $trust_forwarded_host
    );

    // 1. Dedicated callback redemption (`/__23pass/callback`)
    if (!$raw_path_is_suspicious && $canonical === PASS23_CALLBACK_PATH) {
        // MED-11: Disallow GET (and other non-POST verbs) for callback token redemption.
        // (Authenticated GET /__23pass/callback with X-23Pass-Probe is already handled above.)
        if ($method !== 'POST') {
            return [
                'action' => 'respond',
                'status' => 405,
                'headers' => [
                    'Content-Type' => 'application/json',
                    'Allow' => 'POST',
                    'Cache-Control' => 'no-store',
                ],
                'body' => json_encode([
                    'error' => 'Callback token redemption requires POST.',
                    'code' => 'callback_post_required',
                ]),
                'cookie' => null,
            ];
        }

        $token = (isset($effective_query['pass_token']) && is_string($effective_query['pass_token']))
            ? trim($effective_query['pass_token'])
            : '';
        $next_path = pass23_sanitize_next_path($effective_query['next'] ?? '/');
        $cb_retry = '';

        if ($method === 'POST') {
            if (isset($post_params['pass_token']) && is_string($post_params['pass_token']) && $post_params['pass_token'] !== '') {
                $token = trim($post_params['pass_token']);
            }
            if (!empty($post_params['next'])) {
                $next_path = pass23_sanitize_next_path($post_params['next']);
            }
            if (isset($post_params['cb_retry']) && is_string($post_params['cb_retry']) && $post_params['cb_retry'] !== '') {
                $cb_retry = trim($post_params['cb_retry']);
            }
            $ct = strtolower((string) ($lower_headers['content-type'] ?? ''));
            if (strpos($ct, 'application/json') !== false && $raw_body !== '') {
                $jbody = json_decode($raw_body, true);
                if (is_array($jbody)) {
                    if (isset($jbody['pass_token']) && is_string($jbody['pass_token']) && $jbody['pass_token'] !== '') {
                        $token = trim($jbody['pass_token']);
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

        $cb_ct = strtolower((string) ($lower_headers['content-type'] ?? ''));
        $is_html_browser_nav = (
            strpos($cb_ct, 'application/json') === false &&
            pass23_is_html_browser_callback_nav($lower_headers)
        );

        $is_local_cb = $allow_insecure_local ||
            ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host) && pass23_is_local_hostname($expected_host));
        $effective_cb_cookies = $cookies;
        $raw_state_cookie = (isset($effective_cb_cookies[PASS23_CALLBACK_STATE_COOKIE_NAME]) && is_string($effective_cb_cookies[PASS23_CALLBACK_STATE_COOKIE_NAME]))
            ? $effective_cb_cookies[PASS23_CALLBACK_STATE_COOKIE_NAME]
            : ($is_local_cb && isset($effective_cb_cookies[PASS23_DEV_CALLBACK_STATE_COOKIE_NAME]) && is_string($effective_cb_cookies[PASS23_DEV_CALLBACK_STATE_COOKIE_NAME])
                ? $effective_cb_cookies[PASS23_DEV_CALLBACK_STATE_COOKIE_NAME]
                : null);
        $state_clear_cookies = [];
        if (isset($effective_cb_cookies[PASS23_CALLBACK_STATE_COOKIE_NAME])) {
            $state_clear_cookies[] = [
                'name' => PASS23_CALLBACK_STATE_COOKIE_NAME,
                'value' => '',
                'expires' => max(0, $now - 3600),
                'max_age' => 0,
                'path' => '/',
                'secure' => true,
                'httponly' => true,
                'samesite' => 'None',
            ];
        }
        if (isset($effective_cb_cookies[PASS23_DEV_CALLBACK_STATE_COOKIE_NAME])) {
            $state_clear_cookies[] = [
                'name' => PASS23_DEV_CALLBACK_STATE_COOKIE_NAME,
                'value' => '',
                'expires' => max(0, $now - 3600),
                'max_age' => 0,
                'path' => '/',
                'secure' => false,
                'httponly' => true,
                'samesite' => 'Lax',
            ];
        }
        $expected_cb_state_hash = null;
        if ($raw_state_cookie !== null) {
            $verified_state_nonce = pass23_verify_callback_state_cookie($raw_state_cookie, $cookie_secret, $expected_host, $now);
            if ($verified_state_nonce === false) {
                return pass23_build_callback_state_error_response(
                    'invalid_callback_state',
                    'Invalid or expired callback state cookie',
                    $next_path,
                    $expected_host,
                    $is_html_browser_nav,
                    $state_clear_cookies
                );
            }
            $expected_cb_state_hash = pass23_compute_callback_state_hash($verified_state_nonce);
        }

        $check_cb_state_binding = static function ($tok_cb_hash, $tok_use, $tok_lane) use (
            $expected_cb_state_hash,
            $next_path,
            $expected_host,
            $is_html_browser_nav,
            $state_clear_cookies
        ) {
            if (pass23_is_break_glass_lane((string) ($tok_lane ?? ''))) {
                return null;
            }
            $has_token_cb_hash = is_string($tok_cb_hash) && $tok_cb_hash !== '';
            if ($expected_cb_state_hash === null && !$has_token_cb_hash) {
                return null;
            }
            // MED-01 (Internal Pentest #6) & HIGH-05 (Internal Pentest #8): Unconditionally
            // enforce bidirectional cryptographic cb_state_hash binding on non-break-glass callbacks:
            // 1) Whenever expected_cb_state_hash is present, the token MUST carry a matching hash.
            // 2) Conversely, whenever the token carries a cb_state_hash, a valid matching state
            //    cookie MUST be present — even for same-origin JSON POSTs or require_callback_state=false.
            if (
                $expected_cb_state_hash === null ||
                !$has_token_cb_hash ||
                preg_match('/^[A-Za-z0-9_-]{43}$/', $tok_cb_hash) !== 1 ||
                !hash_equals($expected_cb_state_hash, $tok_cb_hash)
            ) {
                return pass23_build_callback_state_error_response(
                    'callback_state_mismatch',
                    'Callback state binding mismatch (restart verification from the protected site)',
                    $next_path,
                    $expected_host,
                    $is_html_browser_nav,
                    $state_clear_cookies
                );
            }
            return null;
        };

        $cb_sec_fetch_site = strtolower(trim((string) ($lower_headers['sec-fetch-site'] ?? '')));
        $cb_raw_origin = trim((string) ($lower_headers['origin'] ?? ''));
        $cb_norm_origin = pass23_normalize_origin_header($cb_raw_origin);
        $cb_canonical_scheme = ($is_local_cb && $eff_scheme === 'http') ? 'http' : 'https';
        $cb_expected_site_origin = $cb_canonical_scheme . '://' . pass23_normalize_hostname($expected_host);
        $cb_origin_matches = ($cb_norm_origin !== null && $cb_norm_origin === $cb_expected_site_origin);
        $cb_origin_mismatch = ($cb_raw_origin !== '' && !$cb_origin_matches);
        $is_same_origin_json_post = (
            $method === 'POST' &&
            strpos($cb_ct, 'application/json') !== false &&
            !$cb_origin_mismatch &&
            ($cb_sec_fetch_site === 'same-origin' || ($cb_sec_fetch_site === '' && $cb_origin_matches))
        );
        $missing_required_state_cookie = ($require_callback_state && !$is_same_origin_json_post && $raw_state_cookie === null);
        $can_attempt_same_origin_retry = (
            $missing_required_state_cookie &&
            $method === 'POST' &&
            strpos($cb_ct, 'application/x-www-form-urlencoded') !== false &&
            $is_html_browser_nav &&
            $cb_sec_fetch_site !== 'same-origin' &&
            $cb_retry !== '1' &&
            pass23_is_compact_jwt_syntax($token)
        );
        $peeked_payload = pass23_is_compact_jwt_syntax($token) ? pass23_peek_unverified_jwt_payload($token) : null;
        $peeked_lane = (is_array($peeked_payload) && isset($peeked_payload['kyc_lane']) && is_string($peeked_payload['kyc_lane']))
            ? $peeked_payload['kyc_lane']
            : '';
        $peeked_token_use = (is_array($peeked_payload) && isset($peeked_payload['token_use']) && is_string($peeked_payload['token_use']))
            ? $peeked_payload['token_use']
            : null;
        $peeked_cb_hash = null;
        if (is_array($peeked_payload) && array_key_exists('cb_state_hash', $peeked_payload) && $peeked_payload['cb_state_hash'] !== null) {
            $peeked_cb_hash = is_string($peeked_payload['cb_state_hash']) ? $peeked_payload['cb_state_hash'] : '';
        }

        if ($can_attempt_same_origin_retry && !pass23_is_break_glass_lane($peeked_lane)) {
            return pass23_build_same_origin_callback_retry_response($token, $next_path);
        }

        // Fail closed BEFORE calling remote /api/v1/verify for real compact JWT tokens so
        // unauthenticated callback probes without the state cookie never burn a victim's single-use JTI.
        if (
            $missing_required_state_cookie &&
            pass23_is_compact_jwt_syntax($token) &&
            !pass23_is_break_glass_lane($peeked_lane)
        ) {
            return pass23_build_callback_state_error_response(
                'missing_callback_state',
                'Missing required callback state cookie (restart verification from the protected site)',
                $next_path,
                $expected_host,
                $is_html_browser_nav
            );
        }

        // MED-11: Pre-check cb_state_hash on compact JWT BEFORE remote /api/v1/verify so CSRF cannot burn JTI
        if (is_array($peeked_payload)) {
            $pre_bind_err = $check_cb_state_binding($peeked_cb_hash, $peeked_token_use, $peeked_lane);
            if ($pre_bind_err !== null) {
                return $pre_bind_err;
            }
        }

        $check = is_callable($verify_token_fn)
            ? call_user_func($verify_token_fn, $token, $expected_host, 'lite', $geo['client_ip'], false, null, 'callback')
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
        if ($missing_required_state_cookie && !$is_break_glass) {
            return pass23_build_callback_state_error_response(
                'missing_callback_state',
                'Missing required callback state cookie (restart verification from the protected site)',
                $next_path,
                $expected_host,
                $is_html_browser_nav
            );
        }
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
        $verified_cb_hash = (isset($check['cb_state_hash']) && is_string($check['cb_state_hash']) && $check['cb_state_hash'] !== '')
            ? $check['cb_state_hash']
            : $peeked_cb_hash;
        $verified_token_use = (isset($check['token_use']) && is_string($check['token_use']) && $check['token_use'] !== '')
            ? $check['token_use']
            : $peeked_token_use;
        $post_bind_err = $check_cb_state_binding($verified_cb_hash, $verified_token_use, $lane);
        if ($post_bind_err !== null) {
            return $post_bind_err;
        }
        // INFO-01 (Internal Pentest #7): Enforce strict token_use === 'callback' allowlist when present.
        if (isset($check['token_use']) && $check['token_use'] !== '' && $check['token_use'] !== 'callback') {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => 'Only callback handoff tokens can establish a session cookie',
                    'code' => 'invalid_token_use',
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
        $cb_edge_geo_confirmed = false;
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
                $cb_edge_geo_confirmed = true;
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
            } elseif ($cb_provider_norm === 'edge' || $cb_provider_norm === 'auto') {
                $cb_country = 'XX';
            }
        }
        if (
            $cb_provider_norm === 'auto' &&
            empty($geo['used_dev_header']) &&
            !$cb_edge_geo_confirmed &&
            $cb_country === 'AU'
        ) {
            $cb_country = 'XX';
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
        $cb_user_id = isset($check['user_id']) && is_string($check['user_id']) ? trim($check['user_id']) : '';
        if ($cb_user_id === '') {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => 'Verification response did not contain a valid user identifier',
                    'code' => 'missing_user_id',
                ]),
                'cookie' => null,
            ];
        }
        $session_iat = $now;
        if (!empty($check['issued_at']) && is_string($check['issued_at'])) {
            $parsed_issued_at = strtotime($check['issued_at']);
            if ($parsed_issued_at !== false && $parsed_issued_at > 0) {
                $session_iat = min((int) $parsed_issued_at, $now);
            }
        }
        // INFO-02 (Internal Pentest #7): Bound break-glass cookie lifetime to <= 24h from iat so
        // redemptions >60s after issuance never self-reject on the exp - iat <= 86460 guard.
        if ($is_break_glass) {
            $exp = min($now + $max_age, $session_iat + 86400);
        }
        $cb_revoked_users = is_array($policy['revoked_users'] ?? null) ? $policy['revoked_users'] : [];
        if (isset($cb_revoked_users[$cb_user_id]) && (int) $cb_revoked_users[$cb_user_id] > 0 && $session_iat <= (int) $cb_revoked_users[$cb_user_id]) {
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
                'body' => json_encode([
                    'error' => 'This 23Pass verification profile has been cleared and revoked',
                    'code' => 'session_revoked',
                ]),
                'cookie' => null,
            ];
        }
        $cookie_claims = [
            'iss' => $expected_issuer,
            'sub' => $cb_user_id,
            'aud' => $expected_host,
            'country' => (string) ($check['country'] ?? 'AU'),
            'lane' => $lane,
            'strength' => $session_strength,
            'token_use' => 'session',
            'iat' => $session_iat,
            'exp' => $exp,
        ];
        if ($lane !== 'break_glass_unverified' && ($check['hardware_key_verified'] ?? false) === true) {
            $cookie_claims['hwk'] = true;
        }
        $cb_rms = $check['records_match_status'] ?? null;
        if ($lane !== 'break_glass_unverified' && in_array($cb_rms, ['none', 'no_match', 'close_match', 'match'], true)) {
            $cookie_claims['records_match_status'] = $cb_rms;
        }
        $cb_email_hash = isset($check['email_policy_hash']) && is_string($check['email_policy_hash']) ? trim($check['email_policy_hash']) : '';
        if ($lane !== 'break_glass_unverified' && $cb_email_hash !== '') {
            $cookie_claims['email_policy_hash'] = $cb_email_hash;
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
        // MED-19 & P17-HIGH-02: Preserve Tor sentinel 'T1' when sealing session_country,
        // but ONLY when the geo source is verified (dev header, pinned CDN, or confirmed /api/v1/geo).
        $cb_country_verified = (!empty($geo['used_dev_header']) || $cb_is_pinned_cdn || $cb_edge_geo_confirmed);
        if ($cb_country_verified && !$cb_geo_conflict && $cb_country !== 'XX' && preg_match('/^(?:[A-Z]{2}|T1)$/', $cb_country) === 1) {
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
            'extra_cookies' => $state_clear_cookies,
        ];
    }

    // 2. Selective route matching across WordPress canonical & alternate routing surfaces
    //    (PHP PATH_INFO /wp-login.php/*, SCRIPT_NAME, /index.php/*, ?rest_route=, ?wc-ajax=, ?pagename=, ?name=, ?page_id=, ?p=)
    $candidate_paths = [$canonical];
    $protected_extra_raw_paths = [$path];
    $any_raw_suspicious = pass23_has_suspicious_raw_path_syntax($path);

    // Defeat Apache AcceptPathInfo (leftmost .php) & NGINX fastcgi_split_path_info (greedy .php) bypasses (P17-LOW-11)
    if (preg_match('/^(.*?\.php)\//i', $canonical, $php_path_match_lazy)) {
        $php_script_prefix_lazy = pass23_canonicalize_pathname($php_path_match_lazy[1]);
        if (!in_array($php_script_prefix_lazy, $candidate_paths, true)) {
            $candidate_paths[] = $php_script_prefix_lazy;
        }
    }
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
                $protected_extra_raw_paths[] = '/wp-json/' . ltrim($raw_rest_route, '/');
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

    // Include uncollapsed raw/decoded path variants for protected-route matching ONLY (never bypass_paths; MED-08).
    $protected_candidate_paths = $candidate_paths;
    foreach ($protected_extra_raw_paths as $extra_raw) {
        pass23_append_uncollapsed_match_paths($protected_candidate_paths, $extra_raw);
    }

    // HIGH-09 / MED-10: WordPress REST API & proxies honor HTTP method overrides across ALL verbs
    // via ?_method= (query, and POST body when POST) and X-HTTP-Method-Override / X-Method-Override / X-HTTP-Method.
    $allowed_override_methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
    $effective_methods = [$method];
    $override_candidates = [];
    if (isset($effective_query['_method']) && is_string($effective_query['_method'])) {
        $override_candidates[] = $effective_query['_method'];
    }
    if ($method === 'POST' && isset($post_params['_method']) && is_string($post_params['_method'])) {
        $override_candidates[] = $post_params['_method'];
    }
    foreach (['x-http-method-override', 'x-method-override', 'x-http-method'] as $override_hdr) {
        if (isset($lower_headers[$override_hdr]) && is_string($lower_headers[$override_hdr])) {
            foreach (explode(',', $lower_headers[$override_hdr]) as $hdr_part) {
                $override_candidates[] = $hdr_part;
            }
        }
    }
    foreach ($override_candidates as $raw_override) {
        $norm_override = strtoupper(trim($raw_override));
        if (in_array($norm_override, $allowed_override_methods, true) && !in_array($norm_override, $effective_methods, true)) {
            $effective_methods[] = $norm_override;
        }
    }

    $matched_rule = null;
    $matched_candidate_path = $canonical;
    $route_strategy = (string) ($policy['route_strategy'] ?? 'protect_listed');
    if ($route_strategy === 'protect_listed') {
        $rules = is_array($policy['protected_routes'] ?? null) ? $policy['protected_routes'] : [];
        $matched_rules = [];
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $methods = is_array($rule['methods'] ?? null) ? array_map('strtoupper', $rule['methods']) : [];
            if (!empty($methods)) {
                // MED-12: Automatically include HEAD whenever GET is protected (RFC 9110 §9.3.2).
                if (in_array('GET', $methods, true) && !in_array('HEAD', $methods, true)) {
                    $methods[] = 'HEAD';
                }
                $method_matched = false;
                foreach ($effective_methods as $eff_m) {
                    if (in_array($eff_m, $methods, true)) {
                        $method_matched = true;
                        break;
                    }
                }
                if (!$method_matched) {
                    continue;
                }
            }
            $rule_pattern = (string) ($rule['pattern'] ?? '');
            foreach ($protected_candidate_paths as $cand_path) {
                if (pass23_match_pattern($cand_path, $rule_pattern, true)) {
                    if ($matched_rule === null) {
                        $matched_candidate_path = $cand_path;
                    }
                    $matched_rules[] = $rule;
                    break;
                }
            }
        }
        if (empty($matched_rules)) {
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
        // Merge all matching rules across every WP candidate path and effective method using strictest-wins semantics (MED-11).
        $matched_rule = pass23_merge_protected_route_rules($matched_rules, $policy);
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

    if (is_array($matched_rule) && isset($matched_rule['allowed_ip_ranges']) && is_array($matched_rule['allowed_ip_ranges'])) {
        $effective_allowed_ip_ranges = array_values(array_filter(array_map(function ($x) {
            return is_string($x) ? trim($x) : '';
        }, $matched_rule['allowed_ip_ranges'])));
    } elseif (isset($policy['allowed_ip_ranges']) && is_array($policy['allowed_ip_ranges'])) {
        $effective_allowed_ip_ranges = array_values(array_filter(array_map(function ($x) {
            return is_string($x) ? trim($x) : '';
        }, $policy['allowed_ip_ranges'])));
    } else {
        $effective_allowed_ip_ranges = ['*'];
    }

    if (!in_array('*', $effective_allowed_ip_ranges, true)) {
        $ip_range_ok = (
            !empty($effective_allowed_ip_ranges) &&
            pass23_is_ip_in_allowlist($geo['client_ip'], $effective_allowed_ip_ranges)
        );
        if (!$ip_range_ok) {
            if (($policy['mode'] ?? 'enforce') === 'monitor') {
                return [
                    'action' => 'allow',
                    'cookie' => null,
                    'metrics_meta' => [
                        'route' => $route_label,
                        'country' => $geo['country'],
                        'reason' => 'foreign',
                        'is_callback' => false,
                    ],
                    'context' => [
                        'verified' => false,
                        'decision' => 'monitor_would_gate',
                        'country' => $geo['country'],
                        'asn' => $geo['asn'],
                        'route' => $route_label,
                    ],
                ];
            }
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => [
                    'Content-Type' => 'application/json',
                    'Cache-Control' => 'no-store',
                    'X-23Pass-Block-Reason' => 'ip_range_not_allowed',
                ],
                'body' => json_encode([
                    'error' => 'ip_range_not_allowed',
                    'message' => 'Your current IP address is not within an allowed network range for this policy.',
                ]),
                'cookie' => null,
                'metrics_meta' => [
                    'route' => $route_label,
                    'country' => $geo['country'],
                    'reason' => 'foreign',
                    'is_callback' => false,
                ],
            ];
        }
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

    // HIGH-09 / HIGH-14 / HIGH-06: Distinguish missing/non-array (defaults to ['AU']) from an explicit
    // array [] (or array whose entries are all invalid) -> preserve [] as fail-closed deny-all,
    // and normalize single-rule biometric & country policy invariants.
    if (is_array($matched_rule) && isset($matched_rule['allowed_countries']) && is_array($matched_rule['allowed_countries'])) {
        $raw_allowed_countries = $matched_rule['allowed_countries'];
    } elseif (isset($policy['allowed_countries']) && is_array($policy['allowed_countries'])) {
        $raw_allowed_countries = $policy['allowed_countries'];
    } else {
        $raw_allowed_countries = ['AU'];
    }
    $raw_allow_biometric = (is_array($matched_rule) && array_key_exists('allow_biometric', $matched_rule) && $matched_rule['allow_biometric'] !== null)
        ? (bool) $matched_rule['allow_biometric']
        : !empty($policy['allow_biometric']);
    $raw_biometric_only = (is_array($matched_rule) && array_key_exists('biometric_only', $matched_rule) && $matched_rule['biometric_only'] !== null)
        ? (bool) $matched_rule['biometric_only']
        : !empty($policy['biometric_only']);
    $resolved_bio_policy = pass23_resolve_biometric_and_country_policy(
        $base_strength,
        $raw_allow_biometric,
        $raw_biometric_only,
        $raw_allowed_countries
    );
    $resolved_bio_strength = $resolved_bio_policy['min_identity_strength'];
    $effective_allow_biometric = $resolved_bio_policy['allow_biometric'];
    $effective_biometric_only = $resolved_bio_policy['biometric_only'];
    $effective_allowed_countries = $resolved_bio_policy['allowed_countries'];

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
        $use_declared_age = (!$age_require_id && $resolved_bio_strength === 'lite' && $explicit_verified_rule_age === null);
        $required_scopes[] = ($use_declared_age ? 'age_declared:' : 'age:') . $required_min_age . '+';
    }

    $requires_id_for_scopes = false;
    foreach ($required_scopes as $rs) {
        if (preg_match('/^age:([1-9]\d{0,2})\+$/', $rs) === 1 || strpos($rs, 'au_state:') === 0 || $rs === 'bank:name_matched' || $rs === 'au_medicare') {
            $requires_id_for_scopes = true;
            break;
        }
    }
    $effective_required_strength = ($requires_id_for_scopes && $resolved_bio_strength === 'lite')
        ? 'standard'
        : $resolved_bio_strength;

    // HIGH-05 (Internal Pentest #9): Enforce supplementary Australian Medicare Card verification
    // (`au_medicare`) whenever `require_medicare` is active and ID verification or biometric is enabled.
    $effective_require_medicare = (is_array($matched_rule) && array_key_exists('require_medicare', $matched_rule) && $matched_rule['require_medicare'] !== null)
        ? (bool) $matched_rule['require_medicare']
        : !empty($policy['require_medicare']);
    $medicare_eligible = (
        $effective_required_strength !== 'lite' ||
        $effective_allow_biometric ||
        $effective_biometric_only
    );
    if ($effective_require_medicare && $medicare_eligible) {
        if (!in_array('au_medicare', $required_scopes, true)) {
            $required_scopes[] = 'au_medicare';
        }
        if ($effective_required_strength === 'lite') {
            $effective_required_strength = 'standard';
        }
    }

    $required_hardware_key = (is_array($matched_rule) && array_key_exists('require_hardware_key', $matched_rule) && $matched_rule['require_hardware_key'] !== null)
        ? (bool) $matched_rule['require_hardware_key']
        : !empty($policy['require_hardware_key']);

    if (is_array($matched_rule) && isset($matched_rule['allowed_physical_countries']) && is_array($matched_rule['allowed_physical_countries'])) {
        $effective_allowed_physical_countries = array_values(array_filter(array_map(function ($c) {
            return is_string($c) ? strtoupper(trim($c)) : '';
        }, $matched_rule['allowed_physical_countries'])));
    } elseif (isset($policy['allowed_physical_countries']) && is_array($policy['allowed_physical_countries'])) {
        $effective_allowed_physical_countries = array_values(array_filter(array_map(function ($c) {
            return is_string($c) ? strtoupper(trim($c)) : '';
        }, $policy['allowed_physical_countries'])));
    } else {
        $effective_allowed_physical_countries = ['*'];
    }

    if (is_array($matched_rule) && array_key_exists('email_policy_hash', $matched_rule)) {
        $raw_email_hash = $matched_rule['email_policy_hash'];
    } else {
        $raw_email_hash = $policy['email_policy_hash'] ?? null;
    }
    $effective_email_policy_hash = (is_string($raw_email_hash) && trim($raw_email_hash) !== '')
        ? trim($raw_email_hash)
        : null;

    $provider_norm = strtolower(trim($trusted_geo_provider));
    if ($provider_norm === '') {
        $provider_norm = 'auto';
    }
    $resolved_country = $geo['country'];
    $resolved_geo_conflict = $geo['geo_conflict'];
    $resolved_asns = $geo['asns'];
    $edge_is_au_vpn = !empty($geo['edge_header_au_vpn']);
    $geo_lookup_failed_closed = false;
    $edge_geo_lookup_errored = false;
    $fail_closed_on_geo_error = !empty($config['fail_closed_on_geo_lookup_error']);
    $block_au_vpns = array_key_exists('block_au_vpns', $policy) ? (bool) $policy['block_au_vpns'] : true;
    $geo_token = trim((string) ($policy['geo_token'] ?? ''));
    $geo_lookup_enabled = !isset($config['geo_lookup']) || !empty($config['geo_lookup']);
    $is_pinned_cdn = in_array($provider_norm, ['cloudflare', 'vercel', 'cloudfront', 'gcp'], true);
    $ip_info = $geo['client_ip_info'];
    $public_prefix = (is_array($ip_info) && empty($ip_info['is_private'])) ? (string) $ip_info['prefix'] : null;
    $edge_geo_confirmed = false;
    $authoritative_edge_asn = null;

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
            $edge_geo_confirmed = true;
            $edge_country = pass23_read_valid_iso_country($edge_hit['country'] ?? null);
            $edge_asn = pass23_parse_positive_int($edge_hit['asn'] ?? null);
            if ($provider_norm === 'edge' || $provider_norm === 'auto') {
                $resolved_country = $edge_country !== null ? $edge_country : 'XX';
                $resolved_geo_conflict = false;
                $resolved_asns = [];
            }
            if ($edge_asn !== null) {
                $authoritative_edge_asn = $edge_asn;
                if (!in_array($edge_asn, $resolved_asns, true)) {
                    $resolved_asns[] = $edge_asn;
                }
            }
            $edge_is_au_vpn = $edge_is_au_vpn || !empty($edge_hit['is_au_vpn']);
        } elseif (
            $provider_norm === 'edge' ||
            $provider_norm === 'auto' ||
            ($is_pinned_cdn && $fail_closed_on_geo_error && !$fail_open)
        ) {
            $resolved_country = 'XX';
            $geo_lookup_failed_closed = true;
            if ($provider_norm === 'edge' || $provider_norm === 'auto') {
                $edge_geo_lookup_errored = true;
            }
        }
    }

    if (
        $provider_norm === 'auto' &&
        empty($geo['used_dev_header']) &&
        !$edge_geo_confirmed &&
        $resolved_country === 'AU'
    ) {
        $resolved_country = 'XX';
        $geo_lookup_failed_closed = true;
    }

    // MED-10: Prefer authoritative /api/v1/geo ASN over raw header ASNs (preventing spoofed
    // geo-satellite ASNs from exempting latency checks), while scanning all observed ASNs
    // against au_vpn_asns so known VPN ASNs always fail closed.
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
    $effective_asn = $matched_vpn_asn !== null
        ? $matched_vpn_asn
        : ($authoritative_edge_asn !== null
            ? $authoritative_edge_asn
            : (!empty($resolved_asns) ? $resolved_asns[0] : null));
    $is_au_vpn = $resolved_country === 'AU' && $block_au_vpns && ($edge_is_au_vpn || $matched_vpn_asn !== null);

    // #503: Edge latency / PoP colo stealth-VPN anomaly check (demotes silent fast-path only)
    $edge_tcp_rtt_ms = $geo['edge_tcp_rtt_ms'] ?? null;
    $edge_colo = $geo['edge_colo'] ?? null;
    $has_edge_latency = ($edge_tcp_rtt_ms !== null || $edge_colo !== null);
    $latency_check = pass23_evaluate_edge_latency_anomaly(
        $resolved_country,
        $effective_asn,
        $edge_tcp_rtt_ms,
        $edge_colo
    );
    $stealth_vpn_fastpath_demote = (
        $resolved_country === 'AU' &&
        $block_au_vpns &&
        !empty($latency_check['suspected_stealth_vpn'])
    );
    $edge_latency_ctx_fields = [];
    if ($edge_tcp_rtt_ms !== null) {
        $edge_latency_ctx_fields['edge_tcp_rtt_ms'] = $edge_tcp_rtt_ms;
    }
    if ($edge_colo !== null) {
        $edge_latency_ctx_fields['edge_colo'] = $edge_colo;
    }
    if ($has_edge_latency) {
        $edge_latency_ctx_fields['latency_anomaly'] = $latency_check['latency_anomaly'];
        if (!empty($latency_check['suspected_stealth_vpn'])) {
            $edge_latency_ctx_fields['suspected_stealth_vpn'] = true;
        }
    }

    // 4. Local signed session cookie (<0.1 ms) with geo-jump revocation, policy revocation,
    //    monotonic strength & hardware-key enforcement
    $allow_dev_cookie = $allow_insecure_local ||
        ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host) && pass23_is_local_hostname($expected_host));
    $country_verified = (!empty($geo['used_dev_header']) || $is_pinned_cdn || $edge_geo_confirmed);
    if (!in_array('*', $effective_allowed_physical_countries, true)) {
        $phys_ok = (
            $country_verified &&
            !$resolved_geo_conflict &&
            preg_match('/^[A-Z]{2}$/', $resolved_country) === 1 &&
            $resolved_country !== 'XX' &&
            in_array($resolved_country, $effective_allowed_physical_countries, true)
        );
        if (!$phys_ok) {
            if (($policy['mode'] ?? 'enforce') === 'monitor') {
                return [
                    'action' => 'allow',
                    'cookie' => null,
                    'metrics_meta' => [
                        'route' => $route_label,
                        'country' => $resolved_country,
                        'reason' => 'foreign',
                        'is_callback' => false,
                    ],
                    'context' => [
                        'verified' => false,
                        'decision' => 'monitor_would_gate',
                        'country' => $resolved_country,
                        'asn' => $effective_asn,
                        'route' => $route_label,
                    ],
                ];
            }
            return [
                'action' => 'respond',
                'status' => 403,
                'headers' => [
                    'Content-Type' => 'application/json',
                    'Cache-Control' => 'no-store',
                    'X-23Pass-Block-Reason' => 'physical_country_not_allowed',
                ],
                'body' => json_encode([
                    'error' => 'physical_country_not_allowed',
                    'message' => 'Physical location (' . $resolved_country . ') is not permitted by this policy.',
                    'allowed_physical_countries' => $effective_allowed_physical_countries,
                    'country' => $resolved_country,
                ]),
                'cookie' => null,
                'metrics_meta' => [
                    'route' => $route_label,
                    'country' => $resolved_country,
                    'reason' => 'foreign',
                    'is_callback' => false,
                ],
            ];
        }
    }
    $raw_cookie = (isset($cookies[PASS23_SESSION_COOKIE_NAME]) && is_string($cookies[PASS23_SESSION_COOKIE_NAME]))
        ? $cookies[PASS23_SESSION_COOKIE_NAME]
        : (($allow_dev_cookie && isset($cookies[PASS23_DEV_SESSION_COOKIE_NAME]) && is_string($cookies[PASS23_DEV_SESSION_COOKIE_NAME]))
            ? $cookies[PASS23_DEV_SESSION_COOKIE_NAME]
            : '');
    $clear_cookie = null;
    $missing_scopes_from_session = [];
    $missing_hwk_from_session = false;
    if ($raw_cookie !== '') {
        $claims = pass23_verify_cookie_value($raw_cookie, $cookie_secret, $expected_host, $now, $expected_issuer);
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
            // MED-19: Treat Tor ('T1') as a geo-jump when entering/leaving Tor, while allowing
            // legitimate Tor-bound sessions to continue on Tor without looping.
            if (
                $resolved_geo_conflict ||
                ($bound_country !== 'XX' && !empty($edge_geo_lookup_errored)) ||
                ($bound_country !== 'XX' && $bound_country !== 'T1' && $resolved_country === 'T1') ||
                ($bound_country === 'T1' && $resolved_country !== 'XX' && $resolved_country !== 'T1')
            ) {
                $jumped = true;
            } elseif ($bound_country === 'AU') {
                $jumped = ($resolved_country !== 'XX' && $resolved_country !== 'AU') || (!$bound_on_au_vpn && $is_au_vpn);
            } else {
                $jumped = (
                    $bound_country !== 'XX' &&
                    $bound_country !== 'T1' &&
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
                } elseif ($req_s === 'verified_human') {
                    if (!isset($granted_map['verified_human']) && !isset($granted_map['au_human'])) {
                        $missing_for_route[] = $req_s;
                    }
                } elseif ($req_s === 'country:AU') {
                    if (!isset($granted_map['country:AU']) && !isset($granted_map['au_human'])) {
                        $missing_for_route[] = $req_s;
                    }
                } elseif ($req_s === 'au_human') {
                    if (
                        !isset($granted_map['au_human']) &&
                        !(isset($granted_map['verified_human']) && isset($granted_map['country:AU']))
                    ) {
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
                // LOW-07 (Internal Pentest #6): Defense-in-depth per-request break-glass TTL cap (<= 24h + 60s skew).
                $bg_exp = (int) ($claims['exp'] ?? 0);
                $bg_iat = (int) ($claims['iat'] ?? 0);
                $bg_ttl_valid = $bg_exp > $bg_iat && ($bg_exp - $bg_iat) <= 86460;
                $allowed_routes = is_array($claims['allowed_routes'] ?? null) ? $claims['allowed_routes'] : [];
                $route_allowed = $bg_ttl_valid && !$any_raw_suspicious && !empty($allowed_routes);
                if ($route_allowed) {
                    // Require EVERY WP candidate path (?rest_route=, ?wc-ajax=, ?p=, etc.) to match
                    // allowed_routes so query-param routing can never bypass break-glass scoping.
                    foreach ($candidate_paths as $cand_path) {
                        $cand_allowed = false;
                        foreach ($allowed_routes as $ar) {
                            if (is_string($ar) && pass23_match_pattern($cand_path, $ar, true)) {
                                $cand_allowed = true;
                                break;
                            }
                        }
                        if (!$cand_allowed) {
                            $route_allowed = false;
                            break;
                        }
                    }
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
                $claim_country = strtoupper(trim((string) ($claims['country'] ?? 'AU')));
                if ($claim_country === '') {
                    $claim_country = 'AU';
                }
                $country_satisfied = in_array('*', $effective_allowed_countries, true) || in_array($claim_country, $effective_allowed_countries, true);
                $claim_email_hash = isset($claims['email_policy_hash']) && is_string($claims['email_policy_hash']) ? trim($claims['email_policy_hash']) : null;
                $email_policy_satisfied = (
                    $effective_email_policy_hash === null ||
                    (
                        $effective_email_policy_hash !== '__pass23_conflicting_email_policy__' &&
                        $claim_email_hash === $effective_email_policy_hash
                    )
                );
                $claim_rms_raw = $claims['records_match_status'] ?? null;
                $claim_rms = in_array($claim_rms_raw, ['none', 'no_match', 'close_match', 'match'], true) ? $claim_rms_raw : null;
                // HIGH-06 (Internal Pentest #9): Enforce biometric_only & allow_biometric: false against session lane.
                $lane_allowed = (
                    ($effective_allow_biometric || $claim_lane !== 'default_id_biometric') &&
                    (!$effective_biometric_only || $claim_lane === 'default_id_biometric')
                );
                if (
                    !$is_revoked &&
                    !$jumped &&
                    pass23_satisfies_strength($claim_strength, $effective_required_strength) &&
                    $lane_allowed &&
                    (!$required_hardware_key || $claim_hwk) &&
                    $country_satisfied &&
                    $email_policy_satisfied &&
                    empty($missing_for_route)
                ) {
                    $allow_ctx = array_merge([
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
                    ], $edge_latency_ctx_fields);
                    if ($claim_rms !== null) {
                        $allow_ctx['records_match_status'] = $claim_rms;
                    }
                    return [
                        'action' => 'allow',
                        'context' => $allow_ctx,
                    ];
                }
            }
        }
    }

    // 5. Domestic Australian residential fast-path (disabled whenever age/identity scopes, Email Filter,
    //    biometric_only, non-AU allowed_countries, or stealth-VPN latency anomalies are active; MED-05 / #503)
    if (
        $gate_policy === 'foreign_only' &&
        empty($required_scopes) &&
        $effective_email_policy_hash === null &&
        !$effective_biometric_only &&
        (in_array('*', $effective_allowed_countries, true) || in_array('AU', $effective_allowed_countries, true)) &&
        !$resolved_geo_conflict &&
        $resolved_country === 'AU' &&
        !$is_au_vpn &&
        !$stealth_vpn_fastpath_demote
    ) {
        return [
            'action' => 'allow',
            'cookie' => $clear_cookie,
            'context' => array_merge([
                'verified' => false,
                'decision' => 'domestic_fastpath',
                'country' => 'AU',
                'asn' => $effective_asn,
                'route' => $route_label,
            ], $edge_latency_ctx_fields),
        ];
    }

    $metric_reason = (!empty($missing_scopes_from_session) || !empty($required_scopes) || $missing_hwk_from_session)
        ? 'insufficient_strength'
        : ($gate_policy === 'all_traffic'
            ? 'all_traffic'
            : (($is_au_vpn || $stealth_vpn_fastpath_demote) ? 'au_vpn' : ($geo_lookup_failed_closed ? 'asn_unavailable' : 'foreign')));

    // 6. Monitor Mode: observe without blocking
    if (($policy['mode'] ?? 'enforce') === 'monitor') {
        return [
            'action' => 'allow',
            'cookie' => $clear_cookie,
            'metrics_meta' => [
                'route' => $route_label,
                'country' => $resolved_country,
                'reason' => $metric_reason,
                'is_callback' => false,
            ],
            'context' => array_merge([
                'verified' => false,
                'decision' => 'monitor_would_gate',
                'country' => $resolved_country,
                'asn' => $effective_asn,
                'route' => $route_label,
            ], $edge_latency_ctx_fields),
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
            : (($is_au_vpn || $stealth_vpn_fastpath_demote) ? 'au_vpn' : ($geo_lookup_failed_closed ? 'geo_unverified' : 'foreign_ip')));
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
        $is_local_redir = $allow_insecure_local ||
            ($eff_scheme === 'http' && pass23_is_local_hostname($eff_host) && pass23_is_local_hostname($expected_host));
        $cb_state_val = pass23_sign_callback_state_cookie($cookie_secret, $expected_host, $now);
        $cb_state_parts = explode('.', $cb_state_val);
        $cb_nonce = (string) ($cb_state_parts[1] ?? '');
        $redirect_verify_params = $verify_params;
        if ($cb_nonce !== '') {
            $redirect_verify_params['cb_state_hash'] = pass23_compute_callback_state_hash($cb_nonce);
        }
        $redirect_verify_url = $verify_origin . '/verify?' . http_build_query($redirect_verify_params);
        $cb_state_cookie = [
            'name' => $is_local_redir ? PASS23_DEV_CALLBACK_STATE_COOKIE_NAME : PASS23_CALLBACK_STATE_COOKIE_NAME,
            'value' => $cb_state_val,
            'expires' => $now + PASS23_CALLBACK_STATE_TTL_SECONDS,
            'max_age' => PASS23_CALLBACK_STATE_TTL_SECONDS,
            'path' => '/',
            'secure' => !$is_local_redir,
            'httponly' => true,
            'samesite' => $is_local_redir ? 'Lax' : 'None',
        ];
        return [
            'action' => 'respond',
            'status' => 302,
            'headers' => [
                'Location' => $redirect_verify_url,
                'Cache-Control' => 'no-store',
                'X-Frame-Options' => 'DENY',
                'Content-Security-Policy' => "frame-ancestors 'none'",
            ],
            'body' => '',
            'cookie' => $clear_cookie,
            'extra_cookies' => [$cb_state_cookie],
            'metrics_meta' => [
                'route' => $route_label,
                'country' => $resolved_country,
                'reason' => $metric_reason,
                'is_callback' => false,
            ],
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
        'metrics_meta' => [
            'route' => $route_label,
            'country' => $resolved_country,
            'reason' => $metric_reason,
            'is_callback' => false,
        ],
    ];
}

function pass23_record_and_maybe_flush_metrics($outcome, $duration_ms, $auth_origin, $secret_key, $is_callback = false) {
    if (!is_array($outcome) || !is_string($secret_key) || $secret_key === '') {
        return;
    }
    if (!function_exists('get_transient') || !function_exists('set_transient') || !function_exists('wp_remote_post')) {
        return;
    }
    $action = (string) ($outcome['action'] ?? '');
    $ctx = is_array($outcome['context'] ?? null) ? $outcome['context'] : [];
    $meta = is_array($outcome['metrics_meta'] ?? null) ? $outcome['metrics_meta'] : [];
    if (!empty($meta['skip'])) {
        return;
    }
    $decision = (string) ($ctx['decision'] ?? '');

    if ($action === 'allow' && $decision === 'unmatched_passthrough') {
        return;
    }

    $visitors = 0;
    $blocks_total = 0;
    $blocks_redirect = 0;
    $blocks_api = 0;
    $monitor_would_block = 0;
    $verified_passes = 0;
    $domestic_fastpath = 0;
    $bypass_passes = 0;
    $callback_redeemed = 0;
    $fail_open_passes = 0;
    $edge_errors = 0;
    $reason = '';

    if ($is_callback && $action === 'respond') {
        $status = (int) ($outcome['status'] ?? 200);
        if ($status >= 200 && $status < 400) {
            $callback_redeemed = 1;
        } else {
            $blocks_total = 1;
            $blocks_api = 1;
            $visitors = 1;
            $reason = 'callback_rejected';
        }
    } elseif ($action === 'allow') {
        if ($decision === 'bypass_path' || $decision === 'ip_allowlist' || $decision === 'verified_bot') {
            $bypass_passes = 1;
        } elseif ($decision === 'verified_cookie' || $decision === 'verified_token' || $decision === 'break_glass_id' || $decision === 'break_glass_unverified') {
            $verified_passes = 1;
            $visitors = 1;
        } elseif ($decision === 'domestic_fastpath') {
            $domestic_fastpath = 1;
            $visitors = 1;
        } elseif ($decision === 'monitor_would_gate') {
            $monitor_would_block = 1;
            $visitors = 1;
            $reason = (string) ($meta['reason'] ?? '');
        } elseif ($decision === 'fail_open') {
            $fail_open_passes = 1;
            $visitors = 1;
        } else {
            return;
        }
    } elseif ($action === 'respond') {
        $status = (int) ($outcome['status'] ?? 401);
        if ($status >= 500) {
            $edge_errors = 1;
        } elseif ($status === 302) {
            $blocks_total = 1;
            $blocks_redirect = 1;
            $visitors = 1;
            $reason = (string) ($meta['reason'] ?? '');
        } else {
            $blocks_total = 1;
            $blocks_api = 1;
            $visitors = 1;
            $reason = (string) ($meta['reason'] ?? '');
        }
    } else {
        return;
    }

    $now = time();
    $now_iso = gmdate('Y-m-d\TH:i:s.000\Z', $now);
    $bucket_hour = gmdate('Y-m-d\TH:00:00.000\Z', $now);
    $raw_route = (string) ($meta['route'] ?? ($ctx['route'] ?? ($is_callback ? PASS23_CALLBACK_PATH : '/*')));
    $route_clean = trim((string) preg_replace('/[\r\n\x00-\x1f\x7f]/', '', explode('?', explode('#', $raw_route, 2)[0], 2)[0]));
    $route_pattern = $route_clean !== '' ? substr($route_clean, 0, 120) : '/*';
    $raw_country = strtoupper(trim((string) ($meta['country'] ?? ($ctx['country'] ?? 'XX'))));
    $country = preg_match('/^[A-Z]{2}$/', $raw_country) ? $raw_country : 'XX';
    $clean_duration = min(600000, max(0, (int) $duration_ms));

    $buf = get_transient('pass23_metrics_buffer_v1');
    if (!is_array($buf) || !isset($buf['routes']) || !isset($buf['geos'])) {
        $buf = ['routes' => [], 'geos' => [], 'count' => 0, 'started_at' => $now];
    }

    $r_foreign = $reason === 'foreign' ? 1 : 0;
    $r_au_vpn = $reason === 'au_vpn' ? 1 : 0;
    $r_all_traffic = $reason === 'all_traffic' ? 1 : 0;
    $r_strength = $reason === 'insufficient_strength' ? 1 : 0;
    $r_callback = $reason === 'callback_rejected' ? 1 : 0;
    $r_asn = $reason === 'asn_unavailable' ? 1 : 0;
    $au_vpn_blocks = $blocks_total > 0 ? $r_au_vpn : 0;

    $r_key = $bucket_hour . '|' . $route_pattern;
    if (!isset($buf['routes'][$r_key]) && count($buf['routes']) >= 32) {
        $route_pattern = '/*';
        $r_key = $bucket_hour . '|' . $route_pattern;
    }
    if (isset($buf['routes'][$r_key])) {
        $buf['routes'][$r_key]['total_requests'] += 1;
        $buf['routes'][$r_key]['visitors_count'] += $visitors;
        $buf['routes'][$r_key]['blocks_total'] += $blocks_total;
        $buf['routes'][$r_key]['blocks_redirect'] += $blocks_redirect;
        $buf['routes'][$r_key]['blocks_api'] += $blocks_api;
        $buf['routes'][$r_key]['monitor_would_block'] += $monitor_would_block;
        $buf['routes'][$r_key]['verified_passes'] += $verified_passes;
        $buf['routes'][$r_key]['domestic_fastpath'] += $domestic_fastpath;
        $buf['routes'][$r_key]['bypass_passes'] += $bypass_passes;
        $buf['routes'][$r_key]['callback_redeemed'] += $callback_redeemed;
        $buf['routes'][$r_key]['fail_open_passes'] += $fail_open_passes;
        $buf['routes'][$r_key]['edge_errors'] += $edge_errors;
        $buf['routes'][$r_key]['reason_foreign'] += $r_foreign;
        $buf['routes'][$r_key]['reason_au_vpn'] += $r_au_vpn;
        $buf['routes'][$r_key]['reason_all_traffic'] += $r_all_traffic;
        $buf['routes'][$r_key]['reason_insufficient_strength'] += $r_strength;
        $buf['routes'][$r_key]['reason_callback_rejected'] += $r_callback;
        $buf['routes'][$r_key]['reason_asn_unavailable'] += $r_asn;
        $buf['routes'][$r_key]['duration_ms_sum'] += $clean_duration;
        if ($clean_duration > $buf['routes'][$r_key]['duration_ms_max']) {
            $buf['routes'][$r_key]['duration_ms_max'] = $clean_duration;
        }
        $buf['routes'][$r_key]['duration_ms_count'] += 1;
        $buf['routes'][$r_key]['last_seen_at'] = $now_iso;
    } else {
        $buf['routes'][$r_key] = [
            'bucket_hour' => $bucket_hour,
            'route_pattern' => $route_pattern,
            'total_requests' => 1,
            'visitors_count' => $visitors,
            'blocks_total' => $blocks_total,
            'blocks_redirect' => $blocks_redirect,
            'blocks_api' => $blocks_api,
            'monitor_would_block' => $monitor_would_block,
            'verified_passes' => $verified_passes,
            'domestic_fastpath' => $domestic_fastpath,
            'bypass_passes' => $bypass_passes,
            'callback_redeemed' => $callback_redeemed,
            'fail_open_passes' => $fail_open_passes,
            'edge_errors' => $edge_errors,
            'reason_foreign' => $r_foreign,
            'reason_au_vpn' => $r_au_vpn,
            'reason_all_traffic' => $r_all_traffic,
            'reason_insufficient_strength' => $r_strength,
            'reason_callback_rejected' => $r_callback,
            'reason_asn_unavailable' => $r_asn,
            'duration_ms_sum' => $clean_duration,
            'duration_ms_max' => $clean_duration,
            'duration_ms_count' => 1,
            'last_seen_at' => $now_iso,
        ];
    }

    $g_key = $bucket_hour . '|' . $country;
    if (!isset($buf['geos'][$g_key]) && count($buf['geos']) >= 32) {
        $country = 'XX';
        $g_key = $bucket_hour . '|' . $country;
    }
    if (isset($buf['geos'][$g_key])) {
        $buf['geos'][$g_key]['requests_total'] += 1;
        $buf['geos'][$g_key]['visitors_count'] += $visitors;
        $buf['geos'][$g_key]['blocks_total'] += $blocks_total;
        $buf['geos'][$g_key]['monitor_would_block'] += $monitor_would_block;
        $buf['geos'][$g_key]['verified_passes'] += $verified_passes;
        $buf['geos'][$g_key]['domestic_fastpath'] += $domestic_fastpath;
        $buf['geos'][$g_key]['au_vpn_blocks'] += $au_vpn_blocks;
        $buf['geos'][$g_key]['fail_open_passes'] += $fail_open_passes;
    } else {
        $buf['geos'][$g_key] = [
            'bucket_hour' => $bucket_hour,
            'country' => $country,
            'requests_total' => 1,
            'visitors_count' => $visitors,
            'blocks_total' => $blocks_total,
            'monitor_would_block' => $monitor_would_block,
            'verified_passes' => $verified_passes,
            'domestic_fastpath' => $domestic_fastpath,
            'au_vpn_blocks' => $au_vpn_blocks,
            'fail_open_passes' => $fail_open_passes,
        ];
    }

    $buf['count'] = ((int) ($buf['count'] ?? 0)) + 1;
    $started_at = (int) ($buf['started_at'] ?? $now);

    $should_flush = ($buf['count'] >= 20 || ($now - $started_at) >= 60);
    if ($should_flush && !get_transient('pass23_metrics_flush_lock')) {
        $safe_origin = pass23_validate_outbound_origin($auth_origin);
        if ($safe_origin !== null) {
            set_transient('pass23_metrics_flush_lock', 1, 10);
            if (function_exists('delete_transient')) {
                delete_transient('pass23_metrics_buffer_v1');
            } else {
                set_transient('pass23_metrics_buffer_v1', ['routes' => [], 'geos' => [], 'count' => 0, 'started_at' => $now], 300);
            }
            $payload = json_encode([
                'source' => 'wordpress-sdk',
                'routes' => array_values($buf['routes']),
                'geos' => array_values($buf['geos']),
            ]);
            if (is_string($payload)) {
                wp_remote_post($safe_origin . '/api/v1/metrics', [
                    'timeout' => 2,
                    'blocking' => false,
                    'redirection' => 0,
                    'headers' => [
                        'Authorization' => 'Bearer ' . $secret_key,
                        'Content-Type' => 'application/json',
                        'X-23Pass-SDK' => '23pass-wordpress/' . PASS23_SDK_VERSION,
                    ],
                    'body' => $payload,
                ]);
            }
            return;
        }
    }

    set_transient('pass23_metrics_buffer_v1', $buf, 300);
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

function pass23_verify_token_remote(
    $token,
    $expected_hostname = '',
    $required_strength = null,
    $client_ip = null,
    $require_hardware_key = false,
    $fail_open = null,
    $expected_token_use = null,
    $required_scopes = null,
    $pathname = null,
    $method = null
) {
    $secret = pass23_get_secret_key();
    if ($secret === '') {
        return ['valid' => false, 'code' => 'missing_token', 'error' => 'Missing PASS23_SECRET_KEY'];
    }
    $clean_token = is_string($token) ? trim($token) : '';
    $safe_origin = pass23_validate_outbound_origin(pass23_get_auth_origin());
    if ($safe_origin === null) {
        return ['valid' => false, 'code' => 'invalid_origin', 'error' => 'Unsafe PASS23_AUTH_ORIGIN (https:// required)'];
    }
    $effective_fail_open = false;
    if ($fail_open !== null) {
        $effective_fail_open = pass23_parse_bool($fail_open, false);
    } elseif (defined('PASS23_FAIL_OPEN')) {
        $effective_fail_open = pass23_parse_bool(PASS23_FAIL_OPEN, false);
    } elseif (function_exists('get_option')) {
        $cached_verify_fo = get_option('pass23_last_verify_fail_open', null);
        if ($cached_verify_fo !== null && $cached_verify_fo !== false && $cached_verify_fo !== '') {
            $effective_fail_open = pass23_parse_bool($cached_verify_fo, false);
        } else {
            $last_good = get_option('pass23_policy_last_good', null);
            if (is_array($last_good) && isset($last_good['fail_open'])) {
                $effective_fail_open = !empty($last_good['fail_open']);
            }
        }
    }
    $resolved_ip = null;
    if (is_string($client_ip) && trim($client_ip) !== '') {
        $resolved_ip = trim($client_ip);
    } else {
        $provider = (string) pass23_get_config_value('PASS23_TRUSTED_GEO_PROVIDER', 'PASS23_TRUSTED_GEO_PROVIDER', 'auto');
        $trust_fwd_no_peer = pass23_parse_bool(pass23_get_config_value('PASS23_TRUST_FORWARDED_HEADERS_WITHOUT_PEER_IP', 'PASS23_TRUST_FORWARDED_HEADERS_WITHOUT_PEER_IP', false), false);
        $raw_hops = pass23_get_config_value('PASS23_TRUSTED_PROXY_HOPS', 'PASS23_TRUSTED_PROXY_HOPS', 1);
        $trusted_hops = is_numeric($raw_hops) ? max(1, min(10, (int) $raw_hops)) : 1;
        $ip_info = pass23_resolve_trusted_client_ip(pass23_collect_server_headers(), $_SERVER['REMOTE_ADDR'] ?? null, $provider, $trust_fwd_no_peer, $trusted_hops);
        $resolved_ip = $ip_info !== null ? $ip_info['ip'] : ($_SERVER['REMOTE_ADDR'] ?? null);
    }
    $body = [
        'token' => $clean_token,
        'ip' => $resolved_ip,
    ];
    if ($expected_hostname !== '') {
        $body['expected_hostname'] = $expected_hostname;
    }
    $effective_expected_token_use = ($expected_token_use === null) ? 'sdk_action' : trim((string) $expected_token_use);
    if ($effective_expected_token_use !== '') {
        $body['expected_token_use'] = $effective_expected_token_use;
    }
    if ($required_strength !== null && $required_strength !== '') {
        $body['required_strength'] = $required_strength;
    }
    if ($require_hardware_key) {
        $body['require_hardware_key'] = true;
    }
    if (is_array($required_scopes) && !empty($required_scopes)) {
        $clean_req_scopes = array_values(array_filter(array_map(static function ($s) {
            return is_string($s) ? trim($s) : '';
        }, $required_scopes), static function ($s) {
            return $s !== '';
        }));
        if (!empty($clean_req_scopes)) {
            $body['required_scopes'] = $clean_req_scopes;
        }
    }
    if (is_string($pathname) && trim($pathname) !== '') {
        $body['pathname'] = trim($pathname);
    }
    if (is_string($method) && trim($method) !== '') {
        $body['method'] = strtoupper(trim($method));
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
        if ($effective_fail_open) {
            return [
                'valid' => true,
                'fail_open' => true,
                'kyc_verified' => false,
                'code' => 'fail_open_network_error',
                'error' => $res->get_error_message(),
            ];
        }
        return ['valid' => false, 'code' => 'network_error', 'error' => $res->get_error_message()];
    }
    $status_code = function_exists('wp_remote_retrieve_response_code') ? (int) wp_remote_retrieve_response_code($res) : 200;
    if ($status_code >= 500) {
        if ($effective_fail_open) {
            return [
                'valid' => true,
                'fail_open' => true,
                'kyc_verified' => false,
                'code' => 'fail_open_upstream_error',
                'error' => '23Pass verify returned HTTP ' . $status_code . ' (fail-open active)',
            ];
        }
        return ['valid' => false, 'code' => 'invalid_upstream_response', 'error' => '23Pass verify returned HTTP ' . $status_code];
    }
    $decoded = json_decode(wp_remote_retrieve_body($res), true);
    if (!is_array($decoded)) {
        return ['valid' => false, 'code' => 'invalid_upstream_response', 'error' => 'Invalid response'];
    }
    if (isset($decoded['fail_open']) && is_bool($decoded['fail_open']) && function_exists('update_option') && function_exists('get_option')) {
        $next_fo = $decoded['fail_open'] ? '1' : '0';
        if ((string) get_option('pass23_last_verify_fail_open', '') !== $next_fo) {
            update_option('pass23_last_verify_fail_open', $next_fo, false);
        }
    }
    return $decoded;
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
    if (isset($policy['session_ttl_days']) && (!is_int($policy['session_ttl_days']) || $policy['session_ttl_days'] < 0 || $policy['session_ttl_days'] > 90)) {
        return false;
    }
    if (array_key_exists('min_age', $policy) && $policy['min_age'] !== null && (!is_int($policy['min_age']) || $policy['min_age'] < 1 || $policy['min_age'] > 120)) {
        return false;
    }
    if (isset($policy['revoked_users']) && !is_array($policy['revoked_users'])) {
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

    $unslash = static function ($val) {
        return function_exists('wp_unslash') ? wp_unslash($val) : $val;
    };
    $req_uri = (string) $unslash($_SERVER['REQUEST_URI'] ?? '/');
    list($path, $query_string) = pass23_split_request_uri($req_uri);
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $raw_body = '';
    $wp_is_callback_path = !pass23_has_suspicious_raw_path_syntax($path) && pass23_canonicalize_pathname($path) === PASS23_CALLBACK_PATH;
    if ($method === 'POST' && $wp_is_callback_path) {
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

    $eval_started_ms = (int) round(microtime(true) * 1000);
    $outcome = pass23_evaluate_request(
        [
            'method' => $method,
            'path' => $path,
            'script_name' => (string) $unslash($_SERVER['SCRIPT_NAME'] ?? ''),
            'query_string' => $query_string,
            'scheme' => is_ssl() ? 'https' : 'http',
            'host' => (string) $unslash($_SERVER['HTTP_HOST'] ?? 'localhost'),
            'headers' => pass23_collect_server_headers(),
            'cookies' => is_array($_COOKIE) ? $unslash($_COOKIE) : [],
            'post' => is_array($_POST) ? $unslash($_POST) : [],
            'query' => is_array($_GET) ? $unslash($_GET) : [],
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
            'trust_forwarded_headers_without_peer_ip' => pass23_parse_bool(pass23_get_config_value('PASS23_TRUST_FORWARDED_HEADERS_WITHOUT_PEER_IP', 'PASS23_TRUST_FORWARDED_HEADERS_WITHOUT_PEER_IP', false), false),
            'trusted_proxy_hops' => (static function () {
                $raw = pass23_get_config_value('PASS23_TRUSTED_PROXY_HOPS', 'PASS23_TRUSTED_PROXY_HOPS', 1);
                return is_numeric($raw) ? max(1, min(10, (int) $raw)) : 1;
            })(),
            'trust_23pass_worker_headers' => pass23_parse_bool(pass23_get_config_value('PASS23_TRUST_23PASS_WORKER_HEADERS', 'PASS23_TRUST_23PASS_WORKER_HEADERS', false), false),
            'require_callback_state' => pass23_parse_bool(pass23_get_config_value('PASS23_REQUIRE_CALLBACK_STATE', 'PASS23_REQUIRE_CALLBACK_STATE', true), true),
            'allow_insecure_local_cookie' => pass23_parse_bool(pass23_get_config_value('PASS23_ALLOW_INSECURE_LOCAL_COOKIE', 'PASS23_ALLOW_INSECURE_LOCAL_COOKIE', false), false),
            'policy_etag' => $policy_etag,
        ],
        'pass23_verify_token_remote',
        'pass23_lookup_edge_geo_cached'
    );
    $eval_duration_ms = max(0, (int) round(microtime(true) * 1000) - $eval_started_ms);
    if (function_exists('pass23_record_and_maybe_flush_metrics')) {
        $report_metrics = pass23_parse_bool(pass23_get_config_value('PASS23_REPORT_METRICS', 'PASS23_REPORT_METRICS', true), true);
        if ($report_metrics && $secret !== '') {
            pass23_record_and_maybe_flush_metrics(
                $outcome,
                $eval_duration_ms,
                (string) ($policy['auth_origin'] ?? pass23_get_auth_origin()),
                $secret,
                $wp_is_callback_path
            );
        }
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
    if (!empty($outcome['extra_cookies']) && is_array($outcome['extra_cookies'])) {
        foreach ($outcome['extra_cookies'] as $ec) {
            if (!is_array($ec) || empty($ec['name'])) {
                continue;
            }
            setcookie($ec['name'], (string) ($ec['value'] ?? ''), [
                'expires' => (int) ($ec['expires'] ?? 0),
                'path' => (string) ($ec['path'] ?? '/'),
                'secure' => !empty($ec['secure']),
                'httponly' => !empty($ec['httponly']),
                'samesite' => (string) ($ec['samesite'] ?? 'Lax'),
            ]);
        }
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
    // LOW-06 (Internal Pentest #6): Run at earliest possible `init` priority (PHP_INT_MIN)
    // so third-party plugins hooking `init` at priority <= 0 cannot execute ahead of Route Guard.
    add_action('init', 'pass23_wp_handle_request', PHP_INT_MIN);
}

if (function_exists('add_shortcode')) {
    add_shortcode('pass23_widget', function ($atts = []) {
        $a = shortcode_atts(['site' => pass23_get_site_key(), 'fail_open' => ''], $atts);
        $sdk = esc_url(pass23_get_auth_origin() . '/sdk.js');
        $site = esc_attr($a['site']);
        $fo_attr = pass23_parse_bool($a['fail_open'], false) ? ' data-fail-open="true"' : '';
        return '<script src="' . $sdk . '" async defer></script><div class="pass23-widget" data-site="' . $site . '"' . $fo_attr . '></div>';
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
    $cooldown_key = 'pass23_oidc_jwks_cd_' . substr(hash('sha256', $safe_issuer), 0, 20);
    if ($http_get_fn === null && function_exists('get_transient')) {
        // P17-MED-11: Persist forced-refresh 30s anti-storm cooldown across PHP-FPM requests
        // in WordPress transients instead of per-request static memory.
        if (!$force_refresh || get_transient($cooldown_key)) {
            $cached_keys = get_transient($transient_key);
            if (is_array($cached_keys)) {
                $cache[$safe_issuer] = [
                    'keys' => $cached_keys,
                    'fetched_at' => $now,
                    'last_forced_at' => $force_refresh ? $now : 0,
                ];
                return ['valid' => true, 'keys' => $cached_keys];
            }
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
        if ($force_refresh) {
            set_transient($cooldown_key, 1, 30);
        }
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
    $organization = trim((string) ($options['organization'] ?? ''));
    if ($organization !== '') {
        $params['organization'] = $organization;
    }
    $login_hint = trim((string) ($options['login_hint'] ?? ''));
    if ($login_hint !== '') {
        $params['login_hint'] = $login_hint;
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
    $expected_nonce = null,
    $min_strength = '',
    $now = null,
    $require_hardware_key = false,
    $allow_idp_only_sso = false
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
    if (array_key_exists('typ', $header) && $header['typ'] !== null) {
        if (!is_string($header['typ']) || strtoupper($header['typ']) !== 'JWT') {
            return ['valid' => false, 'error' => 'unexpected_id_token_typ'];
        }
    }
    // LOW-03 (Internal Pentest #10): Reject unsupported critical header extensions (RFC 7515 §4.1.11)
    // and unencoded payload claims (`b64: false` or non-boolean `b64`, RFC 7797).
    if (array_key_exists('crit', $header)) {
        return ['valid' => false, 'error' => 'unsupported_id_token_crit'];
    }
    if (array_key_exists('b64', $header) && $header['b64'] !== true) {
        return ['valid' => false, 'error' => 'unsupported_id_token_b64'];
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
    if (
        !array_key_exists('exp', $payload) ||
        is_bool($payload['exp']) ||
        (!is_int($payload['exp']) && !is_float($payload['exp']))
    ) {
        return ['valid' => false, 'error' => 'invalid_exp'];
    }
    $exp = (int) $payload['exp'];
    if ($exp <= $ts - 30) {
        return ['valid' => false, 'error' => 'id_token_expired'];
    }
    if (
        !array_key_exists('iat', $payload) ||
        is_bool($payload['iat']) ||
        (!is_int($payload['iat']) && !is_float($payload['iat']))
    ) {
        return ['valid' => false, 'error' => 'invalid_iat'];
    }
    $iat = (int) $payload['iat'];
    if ($iat <= 0 || $iat > $ts + 30) {
        return ['valid' => false, 'error' => 'invalid_iat'];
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
    // MED-05 (Internal Pentest #7): Fail closed whenever expected_nonce is explicitly supplied
    // (including false/empty string from an expired WordPress get_transient() lookup).
    if ($expected_nonce !== null) {
        if (!is_string($expected_nonce) || trim($expected_nonce) === '') {
            return ['valid' => false, 'error' => 'nonce_mismatch'];
        }
        $actual_nonce = (string) ($payload['nonce'] ?? '');
        if ($actual_nonce === '' || !hash_equals($expected_nonce, $actual_nonce)) {
            return ['valid' => false, 'error' => 'nonce_mismatch'];
        }
    }
    $sso_authenticated = (($payload['sso_authenticated'] ?? false) === true);
    $is_idp_only_sso = ($allow_idp_only_sso && $sso_authenticated);
    $kyc_verified = (($payload['kyc_verified'] ?? false) === true);
    if (!$kyc_verified && !$is_idp_only_sso) {
        return ['valid' => false, 'error' => 'kyc_not_verified'];
    }
    $kyc_strength = !$kyc_verified
        ? 'none'
        : pass23_normalize_strength($payload['kyc_strength'] ?? 'lite', 'lite');
    // MED-13 (Internal Pentest #11): Enforce min_strength unconditionally whenever specified so
    // combining allow_idp_only_sso=true with min_strength never accepts unverified IdP-only SSO
    // while rejecting higher-assurance Lite/Standard KYC+SSO tokens.
    if ($min_strength !== '') {
        $req_strength = pass23_normalize_strength($min_strength, 'lite');
        if (!$kyc_verified || $kyc_strength === 'none' || !pass23_satisfies_strength($kyc_strength, $req_strength)) {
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
        'iat' => $iat,
        'auth_time' => isset($payload['auth_time']) ? (int) $payload['auth_time'] : null,
        'nonce' => isset($payload['nonce']) ? (string) $payload['nonce'] : null,
        'acr' => isset($payload['acr']) ? (string) $payload['acr'] : null,
        'amr' => is_array($payload['amr'] ?? null) ? array_values($payload['amr']) : [],
        'kyc_verified' => $kyc_verified,
        'kyc_strength' => $kyc_strength,
        'hardware_key_verified' => $hardware_key_verified,
        'kyc_lane' => (isset($payload['kyc_lane']) && is_string($payload['kyc_lane']) && trim($payload['kyc_lane']) !== '')
            ? trim($payload['kyc_lane'])
            : ($kyc_verified ? 'default_id_sms' : 'none'),
        'country' => (string) ($payload['country'] ?? ($kyc_verified ? 'AU' : '')),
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
    if (isset($payload['name']) && is_string($payload['name']) && trim($payload['name']) !== '') {
        $claims['name'] = trim($payload['name']);
    }
    if ($sso_authenticated) {
        $claims['sso_authenticated'] = true;
    }
    if (isset($payload['org_id']) && is_string($payload['org_id']) && trim($payload['org_id']) !== '') {
        $claims['org_id'] = trim($payload['org_id']);
    }
    if (array_key_exists('external_org_id', $payload) && ($payload['external_org_id'] === null || is_string($payload['external_org_id']))) {
        $claims['external_org_id'] = $payload['external_org_id'];
    }
    if (isset($payload['org_name']) && is_string($payload['org_name']) && trim($payload['org_name']) !== '') {
        $claims['org_name'] = trim($payload['org_name']);
    }
    if (isset($payload['org_slug']) && is_string($payload['org_slug']) && trim($payload['org_slug']) !== '') {
        $claims['org_slug'] = trim($payload['org_slug']);
    }
    $raw_org_tier = $payload['org_verification_tier'] ?? null;
    if (in_array($raw_org_tier, ['standard', 'kyb_verified', 'regulated_enterprise'], true)) {
        $claims['org_verification_tier'] = $raw_org_tier;
    }
    if (isset($payload['idp_provider']) && is_string($payload['idp_provider']) && trim($payload['idp_provider']) !== '') {
        $claims['idp_provider'] = trim($payload['idp_provider']);
    }
    $raw_idp_proto = $payload['idp_protocol'] ?? null;
    if ($raw_idp_proto === 'oidc' || $raw_idp_proto === 'saml') {
        $claims['idp_protocol'] = $raw_idp_proto;
    }
    $parsed_groups = [];
    if (is_array($payload['groups'] ?? null)) {
        $parsed_groups = array_values(array_filter($payload['groups'], 'is_string'));
    } elseif (is_array($payload['idp_groups'] ?? null)) {
        $parsed_groups = array_values(array_filter($payload['idp_groups'], 'is_string'));
    }
    if (!empty($parsed_groups) || isset($payload['groups']) || isset($payload['idp_groups'])) {
        $claims['groups'] = $parsed_groups;
        $claims['idp_groups'] = is_array($payload['idp_groups'] ?? null)
            ? array_values(array_filter($payload['idp_groups'], 'is_string'))
            : $parsed_groups;
    }
    $parsed_roles = [];
    if (is_array($payload['roles'] ?? null)) {
        $parsed_roles = array_values(array_filter($payload['roles'], 'is_string'));
    } elseif (is_array($payload['org_roles'] ?? null)) {
        $parsed_roles = array_values(array_filter($payload['org_roles'], 'is_string'));
    }
    if (!empty($parsed_roles) || isset($payload['roles']) || isset($payload['org_roles'])) {
        $claims['roles'] = $parsed_roles;
        $claims['org_roles'] = is_array($payload['org_roles'] ?? null)
            ? array_values(array_filter($payload['org_roles'], 'is_string'))
            : $parsed_roles;
    }
    if (isset($payload['org_role']) && is_string($payload['org_role']) && trim($payload['org_role']) !== '') {
        $claims['org_role'] = trim($payload['org_role']);
    } elseif (!empty($parsed_roles)) {
        $claims['org_role'] = $parsed_roles[0];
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
    if (array_key_exists('typ', $header) && $header['typ'] !== null) {
        if (!is_string($header['typ']) || strtoupper($header['typ']) !== 'JWT') {
            return ['valid' => false, 'error' => 'unexpected_id_token_typ'];
        }
    }
    // LOW-03 (Internal Pentest #10): Reject unsupported critical header extensions (RFC 7515 §4.1.11)
    // and unencoded payload claims (`b64: false` or non-boolean `b64`, RFC 7797).
    if (array_key_exists('crit', $header)) {
        return ['valid' => false, 'error' => 'unsupported_id_token_crit'];
    }
    if (array_key_exists('b64', $header) && $header['b64'] !== true) {
        return ['valid' => false, 'error' => 'unsupported_id_token_b64'];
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
    if (!$sig_ok && !isset($options['jwks'])) {
        $refreshed = pass23_fetch_login_jwks($issuer, true, $http_get_fn);
        // LOW-10: Iterate `$refreshed['keys']` (matching initial JWKS verification) instead of `$refreshed`.
        if (is_array($refreshed) && !empty($refreshed['valid']) && !empty($refreshed['keys']) && is_array($refreshed['keys'])) {
            $refreshed_keys = $refreshed['keys'];
            $retry_candidates = ($kid !== null && $kid !== '')
                ? array_values(array_filter($refreshed_keys, static function ($k) use ($kid) {
                    return is_array($k) && isset($k['kid']) && $k['kid'] === $kid;
                }))
                : $refreshed_keys;
            foreach ($retry_candidates as $jwk) {
                if (pass23_verify_rs256_jwk($signing_input, $sig_bytes, $jwk)) {
                    $sig_ok = true;
                    break;
                }
            }
        }
    }
    if (!$sig_ok) {
        return ['valid' => false, 'error' => 'invalid_id_token_signature'];
    }

    // MED-05 (Internal Pentest #7): If caller passes 'expected_nonce' in $options, fail closed
    // on false, null, non-string, or empty values (e.g. expired WordPress get_transient()).
    $expected_nonce_opt = null;
    if (is_array($options) && array_key_exists('expected_nonce', $options)) {
        if (!is_string($options['expected_nonce']) || trim($options['expected_nonce']) === '') {
            return ['valid' => false, 'error' => 'nonce_mismatch'];
        }
        $expected_nonce_opt = $options['expected_nonce'];
    }

    return pass23_validate_login_id_token_claims(
        $id_token,
        $issuer,
        $client_id,
        $expected_nonce_opt,
        (string) ($options['min_strength'] ?? ''),
        $options['now'] ?? null,
        !empty($options['require_hardware_key']),
        !empty($options['allow_idp_only_sso'])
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

    $verify_opts = [
        'client_id' => $client_id,
        'auth_origin' => $issuer,
        'min_strength' => (string) ($options['min_strength'] ?? ''),
        'require_hardware_key' => !empty($options['require_hardware_key']),
        'allow_idp_only_sso' => !empty($options['allow_idp_only_sso']),
        'now' => $options['now'] ?? null,
        'jwks' => $options['jwks'] ?? null,
    ];
    if (is_array($options) && array_key_exists('expected_nonce', $options)) {
        $verify_opts['expected_nonce'] = $options['expected_nonce'];
    }
    $validated = pass23_verify_login_id_token($id_token, $verify_opts, $http_get_fn);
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
