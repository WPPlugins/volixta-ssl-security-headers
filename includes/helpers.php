<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) exit;

// ======= Flash notices & erreurs >>>>>

// --- Flash notices (persist across redirect) ---
function volissam_set_flash(string $type, string $text): void
{
    set_transient('volissam_flash_notice', ['type' => $type, 'text' => $text], 90);
}
function volissam_get_flash(): ?array
{
    $n = get_transient('volissam_flash_notice');
    if ($n) delete_transient('volissam_flash_notice');
    return (is_array($n) && isset($n['type'], $n['text'])) ? $n : null;
}

// --- Last error store (for htaccess write) ---
function volissam_set_last_error(string $msg): void
{
    set_transient('volissam_last_error', $msg, 90);
}
function volissam_pop_last_error(): ?string
{
    $m = get_transient('volissam_last_error');
    if ($m) delete_transient('volissam_last_error');
    return is_string($m) ? $m : null;
}

// ======= Flash notices & erreurs <<<<<

// ======= Serveur / Request helpers >>>>>

if (! function_exists('volissam_server_value')) {
    /**
     * Récupère une entrée HTTP_* / serveur depuis $_SERVER en l'unslashant et en la nettoyant.
     *
     * @param string $key
     * @param bool   $to_lower
     * @return string
     */
    function volissam_server_value(string $key, bool $to_lower = false): string
    {
        $raw = isset($_SERVER[$key]) ? (string) $_SERVER[$key] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        if ($raw === '') {
            return '';
        }

        // Unsash puis sanitize comme recommandé.
        $val = sanitize_text_field(wp_unslash($raw));
        return $to_lower ? strtolower($val) : $val;
    }
}

if (! function_exists('volissam_get_qs_int')) {
    /**
     * Récupère un entier depuis $_GET (unslash + absint).
     * Lecture non-sensible (affichage uniquement) → nonce non requis.
     */
    function volissam_get_qs_int(string $key, int $default = 0): int
    {
        /* phpcs:ignore WordPress.Security.NonceVerification.Recommended */
        if (! isset($_GET[$key])) {
            return $default;
        }

        /* phpcs:ignore WordPress.Security.NonceVerification.Recommended */
        return absint(wp_unslash($_GET[$key]));
    }
}

if (! function_exists('volissam_server_software')) {
    function volissam_server_software(): string
    {
        return isset($_SERVER['SERVER_SOFTWARE'])
            ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE']))
            : '';
    }
}

function volissam_server_signature(): string
{
    return strtolower(volissam_server_value('SERVER_SOFTWARE'));
}
function volissam_server_is_apache(): bool
{
    return strpos(volissam_server_signature(), 'apache') !== false;
}
function volissam_server_is_nginx(): bool
{
    $sig = volissam_server_signature();
    // Inclut OpenResty (Nginx + Lua)
    return (strpos($sig, 'nginx') !== false || strpos($sig, 'openresty') !== false);
}

// ======= Serveur / Request helpers <<<<<

// ======= Time / Execution >>>>>

function volissam_maybe_extend_time(int $seconds = 300): void
{
    if (function_exists('set_time_limit')) {
        /* phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged */
        @set_time_limit($seconds);
    }
}

// ======= Time / Execution <<<<<

// ======= Host / HTTPS helpers >>>>>

function volissam_current_host(): string
{
    // nouveau : unslash + sanitize via le helper
    $host = volissam_server_value('HTTP_HOST');
    if ($host === '') return '';
    return strtolower(preg_replace('#:\d+$#', '', trim($host)));
}

function volissam_is_single_label(string $host): bool
{
    return ($host !== '' && strpos($host, '.') === false);
}
function volissam_host_is_ip(string $host): bool
{
    return (bool) filter_var($host, FILTER_VALIDATE_IP);
}

function volissam_is_localhost(): bool
{
    $host = volissam_current_host();
    $is_local =
        $host === 'localhost' || $host === '127.0.0.1' || $host === '::1' ||
        volissam_is_single_label($host) ||
        str_ends_with($host, '.local') || str_ends_with($host, '.localhost') ||
        str_ends_with($host, '.test') || str_ends_with($host, '.internal') ||
        str_ends_with($host, '.lan') || str_ends_with($host, '.home');
    return (bool) apply_filters('volissam_is_localhost', $is_local, $host);
}
function volissam_request_is_https(): bool
{
    if (is_ssl()) {
        return true;
    }

    // Apache/LiteSpeed
    $https = volissam_server_value('HTTPS', true);
    if ($https !== '' && $https !== 'off') {
        return true;
    }

    // Proxies / Load balancers
    if (volissam_server_value('HTTP_X_FORWARDED_PROTO', true) === 'https') {
        return true;
    }
    if (volissam_server_value('HTTP_X_FORWARDED_SSL', true) === 'on') {
        return true;
    }
    if (volissam_server_value('HTTP_X_FORWARDED_SCHEME', true) === 'https') {
        return true;
    }

    // Cloudflare (JSON {"scheme":"https"} ou fallback string)
    $cfv = volissam_server_value('HTTP_CF_VISITOR');
    if ($cfv !== '') {
        $decoded = json_decode($cfv, true);
        if (is_array($decoded) && ($decoded['scheme'] ?? '') === 'https') {
            return true;
        }
        if (stripos($cfv, '"https"') !== false) {
            return true;
        }
    }

    return false;
}

function volissam_wp_urls_are_https(): bool
{
    $home    = get_option('home');
    $siteurl = get_option('siteurl');
    return (stripos($home, 'https://') === 0 && stripos($siteurl, 'https://') === 0);
}

// ======= Host / HTTPS helpers <<<<<

// ======= SSL parsing helpers >>>>>

function volissam_parse_san_list(array $parsed): array
{
    $out = ['dns' => [], 'ip' => []];
    $ext = $parsed['extensions']['subjectAltName'] ?? '';
    if (! $ext) return $out;
    $parts = array_map('trim', explode(',', $ext));
    foreach ($parts as $p) {
        if (stripos($p, 'DNS:') === 0) $out['dns'][] = strtolower(trim(substr($p, 4)));
        elseif (stripos($p, 'IP Address:') === 0) $out['ip'][] = trim(substr($p, 11));
    }
    return $out;
}
function volissam_match_wildcard(string $host, string $pattern): bool
{
    if (strpos($pattern, '*.') !== 0) return false;
    $suffix = substr($pattern, 1);
    return str_ends_with($host, $suffix);
}
function volissam_hostname_matches_cert(string $host, array $parsed): bool
{
    if (volissam_host_is_ip($host)) {
        $san = volissam_parse_san_list($parsed);
        return in_array($host, $san['ip'], true);
    }
    $host = strtolower($host);
    $dn   = $parsed['subject'] ?? [];
    $cn   = strtolower($dn['CN'] ?? '');
    $san  = volissam_parse_san_list($parsed);
    foreach ($san['dns'] as $dns) {
        if ($dns === $host) return true;
        if (volissam_match_wildcard($host, $dns)) return true;
    }
    if ($cn) {
        if ($cn === $host) return true;
        if (volissam_match_wildcard($host, $cn)) return true;
    }
    return false;
}
function volissam_has_valid_ssl(): bool
{
    $host = volissam_current_host();
    if ($host === '') return false;
    if (volissam_is_localhost()) return false;

    // --- Étape 1 : si la requête actuelle est déjà HTTPS
    if (volissam_request_is_https()) {
        $ctx  = @stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'SNI_enabled' => true,
            'peer_name' => $host,
        ]]);
        $conn = @stream_socket_client("ssl://{$host}:443", $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $ctx);
        if (!$conn) return true; // best-effort
        $params = stream_context_get_params($conn);
        if (empty($params['options']['ssl']['peer_certificate'])) return true;
        $parsed = @openssl_x509_parse($params['options']['ssl']['peer_certificate']);
        if (!$parsed) return true;
        $now  = time();
        $from = $parsed['validFrom_time_t'] ?? 0;
        $to   = $parsed['validTo_time_t'] ?? 0;
        if ($now < $from || $now > $to) return false;
        return volissam_hostname_matches_cert($host, $parsed);
    }

    // --- Étape 2 : le site est encore en HTTP, test HTTPS distant
    $url = 'https://' . $host;
    $response = wp_remote_get($url, [
        'timeout'     => 5,
        'redirection' => 2,
        'sslverify'   => true, // on veut détecter un vrai certificat public
    ]);

    if (is_wp_error($response)) {
        return false;
    }

    $code = wp_remote_retrieve_response_code($response);
    if ($code >= 200 && $code < 400) {
        // SSL répond, même si WP est encore en HTTP
        return true;
    }

    return false;
}


// ======= SSL parsing helpers <<<<<

// ======= Polyfill >>>>>

// PHP 8 polyfill for str_ends_with (keeps Requires PHP 7.4 compatibility)
if (! function_exists('str_ends_with')) {
    function str_ends_with($haystack, $needle)
    {
        if ($needle === '') return true;
        $haystack = (string) $haystack;
        $needle   = (string) $needle;
        $len = strlen($needle);
        if ($len === 0) return true;
        if ($len > strlen($haystack)) return false;
        return substr($haystack, -$len) === $needle;
    }
}

// ======= Polyfill <<<<<