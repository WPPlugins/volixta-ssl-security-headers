<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) exit;

// ======= Flash notices & erreurs >>>>>

// --- Flash notices (persist across redirect) ---
function volissam_set_flash(string $type, string $text, array $action = []): void
{
    $payload = ['type' => $type, 'text' => $text];
    if ($action) {
        $payload['action'] = $action;
    }
    set_transient('volissam_flash_notice', $payload, 90);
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

function volissam_home_host(): string
{
    $host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
    $host = strtolower(rtrim(trim($host), '.'));
    return preg_match('/^[a-z0-9.-]+$/i', $host) ? $host : '';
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
    // Check WordPress' effective URLs rather than the raw wp_options values.
    // Constants such as WP_HOME / WP_SITEURL and URL filters are common on
    // managed hosting and may override database values that still use http://.
    $home    = (string) home_url('/');
    $siteurl = (string) site_url('/');

    $home_scheme = strtolower((string) wp_parse_url($home, PHP_URL_SCHEME));
    $site_scheme = strtolower((string) wp_parse_url($siteurl, PHP_URL_SCHEME));

    return ($home_scheme === 'https' && $site_scheme === 'https');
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
    $host = strtolower(rtrim(trim($host), '.'));
    $pattern = strtolower(rtrim(trim($pattern), '.'));
    if (strpos($pattern, '*.') !== 0) return false;

    // RFC-style TLS wildcard matching: *.example.com matches only one label
    // (www.example.com), never deeper names such as a.b.example.com.
    $suffix = substr($pattern, 2);
    if ($suffix === '' || ! str_ends_with($host, '.' . $suffix)) return false;

    $left = substr($host, 0, -1 * (strlen($suffix) + 1));
    return $left !== '' && strpos($left, '.') === false;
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
/**
 * Probe the canonical WordPress Home hostname on TCP/443 and validate the
 * certificate independently of the scheme currently used by WordPress.
 *
 * This is intentionally a real TLS handshake, not a check of is_ssl(). It
 * allows Volixta to discover a Hostinger/hPanel (or any other provider) SSL
 * certificate that is already installed while WordPress still uses http://.
 */
function volissam_probe_public_ssl(): array
{
    static $cached = null;
    if (is_array($cached)) return $cached;

    $cached = [
        'valid' => false,
        'reachable' => false,
        'error' => '',
        'info' => null,
    ];

    $host = volissam_home_host();
    if ($host === '' || volissam_host_is_ip($host) || volissam_is_localhost()) {
        $cached['error'] = 'The configured WordPress Home host is not a public DNS hostname.';
        return $cached;
    }

    $ctx = @stream_context_create(['ssl' => [
        'capture_peer_cert' => true,
        'SNI_enabled' => true,
        'peer_name' => $host,
        'verify_peer' => true,
        'verify_peer_name' => true,
        'allow_self_signed' => false,
    ]]);

    $errno = 0;
    $errstr = '';
    $conn = @stream_socket_client(
        'ssl://' . $host . ':443',
        $errno,
        $errstr,
        5,
        STREAM_CLIENT_CONNECT,
        $ctx
    );

    if (! $conn) {
        $cached['error'] = sanitize_text_field($errstr !== '' ? $errstr : 'TLS connection to port 443 failed.');
        return $cached;
    }

    $cached['reachable'] = true;
    $params = stream_context_get_params($conn);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS socket resource, not a filesystem handle.
    @fclose($conn);

    if (empty($params['options']['ssl']['peer_certificate'])) {
        $cached['error'] = 'The server completed a TLS connection but did not expose a peer certificate.';
        return $cached;
    }

    $parsed = @openssl_x509_parse($params['options']['ssl']['peer_certificate']);
    if (! is_array($parsed)) {
        $cached['error'] = 'The server certificate could not be parsed.';
        return $cached;
    }

    $now  = time();
    $from = (int) ($parsed['validFrom_time_t'] ?? 0);
    $to   = (int) ($parsed['validTo_time_t'] ?? 0);
    $issuerArr  = $parsed['issuer'] ?? [];
    $subjectArr = $parsed['subject'] ?? [];
    $issuer  = is_array($issuerArr) ? implode(', ', array_map('strval', $issuerArr)) : (string) $issuerArr;
    $subject = is_array($subjectArr) ? implode(', ', array_map('strval', $subjectArr)) : (string) $subjectArr;
    $hostname_match = volissam_hostname_matches_cert($host, $parsed);
    $currently_valid = $from > 0 && $to > 0 && $now >= $from && $now <= $to;

    $cached['valid'] = $currently_valid && $hostname_match;
    $cached['info'] = [
        'validFrom' => $from,
        'validTo' => $to,
        'daysRemaining' => ($to > $now) ? (int) floor(($to - $now) / 86400) : -1,
        'isCurrentlyValid' => $currently_valid,
        'hostnameMatch' => $hostname_match,
        'issuer' => $issuer,
        'subject' => $subject,
    ];

    if (! $cached['valid']) {
        $cached['error'] = ! $hostname_match
            ? 'The certificate served on port 443 does not match the WordPress Home hostname.'
            : 'The certificate served on port 443 is not currently valid.';
    }

    return $cached;
}

/**
 * Compare the certificate currently served by a public hostname on port 443
 * with an expected PEM certificate. This is used after hosting-panel installs
 * so Volixta never reports "installed" based only on an API success response.
 */
function volissam_tls_certificate_matches_expected(string $host, string $expected_pem, int $attempts = 3): array
{
    $result = [
        'match' => false,
        'reachable' => false,
        'error' => '',
        'expected_fingerprint' => '',
        'served_fingerprint' => '',
    ];

    $host = strtolower(trim($host, " \t\n\r\0\x0B."));
    if ($host === '' || volissam_host_is_ip($host) || ! function_exists('openssl_x509_fingerprint')) {
        $result['error'] = 'TLS fingerprint verification is unavailable for this hostname.';
        return $result;
    }

    $expected_cert = @openssl_x509_read($expected_pem);
    if (! $expected_cert) {
        $result['error'] = 'The expected certificate could not be parsed for TLS verification.';
        return $result;
    }

    $expected_fp = @openssl_x509_fingerprint($expected_cert, 'sha256');
    if (! is_string($expected_fp) || $expected_fp === '') {
        $result['error'] = 'The expected certificate fingerprint could not be calculated.';
        return $result;
    }
    $result['expected_fingerprint'] = strtolower(str_replace(':', '', $expected_fp));

    $attempts = max(1, min(5, $attempts));
    for ($attempt = 1; $attempt <= $attempts; $attempt++) {
        $ctx = @stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'SNI_enabled' => true,
            'peer_name' => $host,
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
        ]]);

        $errno = 0;
        $errstr = '';
        $conn = @stream_socket_client(
            'ssl://' . $host . ':443',
            $errno,
            $errstr,
            5,
            STREAM_CLIENT_CONNECT,
            $ctx
        );

        if ($conn) {
            $result['reachable'] = true;
            $params = stream_context_get_params($conn);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS socket resource, not a filesystem handle.
    @fclose($conn);
            $peer = $params['options']['ssl']['peer_certificate'] ?? null;
            if ($peer) {
                $served_fp = @openssl_x509_fingerprint($peer, 'sha256');
                if (is_string($served_fp) && $served_fp !== '') {
                    $result['served_fingerprint'] = strtolower(str_replace(':', '', $served_fp));
                    if (hash_equals($result['expected_fingerprint'], $result['served_fingerprint'])) {
                        $result['match'] = true;
                        $result['error'] = '';
                        return $result;
                    }
                    $result['error'] = 'The hosting panel accepted the certificate, but port 443 is still serving a different certificate.';
                } else {
                    $result['error'] = 'The certificate served on port 443 could not be fingerprinted.';
                }
            } else {
                $result['error'] = 'The TLS connection did not expose a peer certificate.';
            }
        } else {
            $result['error'] = sanitize_text_field($errstr !== '' ? $errstr : 'TLS verification on port 443 failed.');
        }

        if ($attempt < $attempts) {
            sleep(1);
        }
    }

    return $result;
}

function volissam_has_valid_ssl(): bool
{
    $probe = volissam_probe_public_ssl();
    return ! empty($probe['valid']);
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