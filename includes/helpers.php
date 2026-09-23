<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) exit;

// ======= Flash notices & erreurs >>>>>

// --- Flash notices (persist across redirect) ---
// Keep administrator notices isolated per user. A global transient lets one
// administrator consume another administrator's result/error after concurrent
// actions in wp-admin.
function volissam_delete_option_if_value(string $name, $expected): bool
{
    global $wpdb;
    if (! isset($wpdb->options) || $name === '') return false;

    $serialized = maybe_serialize($expected);
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Atomic compare-and-delete is required so the option is removed only if its value still matches the expected lock/state value.
    $deleted = $wpdb->query(
        $wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
            $name,
            $serialized
        )
    );

    if ((int) $deleted === 1) {
        wp_cache_delete($name, 'options');
        return true;
    }
    return false;
}

function volissam_user_transient_key(string $base): string
{
    $user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
    return $base . '_' . $user_id;
}

function volissam_set_flash(string $type, string $text, array $action = []): void
{
    $payload = ['type' => $type, 'text' => $text];
    if ($action) {
        $payload['action'] = $action;
    }
    set_transient(volissam_user_transient_key('volissam_flash_notice'), $payload, 90);
}
function volissam_get_flash(): ?array
{
    $key = volissam_user_transient_key('volissam_flash_notice');
    $n = get_transient($key);
    if ($n) delete_transient($key);
    return (is_array($n) && isset($n['type'], $n['text'])) ? $n : null;
}

// --- Last error store (for htaccess write) ---
function volissam_set_last_error(string $msg): void
{
    set_transient(volissam_user_transient_key('volissam_last_error'), $msg, 90);
}
function volissam_pop_last_error(): ?string
{
    $key = volissam_user_transient_key('volissam_last_error');
    $m = get_transient($key);
    if ($m) delete_transient($key);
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

function volissam_server_supports_htaccess(): bool
{
    $sig = volissam_server_signature();
    return strpos($sig, 'apache') !== false
        || strpos($sig, 'litespeed') !== false
        || strpos($sig, 'openlitespeed') !== false
        || strpos($sig, 'lsws') !== false;
}

/**
 * Server-wide SSL/configuration changes require network-level authority on
 * Multisite. A main-site Administrator is not automatically allowed to modify
 * network .htaccess, wp-config.php, ACME private material or hosting credentials.
 */
function volissam_can_manage_server_security(): bool
{
    return is_multisite()
        ? (is_main_site() && current_user_can('manage_network_options'))
        : current_user_can('manage_options');
}

/** Return true when a path is physically located inside the public document root. */
function volissam_path_is_inside_public_root(string $path): bool
{
    if ($path === '' || ! function_exists('volissam_acme_document_root')) return false;
    $real_path = realpath($path);
    $real_root = realpath(volissam_acme_document_root());
    if (! is_string($real_path) || ! is_string($real_root)) return false;
    $real_path = wp_normalize_path($real_path);
    $real_root = untrailingslashit(wp_normalize_path($real_root));
    return $real_path === $real_root || strpos($real_path, trailingslashit($real_root)) === 0;
}

/** Check whether an IPv4/IPv6 address belongs to an exact address or CIDR. */
function volissam_ip_matches_network(string $ip, string $network): bool
{
    $ip = trim($ip);
    $network = trim($network);
    if (! filter_var($ip, FILTER_VALIDATE_IP) || $network === '') return false;
    if (strpos($network, '/') === false) return hash_equals(strtolower($network), strtolower($ip));

    [$base, $prefix] = array_pad(explode('/', $network, 2), 2, '');
    if (! filter_var($base, FILTER_VALIDATE_IP) || ! ctype_digit((string) $prefix)) return false;
    $packed_ip = @inet_pton($ip);
    $packed_base = @inet_pton($base);
    if ($packed_ip === false || $packed_base === false || strlen($packed_ip) !== strlen($packed_base)) return false;
    $bits = strlen($packed_ip) * 8;
    $prefix = (int) $prefix;
    if ($prefix < 0 || $prefix > $bits) return false;

    $bytes = intdiv($prefix, 8);
    $remaining = $prefix % 8;
    if ($bytes > 0 && substr($packed_ip, 0, $bytes) !== substr($packed_base, 0, $bytes)) return false;
    if ($remaining === 0) return true;
    $mask = (0xFF << (8 - $remaining)) & 0xFF;
    return (ord($packed_ip[$bytes]) & $mask) === (ord($packed_base[$bytes]) & $mask);
}

/**
 * Return true only for globally routable unicast IP addresses suitable for
 * outbound security-sensitive connections. PHP's NO_PRIV/NO_RES flags leave
 * several special-use ranges (CGNAT, benchmark, documentation, multicast)
 * classified as public on supported PHP versions, so keep an explicit list.
 */
function volissam_ip_is_public_routable(string $ip): bool
{
    $ip = trim($ip);
    if (! filter_var($ip, FILTER_VALIDATE_IP)) return false;
    if (! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;

    $blocked_v4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
        '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
        '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    ];
    $blocked_v6 = [
        '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b:1::/48', '100::/64',
        '2001:10::/28', '2001:20::/28', '2001:db8::/32', 'fc00::/7',
        'fe80::/10', 'ff00::/8',
    ];
    $ranges = strpos($ip, ':') !== false ? $blocked_v6 : $blocked_v4;
    foreach ($ranges as $range) {
        if (volissam_ip_matches_network($ip, $range)) return false;
    }
    return true;
}

/** Only RFC1918/loopback/link-local style hops are implicitly trusted proxies. */
function volissam_ip_is_private_proxy_hop(string $ip): bool
{
    $ip = trim($ip);
    if (! filter_var($ip, FILTER_VALIDATE_IP)) return false;
    $ranges = strpos($ip, ':') !== false
        ? ['::1/128', 'fc00::/7', 'fe80::/10']
        : ['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'];
    foreach ($ranges as $range) {
        if (volissam_ip_matches_network($ip, $range)) return true;
    }
    return false;
}

function volissam_proxy_headers_present(): bool
{
    foreach (['HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SSL', 'HTTP_X_FORWARDED_SCHEME', 'HTTP_CF_VISITOR'] as $key) {
        if (volissam_server_value($key) !== '') return true;
    }
    return false;
}

/**
 * Trust forwarding headers only from an explicitly trusted reverse proxy or a
 * private/loopback hop. Public client-controlled forwarding headers are ignored.
 * Advanced hosting stacks may define VOLISSAM_TRUST_PROXY_HEADERS=true or add
 * exact IP/CIDR entries with the volissam_trusted_proxy_ips filter.
 */
function volissam_proxy_headers_are_trusted(): bool
{
    if (! volissam_proxy_headers_present()) return false;
    if (defined('VOLISSAM_TRUST_PROXY_HEADERS') && VOLISSAM_TRUST_PROXY_HEADERS === true) return true;

    $remote = volissam_server_value('REMOTE_ADDR');
    if ($remote === '' || ! filter_var($remote, FILTER_VALIDATE_IP)) return false;

    // Trust only genuine loopback/private/link-local proxy hops implicitly.
    // Special-use ranges such as CGNAT are deliberately not auto-trusted.
    if (volissam_ip_is_private_proxy_hop($remote)) return true;

    $trusted = apply_filters('volissam_trusted_proxy_ips', [], $remote);
    if (! is_array($trusted)) return false;
    foreach (array_slice($trusted, 0, 128) as $network) {
        if (is_string($network) && volissam_ip_matches_network($remote, $network)) return true;
    }
    return false;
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
    $authority = trim(volissam_server_value('HTTP_HOST'));
    if ($authority === '') return '';
    $host = (string) wp_parse_url('http://' . $authority, PHP_URL_HOST);
    $host = strtolower(rtrim(trim($host, "[] \t\n\r\0\x0B"), '.'));
    if ($host === '') return '';
    if (filter_var($host, FILTER_VALIDATE_IP)) return $host;
    return preg_match('/^[a-z0-9.-]+$/i', $host) ? $host : '';
}

function volissam_home_host(): string
{
    $host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
    $host = strtolower(rtrim(trim($host, "[] \t\n\r\0\x0B"), '.'));
    if ($host === '') return '';
    if (filter_var($host, FILTER_VALIDATE_IP)) return $host;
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
    // Security decisions must not be driven by the client-controlled Host
    // header. Prefer WordPress' canonical Home URL and use HTTP_HOST only as a
    // fallback for incomplete/local bootstrap configurations.
    $host = volissam_home_host();
    // Never fall back to the client-controlled Host header for a security
    // decision. An incomplete canonical WordPress host fails closed as local.
    if ($host === '') {
        return (bool) apply_filters('volissam_is_localhost', true, '');
    }

    $non_public_ip = false;
    if ($host !== '' && filter_var($host, FILTER_VALIDATE_IP)) {
        $non_public_ip = ! volissam_ip_is_public_routable($host);
    }

    $is_local =
        $host === 'localhost' || $host === '127.0.0.1' || $host === '::1' ||
        $non_public_ip ||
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

    // Reverse-proxy headers are accepted only from a trusted proxy hop. This
    // prevents a direct HTTP client from spoofing X-Forwarded-Proto/CF-Visitor
    // and bypassing Volixta's HTTPS redirect decision.
    if (volissam_proxy_headers_are_trusted()) {
        if (volissam_server_value('HTTP_X_FORWARDED_PROTO', true) === 'https') return true;
        if (volissam_server_value('HTTP_X_FORWARDED_SSL', true) === 'on') return true;
        if (volissam_server_value('HTTP_X_FORWARDED_SCHEME', true) === 'https') return true;

        $cfv = volissam_server_value('HTTP_CF_VISITOR');
        if ($cfv !== '') {
            $decoded = json_decode($cfv, true);
            if (is_array($decoded) && ($decoded['scheme'] ?? '') === 'https') return true;
            if (stripos($cfv, '"https"') !== false) return true;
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
    // Modern TLS identity matching uses DNS SAN whenever SAN entries exist.
    // Fall back to the legacy Common Name only for certificates that contain
    // no DNS SAN at all.
    if (empty($san['dns']) && $cn) {
        if ($cn === $host) return true;
        if (volissam_match_wildcard($host, $cn)) return true;
    }
    return false;
}
/** Resolve a hostname and return only publicly routable IPv4/IPv6 addresses. */
function volissam_resolve_public_ips(string $host): array
{
    $host = strtolower(rtrim(trim($host), '.'));
    if ($host === '') return [];

    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return volissam_ip_is_public_routable($host) ? [$host] : [];
    }

    if (! preg_match('/^[a-z0-9.-]+$/i', $host)) return [];

    $ips = [];
    if (function_exists('dns_get_record')) {
        if (defined('DNS_A')) {
            $records = @dns_get_record($host, DNS_A);
            if (is_array($records)) {
                foreach ($records as $record) {
                    if (! empty($record['ip'])) $ips[] = (string) $record['ip'];
                }
            }
        }
        if (defined('DNS_AAAA')) {
            $records = @dns_get_record($host, DNS_AAAA);
            if (is_array($records)) {
                foreach ($records as $record) {
                    if (! empty($record['ipv6'])) $ips[] = (string) $record['ipv6'];
                }
            }
        }
    }

    // Fallback for hosts/resolvers where dns_get_record() is unavailable or
    // returns no A/AAAA records (for example through a CNAME-only response).
    if (empty($ips) && function_exists('gethostbynamel')) {
        $resolved = @gethostbynamel($host);
        if (is_array($resolved)) $ips = array_merge($ips, $resolved);
    }

    $public = [];
    $unique_ips = array_unique(array_map('strval', $ips));
    foreach ($unique_ips as $ip) {
        // Security-sensitive callers must not silently ignore a private or
        // reserved address returned alongside a public one. Mixed answers are
        // ambiguous and can enable rebinding/split-horizon surprises.
        if (! volissam_ip_is_public_routable($ip)) return [];
        $public[] = $ip;
    }
    return array_slice($public, 0, 8);
}

/** Build a stream_socket_client target from a validated IP and TLS port. */
function volissam_tls_socket_target(string $ip, int $port): string
{
    $port = max(1, min(65535, $port));
    $address = strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip;
    return 'ssl://' . $address . ':' . $port;
}

/** Return the host/port WordPress would target after changing a URL to HTTPS. */
function volissam_https_endpoint_for_url(string $url): array
{
    $parts = wp_parse_url($url);
    if (! is_array($parts)) return ['host' => '', 'port' => 443];
    $host = strtolower(rtrim(trim((string) ($parts['host'] ?? '')), '.'));
    $port = isset($parts['port']) ? (int) $parts['port'] : 443;
    // Explicit :80 on an HTTP URL is the normal HTTP default and must not be
    // carried into a default HTTPS activation. Non-standard ports are preserved.
    if (strtolower((string) ($parts['scheme'] ?? '')) === 'http' && $port === 80) $port = 443;
    if ($port < 1 || $port > 65535) $port = 443;
    return ['host' => $host, 'port' => $port];
}

/**
 * Probe a specific public hostname/port with a real TLS handshake. DNS is
 * resolved first and the socket connects to the validated public IP directly,
 * while peer_name keeps SNI/hostname verification bound to the original host.
 * This avoids a second hostname lookup during the socket connection.
 */
function volissam_probe_ssl_host(string $host, int $port = 443): array
{
    static $cache = [];

    $host = strtolower(rtrim(trim($host), '.'));
    $port = max(1, min(65535, $port));
    $cache_key = $host . ':' . $port;
    if (isset($cache[$cache_key]) && is_array($cache[$cache_key])) return $cache[$cache_key];

    $result = [
        'valid' => false,
        'reachable' => false,
        'error' => '',
        'info' => null,
    ];

    if ($host === '' || volissam_host_is_ip($host) || ! preg_match('/^[a-z0-9.-]+$/i', $host)) {
        $result['error'] = 'The configured hostname is not a public DNS hostname.';
        return $cache[$cache_key] = $result;
    }

    $ips = volissam_resolve_public_ips($host);
    if (empty($ips)) {
        $result['error'] = 'The configured hostname did not resolve to a public IP address.';
        return $cache[$cache_key] = $result;
    }

    $last_error = '';
    foreach ($ips as $ip) {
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
            volissam_tls_socket_target($ip, $port),
            $errno,
            $errstr,
            5,
            STREAM_CLIENT_CONNECT,
            $ctx
        );

        if (! $conn) {
            $last_error = sanitize_text_field($errstr !== '' ? $errstr : 'TLS connection failed.');
            continue;
        }

        $result['reachable'] = true;
        $params = stream_context_get_params($conn);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS socket resource, not a filesystem handle.
        @fclose($conn);

        if (empty($params['options']['ssl']['peer_certificate'])) {
            $last_error = 'The server completed a TLS connection but did not expose a peer certificate.';
            continue;
        }

        $parsed = @openssl_x509_parse($params['options']['ssl']['peer_certificate']);
        if (! is_array($parsed)) {
            $last_error = 'The server certificate could not be parsed.';
            continue;
        }

        $now  = time();
        $from = (int) ($parsed['validFrom_time_t'] ?? 0);
        $to   = (int) ($parsed['validTo_time_t'] ?? 0);
        $issuer_arr  = $parsed['issuer'] ?? [];
        $subject_arr = $parsed['subject'] ?? [];
        $issuer  = is_array($issuer_arr) ? implode(', ', array_map('strval', $issuer_arr)) : (string) $issuer_arr;
        $subject = is_array($subject_arr) ? implode(', ', array_map('strval', $subject_arr)) : (string) $subject_arr;
        $hostname_match = volissam_hostname_matches_cert($host, $parsed);
        $currently_valid = $from > 0 && $to > 0 && $now >= $from && $now <= $to;

        $candidate = $result;
        $candidate['valid'] = $currently_valid && $hostname_match;
        $candidate['info'] = [
            'validFrom' => $from,
            'validTo' => $to,
            'daysRemaining' => ($to > $now) ? (int) floor(($to - $now) / 86400) : -1,
            'isCurrentlyValid' => $currently_valid,
            'hostnameMatch' => $hostname_match,
            'issuer' => $issuer,
            'subject' => $subject,
            'ip' => $ip,
            'port' => $port,
        ];

        if ($candidate['valid']) {
            $candidate['error'] = '';
            return $cache[$cache_key] = $candidate;
        }

        $candidate['error'] = ! $hostname_match
            ? sprintf('The certificate served on port %d does not match the configured hostname.', $port)
            : sprintf('The certificate served on port %d is not currently valid.', $port);
        $result = $candidate;
        $last_error = $candidate['error'];
    }

    $result['error'] = $last_error !== ''
        ? $last_error
        : sprintf('TLS connection to port %d failed.', $port);
    return $cache[$cache_key] = $result;
}

/** Probe the effective WordPress Home HTTPS endpoint. */
function volissam_probe_public_ssl(): array
{
    $endpoint = volissam_https_endpoint_for_url((string) home_url('/'));
    $host = (string) ($endpoint['host'] ?? '');
    if ($host === '' || volissam_is_localhost()) {
        return [
            'valid' => false,
            'reachable' => false,
            'error' => 'The configured WordPress Home host is not a public DNS hostname.',
            'info' => null,
        ];
    }
    return volissam_probe_ssl_host($host, (int) ($endpoint['port'] ?? 443));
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
    if ($host === '' || volissam_host_is_ip($host) || ! preg_match('/^[a-z0-9.-]+$/i', $host) || ! function_exists('openssl_x509_fingerprint')) {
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
        $ips = volissam_resolve_public_ips($host);
        if (empty($ips)) {
            $result['error'] = 'The hostname did not resolve to a public IP address for TLS verification.';
        } else {
            foreach ($ips as $ip) {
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
                    volissam_tls_socket_target($ip, 443),
                    $errno,
                    $errstr,
                    5,
                    STREAM_CLIENT_CONNECT,
                    $ctx
                );

                if (! $conn) {
                    $result['error'] = sanitize_text_field($errstr !== '' ? $errstr : 'TLS verification on port 443 failed.');
                    continue;
                }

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
            }
        }

        if ($attempt < $attempts) sleep(1);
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