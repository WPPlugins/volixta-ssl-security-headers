<?php
/**
 * Browser/session security helpers for Volixta.
 *
 * - Secure + HttpOnly + SameSite=Lax PHP session cookies.
 * - Secure WordPress authentication cookies on confirmed HTTPS sites.
 * - CSP Report-Only monitoring and a privacy-conscious local report collector.
 * - Exact, backed-up wp-config.php marker management for early PHP session settings.
 */

if (! defined('ABSPATH')) exit;

/** Return true when HTTPS is safe enough for cookie hardening. */
function volissam_secure_cookies_https_ready(bool $strict = false): bool
{
    if (! function_exists('volissam_request_is_https') || ! function_exists('volissam_wp_urls_are_https')) {
        return false;
    }

    $request_https = volissam_request_is_https();
    $wp_https      = volissam_wp_urls_are_https();
    if (! $request_https || ! $wp_https) {
        return false;
    }

    if (! $strict) {
        // Enabling the feature is protected by a strict public-certificate check.
        // Runtime enforcement must stay lightweight and must not open a TLS socket
        // on every frontend request.
        return true;
    }

    if (function_exists('volissam_is_localhost') && volissam_is_localhost()) {
        return true;
    }

    return function_exists('volissam_has_valid_ssl') && volissam_has_valid_ssl();
}

function volissam_secure_cookies_enabled(): bool
{
    return (bool) get_option(VOLISSAM_OPT_SECURE_COOKIES, false);
}

/** Apply PHP session settings for sessions started after Volixta loads. */
function volissam_apply_runtime_secure_cookie_settings(): void
{
    if (! volissam_secure_cookies_enabled() || ! volissam_secure_cookies_https_ready(false)) {
        return;
    }

    // PHP 7.4+ is required by the plugin, so SameSite is available.
    // Suppress warnings on hosting where a directive is locked at PHP_INI_SYSTEM/PERDIR.
    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- runtime fallback for hosts where persistent wp-config.php settings are unavailable.
    @ini_set('session.cookie_secure', '1');
    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- runtime fallback for hosts where persistent wp-config.php settings are unavailable.
    @ini_set('session.cookie_httponly', '1');
    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- runtime fallback for hosts where persistent wp-config.php settings are unavailable.
    @ini_set('session.use_only_cookies', '1');
    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- runtime fallback for hosts where persistent wp-config.php settings are unavailable.
    @ini_set('session.cookie_samesite', 'Lax');
}
add_action('plugins_loaded', 'volissam_apply_runtime_secure_cookie_settings', 1);

/** Force WordPress auth cookies to Secure only after the administrator enabled protection. */
function volissam_force_secure_auth_cookie($secure, $user_id = 0)
{
    if (volissam_secure_cookies_enabled() && volissam_secure_cookies_https_ready(false)) {
        return true;
    }
    return $secure;
}
add_filter('secure_auth_cookie', 'volissam_force_secure_auth_cookie', 99, 2);

/** Force the WordPress logged-in cookie to Secure on confirmed HTTPS requests. */
function volissam_force_secure_logged_in_cookie($secure_logged_in_cookie, $user_id = 0, $secure = false)
{
    if (volissam_secure_cookies_enabled() && volissam_secure_cookies_https_ready(false)) {
        return true;
    }
    return $secure_logged_in_cookie;
}
add_filter('secure_logged_in_cookie', 'volissam_force_secure_logged_in_cookie', 99, 3);

/** Standard WordPress wp-config.php locations. */
function volissam_wpconfig_path(): string
{
    $inside = trailingslashit(ABSPATH) . 'wp-config.php';
    if (is_file($inside) && ! is_link($inside)) {
        return $inside;
    }

    $root   = rtrim(wp_normalize_path(ABSPATH), '/');
    $parent = dirname($root) . '/wp-config.php';
    if (is_file($parent) && ! is_link($parent)) {
        return $parent;
    }

    return '';
}

function volissam_wpconfig_cookie_lines(): array
{
    return [
        "@ini_set('session.cookie_httponly', '1');",
        "@ini_set('session.cookie_secure', '1');",
        "@ini_set('session.use_only_cookies', '1');",
        "@ini_set('session.cookie_samesite', 'Lax');",
    ];
}

/** Stream the current wp-config.php directly to an authorized administrator.
 * No server-side backup copy is created.
 */
function volissam_stream_wpconfig_download(): void
{
    if (! current_user_can('manage_options')) {
        wp_die(esc_html__('You are not allowed to download this file.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }

    $file = volissam_wpconfig_path();
    if ($file === '' || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) {
        wp_die(esc_html__('Volixta could not read wp-config.php safely.', 'volixta-ssl-security-headers'), '', ['response' => 500]);
    }

    $contents = volissam_fs_get_contents($file);
    if ($contents === false || $contents === '') {
        wp_die(esc_html__('Volixta could not read wp-config.php safely.', 'volixta-ssl-security-headers'), '', ['response' => 500]);
    }

    // Record only that this administrator downloaded a backup recently.
    // The wp-config.php contents are never stored by Volixta.
    set_transient('volissam_wpconfig_downloaded_' . get_current_user_id(), time(), 30 * MINUTE_IN_SECONDS);

    while (ob_get_level()) {
        ob_end_clean();
    }

    nocache_headers();
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="wp-config-volixta-backup-' . gmdate('Ymd-His') . '.php"');
    header('Content-Length: ' . strlen($contents));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    echo $contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- intentional authenticated file download.
    exit;
}

function volissam_wpconfig_backup_downloaded_recently(): bool
{
    if (! is_user_logged_in()) return false;
    return (bool) get_transient('volissam_wpconfig_downloaded_' . get_current_user_id());
}

/** Remove legacy wp-config.php backup files created by Volixta 1.3.0/1.3.1. */
function volissam_cleanup_legacy_wpconfig_backups(): void
{
    if (get_option('volissam_wpconfig_backup_cleanup_132', false)) return;

    // Inspect only already-existing historical backup locations. Do not create a
    // backup directory merely to perform migration cleanup.
    $dirs = [];
    if (function_exists('volissam_htaccess_path')) {
        $htaccess = volissam_htaccess_path();
        $docroot  = dirname($htaccess);
        $parent   = dirname($docroot);
        if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
            $dirs[] = trailingslashit($parent) . '.volixta-backups';
        }
    }
    if (defined('WP_CONTENT_DIR')) {
        $dirs[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';
    }

    foreach (array_unique($dirs) as $dir) {
        if (! is_dir($dir) || is_link($dir)) continue;
        foreach (['wpconfig-auto-*.txt', 'wpconfig-uninstall-*.txt'] as $pattern) {
            foreach (@glob(trailingslashit($dir) . $pattern, GLOB_NOSORT) ?: [] as $legacy) {
                if (is_file($legacy) && ! is_link($legacy)) {
                    wp_delete_file($legacy);
                }
            }
        }
    }

    delete_option('volissam_wpconfig_safety_backup');
    update_option('volissam_wpconfig_backup_cleanup_132', 1, false);
}
add_action('admin_init', 'volissam_cleanup_legacy_wpconfig_backups', 2);

/**
 * Atomically replace wp-config.php after verifying the source snapshot twice.
 * The exact replacement is verified afterward. Volixta never stores wp-config.php backups server-side.
 */
function volissam_atomic_replace_wpconfig(string $file, string $snapshot, string $replacement): bool
{
    $lock = function_exists('volissam_fs_acquire_path_lock')
        ? volissam_fs_acquire_path_lock($file, 'volixta-wpconfig')
        : false;
    if (! is_resource($lock)) {
        volissam_set_last_error('Volixta could not acquire its wp-config.php safety lock. No configuration file changes were made.');
        return false;
    }

    try {
        if (! function_exists('volissam_fs_marker_only_replacement_is_safe')
            || ! volissam_fs_marker_only_replacement_is_safe($snapshot, $replacement, VOLISSAM_WPCONFIG_COOKIE_MARKER)) {
            volissam_set_last_error('Volixta refused the wp-config.php update because bytes outside its managed block were not preserved exactly.');
            return false;
        }

        if ($file === '' || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file)) {
            volissam_set_last_error('wp-config.php is not a readable/writable regular file. Runtime cookie protection can still be used.');
            return false;
        }

        $dir = dirname($file);
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) {
            volissam_set_last_error('The wp-config.php directory is not writable. Runtime cookie protection can still be used.');
            return false;
        }

        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $snapshot), hash('sha256', $current))) {
            volissam_set_last_error('wp-config.php changed while Volixta was preparing the update. No configuration file changes were made.');
            return false;
        }

        $tmp  = trailingslashit($dir) . '.volixta-wpconfig-' . wp_generate_password(12, false, false) . '.tmp';
        $mode = @fileperms($file) & 0777;
        if (! $mode) $mode = 0640;

        // Exclusive creation prevents even an unlikely temporary-path collision
        // from replacing an existing file.
        if (! volissam_fs_create_or_verify_exact($tmp, $replacement, $mode)) {
            volissam_set_last_error('Volixta could not create the temporary wp-config.php file safely. The original file was not changed.');
            return false;
        }
        $tmp_contents = volissam_fs_get_contents($tmp);
        if ($tmp_contents === false || ! hash_equals(hash('sha256', $replacement), hash('sha256', $tmp_contents))) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('The temporary wp-config.php content could not be verified. The original file was not changed.');
            return false;
        }

        $orig_owner = @fileowner($file);
        $tmp_owner  = @fileowner($tmp);
        if ($orig_owner !== false && $tmp_owner !== false && $orig_owner !== $tmp_owner) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('Volixta refused the wp-config.php update because file ownership could not be preserved.');
            return false;
        }
        $orig_group = @filegroup($file);
        $tmp_group  = @filegroup($tmp);
        if ($orig_group !== false && $tmp_group !== false && $orig_group !== $tmp_group) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('Volixta refused the wp-config.php update because the file group could not be preserved.');
            return false;
        }

        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $snapshot), hash('sha256', $current))) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('wp-config.php changed before the final write. Volixta preserved the newer configuration.');
            return false;
        }

        if (! volissam_fs_atomic_replace_existing_no_delete($tmp, $file)) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('The atomic wp-config.php replacement failed. The original file was left in place.');
            return false;
        }

        clearstatcache(true, $file);
        $final = volissam_fs_get_contents($file);
        if ($final === false || ! hash_equals(hash('sha256', $replacement), hash('sha256', $final))) {
            volissam_set_last_error('wp-config.php post-write verification did not match the prepared content. Volixta did not perform a second overwrite.');
            return false;
        }

        return true;
    } finally {
        volissam_fs_release_path_lock($lock);
    }
}

/** Add/update only the Volixta secure-cookie block inside wp-config.php. */
function volissam_wpconfig_enable_secure_cookies(): bool
{
    $file = volissam_wpconfig_path();
    if ($file === '' || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file)) {
        volissam_set_last_error('wp-config.php is not writable. Volixta will use runtime cookie hardening instead.');
        return false;
    }

    $original = volissam_fs_get_contents($file);
    if ($original === false || $original === '') {
        volissam_set_last_error('Volixta could not read wp-config.php. No configuration file changes were made.');
        return false;
    }

    $loc = volissam_locate_marker_block($original, VOLISSAM_WPCONFIG_COOKIE_MARKER);
    if (is_wp_error($loc)) {
        volissam_set_last_error($loc->get_error_message());
        return false;
    }

    $eol   = strpos($original, "\r\n") !== false ? "\r\n" : "\n";
    $block = volissam_build_marker_block(VOLISSAM_WPCONFIG_COOKIE_MARKER, volissam_wpconfig_cookie_lines(), $eol);
    if ($block === null) {
        volissam_set_last_error('Volixta could not build the secure-cookie wp-config.php block.');
        return false;
    }

    if (! empty($loc['found'])) {
        $prefix      = substr($original, 0, (int) $loc['start']);
        $suffix      = substr($original, (int) $loc['end']);
        $replacement = $prefix . $block . $suffix;
        // Exact invariant: everything outside Volixta's block stays byte-for-byte identical.
        if ($prefix . $suffix !== substr($original, 0, (int) $loc['start']) . substr($original, (int) $loc['end'])) {
            volissam_set_last_error('wp-config.php unrelated-content verification failed. No changes were made.');
            return false;
        }
    } else {
        // Place the static ini_set block immediately after the PHP opening tag so
        // it runs before plugins can start a PHP session. Never append after a
        // possible closing tag.
        if (! preg_match('/\A(?:\xEF\xBB\xBF)?<\?php(?:[ \t]*\r\n|[ \t]*\n|[ \t]*\r)?/', $original, $match)) {
            volissam_set_last_error('Volixta could not identify a safe PHP opening point in wp-config.php. Runtime cookie protection will be used instead.');
            return false;
        }
        $insert_at   = strlen((string) $match[0]);
        $prefix      = substr($original, 0, $insert_at);
        $suffix      = substr($original, $insert_at);
        $separator   = ($prefix !== '' && ! preg_match('/(?:\r\n|\r|\n)$/', $prefix)) ? $eol : '';
        $replacement = $prefix . $separator . $block . $suffix;
        $suffix_preserved = ($suffix === '') ? true : (substr($replacement, -strlen($suffix)) === $suffix);
        if (substr($replacement, 0, strlen($prefix)) !== $prefix || ! $suffix_preserved) {
            volissam_set_last_error('wp-config.php preservation verification failed. No changes were made.');
            return false;
        }
    }

    return volissam_atomic_replace_wpconfig($file, $original, $replacement);
}

/** Remove only Volixta's secure-cookie block from wp-config.php. */
function volissam_wpconfig_disable_secure_cookies(): bool
{
    $file = volissam_wpconfig_path();
    if ($file === '') return true;
    if (is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) {
        volissam_set_last_error('wp-config.php cannot be read safely, so Volixta could not verify whether its persistent cookie block exists.');
        return false;
    }

    $original = volissam_fs_get_contents($file);
    if ($original === false) return false;
    $loc = volissam_locate_marker_block($original, VOLISSAM_WPCONFIG_COOKIE_MARKER);
    if (is_wp_error($loc)) {
        volissam_set_last_error($loc->get_error_message());
        return false;
    }
    if (empty($loc['found'])) return true; // Runtime fallback: nothing persistent to remove.
    if (! volissam_fs_is_writable($file)) {
        volissam_set_last_error('wp-config.php contains the Volixta cookie block but is not writable, so it could not be removed safely.');
        return false;
    }

    $prefix      = substr($original, 0, (int) $loc['start']);
    $suffix      = substr($original, (int) $loc['end']);
    $replacement = $prefix . $suffix;
    return volissam_atomic_replace_wpconfig($file, $original, $replacement);
}

function volissam_wpconfig_secure_cookie_block_present(): bool
{
    $file = volissam_wpconfig_path();
    if ($file === '' || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) return false;
    $contents = volissam_fs_get_contents($file);
    if ($contents === false) return false;
    $loc = volissam_locate_marker_block($contents, VOLISSAM_WPCONFIG_COOKIE_MARKER);
    return is_array($loc) && ! empty($loc['found']);
}

/** Human-readable status for the Secure Cookies UI. */
function volissam_secure_cookie_status(): array
{
    $secure     = (string) ini_get('session.cookie_secure');
    $httponly   = (string) ini_get('session.cookie_httponly');
    $only       = (string) ini_get('session.use_only_cookies');
    $samesite   = trim((string) ini_get('session.cookie_samesite'));
    $enabled    = volissam_secure_cookies_enabled();
    $wpconfig   = volissam_wpconfig_secure_cookie_block_present();

    $as_bool = static function ($value): bool {
        $value = strtolower(trim((string) $value));
        return in_array($value, ['1', 'on', 'yes', 'true'], true);
    };

    return [
        'enabled'              => $enabled,
        'https_ready'          => volissam_secure_cookies_https_ready(false),
        // On HTTPS, WordPress core already marks authentication cookies Secure;
        // enabling Volixta additionally forces that behavior through the core filters.
        'wp_auth_secure'       => volissam_secure_cookies_https_ready(false),
        'wp_auth_forced'       => $enabled && volissam_secure_cookies_https_ready(false),
        'wp_auth_httponly'     => true, // WordPress core sets HttpOnly on auth/logged-in cookies.
        'php_secure'           => $as_bool($secure),
        'php_httponly'         => $as_bool($httponly),
        'php_only_cookies'     => $as_bool($only),
        'php_samesite'         => $samesite !== '' ? $samesite : 'Not set',
        'wpconfig_managed'     => $wpconfig,
        'runtime_fallback'     => $enabled && ! $wpconfig,
        'session_active'       => function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE,
    ];
}

/** Default Report-Only policy: intentionally strict because it does not enforce. */
function volissam_default_csp_report_only_policy(): string
{
    return "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; media-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";
}

function volissam_csp_reporting_enabled(): bool
{
    return (bool) get_option(VOLISSAM_OPT_CSP_REPORTING, false);
}

function volissam_csp_report_endpoint(): string
{
    return esc_url_raw(rest_url('volixta/v1/csp-report'));
}

/** Append local reporting directives without replacing the administrator's policy. */
function volissam_effective_header_value(string $name, string $value): string
{
    $value = trim($value);
    if (! volissam_csp_reporting_enabled()) return $value;

    if (in_array($name, ['Content-Security-Policy', 'Content-Security-Policy-Report-Only'], true)) {
        $endpoint = volissam_csp_report_endpoint();
        if ($endpoint !== '') {
            if (! preg_match('/(?:^|;)\s*report-uri\s+/i', $value)) {
                $value = rtrim($value, " \t\n\r\0\x0B;") . '; report-uri ' . $endpoint;
            }
            if (! preg_match('/(?:^|;)\s*report-to\s+/i', $value)) {
                $value = rtrim($value, " \t\n\r\0\x0B;") . '; report-to volixta';
            }
        }
    }

    return $value;
}

function volissam_reporting_endpoints_header_value(): string
{
    if (! volissam_csp_reporting_enabled()) return '';
    $endpoint = volissam_csp_report_endpoint();
    return $endpoint !== '' ? 'volixta="' . str_replace('"', '', $endpoint) . '"' : '';
}

/** Privacy-conscious CSP report storage. No raw IP address is persisted. */
function volissam_csp_reports_get(): array
{
    $reports = get_option(VOLISSAM_OPT_CSP_REPORTS, []);
    return is_array($reports) ? $reports : [];
}

function volissam_csp_reports_store(array $report): void
{
    $reports = volissam_csp_reports_get();
    array_unshift($reports, $report);
    $reports = array_slice($reports, 0, 100);

    if (get_option(VOLISSAM_OPT_CSP_REPORTS, null) === null) {
        add_option(VOLISSAM_OPT_CSP_REPORTS, $reports, '', false);
    } else {
        update_option(VOLISSAM_OPT_CSP_REPORTS, $reports, false);
    }
}

function volissam_csp_report_text($value, int $max = 500): string
{
    if (is_array($value) || is_object($value)) return '';
    $value = sanitize_text_field((string) $value);
    return function_exists('mb_substr') ? mb_substr($value, 0, $max) : substr($value, 0, $max);
}

/** Remove query strings/fragments from report URLs so tokens are not persisted. */
function volissam_csp_report_uri($value): string
{
    $value = volissam_csp_report_text($value, 700);
    if ($value === '') return '';

    if (preg_match('#^https?://#i', $value)) {
        $parts = wp_parse_url($value);
        if (! is_array($parts) || empty($parts['host'])) return '';
        $scheme = strtolower((string) ($parts['scheme'] ?? 'https'));
        $host   = strtolower((string) $parts['host']);
        $port   = isset($parts['port']) ? ':' . absint($parts['port']) : '';
        $path   = isset($parts['path']) ? (string) $parts['path'] : '/';
        return volissam_csp_report_text($scheme . '://' . $host . $port . $path, 700);
    }

    // Avoid persisting data:/blob: payloads. The scheme itself is enough for CSP diagnostics.
    if (preg_match('#^(data|blob):#i', $value, $m)) {
        return strtolower((string) $m[1]) . ':';
    }

    return volissam_csp_report_text($value, 120);
}

function volissam_normalize_csp_report(array $payload): ?array
{
    // Legacy application/csp-report format.
    if (isset($payload['csp-report']) && is_array($payload['csp-report'])) {
        $body = $payload['csp-report'];
        return [
            'time'      => time(),
            'document'  => volissam_csp_report_uri($body['document-uri'] ?? $body['documentURL'] ?? ''),
            'blocked'   => volissam_csp_report_uri($body['blocked-uri'] ?? $body['blockedURL'] ?? ''),
            'directive' => volissam_csp_report_text($body['effective-directive'] ?? $body['violated-directive'] ?? ''),
            'source'    => volissam_csp_report_uri($body['source-file'] ?? $body['sourceFile'] ?? ''),
            'line'      => absint($body['line-number'] ?? $body['lineNumber'] ?? 0),
            'column'    => absint($body['column-number'] ?? $body['columnNumber'] ?? 0),
            'status'    => absint($body['status-code'] ?? $body['statusCode'] ?? 0),
            'disposition' => volissam_csp_report_text($body['disposition'] ?? 'report'),
        ];
    }

    // Reporting API item body.
    if (($payload['type'] ?? '') === 'csp-violation' && isset($payload['body']) && is_array($payload['body'])) {
        $body = $payload['body'];
        return [
            'time'      => time(),
            'document'  => volissam_csp_report_uri($payload['url'] ?? $body['documentURL'] ?? ''),
            'blocked'   => volissam_csp_report_uri($body['blockedURL'] ?? ''),
            'directive' => volissam_csp_report_text($body['effectiveDirective'] ?? ''),
            'source'    => volissam_csp_report_uri($body['sourceFile'] ?? ''),
            'line'      => absint($body['lineNumber'] ?? 0),
            'column'    => absint($body['columnNumber'] ?? 0),
            'status'    => absint($body['statusCode'] ?? 0),
            'disposition' => volissam_csp_report_text($body['disposition'] ?? 'report'),
        ];
    }

    return null;
}

function volissam_csp_report_rate_limited(): bool
{
    $ip = function_exists('volissam_server_value') ? volissam_server_value('REMOTE_ADDR') : '';
    if ($ip === '') return false;
    $key = 'volissam_csp_rl_' . substr(hash_hmac('sha256', $ip, wp_salt('nonce')), 0, 24);
    $count = (int) get_transient($key);
    if ($count >= 60) return true;
    set_transient($key, $count + 1, MINUTE_IN_SECONDS);
    return false;
}

function volissam_receive_csp_report(WP_REST_Request $request)
{
    if (! volissam_csp_reporting_enabled()) {
        return new WP_REST_Response(null, 204);
    }
    if (volissam_csp_report_rate_limited()) {
        return new WP_REST_Response(null, 204);
    }

    $raw = (string) $request->get_body();
    if ($raw === '' || strlen($raw) > 65536) {
        return new WP_REST_Response(null, 204);
    }

    $decoded = json_decode($raw, true);
    if (! is_array($decoded)) {
        return new WP_REST_Response(null, 204);
    }

    $is_list = ($decoded === []) || array_keys($decoded) === range(0, count($decoded) - 1);
    $items = $is_list ? $decoded : [$decoded];
    foreach (array_slice($items, 0, 10) as $item) {
        if (! is_array($item)) continue;
        $report = volissam_normalize_csp_report($item);
        if ($report === null || ($report['directive'] === '' && $report['blocked'] === '')) {
            continue;
        }

        // Do not let arbitrary third-party POSTs pollute the local diagnostic log.
        // Accept only reports that explicitly identify this site's HTTP(S) document URL.
        if ($report['document'] === '' || ! preg_match('#^https?://#i', $report['document'])) {
            continue;
        }
        $report_host = strtolower((string) wp_parse_url($report['document'], PHP_URL_HOST));
        $home_host   = strtolower((string) wp_parse_url(home_url('/'), PHP_URL_HOST));
        if ($report_host === '' || $home_host === '' || ! hash_equals($home_host, $report_host)) {
            continue;
        }

        volissam_csp_reports_store($report);
    }

    return new WP_REST_Response(null, 204);
}

add_action('rest_api_init', function () {
    register_rest_route('volixta/v1', '/csp-report', [
        'methods'             => 'POST',
        'callback'            => 'volissam_receive_csp_report',
        'permission_callback' => '__return_true',
    ]);
});

/** Save Secure Cookies and CSP monitoring from the Browser Security panel. */
add_action('admin_init', function () {
    if (! current_user_can('manage_options')) return;
    $action = isset($_POST['volissam_action']) ? sanitize_key(wp_unslash($_POST['volissam_action'])) : '';

    if ($action === 'save_browser_security') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $want_cookies = ! empty($_POST['secure_cookies']);
        $want_csp     = ! empty($_POST['csp_reporting']);
        $old_cookies  = volissam_secure_cookies_enabled();

        if ($want_cookies && ! $old_cookies) {
            if (! volissam_secure_cookies_https_ready(true)) {
                volissam_set_flash('error', __('Secure Cookies were not enabled because Volixta could not confirm HTTPS for both the current request and WordPress URLs.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
                exit;
            }

            // If a persistent wp-config.php edit is possible, require a recent direct
            // browser download first. Volixta never stores a wp-config.php backup.
            $wpconfig = volissam_wpconfig_path();
            $persistent_possible = $wpconfig !== ''
                && ! is_link($wpconfig)
                && volissam_fs_is_file($wpconfig)
                && volissam_fs_is_readable($wpconfig)
                && volissam_fs_is_writable($wpconfig)
                && volissam_fs_is_dir(dirname($wpconfig))
                && volissam_fs_is_writable(dirname($wpconfig));

            if ($persistent_possible && ! volissam_wpconfig_backup_downloaded_recently()) {
                volissam_set_flash('warning', __('Download Backup required.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
                exit;
            }

            update_option(VOLISSAM_OPT_SECURE_COOKIES, 1, false);
            volissam_apply_runtime_secure_cookie_settings();
            $persisted = volissam_wpconfig_enable_secure_cookies();
            if ($persisted) {
                delete_transient('volissam_wpconfig_downloaded_' . get_current_user_id());
                volissam_set_flash('success', __('Secure Cookies enabled successfully.', 'volixta-ssl-security-headers'));
            } else {
                $err = volissam_pop_last_error();
                volissam_set_flash('warning', __('Secure Cookies enabled with runtime protection. Persistent settings could not be added to wp-config.php.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
            }
        } elseif (! $want_cookies && $old_cookies) {
            $persistent_block = volissam_wpconfig_secure_cookie_block_present();
            if ($persistent_block && ! volissam_wpconfig_backup_downloaded_recently()) {
                volissam_set_flash('warning', __('Download a fresh Backup first.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
                exit;
            }

            if (! volissam_wpconfig_disable_secure_cookies()) {
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('Secure Cookies were not disabled because the persistent wp-config.php block could not be removed safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
                exit;
            }
            delete_option(VOLISSAM_OPT_SECURE_COOKIES);
            delete_transient('volissam_wpconfig_downloaded_' . get_current_user_id());
            volissam_set_flash('success', __('Secure Cookies disabled successfully.', 'volixta-ssl-security-headers'));
        }

        $old_csp = volissam_csp_reporting_enabled();
        if ($want_csp !== $old_csp) {
            if ($want_csp) update_option(VOLISSAM_OPT_CSP_REPORTING, 1, false);
            else delete_option(VOLISSAM_OPT_CSP_REPORTING);

            $cfg = function_exists('volissam_get_headers_config') ? volissam_get_headers_config() : [];
            if (isset($cfg['Content-Security-Policy-Report-Only'])) {
                $cfg['Content-Security-Policy-Report-Only']['enabled'] = $want_csp;
                if (trim((string) ($cfg['Content-Security-Policy-Report-Only']['value'] ?? '')) === '') {
                    $cfg['Content-Security-Policy-Report-Only']['value'] = volissam_default_csp_report_only_policy();
                }
                update_option(VOLISSAM_OPT_HEADERS, $cfg, false);
            }

            // If Apache/LiteSpeed currently uses Volixta's managed header block,
            // safely refresh only that exact block. volissam_write_block already
            // requires a verified backup, concurrency checks, and byte-for-byte
            // preservation of everything outside the Volixta marker.
            if (function_exists('volissam_extract_block') && ! empty(volissam_extract_block(VOLISSAM_MARKER))) {
                $fresh_cfg = function_exists('volissam_get_headers_config') ? volissam_get_headers_config() : $cfg;
                $ok = function_exists('volissam_write_block') && function_exists('volissam_build_headers_from_config')
                    ? volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($fresh_cfg))
                    : false;
                if (! $ok) {
                    $err = volissam_pop_last_error();
                    volissam_set_flash('warning', __('CSP monitoring was saved, but the active Apache/LiteSpeed header block could not be refreshed safely. The existing .htaccess file was preserved; use Apply Security Headers after reviewing the warning.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                }
            }
        }

        if ($want_cookies === $old_cookies && $want_csp === $old_csp) {
            volissam_set_flash('success', __('Browser Security settings are already up to date.', 'volixta-ssl-security-headers'));
        } elseif ($want_csp !== $old_csp && ! get_transient('volissam_flash_notice')) {
            volissam_set_flash('success', $want_csp
                ? __('CSP Report-Only monitoring enabled. Violations are collected locally in WordPress and the policy remains non-blocking.', 'volixta-ssl-security-headers')
                : __('CSP Report-Only monitoring disabled. Previously collected reports are kept until you clear them.', 'volixta-ssl-security-headers'));
        }

        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    if ($action === 'clear_csp_reports') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        delete_option(VOLISSAM_OPT_CSP_REPORTS);
        volissam_set_flash('success', __('Stored CSP violation reports cleared.', 'volixta-ssl-security-headers'));
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }
}, 9);
