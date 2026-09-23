<?php
/**
 * Browser/session security helpers for Volixta.
 *
 * - Secure + HttpOnly + SameSite=Lax PHP session cookies.
 * - Secure WordPress authentication cookies on confirmed HTTPS sites.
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
    if (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security()) {
        wp_die(esc_html__('You are not allowed to download this file.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }

    // wp-config.php contains database credentials and authentication salts. Never
    // transmit it over a plaintext admin connection, even to an authorized user.
    if (! function_exists('volissam_request_is_https') || ! volissam_request_is_https()) {
        wp_die(
            esc_html__('For security reasons, wp-config.php backups can only be downloaded over HTTPS.', 'volixta-ssl-security-headers'),
            '',
            ['response' => 403]
        );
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
        // Place the static ini_set block near the top so it runs before plugins can
        // start a PHP session. PHP requires declare(strict_types=1) to remain the
        // first statement in a file, so preserve an anchored strict_types declare
        // (including leading whitespace/comments) and insert immediately after it.
        // Never append after a possible closing tag.
        $opening_pattern = '/\A(?:\xEF\xBB\xBF)?<\?php(?:[ \t]*\r\n|[ \t]*\n|[ \t]*\r)?/';
        if (! preg_match($opening_pattern, $original, $match)) {
            volissam_set_last_error('Volixta could not identify a safe PHP opening point in wp-config.php. Runtime cookie protection will be used instead.');
            return false;
        }

        $insert_at = strlen((string) $match[0]);
        $after_opening = substr($original, $insert_at);
        $strict_types_pattern = '/\A(?:(?:[ \t\r\n]+)|(?:\/\/[^\r\n]*(?:\r\n|\r|\n|$))|(?:\#[^\r\n]*(?:\r\n|\r|\n|$))|(?:\/\*.*?\*\/))*declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;/is';
        if ($after_opening !== false && preg_match($strict_types_pattern, $after_opening, $declare_match)) {
            $insert_at += strlen((string) $declare_match[0]);
        }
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


/** Return to the Secure Cookies panel after a Browser Security change. */
function volissam_browser_security_return_url(): string
{
    return menu_page_url('volixta-ssl-security-headers', false) . '#ssl/cookies';
}

/** Save Secure Cookie Protection from the Browser Security panel. */
add_action('admin_init', function () {
    if (! current_user_can('manage_options')) return;
    $action = isset($_POST['volissam_action']) ? sanitize_key(wp_unslash($_POST['volissam_action'])) : '';

    if ($action === 'save_browser_security') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $want_cookies = ! empty($_POST['secure_cookies']);
        $old_cookies  = volissam_secure_cookies_enabled();

        $server_wide_change = ($want_cookies !== $old_cookies);
        if ($server_wide_change && (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security())) {
            wp_die(esc_html__('This Browser Security change modifies network/server configuration and requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
        }

        if ($want_cookies && ! $old_cookies) {
            if (! volissam_secure_cookies_https_ready(true)) {
                volissam_set_flash('error', __('Secure Cookies were not enabled because Volixta could not confirm HTTPS for both the current request and WordPress URLs.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(volissam_browser_security_return_url());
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
                wp_safe_redirect(volissam_browser_security_return_url());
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
                wp_safe_redirect(volissam_browser_security_return_url());
                exit;
            }

            if (! volissam_wpconfig_disable_secure_cookies()) {
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('Secure Cookies were not disabled because the persistent wp-config.php block could not be removed safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                wp_safe_redirect(volissam_browser_security_return_url());
                exit;
            }
            delete_option(VOLISSAM_OPT_SECURE_COOKIES);
            delete_transient('volissam_wpconfig_downloaded_' . get_current_user_id());
            volissam_set_flash('success', __('Secure Cookies disabled successfully.', 'volixta-ssl-security-headers'));
        }

        if ($want_cookies === $old_cookies) {
            volissam_set_flash('success', __('Secure Cookie Protection is already up to date.', 'volixta-ssl-security-headers'));
        }

        wp_safe_redirect(volissam_browser_security_return_url());
        exit;
    }

}, 9);
