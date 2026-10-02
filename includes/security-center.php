<?php
/**
 * Volixta notifications and external-header coexistence helpers.
 *
 * Contains the lightweight email-notification engine plus the external-header
 * coexistence and HSTS helpers required by the Security Headers workspace.
 */
if (! defined('ABSPATH')) exit;

if (! defined('VOLISSAM_OPT_ALERTS')) define('VOLISSAM_OPT_ALERTS', 'volissam_alert_settings');
if (! defined('VOLISSAM_OPT_ALERT_SENT')) define('VOLISSAM_OPT_ALERT_SENT', 'volissam_alert_sent');
if (! defined('VOLISSAM_OPT_NOTIFICATION_BASELINE')) define('VOLISSAM_OPT_NOTIFICATION_BASELINE', 'volissam_notification_baseline');
if (! defined('VOLISSAM_OPT_EXTERNAL_HEADERS')) define('VOLISSAM_OPT_EXTERNAL_HEADERS', 'volissam_external_security_headers');
if (! defined('VOLISSAM_NOTIFICATION_HOOK')) define('VOLISSAM_NOTIFICATION_HOOK', 'volissam_notification_daily_check');

function volissam_alert_default_settings(): array
{
    return [
        'enabled' => false,
        'email' => sanitize_email((string) get_option('admin_email', '')),
        'expiry_days' => 30,
        'renewal_failures' => true,
        'security_regressions' => true,
    ];
}

function volissam_alert_get_settings(): array
{
    $stored = get_option(VOLISSAM_OPT_ALERTS, []);
    if (! is_array($stored)) $stored = [];
    return array_merge(volissam_alert_default_settings(), $stored);
}

function volissam_alert_save_settings(array $post): array
{
    $enabled = ! empty($post['alerts_enabled']);
    if ($enabled && function_exists('volissam_is_localhost') && volissam_is_localhost()) {
        throw new InvalidArgumentException(esc_html__('Certificate and protection alerts are disabled for local development environments.', 'volixta-ssl-security-headers'));
    }
    $email = sanitize_email((string) ($post['alert_email'] ?? ''));
    if (! is_email($email)) {
        if ($enabled) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new InvalidArgumentException(__('Enter a valid notification email address.', 'volixta-ssl-security-headers'));
        }
        $current = volissam_alert_get_settings();
        $email = sanitize_email((string) ($current['email'] ?? get_option('admin_email', '')));
        if (! is_email($email)) $email = '';
    }

    $days = absint($post['alert_expiry_days'] ?? 30);
    if (! in_array($days, [7, 14, 21, 30, 45], true)) $days = 30;

    $settings = [
        'enabled' => $enabled,
        'email' => $email,
        'expiry_days' => $days,
        'renewal_failures' => ! empty($post['alerts_renewal_failures']),
        'security_regressions' => ! empty($post['alerts_security_regressions']),
    ];
    update_option(VOLISSAM_OPT_ALERTS, $settings, false);

    if (! empty($settings['enabled'])) {
        volissam_notification_schedule();
    } else {
        volissam_notification_clear_schedule();
        delete_option(VOLISSAM_OPT_NOTIFICATION_BASELINE);
    }

    return $settings;
}

/**
 * Security header names Volixta can manage. Detection is used only to avoid
 * overwriting policies already supplied by a CDN/server/another plugin.
 */
function volissam_security_header_names(): array
{
    return [
        'Access-Control-Allow-Methods',
        'Access-Control-Allow-Headers',
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'Content-Security-Policy-Report-Only',
        'X-Content-Security-Policy',
        'X-Content-Type-Options',
        'Referrer-Policy',
        'Permissions-Policy',
        'X-Frame-Options',
        'X-Permitted-Cross-Domain-Policies',
        'Cross-Origin-Opener-Policy',
        'Cross-Origin-Opener-Policy-Report-Only',
        'Cross-Origin-Resource-Policy',
        'Cross-Origin-Embedder-Policy',
        'Cross-Origin-Embedder-Policy-Report-Only',
    ];
}

/**
 * Read the public WordPress HTTPS response. This is not exposed as a general
 * general scan; it exists so Volixta does not overwrite externally managed
 * headers and so the HSTS assistant can verify its own policy.
 */
function volissam_public_security_headers_probe(string $host = ''): array
{
    $result = [
        'reachable' => false,
        'status' => 0,
        'headers' => [],
        'error' => '',
        'url' => '',
    ];

    $home_https = set_url_scheme(home_url('/'), 'https');
    $parts = wp_parse_url($home_https);
    $current_host = strtolower((string) ($parts['host'] ?? ''));
    if ($host !== '') {
        $candidate_host = strtolower((string) wp_parse_url('https://' . ltrim($host, '/'), PHP_URL_HOST));
        if ($candidate_host === '') return $result;
        $current_host = $candidate_host;
    }
    if ($current_host === '' || volissam_is_localhost()) return $result;

    $port = isset($parts['port']) ? ':' . (int) $parts['port'] : '';
    $path = isset($parts['path']) && (string) $parts['path'] !== '' ? (string) $parts['path'] : '/';
    if ($path[0] !== '/') $path = '/' . $path;
    $url = add_query_arg('volixta_header_check', (string) time() . '-' . (string) wp_rand(1000, 999999), 'https://' . $current_host . $port . $path);
    $result['url'] = esc_url_raw($url);

    $response = wp_safe_remote_get($url, [
        'timeout' => 5,
        'redirection' => 5,
        'sslverify' => true,
        'reject_unsafe_urls' => true,
        'limit_response_size' => 1,
        'user-agent' => 'Volixta-Header-Check/' . (defined('VOLISSAM_VERSION') ? VOLISSAM_VERSION : '1'),
        'headers' => ['Cache-Control' => 'no-cache, no-store', 'Pragma' => 'no-cache'],
    ]);
    if (is_wp_error($response)) {
        $result['error'] = sanitize_text_field($response->get_error_message());
        return $result;
    }

    $result['reachable'] = true;
    $result['status'] = (int) wp_remote_retrieve_response_code($response);
    foreach (volissam_security_header_names() as $name) {
        $value = wp_remote_retrieve_header($response, $name);
        if (is_array($value)) $value = implode(', ', array_map('strval', $value));
        $value = sanitize_text_field((string) $value);
        if ($value !== '') $result['headers'][$name] = $value;
    }
    return $result;
}

function volissam_external_security_headers(): array
{
    $stored = get_option(VOLISSAM_OPT_EXTERNAL_HEADERS, []);
    if (! is_array($stored)) return [];
    $allowed = array_map('strtolower', volissam_security_header_names());
    $out = [];
    foreach ($stored as $name => $value) {
        $canonical = (string) $name;
        if (! in_array(strtolower($canonical), $allowed, true)) continue;
        $value = sanitize_text_field((string) $value);
        if ($value !== '') $out[$canonical] = $value;
    }
    return $out;
}

function volissam_header_is_managed_externally(string $name): bool
{
    foreach (array_keys(volissam_external_security_headers()) as $external) {
        if (strcasecmp($external, $name) === 0) return true;
    }
    return false;
}

function volissam_detect_external_security_headers(): array
{
    if (function_exists('volissam_headers_are_applied') && volissam_headers_are_applied()) {
        return volissam_external_security_headers();
    }

    $probe = volissam_public_security_headers_probe();
    // A temporary loopback/DNS/firewall failure is not evidence that an
    // external policy disappeared. Keep the last authoritative snapshot.
    if (empty($probe['reachable'])) return volissam_external_security_headers();

    $external = [];
    if (! empty($probe['headers']) && is_array($probe['headers'])) {
        foreach ($probe['headers'] as $name => $value) {
            $value = sanitize_text_field((string) $value);
            if ($value !== '') $external[(string) $name] = $value;
        }
    }
    update_option(VOLISSAM_OPT_EXTERNAL_HEADERS, $external, false);
    return $external;
}

function volissam_parse_hsts_value(string $value): array
{
    $value = trim($value);
    $max_age = 0;
    if (preg_match('/(?:^|;)\s*max-age\s*=\s*(\d+)/i', $value, $m)) $max_age = (int) $m[1];
    return [
        'value' => $value,
        'max_age' => $max_age,
        'include_subdomains' => stripos($value, 'includeSubDomains') !== false,
        'preload' => stripos($value, 'preload') !== false,
    ];
}

/** Targeted HSTS status used only by Security Headers → HSTS. */
function volissam_hsts_status(): array
{
    $cfg = function_exists('volissam_get_headers_config') ? volissam_get_headers_config() : [];
    $local = volissam_parse_hsts_value((string) ($cfg['Strict-Transport-Security']['value'] ?? ''));
    $enabled = function_exists('volissam_headers_are_applied')
        && volissam_headers_are_applied()
        && ! empty($cfg['Strict-Transport-Security']['enabled']);

    $should_probe = $enabled || ($local['max_age'] >= 31536000 && $local['include_subdomains'] && $local['preload']);
    $probe = (volissam_is_localhost() || ! $should_probe)
        ? ['reachable' => false, 'status' => 0, 'headers' => [], 'error' => '']
        : volissam_public_security_headers_probe();
    $public = volissam_parse_hsts_value((string) ($probe['headers']['Strict-Transport-Security'] ?? ''));
    $public_verified = ! volissam_is_localhost() && ! empty($probe['reachable']) && $public['value'] !== '';
    $ssl_valid = function_exists('volissam_has_valid_ssl') ? volissam_has_valid_ssl() : false;
    $wp_https = function_exists('volissam_wp_urls_are_https') ? volissam_wp_urls_are_https() : false;
    $redirect = function_exists('volissam_redirect_is_applied') ? volissam_redirect_is_applied() : false;
    $preload_ready = $ssl_valid && $wp_https && $redirect && $public_verified
        && $public['max_age'] >= 31536000 && $public['include_subdomains'] && $public['preload'];

    return [
        'enabled' => $enabled,
        'local' => $local,
        'public' => $public,
        'public_verified' => $public_verified,
        'probe_reachable' => ! empty($probe['reachable']),
        'probe_error' => sanitize_text_field((string) ($probe['error'] ?? '')),
        'ssl_valid' => $ssl_valid,
        'wp_https' => $wp_https,
        'redirect' => $redirect,
        'preload_ready' => $preload_ready,
    ];
}

/**
 * Minimal internal snapshot required by notification emails. It records only
 * the protection states needed to detect a future notification-worthy change.
 */
function volissam_notification_snapshot(): array
{
    $ssl_info = function_exists('volissam_get_ssl_info') ? volissam_get_ssl_info() : null;
    $ssl_valid = function_exists('volissam_has_valid_ssl') ? volissam_has_valid_ssl() : false;
    $wp_https = function_exists('volissam_wp_urls_are_https') ? volissam_wp_urls_are_https() : false;
    $redirect = function_exists('volissam_redirect_is_applied') ? volissam_redirect_is_applied() : false;
    $headers_active = function_exists('volissam_headers_are_applied') ? volissam_headers_are_applied() : false;

    $cookie = function_exists('volissam_secure_cookie_status') ? volissam_secure_cookie_status() : [];
    $cookies_ok = ! empty($cookie['enabled'])
        && ! empty($cookie['wp_auth_secure'])
        && ! empty($cookie['wp_auth_httponly'])
        && ! empty($cookie['php_secure'])
        && ! empty($cookie['php_httponly']);

    $mixed = get_option(VOLISSAM_OPT_MCF_LAST, []);
    $mixed_scanned = is_array($mixed) && ! empty($mixed['ts']);
    $mixed_count = $mixed_scanned ? (int) ($mixed['total'] ?? 0) : null;

    $meta = function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [];
    $valid_to = 0;
    if (is_array($ssl_info)) $valid_to = (int) ($ssl_info['validTo'] ?? $ssl_info['valid_to'] ?? $ssl_info['validTo_time_t'] ?? 0);
    if ($valid_to <= 0) $valid_to = (int) ($meta['valid_to'] ?? 0);
    $days_left = $valid_to > 0 ? (int) floor(($valid_to - time()) / DAY_IN_SECONDS) : null;

    return [
        'ts' => time(),
        'ssl_valid' => $ssl_valid,
        'wp_https' => $wp_https,
        'redirect' => $redirect,
        'headers_active' => $headers_active,
        'cookies_ok' => $cookies_ok,
        'mixed_scanned' => $mixed_scanned,
        'mixed_count' => $mixed_count,
        'days_left' => $days_left,
        'valid_to' => $valid_to,
    ];
}

function volissam_alert_send_test(): bool
{
    $settings = volissam_alert_get_settings();
    $email = sanitize_email((string) ($settings['email'] ?? ''));
    if (! is_email($email)) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new InvalidArgumentException(__('Save a valid notification email address before sending a test.', 'volixta-ssl-security-headers'));
    }

    $site = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
    $subject = sprintf(
        /* translators: %s: Site name. */
        __('[%s] Volixta alert test', 'volixta-ssl-security-headers'),
        $site
    );
    $message = sprintf(
        /* translators: %1$s: Site URL. */
        __('This is a test message from Volixta SSL & Security Headers for %1$s. If you received it, WordPress accepted the test email request. Delivery still depends on your site mail configuration and mail provider.', 'volixta-ssl-security-headers'),
        home_url('/')
    );
    return wp_mail($email, $subject, $message);
}

function volissam_notification_send(string $key, string $subject, string $message, int $cooldown = DAY_IN_SECONDS): bool
{
    $settings = volissam_alert_get_settings();
    if (empty($settings['enabled']) || ! is_email((string) $settings['email'])) return false;

    $sent = get_option(VOLISSAM_OPT_ALERT_SENT, []);
    if (! is_array($sent)) $sent = [];
    $last = (int) ($sent[$key] ?? 0);
    $cooldown = max(HOUR_IN_SECONDS, $cooldown);
    if ($last > time() - $cooldown) return false;

    $ok = wp_mail((string) $settings['email'], $subject, $message);
    if ($ok) {
        $sent[$key] = time();
        if (count($sent) > 40) $sent = array_slice($sent, -40, null, true);
        update_option(VOLISSAM_OPT_ALERT_SENT, $sent, false);
    }
    return $ok;
}

function volissam_notification_daily_check(): void
{
    if (volissam_is_localhost()) return;
    $settings = volissam_alert_get_settings();
    if (empty($settings['enabled'])) return;

    $previous = get_option(VOLISSAM_OPT_NOTIFICATION_BASELINE, []);
    if (! is_array($previous)) $previous = [];
    $current = volissam_notification_snapshot();
    $site = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);

    if (! empty($settings['security_regressions']) && ! empty($previous['ts'])) {
        $regressions = [];
        $watched = [
            'ssl_valid' => __('SSL certificate is no longer valid', 'volixta-ssl-security-headers'),
            'wp_https' => __('WordPress HTTPS URLs are no longer active', 'volixta-ssl-security-headers'),
            'redirect' => __('HTTPS redirect is no longer active', 'volixta-ssl-security-headers'),
            'headers_active' => __('Security Headers are no longer active', 'volixta-ssl-security-headers'),
            'cookies_ok' => __('Secure Cookie Protection no longer passes its checks', 'volixta-ssl-security-headers'),
        ];
        foreach ($watched as $key => $label) {
            if (! empty($previous[$key]) && empty($current[$key])) $regressions[] = $label;
        }
        if (! empty($previous['mixed_scanned']) && (int) ($previous['mixed_count'] ?? 0) === 0
            && ! empty($current['mixed_scanned']) && (int) ($current['mixed_count'] ?? 0) > 0) {
            $regressions[] = sprintf(
                /* translators: %d: Number of mixed-content issues detected. */
                _n('%d mixed-content issue is now detected', '%d mixed-content issues are now detected', (int) $current['mixed_count'], 'volixta-ssl-security-headers'),
                (int) $current['mixed_count']
            );
        }
        if ($regressions) {
            volissam_notification_send(
                'protection-regression-' . gmdate('Ymd'),
                sprintf(
                    /* translators: %s: Site name. */
                    __('[%s] Protection regression detected', 'volixta-ssl-security-headers'),
                    $site
                ),
                sprintf(
                    /* translators: 1: Site URL, 2: List of detected protection regressions. */
                    __('Volixta detected a protection regression for %1$s:\n\n- %2$s\n\nOpen WordPress → Volixta SSL & Security to review the relevant setting.', 'volixta-ssl-security-headers'),
                    home_url('/'),
                    implode("\n- ", $regressions)
                )
            );
        }
    }

    $days = $current['days_left'];
    if ($days !== null && $days <= (int) $settings['expiry_days']) {
        $bucket = $days <= 3 ? 3 : ($days <= 7 ? 7 : ($days <= 14 ? 14 : (int) $settings['expiry_days']));
        volissam_notification_send(
            'expiry-' . $bucket . '-' . gmdate('Ymd', (int) ($current['valid_to'] ?: time())),
            sprintf(
                /* translators: %s: Site name. */
                __('[%s] SSL certificate expires soon', 'volixta-ssl-security-headers'),
                $site
            ),
            sprintf(
                /* translators: 1: Site URL, 2: Approximate number of days until certificate expiry. */
                __('Volixta detected that the SSL certificate for %1$s expires in approximately %2$d days. Open WordPress → Volixta SSL & Security to review renewal status.', 'volixta-ssl-security-headers'),
                home_url('/'),
                max(0, (int) $days)
            ),
            6 * DAY_IN_SECONDS
        );
    }

    if (! empty($settings['renewal_failures'])) {
        $meta = function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [];
        if (($meta['last_operation'] ?? '') === 'automatic_renewal'
            && ! empty($meta['last_error'])
            && ! empty($meta['last_attempt'])
            && (int) $meta['last_attempt'] > time() - 2 * DAY_IN_SECONDS) {
            volissam_notification_send(
                'renewal-failure-' . gmdate('Ymd', (int) $meta['last_attempt']),
                sprintf(
                    /* translators: %s: Site name. */
                    __('[%s] SSL renewal needs attention', 'volixta-ssl-security-headers'),
                    $site
                ),
                sprintf(
                    /* translators: 1: Site URL, 2: Certificate renewal error message. */
                    __('Volixta could not complete the latest automatic certificate renewal for %1$s. Error: %2$s', 'volixta-ssl-security-headers'),
                    home_url('/'),
                    sanitize_text_field((string) $meta['last_error'])
                )
            );
        }
    }

    update_option(VOLISSAM_OPT_NOTIFICATION_BASELINE, $current, false);
}
add_action(VOLISSAM_NOTIFICATION_HOOK, 'volissam_notification_daily_check');

function volissam_notification_schedule(): void
{
    if (! wp_next_scheduled(VOLISSAM_NOTIFICATION_HOOK)) {
        wp_schedule_event(time() + 2 * HOUR_IN_SECONDS, 'daily', VOLISSAM_NOTIFICATION_HOOK);
    }
}

function volissam_notification_clear_schedule(): void
{
    wp_clear_scheduled_hook(VOLISSAM_NOTIFICATION_HOOK);
}

add_action('admin_init', static function (): void {
    if (! current_user_can('manage_options')) return;

    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin page routing; no state-changing action is performed from this parameter.
    $page = isset($_GET['page']) ? sanitize_key(wp_unslash((string) $_GET['page'])) : '';
    $is_volixta_page = ($page === 'volixta-ssl-security-headers' || $page === 'volixta-ssl-security-headers-analytics-lite');

    // Upgrade cleanup is intentionally limited to CSP Monitoring state that
    // exists in the 1.3.4 source version. Run it only inside Volixta so the
    // stored state and Volixta-managed .htaccess block are handled together.
    $can_migrate_server = ! is_multisite()
        ? current_user_can('manage_options')
        : (function_exists('volissam_can_manage_server_security') && volissam_can_manage_server_security());

    if ($is_volixta_page && $can_migrate_server) {
        $legacy_csp_enabled = get_option('volissam_csp_reporting_enabled', null);
        $legacy_csp_reports = get_option('volissam_csp_violation_reports', null);
        $has_legacy_csp_state = ($legacy_csp_enabled !== null || $legacy_csp_reports !== null);
        $legacy_reporting_present = false;
        $legacy_reporting_removed = true;

        // 1.3.4 could leave its local reporting endpoint in Volixta's managed
        // .htaccess block even if the option had already been removed after a
        // failed rewrite. Detect the exact legacy signatures independently of
        // the option state.
        if (function_exists('volissam_extract_block')) {
            $managed = volissam_extract_block(VOLISSAM_MARKER);
            $managed_text = implode("\n", $managed);
            $legacy_reporting_present = stripos($managed_text, 'Reporting-Endpoints') !== false
                || stripos($managed_text, '/wp-json/volixta/v1/csp-report') !== false
                || stripos($managed_text, 'report-to volixta') !== false;
        }
        // A malformed 1.3.4 marker block cannot be extracted safely. Still
        // detect the exact legacy collector signatures in the local .htaccess
        // so options are not deleted before the server residue is resolved.
        if (! $legacy_reporting_present && function_exists('volissam_htaccess_path')) {
            $htaccess = volissam_htaccess_path();
            if ($htaccess !== '' && ! is_link($htaccess) && is_file($htaccess) && is_readable($htaccess)) {
                $raw_htaccess = function_exists('volissam_fs_get_contents') ? volissam_fs_get_contents($htaccess) : false;
                if (is_string($raw_htaccess)) {
                    $has_volixta_marker = strpos($raw_htaccess, '# BEGIN ' . VOLISSAM_MARKER) !== false
                        || strpos($raw_htaccess, '# END ' . VOLISSAM_MARKER) !== false;
                    $legacy_reporting_present = $has_volixta_marker && (
                        stripos($raw_htaccess, '/wp-json/volixta/v1/csp-report') !== false
                        || stripos($raw_htaccess, 'Reporting-Endpoints') !== false
                        || stripos($raw_htaccess, 'report-to volixta') !== false
                    );
                }
            }
        }

        if ($legacy_reporting_present && function_exists('volissam_write_block') && function_exists('volissam_build_headers_from_config') && function_exists('volissam_get_headers_config')) {
            // Rebuild from the administrator's stored header configuration.
            // This removes only the old collector directives; CSP and CSP
            // Report-Only remain normal configurable headers with their current
            // enabled state and policy values preserved.
            $cfg = volissam_get_headers_config();
            if (! volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($cfg))) {
                $legacy_reporting_removed = false;
                $err = function_exists('volissam_pop_last_error') ? volissam_pop_last_error() : '';
                volissam_set_flash('warning', __('Volixta removed CSP monitoring, but the old reporting directives could not be removed from the managed .htaccess block safely. The existing file was preserved; re-apply Security Headers after reviewing file permissions.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
            }
        }

        // Delete 1.3.4 state only after persistent managed directives have been
        // removed successfully. If the rewrite failed, retain it for a retry.
        if (($has_legacy_csp_state || $legacy_reporting_present) && $legacy_reporting_removed) {
            delete_option('volissam_csp_reporting_enabled');
            delete_option('volissam_csp_violation_reports');
        }
    }


    $settings = volissam_alert_get_settings();
    if (! empty($settings['enabled'])) {
        volissam_notification_schedule();
    } elseif (wp_next_scheduled(VOLISSAM_NOTIFICATION_HOOK)) {
        volissam_notification_clear_schedule();
    }
}, 5);
