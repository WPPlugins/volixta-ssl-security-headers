<?php
/**
 * Read-only WordPress Dashboard security summary.
 *
 * The public TLS and header checks use the plugin's existing, host-restricted
 * probes. A transient prevents running network requests on every dashboard view.
 *
 * @package Volixta_SSL_Security_Headers
 */

if (! defined('ABSPATH')) {
    exit;
}

/** Register the widget only for site administrators. */
function volissam_register_security_dashboard_widget(): void
{
    if (! current_user_can('manage_options')) {
        return;
    }

    wp_add_dashboard_widget(
        'volissam_security_dashboard_widget',
        __('Volixta SSL & Security Overview', 'volixta-ssl-security-headers'),
        'volissam_render_security_dashboard_widget'
    );
}
add_action('wp_dashboard_setup', 'volissam_register_security_dashboard_widget');

/** Load compact, dashboard-only styling. */
function volissam_enqueue_security_dashboard_widget_assets(string $hook_suffix): void
{
    if ($hook_suffix !== 'index.php' || ! current_user_can('manage_options')) {
        return;
    }
    $path = VOLISSAM_PATH . 'assets/css/dashboard-widget.css';
    $version = is_file($path) ? VOLISSAM_VERSION . '.' . (string) filemtime($path) : VOLISSAM_VERSION;
    wp_enqueue_style(
        'volissam-security-dashboard-widget',
        VOLISSAM_URL . 'assets/css/dashboard-widget.css',
        [],
        $version
    );
}
add_action('admin_enqueue_scripts', 'volissam_enqueue_security_dashboard_widget_assets');

/**
 * Read a previously requested security scan. Never initiate network calls while
 * a WordPress dashboard page is loading; administrators run checks explicitly.
 *
 * @return array<string, mixed>
 */
function volissam_security_dashboard_snapshot(): array
{
    $cached = get_transient('volissam_security_dashboard_v1');
    if (is_array($cached) && !empty($cached['checked_at'])) {
        // Configuration can change without an external probe; reflect it now.
        $cached['wp_https'] = volissam_wp_urls_are_https();
        return $cached;
    }
    return [
        'checked_at' => 0,
        'local' => volissam_is_localhost(),
        'wp_https' => volissam_wp_urls_are_https(),
        'ssl' => ['valid' => false, 'reachable' => false, 'info' => null],
        'headers' => ['reachable' => false, 'headers' => []],
    ];
}

/** Explicit, nonce-protected, administrator-requested external checks. */
function volissam_refresh_security_dashboard_snapshot(): void
{
    if (! current_user_can('manage_options')) {
        wp_die(esc_html__('You cannot perform this action.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }
    $request_method = isset($_SERVER['REQUEST_METHOD'])
        ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))
        : '';
    if (strtoupper($request_method) !== 'POST') {
        wp_die(esc_html__('Invalid request method.', 'volixta-ssl-security-headers'), '', ['response' => 405]);
    }
    check_admin_referer('volissam_refresh_security_dashboard');

    $local = volissam_is_localhost();
    $ssl = ['valid' => false, 'reachable' => false, 'info' => null];
    $headers = ['reachable' => false, 'headers' => []];
    if (! $local) {
        // These existing probes check only the configured site's public host.
        $ssl = volissam_probe_public_ssl();
        $headers = volissam_public_security_headers_probe();
    }
    set_transient('volissam_security_dashboard_v1', [
        'checked_at' => time(),
        'local' => $local,
        'wp_https' => volissam_wp_urls_are_https(),
        'ssl' => $ssl,
        'headers' => $headers,
    ], 60 * MINUTE_IN_SECONDS);

    wp_safe_redirect(admin_url('index.php'));
    exit;
}
add_action('admin_post_volissam_refresh_security_dashboard', 'volissam_refresh_security_dashboard_snapshot');

/** Read-only overview in the main WordPress dashboard. */
function volissam_render_security_dashboard_widget(): void
{
    if (! current_user_can('manage_options')) {
        return;
    }

    $data = volissam_security_dashboard_snapshot();
    $local = !empty($data['local']);
    $wp_https = !empty($data['wp_https']);
    $ssl = is_array($data['ssl'] ?? null) ? $data['ssl'] : [];
    $headers_probe = is_array($data['headers'] ?? null) ? $data['headers'] : [];
    $ssl_valid = !empty($ssl['valid']);
    $headers_reachable = !empty($headers_probe['reachable'])
        && (int) ($headers_probe['status'] ?? 0) >= 200
        && (int) ($headers_probe['status'] ?? 0) < 400;
    $headers = is_array($headers_probe['headers'] ?? null) ? $headers_probe['headers'] : [];
    $observed = array_change_key_case($headers, CASE_LOWER);
    $expected = [
        'strict-transport-security',
        'content-security-policy',
        'x-content-type-options',
        'x-frame-options',
        'referrer-policy',
        'permissions-policy',
    ];
    $present = 0;
    $not_observed = [];
    foreach ($expected as $header) {
        if (isset($observed[$header]) && trim((string) $observed[$header]) !== '') {
            ++$present;
        } else {
            $not_observed[] = $header;
        }
    }

    $info = is_array($ssl['info'] ?? null) ? $ssl['info'] : [];
    $expiry = (int) ($info['validTo'] ?? 0);
    $days_left = $expiry > 0 ? (int) floor(($expiry - time()) / DAY_IN_SECONDS) : null;
    $issuer = sanitize_text_field((string) ($info['issuer'] ?? ''));
    $checked_at = (int) ($data['checked_at'] ?? 0);
    ?>
    <div class="volissam-dashboard-security">
        <p class="volissam-dashboard-security-intro"><?php esc_html_e('A quick overview of your public HTTPS connection and security headers.', 'volixta-ssl-security-headers'); ?></p>
        <div class="volissam-dashboard-security-items">
            <div class="volissam-dashboard-security-item">
                <span class="volissam-dashboard-security-icon dashicons dashicons-lock" aria-hidden="true"></span>
                <div class="volissam-dashboard-security-copy">
                    <strong><?php esc_html_e('SSL / HTTPS', 'volixta-ssl-security-headers'); ?></strong>
                    <small><?php
                        if ($local) {
                            esc_html_e('Local site — public SSL check not applicable.', 'volixta-ssl-security-headers');
                        } elseif ($ssl_valid && $wp_https) {
                            esc_html_e('Public certificate verified; WordPress URLs use HTTPS.', 'volixta-ssl-security-headers');
                        } elseif ($ssl_valid) {
                            esc_html_e('Certificate verified, but WordPress URLs are not both HTTPS.', 'volixta-ssl-security-headers');
                        } elseif (!$wp_https) {
                            esc_html_e('WordPress URLs are not both configured for HTTPS.', 'volixta-ssl-security-headers');
                        } elseif ($checked_at === 0) {
                            esc_html_e('Run a check to verify public SSL.', 'volixta-ssl-security-headers');
                        } else {
                            esc_html_e('Unable to verify the public SSL connection.', 'volixta-ssl-security-headers');
                        }
                    ?></small>
                </div>
                <?php if ($local): ?>
                    <span class="volissam-dashboard-security-status is-neutral"><?php esc_html_e('Local', 'volixta-ssl-security-headers'); ?></span>
                <?php elseif ($ssl_valid && $wp_https): ?>
                    <span class="volissam-dashboard-security-status is-good"><?php esc_html_e('Verified', 'volixta-ssl-security-headers'); ?></span>
                <?php elseif ($ssl_valid || !$wp_https): ?>
                    <span class="volissam-dashboard-security-status is-warning"><?php esc_html_e('Review', 'volixta-ssl-security-headers'); ?></span>
                <?php else: ?>
                    <span class="volissam-dashboard-security-status is-neutral"><?php esc_html_e('Unknown', 'volixta-ssl-security-headers'); ?></span>
                <?php endif; ?>
            </div>
            <div class="volissam-dashboard-security-item">
                <span class="volissam-dashboard-security-icon dashicons dashicons-shield" aria-hidden="true"></span>
                <div class="volissam-dashboard-security-copy">
                    <strong><?php esc_html_e('Security headers', 'volixta-ssl-security-headers'); ?></strong>
                    <small><?php
                        if ($local) {
                            esc_html_e('Public header scan unavailable on a local site.', 'volixta-ssl-security-headers');
                        } elseif ($checked_at === 0) {
                            esc_html_e('Run a check to analyze public security headers.', 'volixta-ssl-security-headers');
                        } elseif (!$headers_reachable) {
                            esc_html_e('Could not read the public HTTP response headers.', 'volixta-ssl-security-headers');
                        } else {
                            printf(
                                /* translators: 1: Number of observed headers, 2: Number of selected headers checked. */
                                esc_html__('%1$d of %2$d selected security headers detected.', 'volixta-ssl-security-headers'),
                                (int) $present,
                                count($expected)
                            );
                            if (!empty($not_observed)) {
                                echo ' ' . esc_html(sprintf(
                                    /* translators: %s: Comma-separated names of security headers not observed. */
                                    __('Not observed: %s.', 'volixta-ssl-security-headers'),
                                    implode(', ', $not_observed)
                                ));
                            }
                        }
                    ?></small>
                </div>
                <?php if ($headers_reachable): ?>
                    <span class="volissam-dashboard-security-status <?php echo esc_attr($present === count($expected) ? 'is-good' : 'is-warning'); ?>">
                        <?php echo esc_html(sprintf('%d/%d', $present, count($expected))); ?>
                    </span>
                <?php else: ?>
                    <span class="volissam-dashboard-security-status is-neutral"><?php esc_html_e('Not checked', 'volixta-ssl-security-headers'); ?></span>
                <?php endif; ?>
            </div>
            <div class="volissam-dashboard-security-item">
                <span class="volissam-dashboard-security-icon dashicons dashicons-awards" aria-hidden="true"></span>
                <div class="volissam-dashboard-security-copy">
                    <strong><?php esc_html_e('SSL certificate', 'volixta-ssl-security-headers'); ?></strong>
                    <small><?php
                        if ($local) {
                            esc_html_e('Local certificates are not checked publicly.', 'volixta-ssl-security-headers');
                        } elseif ($expiry > 0) {
                            printf(
                                /* translators: %s: Certificate expiry date. */
                                esc_html__('Expires on %s.', 'volixta-ssl-security-headers'),
                                esc_html(wp_date(get_option('date_format'), $expiry))
                            );
                            if ($issuer !== '') {
                                echo ' ' . esc_html(sprintf(
                                    /* translators: %s: Certificate issuer. */
                                    __('Issuer: %s', 'volixta-ssl-security-headers'),
                                    $issuer
                                ));
                            }
                        } elseif ($checked_at === 0) {
                            esc_html_e('Run a check for issuer and expiry details.', 'volixta-ssl-security-headers');
                        } else {
                            esc_html_e('Certificate details could not be retrieved.', 'volixta-ssl-security-headers');
                        }
                    ?></small>
                </div>
                <?php if ($ssl_valid && $days_left !== null && $days_left < 30): ?>
                    <span class="volissam-dashboard-security-status is-warning"><?php
                        printf(
                            /* translators: %d: Days remaining until certificate expiry. */
                            esc_html__('%d days left', 'volixta-ssl-security-headers'),
                            (int) max(0, $days_left)
                        );
                    ?></span>
                <?php elseif ($ssl_valid): ?>
                    <span class="volissam-dashboard-security-status is-good"><?php esc_html_e('Valid', 'volixta-ssl-security-headers'); ?></span>
                <?php elseif ($expiry > 0 && $days_left !== null && $days_left < 0): ?>
                    <span class="volissam-dashboard-security-status is-warning"><?php esc_html_e('Expired', 'volixta-ssl-security-headers'); ?></span>
                <?php else: ?>
                    <span class="volissam-dashboard-security-status is-neutral"><?php esc_html_e('Unknown', 'volixta-ssl-security-headers'); ?></span>
                <?php endif; ?>
            </div>
        </div>
        <p class="volissam-dashboard-security-footnote">
            <?php if ($checked_at > 0): ?>
                <?php
                printf(
                    /* translators: %s: Date and time of the last external check. */
                    esc_html__('Last checked: %s. Header checks indicate presence, not policy strength.', 'volixta-ssl-security-headers'),
                    esc_html(wp_date(get_option('date_format') . ' ' . get_option('time_format'), $checked_at))
                );
                ?>
            <?php else: ?>
                <?php esc_html_e('No public scan yet. Run a check to see live SSL, security header and certificate results.', 'volixta-ssl-security-headers'); ?>
            <?php endif; ?>
        </p>
        <div class="volissam-dashboard-security-actions">
            <a class="button button-primary" href="<?php echo esc_url(admin_url('admin.php?page=volixta-ssl-security-headers')); ?>"><?php esc_html_e('View security details', 'volixta-ssl-security-headers'); ?></a>
            <form class="volissam-dashboard-security-refresh" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="volissam_refresh_security_dashboard">
                <?php wp_nonce_field('volissam_refresh_security_dashboard'); ?>
                <button type="submit" class="button button-secondary"><?php
                    echo esc_html($checked_at > 0
                        ? __('Refresh check', 'volixta-ssl-security-headers')
                        : __('Run security check', 'volixta-ssl-security-headers'));
                ?></button>
            </form>
            <a class="volissam-dashboard-ecosystem-link" href="<?php echo esc_url(admin_url('admin.php?page=volixta-ssl-security-headers-ecosystem')); ?>"><?php esc_html_e('Volixta Ecosystem', 'volixta-ssl-security-headers'); ?><span class="dashicons dashicons-arrow-right-alt2" aria-hidden="true"></span></a>
        </div>
    </div>
    <?php
}
