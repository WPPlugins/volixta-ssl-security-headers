<?php
if (! defined('ABSPATH')) exit;

/**
 * Guided setup wizard for Volixta SSL & Security Headers.
 *
 * The wizard is intentionally action-driven: it does not pre-select security
 * changes on the administrator's behalf and it does not let a public site move
 * past the HTTPS stage until a trusted certificate is actually detected.
 */
final class Volissam_Setup_Wizard
{
    private const PAGE = 'volixta-ssl-security-headers-setup';
    private const NONCE_ACTION = 'volissam_setup_wizard';
    private const NONCE_NAME = 'volissam_setup_nonce';

    private static function query_scalar(string $key, string $default = ''): string
    {
        $value = filter_input(INPUT_GET, $key, FILTER_UNSAFE_RAW);
        return is_scalar($value) ? sanitize_text_field((string) $value) : $default;
    }

    private static function post_scalar(string $key, string $default = ''): string
    {
        $value = filter_input(INPUT_POST, $key, FILTER_UNSAFE_RAW);
        return is_scalar($value) ? (string) $value : $default;
    }

    private static function post_has(string $key): bool
    {
        return filter_input(INPUT_POST, $key, FILTER_UNSAFE_RAW) !== null;
    }

    public static function page_slug(): string
    {
        return self::PAGE;
    }

    private static function access_capability(): string
    {
        return is_multisite() ? 'manage_network_options' : 'manage_options';
    }

    private static function can_access_wizard(): bool
    {
        // The guided flow can create/download private certificate material and
        // alter shared server configuration. On Multisite, expose it only from
        // the main site to a Network Administrator.
        return self::can_manage_server_security();
    }

    public static function register_page(): void
    {
        if (is_multisite() && ! is_main_site()) return;

        add_submenu_page(
            'volixta-ssl-security-headers',
            __('Setup Wizard', 'volixta-ssl-security-headers'),
            __('Setup Wizard', 'volixta-ssl-security-headers'),
            self::access_capability(),
            self::PAGE,
            [__CLASS__, 'render_page']
        );
    }

    private static function is_wizard_request(): bool
    {
        return sanitize_key(self::query_scalar('page')) === self::PAGE;
    }

    public static function admin_body_class(string $classes): string
    {
        if (! self::is_wizard_request() || ! self::can_access_wizard()) return $classes;
        return trim($classes . ' volissam-setup-screen');
    }

    public static function suppress_external_notices(): void
    {
        if (! self::is_wizard_request() || ! self::can_access_wizard()) return;
        remove_all_actions('admin_notices');
        remove_all_actions('all_admin_notices');
        remove_all_actions('user_admin_notices');
        remove_all_actions('network_admin_notices');
    }

    public static function enqueue(string $hook): void
    {
        unset($hook);
        if (! self::is_wizard_request() || ! self::can_access_wizard()) return;

        $css_path = VOLISSAM_PATH . 'assets/css/setup-wizard.css';
        $js_path  = VOLISSAM_PATH . 'assets/js/setup-wizard.js';
        $css_ver  = is_file($css_path) ? VOLISSAM_VERSION . '.' . (string) filemtime($css_path) : VOLISSAM_VERSION;
        $js_ver   = is_file($js_path) ? VOLISSAM_VERSION . '.' . (string) filemtime($js_path) : VOLISSAM_VERSION;

        wp_enqueue_style('volissam-setup-wizard', VOLISSAM_URL . 'assets/css/setup-wizard.css', [], $css_ver);
        wp_enqueue_script('volissam-setup-wizard', VOLISSAM_URL . 'assets/js/setup-wizard.js', [], $js_ver, true);
    }

    public static function maybe_redirect(): void
    {
        if (! self::can_access_wizard()) return;
        if (wp_doing_ajax() || wp_doing_cron() || is_network_admin()) return;
        if (defined('WP_CLI') && WP_CLI) return;
        if (! get_option('volissam_setup_wizard_pending', false)) return;

        if (get_option('volissam_setup_completed', false)) {
            delete_option('volissam_setup_wizard_pending');
            return;
        }

        update_option('volissam_setup_wizard_seen', 1, false);
        delete_option('volissam_setup_wizard_pending');
        if (self::is_wizard_request()) return;

        wp_safe_redirect(self::wizard_url('welcome'));
        exit;
    }

    private static function mark_complete(): void
    {
        update_option('volissam_setup_completed', 1, false);
        update_option('volissam_setup_completed_version', VOLISSAM_VERSION, false);
        update_option('volissam_setup_wizard_seen', 1, false);
        delete_option('volissam_setup_wizard_pending');
    }

    private static function wizard_url(string $step, array $args = []): string
    {
        $query = array_merge(['page' => self::PAGE, 'step' => $step], $args);
        return add_query_arg($query, admin_url('admin.php'));
    }

    private static function admin_url(string $fragment = ''): string
    {
        $url = menu_page_url('volixta-ssl-security-headers', false);
        if ($fragment !== '') $url .= '#' . ltrim($fragment, '#/');
        return $url;
    }

    private static function can_manage_server_security(): bool
    {
        return function_exists('volissam_can_manage_server_security')
            ? (bool) volissam_can_manage_server_security()
            : current_user_can('manage_options');
    }

    private static function redirect_is_on(): bool
    {
        $htaccess = function_exists('volissam_redirect_htaccess_matches_config')
            ? (bool) volissam_redirect_htaccess_matches_config()
            : false;
        return $htaccess || (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false);
    }

    private static function hosting_connection_state(array $hosting): array
    {
        $supported = ['cpanel', 'plesk', 'directadmin'];
        $hosting_settings = function_exists('volissam_hosting_get_public_settings')
            ? volissam_hosting_get_public_settings()
            : [];
        $acme_public = function_exists('volissam_acme_get_public_settings')
            ? volissam_acme_get_public_settings()
            : [];
        $acme_settings = function_exists('volissam_acme_get_settings')
            ? volissam_acme_get_settings()
            : [];

        $selected = sanitize_key((string) ($hosting_settings['provider'] ?? 'auto'));
        $detected = sanitize_key((string) ($hosting['id'] ?? 'unknown'));
        if (in_array($selected, $supported, true)) {
            $panel = $selected;
        } elseif (in_array($detected, $supported, true)) {
            $panel = $detected;
        } else {
            $panel = 'cpanel';
        }

        $detected_cpanel = function_exists('volissam_acme_detect_cpanel')
            ? volissam_acme_detect_cpanel()
            : [];
        $cpanel_endpoint = (string) ($acme_public['cpanel_url'] ?? '');
        if ($cpanel_endpoint === '' && ! empty($detected_cpanel['endpoint'])) {
            $cpanel_endpoint = (string) $detected_cpanel['endpoint'];
        }
        $cpanel_username = (string) ($acme_public['cpanel_username'] ?? '');
        if ($cpanel_username === '' && ! empty($detected_cpanel['username'])) {
            $cpanel_username = (string) $detected_cpanel['username'];
        }

        $panels = [
            'cpanel' => [
                'name' => 'cPanel',
                'endpoint' => $cpanel_endpoint,
                'username' => $cpanel_username,
                'secret_set' => ! empty($acme_public['cpanel_token_set']),
                'endpoint_placeholder' => 'https://server.example.com:2083',
                'endpoint_help' => __('Usually your cPanel hostname with port 2083.', 'volixta-ssl-security-headers'),
                'username_label' => __('Username', 'volixta-ssl-security-headers'),
                'secret_label' => __('API token', 'volixta-ssl-security-headers'),
                'secret_placeholder' => ! empty($acme_public['cpanel_token_set'])
                    ? __('Encrypted API token already stored — leave blank to keep it', 'volixta-ssl-security-headers')
                    : __('Paste your cPanel API token', 'volixta-ssl-security-headers'),
            ],
            'plesk' => [
                'name' => 'Plesk',
                'endpoint' => (string) ($hosting_settings['plesk_host'] ?? ''),
                'username' => (string) ($hosting_settings['plesk_username'] ?? ''),
                'secret_set' => ! empty($hosting_settings['plesk_secret_set']),
                'endpoint_placeholder' => 'https://server.example.com:8443',
                'endpoint_help' => __('Usually your Plesk hostname with port 8443.', 'volixta-ssl-security-headers'),
                'username_label' => __('Administrator / reseller username', 'volixta-ssl-security-headers'),
                'secret_label' => __('Password', 'volixta-ssl-security-headers'),
                'secret_placeholder' => ! empty($hosting_settings['plesk_secret_set'])
                    ? __('Encrypted password already stored — leave blank to keep it', 'volixta-ssl-security-headers')
                    : __('Enter Plesk password', 'volixta-ssl-security-headers'),
            ],
            'directadmin' => [
                'name' => 'DirectAdmin',
                'endpoint' => (string) ($hosting_settings['directadmin_host'] ?? ''),
                'username' => (string) ($hosting_settings['directadmin_username'] ?? ''),
                'secret_set' => ! empty($hosting_settings['directadmin_secret_set']),
                'endpoint_placeholder' => 'https://server.example.com:2222',
                'endpoint_help' => __('Usually your DirectAdmin hostname with port 2222.', 'volixta-ssl-security-headers'),
                'username_label' => __('Username', 'volixta-ssl-security-headers'),
                'secret_label' => __('Password / login key', 'volixta-ssl-security-headers'),
                'secret_placeholder' => ! empty($hosting_settings['directadmin_secret_set'])
                    ? __('Encrypted secret already stored — leave blank to keep it', 'volixta-ssl-security-headers')
                    : __('Enter password or login key', 'volixta-ssl-security-headers'),
            ],
        ];

        foreach ($panels as $key => &$config) {
            $config['configured'] = $config['endpoint'] !== ''
                && $config['username'] !== ''
                && ! empty($config['secret_set']);
        }
        unset($config);

        $preference = ! empty($hosting_settings['auto_install'])
            || ! empty($acme_settings['cpanel_auto_install']);
        $enabled = function_exists('volissam_hosting_auto_install_enabled')
            && volissam_hosting_auto_install_enabled();

        return [
            'panel' => $panel,
            'panel_name' => (string) ($panels[$panel]['name'] ?? 'Hosting panel'),
            'configured' => ! empty($panels[$panel]['configured']),
            'preference' => $preference,
            'enabled' => $enabled,
            'panels' => $panels,
            'detected_supported' => in_array($detected, $supported, true),
            'detected_provider' => $detected,
        ];
    }

    private static function setup_state(): array
    {
        $is_local = function_exists('volissam_is_localhost') && volissam_is_localhost();
        $ssl_valid = ! $is_local && function_exists('volissam_has_valid_ssl') && volissam_has_valid_ssl();
        $wp_https = function_exists('volissam_wp_urls_are_https') && volissam_wp_urls_are_https();
        $headers_active = function_exists('volissam_headers_are_applied') && volissam_headers_are_applied();
        $alerts = function_exists('volissam_alert_get_settings') ? volissam_alert_get_settings() : [];
        $cfg = function_exists('volissam_get_headers_config') ? volissam_get_headers_config() : [];
        $hsts_active = $headers_active && ! empty($cfg['Strict-Transport-Security']['enabled']);

        $backup_ready = false;
        if (function_exists('volissam_get_htaccess_safety_backup')) {
            $backup = volissam_get_htaccess_safety_backup();
            $backup_ready = is_array($backup) && ! empty($backup['path']);
        }

        $htaccess_path = function_exists('volissam_htaccess_path') ? volissam_htaccess_path() : '';
        $can_backup = ! $is_local
            && ! (function_exists('volissam_server_is_nginx') && volissam_server_is_nginx())
            && $htaccess_path !== ''
            && is_file($htaccess_path)
            && ! is_link($htaccess_path)
            && self::can_manage_server_security();

        $certificate_files_ready = ! $is_local
            && function_exists('volissam_acme_existing_certificate_ready')
            && volissam_acme_existing_certificate_ready('production');

        $acme_settings = function_exists('volissam_acme_get_settings') ? volissam_acme_get_settings() : [];
        $dns_pending = function_exists('volissam_acme_dns_get_pending') ? volissam_acme_dns_get_pending() : [];
        $acme_meta = function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [];
        $host = function_exists('volissam_acme_canonical_host') ? volissam_acme_canonical_host() : (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
        $alias = $host !== '' ? (strpos($host, 'www.') === 0 ? substr($host, 4) : 'www.' . $host) : '';
        $hosting = function_exists('volissam_hosting_detect_provider') ? volissam_hosting_detect_provider() : [];
        $hosting_url = function_exists('volissam_hosting_dashboard_url') ? volissam_hosting_dashboard_url($hosting) : '';
        $auto_install = function_exists('volissam_hosting_auto_install_enabled') && volissam_hosting_auto_install_enabled();
        $hosting_connection = self::hosting_connection_state(is_array($hosting) ? $hosting : []);

        return [
            'is_local' => $is_local,
            'ssl_valid' => $ssl_valid,
            'wp_https' => $wp_https,
            'redirect_on' => self::redirect_is_on(),
            'headers_active' => $headers_active,
            'hsts_active' => $hsts_active,
            'alerts' => is_array($alerts) ? $alerts : [],
            'backup_ready' => $backup_ready,
            'can_backup' => $can_backup,
            'can_server' => self::can_manage_server_security(),
            'certificate_files_ready' => $certificate_files_ready,
            'acme_settings' => is_array($acme_settings) ? $acme_settings : [],
            'dns_pending' => is_array($dns_pending) ? $dns_pending : [],
            'acme_meta' => is_array($acme_meta) ? $acme_meta : [],
            'acme_host' => (string) $host,
            'acme_alias' => (string) $alias,
            'hosting' => is_array($hosting) ? $hosting : [],
            'hosting_url' => is_string($hosting_url) ? $hosting_url : '',
            'auto_install' => $auto_install,
            'hosting_connection' => $hosting_connection,
            'headers_config' => is_array($cfg) ? $cfg : [],
        ];
    }

    private static function error_key(): string
    {
        return 'volissam_setup_error_' . get_current_user_id();
    }

    private static function notice_key(): string
    {
        return 'volissam_setup_notice_' . get_current_user_id();
    }

    private static function set_error(string $message): void
    {
        set_transient(self::error_key(), sanitize_text_field($message), 2 * MINUTE_IN_SECONDS);
    }

    private static function pull_error(): string
    {
        $message = get_transient(self::error_key());
        delete_transient(self::error_key());
        return is_string($message) ? $message : '';
    }

    private static function set_notice(string $message): void
    {
        set_transient(self::notice_key(), sanitize_text_field($message), 2 * MINUTE_IN_SECONDS);
    }

    private static function pull_notice(): string
    {
        $message = get_transient(self::notice_key());
        delete_transient(self::notice_key());
        return is_string($message) ? $message : '';
    }

    private static function create_safety_backup(): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Server-wide changes require Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_create_htaccess_safety_backup')) return true;

        try {
            volissam_create_htaccess_safety_backup();
            self::set_notice(__('Safety backup created. Volixta can now continue with server changes.', 'volixta-ssl-security-headers'));
            return true;
        } catch (Throwable $e) {
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function enable_wordpress_https(): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Changing WordPress HTTPS requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (function_exists('volissam_is_localhost') && volissam_is_localhost()) {
            self::set_error(__('Configure HTTPS in your local development environment first.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_has_valid_ssl') || ! volissam_has_valid_ssl()) {
            self::set_error(__('A valid trusted SSL certificate is required before WordPress can be switched to HTTPS.', 'volixta-ssl-security-headers'));
            return false;
        }

        $checked = [];
        foreach ([(string) home_url('/'), (string) site_url('/')] as $effective_url) {
            $endpoint = function_exists('volissam_https_endpoint_for_url')
                ? volissam_https_endpoint_for_url($effective_url)
                : ['host' => (string) wp_parse_url($effective_url, PHP_URL_HOST), 'port' => 443];
            $host = (string) ($endpoint['host'] ?? '');
            $port = (int) ($endpoint['port'] ?? 443);
            if ($host === '') {
                self::set_error(__('The configured WordPress Home or Site URL does not contain a valid hostname.', 'volixta-ssl-security-headers'));
                return false;
            }
            $key = $host . ':' . $port;
            if (isset($checked[$key])) continue;
            $checked[$key] = true;

            $probe = function_exists('volissam_probe_ssl_host')
                ? volissam_probe_ssl_host($host, $port)
                : ['valid' => false];
            if (empty($probe['valid'])) {
                self::set_error(sprintf(
                    /* translators: 1: HTTPS hostname, 2: HTTPS port number. */
                    __('HTTPS was not enabled because %1$s:%2$d does not currently present a valid trusted certificate.', 'volixta-ssl-security-headers'),
                    $host,
                    $port
                ));
                return false;
            }
        }

        $home = (string) get_option('home');
        $siteurl = (string) get_option('siteurl');
        $home_https = preg_replace('#^http://#i', 'https://', $home);
        $site_https = preg_replace('#^http://#i', 'https://', $siteurl);
        $home_changed = is_string($home_https) && $home_https !== $home;
        $site_changed = is_string($site_https) && $site_https !== $siteurl;

        if ($home_changed) update_option('home', $home_https);
        if ($site_changed) update_option('siteurl', $site_https);

        if (function_exists('volissam_wp_urls_are_https') && volissam_wp_urls_are_https()) {
            self::set_notice(__('WordPress now uses HTTPS for its Home and Site URLs.', 'volixta-ssl-security-headers'));
            return true;
        }

        if ($home_changed) update_option('home', $home);
        if ($site_changed) update_option('siteurl', $siteurl);
        self::set_error(__('WordPress still reports an HTTP Home or Site URL. Check WP_HOME, WP_SITEURL or URL filters.', 'volixta-ssl-security-headers'));
        return false;
    }

    private static function enable_https_redirect(): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Enabling the HTTPS redirect requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_has_valid_ssl') || ! volissam_has_valid_ssl()) {
            self::set_error(__('A valid SSL certificate is required before the HTTPS redirect can be enabled.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_wp_urls_are_https') || ! volissam_wp_urls_are_https()) {
            self::set_error(__('Enable WordPress HTTPS before turning on the HTTPS redirect.', 'volixta-ssl-security-headers'));
            return false;
        }

        $can_htaccess = false;
        if (function_exists('volissam_can_htaccess_redirect')) {
            [$can_htaccess] = volissam_can_htaccess_redirect();
        }

        if ($can_htaccess && function_exists('volissam_write_block') && function_exists('volissam_redirect_block')) {
            if (volissam_write_block(VOLISSAM_REDIRECT_MARKER, volissam_redirect_block())) {
                delete_option(VOLISSAM_OPT_PHP_REDIRECT);
                self::set_notice(__('HTTP visitors are now redirected to HTTPS.', 'volixta-ssl-security-headers'));
                return true;
            }
        }

        update_option(VOLISSAM_OPT_PHP_REDIRECT, true, false);
        self::set_notice(__('HTTPS redirection is enabled through the WordPress fallback.', 'volixta-ssl-security-headers'));
        return true;
    }

    private static function apply_headers_config(array $cfg): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Applying server-wide security headers requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }

        $is_local = function_exists('volissam_is_localhost') && volissam_is_localhost();
        if ($is_local) {
            self::set_error(__('Security Headers are disabled for local development. Configure and apply them on the public or staging site instead.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_has_valid_ssl') || ! volissam_has_valid_ssl()) {
            self::set_error(__('A valid SSL certificate is required before Volixta applies browser protection.', 'volixta-ssl-security-headers'));
            return false;
        }

        if (function_exists('volissam_detect_external_security_headers')) {
            volissam_detect_external_security_headers();
        }

        $old_cfg = get_option(VOLISSAM_OPT_HEADERS, null);
        update_option(VOLISSAM_OPT_HEADERS, $cfg, false);

        $use_runtime = (function_exists('volissam_server_is_nginx') && volissam_server_is_nginx())
            || (function_exists('volissam_htaccess_writable_or_creatable') && ! volissam_htaccess_writable_or_creatable());

        if (! $use_runtime && function_exists('volissam_can_write_htaccess_here') && volissam_can_write_htaccess_here()) {
            $lines = function_exists('volissam_build_headers_from_config') ? volissam_build_headers_from_config($cfg) : [];
            if (! function_exists('volissam_write_block') || ! volissam_write_block(VOLISSAM_MARKER, $lines)) {
                if ($old_cfg === null) delete_option(VOLISSAM_OPT_HEADERS);
                else update_option(VOLISSAM_OPT_HEADERS, $old_cfg, false);
                self::set_error(__('The selected browser protections could not be written safely. No header changes were kept.', 'volixta-ssl-security-headers'));
                return false;
            }
        }

        update_option(VOLISSAM_OPT_HEADERS_ACTIVE, true, false);
        return true;
    }

    private static function apply_recommended_headers(): bool
    {
        $cfg = function_exists('volissam_default_headers_config') ? volissam_default_headers_config() : [];
        if (! is_array($cfg) || empty($cfg)) {
            self::set_error(__('Volixta could not load the recommended browser protection profile.', 'volixta-ssl-security-headers'));
            return false;
        }

        // Recommended wizard profile deliberately excludes HSTS. The admin can
        // still choose it explicitly in Manual mode after reading the warning.
        if (isset($cfg['Strict-Transport-Security'])) {
            $cfg['Strict-Transport-Security']['enabled'] = false;
        }

        if (! self::apply_headers_config($cfg)) return false;
        self::set_notice(__('Recommended security headers are now active. HSTS was intentionally left off.', 'volixta-ssl-security-headers'));
        return true;
    }

    private static function apply_manual_headers(array $post): bool
    {
        $defaults = function_exists('volissam_default_headers_config') ? volissam_default_headers_config() : [];
        if (! is_array($defaults) || empty($defaults)) {
            self::set_error(__('Volixta could not load the security-header definitions.', 'volixta-ssl-security-headers'));
            return false;
        }

        $enabled = isset($post['volissam_manual_headers']) && is_array($post['volissam_manual_headers'])
            ? array_map('sanitize_key', array_keys($post['volissam_manual_headers']))
            : [];
        $values = isset($post['volissam_manual_values']) && is_array($post['volissam_manual_values'])
            ? $post['volissam_manual_values']
            : [];

        if (empty($enabled)) {
            self::set_error(__('Choose at least one security header in Manual mode.', 'volixta-ssl-security-headers'));
            return false;
        }

        $cfg = [];
        foreach ($defaults as $name => $def) {
            $token = sanitize_key($name);
            $is_enabled = in_array($token, $enabled, true);
            $raw_value = $values[$token] ?? ($def['value'] ?? '');
            $value = is_scalar($raw_value) ? sanitize_text_field((string) $raw_value) : (string) ($def['value'] ?? '');
            $value = preg_replace('/[\r\n\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/', ' ', trim((string) $value));
            $value = substr((string) $value, 0, 4096);
            if ($is_enabled && $value === '') {
                self::set_error(sprintf(
                    /* translators: %s: HTTP security header name. */
                    __('Enter a value for %s or turn that header off.', 'volixta-ssl-security-headers'),
                    $name
                ));
                return false;
            }
            $cfg[$name] = ['enabled' => $is_enabled, 'value' => $value !== '' ? $value : (string) ($def['value'] ?? '')];
        }

        if (! self::apply_headers_config($cfg)) return false;
        self::set_notice(__('Your manually selected security headers are now active.', 'volixta-ssl-security-headers'));
        return true;
    }

    private static function save_alerts(bool $enabled, string $email): bool
    {
        if (! function_exists('volissam_alert_save_settings')) return true;
        try {
            volissam_alert_save_settings([
                'alerts_enabled' => $enabled ? '1' : '',
                'alert_email' => $email,
                'alert_expiry_days' => '30',
                'alerts_renewal_failures' => '1',
                'alerts_security_regressions' => '1',
            ]);
            return true;
        } catch (Throwable $e) {
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function request_certificate(array $post): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Certificate management requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_acme_save_settings') || ! function_exists('volissam_acme_issue_certificate')) {
            self::set_error(__('The Let’s Encrypt module is not available.', 'volixta-ssl-security-headers'));
            return false;
        }

        try {
            $post['acme_environment'] = 'production';
            $saved = volissam_acme_save_settings($post);
            $terms = ! empty($post['acme_terms_agreed']);
            if (($saved['challenge_mode'] ?? 'http-01') === 'dns-01') {
                if (! function_exists('volissam_acme_begin_dns_order')) {
                    throw new RuntimeException(__('DNS validation is unavailable.', 'volixta-ssl-security-headers'));
                }
                volissam_acme_begin_dns_order($terms);
                self::set_notice(__('DNS challenge created. Add the TXT record(s) shown below, then return here to verify them.', 'volixta-ssl-security-headers'));
                return true;
            }

            volissam_acme_issue_certificate($terms, false);
            $state = self::setup_state();
            if ($state['ssl_valid']) {
                self::set_notice(__('The certificate was issued and Volixta can already verify it on the public website.', 'volixta-ssl-security-headers'));
            } elseif ($state['certificate_files_ready']) {
                self::set_notice(__('The certificate was issued successfully. The next action is to install it on your hosting account.', 'volixta-ssl-security-headers'));
            } else {
                self::set_notice(__('The certificate request finished. Volixta will recheck the public SSL status before continuing.', 'volixta-ssl-security-headers'));
            }
            return true;
        } catch (Throwable $e) {
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function complete_dns_certificate(): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Completing certificate issuance requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        try {
            if (! function_exists('volissam_acme_complete_dns_order')) {
                throw new RuntimeException(__('DNS validation is unavailable.', 'volixta-ssl-security-headers'));
            }
            volissam_acme_complete_dns_order();
            $state = self::setup_state();
            self::set_notice($state['ssl_valid']
                ? __('DNS validation succeeded and the certificate is active on the public website.', 'volixta-ssl-security-headers')
                : __('DNS validation succeeded and the certificate was issued. Install it on your hosting account, then let Volixta check again.', 'volixta-ssl-security-headers'));
            return true;
        } catch (Throwable $e) {
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function save_hosting_connection(array $post): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Connecting a hosting account requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }

        $panel = sanitize_key((string) ($post['panel_type'] ?? ''));
        if (! in_array($panel, ['cpanel', 'plesk', 'directadmin'], true)) {
            self::set_error(__('Choose cPanel, Plesk or DirectAdmin before connecting the hosting account.', 'volixta-ssl-security-headers'));
            return false;
        }

        $old_acme = defined('VOLISSAM_OPT_ACME') ? get_option(VOLISSAM_OPT_ACME, null) : null;
        $old_hosting = defined('VOLISSAM_OPT_HOSTING') ? get_option(VOLISSAM_OPT_HOSTING, null) : null;

        try {
            if (! function_exists('volissam_hosting_save_panel_credentials')) {
                throw new RuntimeException(__('The hosting integration module is unavailable.', 'volixta-ssl-security-headers'));
            }

            $payload = $post;
            $payload['panel_type'] = $panel;
            $payload['hosting_auto_install'] = '1';

            if ($panel === 'cpanel') {
                if (! function_exists('volissam_acme_save_cpanel_credentials')) {
                    throw new RuntimeException(__('The cPanel connection module is unavailable.', 'volixta-ssl-security-headers'));
                }
                volissam_acme_save_cpanel_credentials($payload);
            }
            volissam_hosting_save_panel_credentials($payload);

            if (! function_exists('volissam_hosting_auto_install_enabled') || ! volissam_hosting_auto_install_enabled()) {
                throw new RuntimeException(__('The hosting account was saved, but automatic SSL installation is not ready. Check the endpoint, username and secret.', 'volixta-ssl-security-headers'));
            }

            $labels = ['cpanel' => 'cPanel', 'plesk' => 'Plesk', 'directadmin' => 'DirectAdmin'];
            self::set_notice(sprintf(
                /* translators: %s: hosting control-panel name. */
                __('%s credentials saved securely. Automatic SSL installation is ready.', 'volixta-ssl-security-headers'),
                $labels[$panel]
            ));
            return true;
        } catch (Throwable $e) {
            if (defined('VOLISSAM_OPT_ACME')) {
                if ($old_acme === null) delete_option(VOLISSAM_OPT_ACME);
                else update_option(VOLISSAM_OPT_ACME, $old_acme, false);
            }
            if (defined('VOLISSAM_OPT_HOSTING')) {
                if ($old_hosting === null) delete_option(VOLISSAM_OPT_HOSTING);
                else update_option(VOLISSAM_OPT_HOSTING, $old_hosting, false);
            }
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function install_existing_certificate(): bool
    {
        if (! self::can_manage_server_security()) {
            self::set_error(__('Installing a certificate requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'));
            return false;
        }
        if (! function_exists('volissam_hosting_auto_install_enabled') || ! volissam_hosting_auto_install_enabled()) {
            self::set_error(__('Connect a supported hosting account before using automatic SSL installation.', 'volixta-ssl-security-headers'));
            return false;
        }
        try {
            if (! function_exists('volissam_acme_install_existing_certificate')) {
                throw new RuntimeException(__('Automatic certificate installation is unavailable.', 'volixta-ssl-security-headers'));
            }
            volissam_acme_install_existing_certificate();
            $state = self::setup_state();
            if (! $state['ssl_valid']) {
                self::set_error(__('The hosting panel accepted the certificate, but Volixta cannot yet verify it on port 443. Wait for the hosting change to become active, then check again.', 'volixta-ssl-security-headers'));
                return false;
            }
            self::set_notice(__('Certificate installed and verified successfully.', 'volixta-ssl-security-headers'));
            return true;
        } catch (Throwable $e) {
            self::set_error($e->getMessage());
            return false;
        }
    }

    private static function stream_certificate_zip(): void
    {
        $zip_path = '';
        $lock = '';
        $cleanup = static function () use (&$zip_path, &$lock): void {
            if ($zip_path !== '') {
                if (function_exists('volissam_fs_delete')) volissam_fs_delete($zip_path);
                elseif (! is_link($zip_path) && is_file($zip_path)) wp_delete_file($zip_path);
            }
            $zip_path = '';
            if ($lock !== '' && function_exists('volissam_acme_release_lock')) {
                volissam_acme_release_lock($lock);
            }
            $lock = '';
        };

        // Private-key material must never be left in a temporary ZIP if PHP
        // terminates unexpectedly after archive creation.
        register_shutdown_function($cleanup);

        try {
            if (! self::can_manage_server_security()) {
                throw new RuntimeException(__('You do not have permission to download SSL private-key material.', 'volixta-ssl-security-headers'));
            }
            if (! function_exists('volissam_acme_acquire_lock') || ! function_exists('volissam_acme_create_storage_zip')) {
                throw new RuntimeException(__('The SSL certificate download module is unavailable.', 'volixta-ssl-security-headers'));
            }

            $lock = volissam_acme_acquire_lock();
            $archive = volissam_acme_create_storage_zip();
            $zip_path = (string) ($archive['path'] ?? '');
            $filename = sanitize_file_name((string) ($archive['filename'] ?? 'volixta-ssl-certificate-files.zip'));
            if ($zip_path === '' || is_link($zip_path) || ! is_file($zip_path)) {
                throw new RuntimeException(__('The certificate ZIP could not be created safely.', 'volixta-ssl-security-headers'));
            }

            $contents = function_exists('volissam_fs_get_contents') ? volissam_fs_get_contents($zip_path) : file_get_contents($zip_path);
            if ($contents === false) throw new RuntimeException(__('The certificate ZIP could not be read.', 'volixta-ssl-security-headers'));
            $content_length = strlen($contents);

            // Remove the server-side archive and release the issuance lock before
            // streaming any private material to the browser.
            $cleanup();

            while (ob_get_level()) ob_end_clean();
            nocache_headers();
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $filename . '"');
            header('Content-Length: ' . (string) $content_length);
            header('X-Content-Type-Options: nosniff');
            echo $contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- binary download.
            exit;
        } catch (Throwable $e) {
            $cleanup();
            self::set_error($e->getMessage());
            wp_safe_redirect(self::wizard_url('https'));
            exit;
        }
    }

    public static function handle_request(): void
    {
        $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
            ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])))
            : 'GET';
        if ($method !== 'POST' || ! self::can_access_wizard()) return;
        if (! self::is_wizard_request()) return;

        $nonce = sanitize_text_field(self::post_scalar(self::NONCE_NAME));
        if (! wp_verify_nonce($nonce, self::NONCE_ACTION)) {
            wp_die(esc_html__('Security check failed.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
        }

        $action = sanitize_key(self::post_scalar('volissam_setup_action', 'continue'));
        if ($action === 'skip') {
            self::mark_complete();
            wp_safe_redirect(self::admin_url('setup'));
            exit;
        }
        if ($action === 'download_certificate') {
            self::stream_certificate_zip();
        }

        $step = sanitize_key(self::post_scalar('volissam_setup_step', 'welcome'));
        $choice = sanitize_key(self::post_scalar('volissam_setup_choice', ''));

        if ($step === 'welcome') {
            wp_safe_redirect(self::wizard_url('check'));
            exit;
        }

        if ($step === 'check') {
            $state = self::setup_state();
            if ($state['is_local']) {
                self::mark_complete();
                wp_safe_redirect(self::wizard_url('ready'));
                exit;
            }
            if ($choice === 'create_backup') {
                self::create_safety_backup();
                wp_safe_redirect(self::wizard_url('check'));
                exit;
            }
            wp_safe_redirect(self::wizard_url('https'));
            exit;
        }

        if ($step === 'https') {
            $state = self::setup_state();

            if ($state['is_local']) {
                self::mark_complete();
                wp_safe_redirect(self::wizard_url('ready'));
                exit;
            }

            if ($choice === 'save_hosting_connection') {
                $post = wp_unslash($_POST);
                self::save_hosting_connection(is_array($post) ? $post : []);
                wp_safe_redirect(self::wizard_url('https'));
                exit;
            }

            if (! $state['ssl_valid']) {
                if ($choice === 'request_certificate') {
                    $post = wp_unslash($_POST);
                    self::request_certificate(is_array($post) ? $post : []);
                } elseif ($choice === 'complete_dns') {
                    self::complete_dns_certificate();
                } elseif ($choice === 'install_certificate') {
                    self::install_existing_certificate();
                } elseif ($choice === 'recheck_certificate') {
                    $fresh = self::setup_state();
                    if (! $fresh['ssl_valid']) {
                        self::set_error(__('Volixta still cannot detect a trusted certificate on the public website. Complete the certificate installation, then check again.', 'volixta-ssl-security-headers'));
                    } else {
                        self::set_notice(__('Trusted SSL certificate detected. You can continue the HTTPS setup.', 'volixta-ssl-security-headers'));
                    }
                }
                wp_safe_redirect(self::wizard_url('https'));
                exit;
            }

            if (! $state['wp_https']) {
                if ($choice !== 'enable_wp_https') {
                    self::set_error(__('Activate WordPress HTTPS before continuing.', 'volixta-ssl-security-headers'));
                    wp_safe_redirect(self::wizard_url('https'));
                    exit;
                }
                self::enable_wordpress_https();
                wp_safe_redirect(self::wizard_url('https'));
                exit;
            }

            if (! $state['redirect_on']) {
                if ($choice === 'enable_redirect') {
                    self::enable_https_redirect();
                    wp_safe_redirect(self::wizard_url('https'));
                    exit;
                }
                if ($choice !== 'skip_redirect') {
                    self::set_error(__('Choose whether you want Volixta to redirect HTTP visitors to HTTPS.', 'volixta-ssl-security-headers'));
                    wp_safe_redirect(self::wizard_url('https'));
                    exit;
                }
            }

            wp_safe_redirect(self::wizard_url('protection'));
            exit;
        }

        if ($step === 'protection') {
            $state = self::setup_state();
            if ($state['is_local']) {
                self::set_error(__('Security Headers are not available in local development mode.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('check'));
                exit;
            }
            if (! $state['ssl_valid'] || ! $state['wp_https']) {
                self::set_error(__('Finish the HTTPS step before configuring browser protection.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('https'));
                exit;
            }

            if ($choice === 'keep_headers' && $state['headers_active']) {
                wp_safe_redirect(self::wizard_url('alerts'));
                exit;
            }

            $mode = sanitize_key(self::post_scalar('volissam_header_mode', ''));
            if ($mode === 'recommended') {
                if (! self::apply_recommended_headers()) {
                    wp_safe_redirect(self::wizard_url('protection'));
                    exit;
                }
            } elseif ($mode === 'manual') {
                $post = wp_unslash($_POST);
                if (! self::apply_manual_headers(is_array($post) ? $post : [])) {
                    wp_safe_redirect(self::wizard_url('protection', ['manual' => '1']));
                    exit;
                }
            } else {
                self::set_error(__('Choose Recommended or Manual security headers before continuing.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('protection'));
                exit;
            }

            wp_safe_redirect(self::wizard_url('alerts'));
            exit;
        }

        if ($step === 'alerts') {
            $state = self::setup_state();
            if ($state['is_local']) {
                self::set_error(__('Certificate and protection alerts are not available in local development mode.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('check'));
                exit;
            }
            if (! $state['ssl_valid'] || ! $state['wp_https']) {
                wp_safe_redirect(self::wizard_url('https'));
                exit;
            }
            if (! $state['headers_active']) {
                self::set_error(__('Configure browser protection before continuing to alerts.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('protection'));
                exit;
            }

            if ($choice === 'keep_alerts' && ! empty($state['alerts']['enabled'])) {
                self::mark_complete();
                wp_safe_redirect(self::wizard_url('ready'));
                exit;
            }

            $enabled = self::post_has('volissam_setup_alerts');
            $email = sanitize_email(self::post_scalar('volissam_setup_alert_email'));
            if ($enabled && ! is_email($email)) {
                self::set_error(__('Enter a valid email address before enabling security alerts.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(self::wizard_url('alerts'));
                exit;
            }
            if (! $enabled && ! is_email($email)) {
                $email = sanitize_email((string) get_option('admin_email', ''));
            }
            if (! self::save_alerts($enabled, $email)) {
                wp_safe_redirect(self::wizard_url('alerts'));
                exit;
            }
            self::mark_complete();
            wp_safe_redirect(self::wizard_url('ready'));
            exit;
        }

        wp_safe_redirect(self::wizard_url('check'));
        exit;
    }

    private static function previous_button(string $step): void
    {
        $previous = [
            'check' => 'welcome',
            'https' => 'check',
            'protection' => 'https',
            'alerts' => 'protection',
        ];
        $previous_step = $previous[$step] ?? '';
        if ($previous_step === '') return;
        ?><a class="volissam-setup-previous" href="<?php echo esc_url(self::wizard_url($previous_step)); ?>"><?php esc_html_e('Previous', 'volixta-ssl-security-headers'); ?></a><?php
    }

    private static function actions(string $step, string $label, string $choice = ''): void
    {
        ?>
        <div class="volissam-setup-actions">
            <?php self::previous_button($step); ?>
            <?php if ($choice !== ''): ?><input type="hidden" name="volissam_setup_choice" value="<?php echo esc_attr($choice); ?>"><?php endif; ?>
            <button type="submit" class="volissam-setup-primary"><?php echo esc_html($label); ?></button>
        </div>
        <?php
    }

    private static function progress(string $step, bool $is_local = false): void
    {
        $steps = $is_local ? [
            'welcome' => __('Welcome', 'volixta-ssl-security-headers'),
            'check' => __('Local check', 'volixta-ssl-security-headers'),
            'ready' => __('Ready', 'volixta-ssl-security-headers'),
        ] : [
            'welcome' => __('Welcome', 'volixta-ssl-security-headers'),
            'check' => __('Check', 'volixta-ssl-security-headers'),
            'https' => __('HTTPS', 'volixta-ssl-security-headers'),
            'protection' => __('Protection', 'volixta-ssl-security-headers'),
            'alerts' => __('Alerts', 'volixta-ssl-security-headers'),
            'ready' => __('Ready', 'volixta-ssl-security-headers'),
        ];
        $keys = array_keys($steps);
        $current_index = array_search($step, $keys, true);
        if ($current_index === false) $current_index = 0;
        ?>
        <ol class="volissam-setup-progress" aria-label="<?php echo esc_attr__('Setup progress', 'volixta-ssl-security-headers'); ?>">
            <?php foreach ($steps as $key => $label):
                $index = array_search($key, $keys, true);
                $class = $index < $current_index ? 'is-complete' : ($index === $current_index ? 'is-current' : '');
                ?>
                <li class="<?php echo esc_attr($class); ?>"><span><?php echo $index < $current_index ? '✓' : esc_html((string) ($index + 1)); ?></span><small><?php echo esc_html($label); ?></small></li>
            <?php endforeach; ?>
        </ol>
        <?php
    }

    private static function status_row(string $title, string $description, bool $good, string $good_label, string $bad_label): void
    {
        ?>
        <div class="volissam-setup-status-row">
            <span class="volissam-setup-status-icon <?php echo $good ? 'is-good' : 'is-pending'; ?>" aria-hidden="true"><?php echo $good ? '✓' : '•'; ?></span>
            <span class="volissam-setup-status-copy"><strong><?php echo esc_html($title); ?></strong><small><?php echo esc_html($description); ?></small></span>
            <span class="volissam-setup-badge <?php echo $good ? 'is-good' : 'is-pending'; ?>"><?php echo esc_html($good ? $good_label : $bad_label); ?></span>
        </div>
        <?php
    }

    private static function render_certificate_flow(array $state): void
    {
        $settings = is_array($state['acme_settings'] ?? null) ? $state['acme_settings'] : [];
        $stored_email = sanitize_email((string) ($settings['email'] ?? ''));
        if (! is_email($stored_email)) $stored_email = sanitize_email((string) get_option('admin_email', ''));
        $terms_accepted = ! empty($settings['terms_accepted_at']);
        $dns_pending = is_array($state['dns_pending'] ?? null) ? $state['dns_pending'] : [];
        $dns_records = [];
        $dns_ready = false;
        if (! empty($dns_pending) && function_exists('volissam_acme_dns_txt_records_ready')) {
            try {
                $dns_records = volissam_acme_dns_txt_records_ready($dns_pending);
                $dns_ready = ! empty($dns_records);
                foreach ($dns_records as $row) {
                    if (empty($row['found'])) $dns_ready = false;
                }
            } catch (Throwable $e) {
                $dns_records = [];
                $dns_ready = false;
            }
        }

        if (! empty($dns_pending)):
            $pending_records = isset($dns_pending['records']) && is_array($dns_pending['records']) ? $dns_pending['records'] : [];
            ?>
            <div class="volissam-setup-focus-card">
                <span class="volissam-setup-focus-step"><?php esc_html_e('Certificate action', 'volixta-ssl-security-headers'); ?></span>
                <h2><?php esc_html_e('Add these DNS TXT records first.', 'volixta-ssl-security-headers'); ?></h2>
                <p><?php esc_html_e('Do not leave the wizard. Add every TXT record at your DNS provider, then use “Check DNS again”. Volixta will only offer issuance when the records are visible.', 'volixta-ssl-security-headers'); ?></p>
                <div class="volissam-setup-dns-list">
                    <?php foreach ($pending_records as $i => $record):
                        $found = isset($dns_records[$i]) && ! empty($dns_records[$i]['found']);
                        ?>
                        <div class="volissam-setup-dns-record">
                            <span><strong>TXT</strong><small><?php echo $found ? esc_html__('Detected', 'volixta-ssl-security-headers') : esc_html__('Waiting', 'volixta-ssl-security-headers'); ?></small></span>
                            <label><?php esc_html_e('Name / Host', 'volixta-ssl-security-headers'); ?><code><?php echo esc_html((string) ($record['name'] ?? '')); ?></code></label>
                            <label><?php esc_html_e('Value', 'volixta-ssl-security-headers'); ?><code><?php echo esc_html((string) ($record['value'] ?? '')); ?></code></label>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
            <div class="volissam-setup-actions volissam-setup-actions--split">
                <?php self::previous_button('https'); ?>
                <div class="volissam-setup-action-group">
                    <a class="volissam-setup-secondary" href="<?php echo esc_url(self::wizard_url('https', ['dns_check' => time()])); ?>"><?php esc_html_e('Check DNS again', 'volixta-ssl-security-headers'); ?></a>
                    <?php if ($dns_ready): ?>
                        <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="https">
                            <input type="hidden" name="volissam_setup_choice" value="complete_dns">
                            <button type="submit" class="volissam-setup-primary"><?php esc_html_e('Verify DNS & issue certificate', 'volixta-ssl-security-headers'); ?></button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>
            <?php
            return;
        endif;

        if (! empty($state['certificate_files_ready'])):
            $storage = function_exists('volissam_acme_storage_location') ? volissam_acme_storage_location() : [];
            $storage_path = (string) ($storage['path'] ?? '');
            $provider_name = (string) (($state['hosting']['name'] ?? '') ?: __('your hosting provider', 'volixta-ssl-security-headers'));
            ?>
            <div class="volissam-setup-focus-card is-success-soft">
                <span class="volissam-setup-focus-step"><?php esc_html_e('Certificate generated', 'volixta-ssl-security-headers'); ?></span>
                <h2><?php esc_html_e('Now install the certificate on the hosting account.', 'volixta-ssl-security-headers'); ?></h2>
                <p><?php
                /* translators: %s: hosting provider name. */
                printf(esc_html__('The certificate files are ready, but %s is not serving them yet. Install them, then come back here and let Volixta verify port 443.', 'volixta-ssl-security-headers'), esc_html($provider_name));
                ?></p>
            </div>

            <div class="volissam-setup-install-grid">
                <div>
                    <strong><?php esc_html_e('1. Download the certificate files', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php esc_html_e('The ZIP contains certificate.pem, private-key.pem, ca-bundle.pem and fullchain.pem. Keep the private key secret.', 'volixta-ssl-security-headers'); ?></p>
                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                        <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                        <input type="hidden" name="volissam_setup_step" value="https">
                        <input type="hidden" name="volissam_setup_action" value="download_certificate">
                        <button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Download SSL ZIP', 'volixta-ssl-security-headers'); ?></button>
                    </form>
                </div>
                <div>
                    <strong><?php esc_html_e('2. Install it in the hosting panel', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php esc_html_e('Import the certificate, private key and CA bundle in your hosting SSL/TLS section, then enable that certificate for this domain.', 'volixta-ssl-security-headers'); ?></p>
                    <?php if (! empty($state['hosting_url'])): ?>
                        <a class="volissam-setup-secondary" href="<?php echo esc_url($state['hosting_url']); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e('Open hosting panel', 'volixta-ssl-security-headers'); ?> ↗</a>
                    <?php endif; ?>
                </div>
                <div>
                    <strong><?php esc_html_e('3. Verify the public certificate', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php esc_html_e('After the host activates the certificate, click the verification button. The wizard will not continue until the certificate is trusted.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            </div>
            <?php if ($storage_path !== ''): ?>
                <details class="volissam-setup-details"><summary><?php esc_html_e('Where Volixta stored the generated files', 'volixta-ssl-security-headers'); ?></summary><code><?php echo esc_html($storage_path); ?></code></details>
            <?php endif; ?>
            <?php
            $connection = is_array($state['hosting_connection'] ?? null) ? $state['hosting_connection'] : [];
            $connection_panels = is_array($connection['panels'] ?? null) ? $connection['panels'] : [];
            $connection_panel = sanitize_key((string) ($connection['panel'] ?? 'cpanel'));
            $connection_panel_name = (string) ($connection['panel_name'] ?? 'cPanel');
            $connection_config = is_array($connection_panels[$connection_panel] ?? null) ? $connection_panels[$connection_panel] : [];
            ?>

            <?php if (! empty($connection['enabled'])): ?>
                <div class="volissam-setup-hosting-status is-connected">
                    <span class="volissam-setup-hosting-status-icon" aria-hidden="true">✓</span>
                    <div>
                        <strong><?php
                        /* translators: %s: hosting control panel name, for example cPanel. */
                        printf(esc_html__('%s configured', 'volixta-ssl-security-headers'), esc_html($connection_panel_name));
                        ?></strong>
                        <small>
                            <?php
                            $connection_bits = array_filter([
                                (string) ($connection_config['endpoint'] ?? ''),
                                (string) ($connection_config['username'] ?? ''),
                            ]);
                            echo esc_html(! empty($connection_bits) ? implode(' · ', $connection_bits) : __('Credentials are stored securely.', 'volixta-ssl-security-headers'));
                            ?>
                        </small>
                    </div>
                    <span class="volissam-setup-badge is-good"><?php esc_html_e('Ready', 'volixta-ssl-security-headers'); ?></span>
                </div>
            <?php elseif (! empty($connection['configured'])): ?>
                <div class="volissam-setup-hosting-status">
                    <span class="volissam-setup-hosting-status-icon" aria-hidden="true">i</span>
                    <div>
                        <strong><?php
                        /* translators: %s: hosting control panel name, for example cPanel. */
                        printf(esc_html__('%s account saved', 'volixta-ssl-security-headers'), esc_html($connection_panel_name));
                        ?></strong>
                        <small><?php esc_html_e('The credentials are present, but automatic certificate installation is currently disabled.', 'volixta-ssl-security-headers'); ?></small>
                    </div>
                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                        <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                        <input type="hidden" name="volissam_setup_step" value="https">
                        <input type="hidden" name="volissam_setup_choice" value="save_hosting_connection">
                        <input type="hidden" name="panel_type" value="<?php echo esc_attr($connection_panel); ?>">
                        <button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Enable automatic installation', 'volixta-ssl-security-headers'); ?></button>
                    </form>
                </div>
            <?php else: ?>
                <details class="volissam-setup-hosting-connect" data-volissam-hosting-connect>
                    <summary>
                        <span>
                            <strong><?php esc_html_e('Automatic installation', 'volixta-ssl-security-headers'); ?></strong>
                            <small><?php esc_html_e('Connect cPanel, Plesk or DirectAdmin so Volixta can install this certificate for you.', 'volixta-ssl-security-headers'); ?></small>
                        </span>
                        <span class="volissam-setup-secondary"><?php esc_html_e('Connect hosting account', 'volixta-ssl-security-headers'); ?></span>
                    </summary>
                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>" class="volissam-setup-hosting-form" data-volissam-hosting-form>
                        <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                        <input type="hidden" name="volissam_setup_step" value="https">
                        <input type="hidden" name="volissam_setup_choice" value="save_hosting_connection">

                        <label class="volissam-setup-input-card volissam-setup-hosting-panel-select">
                            <span><strong><?php esc_html_e('Control panel', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Choose the panel used by this hosting account.', 'volixta-ssl-security-headers'); ?></small></span>
                            <select name="panel_type" data-volissam-hosting-panel-select>
                                <?php foreach (['cpanel' => 'cPanel', 'plesk' => 'Plesk', 'directadmin' => 'DirectAdmin'] as $panel_key => $panel_label): ?>
                                    <option value="<?php echo esc_attr($panel_key); ?>" <?php selected($connection_panel, $panel_key); ?>><?php echo esc_html($panel_label); ?></option>
                                <?php endforeach; ?>
                            </select>
                        </label>

                        <?php foreach ($connection_panels as $panel_key => $panel_config):
                            $panel_key = sanitize_key((string) $panel_key);
                            if (! in_array($panel_key, ['cpanel', 'plesk', 'directadmin'], true)) continue;
                            $is_active_panel = $panel_key === $connection_panel;
                            $field_names = $panel_key === 'cpanel'
                                ? ['endpoint' => 'acme_cpanel_url', 'username' => 'acme_cpanel_username', 'secret' => 'acme_cpanel_token']
                                : ($panel_key === 'plesk'
                                    ? ['endpoint' => 'hosting_plesk_host', 'username' => 'hosting_plesk_username', 'secret' => 'hosting_plesk_secret']
                                    : ['endpoint' => 'hosting_directadmin_host', 'username' => 'hosting_directadmin_username', 'secret' => 'hosting_directadmin_secret']);
                        ?>
                            <div class="volissam-setup-hosting-fields" data-volissam-hosting-panel="<?php echo esc_attr($panel_key); ?>" <?php echo $is_active_panel ? '' : 'hidden'; ?>>
                                <label class="volissam-setup-input-card">
                                    <span><strong><?php esc_html_e('Server endpoint', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html((string) ($panel_config['endpoint_help'] ?? '')); ?></small></span>
                                    <input type="url" name="<?php echo esc_attr($field_names['endpoint']); ?>" value="<?php echo esc_attr((string) ($panel_config['endpoint'] ?? '')); ?>" placeholder="<?php echo esc_attr((string) ($panel_config['endpoint_placeholder'] ?? '')); ?>" autocomplete="url" <?php echo $is_active_panel ? 'required' : 'disabled'; ?>>
                                </label>
                                <label class="volissam-setup-input-card">
                                    <span><strong><?php echo esc_html((string) ($panel_config['username_label'] ?? __('Username', 'volixta-ssl-security-headers'))); ?></strong><small><?php echo esc_html((string) ($panel_config['name'] ?? '')); ?></small></span>
                                    <input type="text" name="<?php echo esc_attr($field_names['username']); ?>" value="<?php echo esc_attr((string) ($panel_config['username'] ?? '')); ?>" autocomplete="username" <?php echo $is_active_panel ? 'required' : 'disabled'; ?>>
                                </label>
                                <label class="volissam-setup-input-card volissam-setup-hosting-secret">
                                    <span><strong><?php echo esc_html((string) ($panel_config['secret_label'] ?? __('Secret', 'volixta-ssl-security-headers'))); ?></strong><small><?php esc_html_e('Encrypted before it is stored in WordPress.', 'volixta-ssl-security-headers'); ?></small></span>
                                    <input type="password" name="<?php echo esc_attr($field_names['secret']); ?>" value="" placeholder="<?php echo esc_attr((string) ($panel_config['secret_placeholder'] ?? '')); ?>" autocomplete="new-password" data-volissam-secret-stored="<?php echo ! empty($panel_config['secret_set']) ? '1' : '0'; ?>" <?php echo ($is_active_panel && empty($panel_config['secret_set'])) ? 'required' : ($is_active_panel ? '' : 'disabled'); ?>>
                                </label>
                            </div>
                        <?php endforeach; ?>

                        <div class="volissam-setup-hosting-form-note">
                            <span aria-hidden="true">🔒</span>
                            <p><?php esc_html_e('Volixta stores the secret encrypted and uses it only for authenticated SSL installation requests to the selected control panel.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <div class="volissam-setup-hosting-form-actions">
                            <button type="submit" class="volissam-setup-primary"><?php esc_html_e('Save & connect', 'volixta-ssl-security-headers'); ?></button>
                        </div>
                    </form>
                </details>
            <?php endif; ?>

            <div class="volissam-setup-actions volissam-setup-actions--split">
                <?php self::previous_button('https'); ?>
                <div class="volissam-setup-action-group">
                    <?php if (! empty($connection['enabled'])): ?>
                        <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="https">
                            <input type="hidden" name="volissam_setup_choice" value="install_certificate">
                            <button type="submit" class="volissam-setup-primary"><?php
                            /* translators: %s: hosting control panel name, for example cPanel. */
                            printf(esc_html__('Install SSL on %s', 'volixta-ssl-security-headers'), esc_html($connection_panel_name));
                            ?></button>
                        </form>
                    <?php endif; ?>
                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                        <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                        <input type="hidden" name="volissam_setup_step" value="https">
                        <input type="hidden" name="volissam_setup_choice" value="recheck_certificate">
                        <button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Check certificate again', 'volixta-ssl-security-headers'); ?></button>
                    </form>
                </div>
            </div>
            <?php
            return;
        endif;
        ?>
        <div class="volissam-setup-focus-card">
            <span class="volissam-setup-focus-step"><?php esc_html_e('Required action', 'volixta-ssl-security-headers'); ?></span>
            <h2><?php esc_html_e('Create a trusted SSL certificate.', 'volixta-ssl-security-headers'); ?></h2>
            <p><?php esc_html_e('Volixta cannot continue to HTTPS settings until the public domain has a trusted certificate. Configure the certificate here without leaving the wizard.', 'volixta-ssl-security-headers'); ?></p>
        </div>
        <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>" class="volissam-setup-certificate-form">
            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
            <input type="hidden" name="volissam_setup_step" value="https">
            <input type="hidden" name="volissam_setup_choice" value="request_certificate">
            <input type="hidden" name="acme_environment" value="production">

            <div class="volissam-setup-form-grid">
                <label class="volissam-setup-input-card">
                    <span><strong><?php esc_html_e('Domain', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Detected from WordPress', 'volixta-ssl-security-headers'); ?></small></span>
                    <input type="text" value="<?php echo esc_attr((string) $state['acme_host']); ?>" readonly>
                </label>
                <label class="volissam-setup-input-card">
                    <span><strong><?php esc_html_e('Let’s Encrypt contact email', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Sent to Let’s Encrypt as the ACME contact address', 'volixta-ssl-security-headers'); ?></small></span>
                    <input type="email" name="acme_email" value="<?php echo esc_attr($stored_email); ?>" required autocomplete="email">
                </label>
            </div>

            <fieldset class="volissam-setup-choice-fieldset">
                <legend><?php esc_html_e('How should Let’s Encrypt verify this domain?', 'volixta-ssl-security-headers'); ?></legend>
                <label class="volissam-setup-choice-card">
                    <input type="radio" name="acme_challenge_mode" value="http-01" required>
                    <span><strong><?php esc_html_e('Automatic web validation', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Best for most websites. Let’s Encrypt checks a temporary file over port 80.', 'volixta-ssl-security-headers'); ?></small><em><?php esc_html_e('Recommended for standard domains', 'volixta-ssl-security-headers'); ?></em></span>
                </label>
                <label class="volissam-setup-choice-card">
                    <input type="radio" name="acme_challenge_mode" value="dns-01" required data-volissam-dns-mode>
                    <span><strong><?php esc_html_e('DNS TXT validation', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Choose this when HTTP validation is unavailable or when you need a wildcard certificate.', 'volixta-ssl-security-headers'); ?></small></span>
                </label>
            </fieldset>

            <?php if (! empty($state['acme_alias'])): ?>
                <label class="volissam-setup-check-card">
                    <input type="checkbox" name="acme_include_alias" value="1">
                    <span><strong><?php
                    /* translators: %s: alternate domain name (www or non-www variant). */
                    printf(esc_html__('Also secure %s', 'volixta-ssl-security-headers'), esc_html((string) $state['acme_alias']));
                    ?></strong><small><?php esc_html_e('Select this only if that www/non-www address points to this same website.', 'volixta-ssl-security-headers'); ?></small></span>
                </label>
            <?php endif; ?>
            <label class="volissam-setup-check-card" data-volissam-wildcard-row hidden>
                <input type="checkbox" name="acme_include_wildcard" value="1">
                <span><strong><?php
                /* translators: %s: base domain name used for the wildcard certificate. */
                printf(esc_html__('Also secure *.%s', 'volixta-ssl-security-headers'), esc_html(preg_replace('/^www\./i', '', (string) $state['acme_host'])));
                ?></strong><small><?php esc_html_e('Wildcard certificates require DNS TXT validation.', 'volixta-ssl-security-headers'); ?></small></span>
            </label>
            <label class="volissam-setup-check-card">
                <input type="checkbox" name="acme_auto_renew" value="1">
                <span><strong><?php esc_html_e('Enable automatic renewal', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Available for automatic HTTP validation. This choice is optional and is not selected for you.', 'volixta-ssl-security-headers'); ?></small></span>
            </label>
            <?php if ($terms_accepted): ?>
                <div class="volissam-setup-confirmed-line">✓ <?php esc_html_e('Let’s Encrypt terms were already accepted on this site.', 'volixta-ssl-security-headers'); ?><input type="hidden" name="acme_terms_agreed" value="1"></div>
            <?php else: ?>
                <label class="volissam-setup-check-card is-required">
                    <input type="checkbox" name="acme_terms_agreed" value="1" required>
                    <span><strong><?php esc_html_e('I agree to the Let’s Encrypt certificate authority terms.', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Required before a certificate can be requested.', 'volixta-ssl-security-headers'); ?> <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer"><?php esc_html_e('Review legal documents', 'volixta-ssl-security-headers'); ?> ↗</a></small></span>
                </label>
            <?php endif; ?>
            <div class="volissam-setup-actions">
                <?php self::previous_button('https'); ?>
                <button type="submit" class="volissam-setup-primary"><?php esc_html_e('Request certificate', 'volixta-ssl-security-headers'); ?></button>
            </div>
        </form>
        <?php
    }

    private static function manual_header_descriptions(): array
    {
        return [
            'Content-Security-Policy' => __('Controls which content the browser is allowed to load. Volixta’s default value only upgrades insecure HTTP resources.', 'volixta-ssl-security-headers'),
            'Content-Security-Policy-Report-Only' => __('Tests a CSP policy without blocking content.', 'volixta-ssl-security-headers'),
            'X-Content-Security-Policy' => __('Legacy CSP header for very old browsers.', 'volixta-ssl-security-headers'),
            'Permissions-Policy' => __('Limits browser features such as camera, microphone and geolocation.', 'volixta-ssl-security-headers'),
            'Referrer-Policy' => __('Controls how much referrer information is sent to other websites.', 'volixta-ssl-security-headers'),
            'Cross-Origin-Opener-Policy' => __('Controls how this page shares a browsing context with cross-origin pages.', 'volixta-ssl-security-headers'),
            'Cross-Origin-Opener-Policy-Report-Only' => __('Report-only variant of Cross-Origin-Opener-Policy.', 'volixta-ssl-security-headers'),
            'Cross-Origin-Embedder-Policy' => __('Controls which cross-origin resources may be embedded.', 'volixta-ssl-security-headers'),
            'Cross-Origin-Embedder-Policy-Report-Only' => __('Report-only variant of Cross-Origin-Embedder-Policy.', 'volixta-ssl-security-headers'),
            'Cross-Origin-Resource-Policy' => __('Controls which origins may load this site’s resources.', 'volixta-ssl-security-headers'),
            'X-Content-Type-Options' => __('Stops MIME-type sniffing.', 'volixta-ssl-security-headers'),
            'X-Frame-Options' => __('Helps prevent this site from being embedded in an unwanted frame.', 'volixta-ssl-security-headers'),
            'X-Permitted-Cross-Domain-Policies' => __('Disables legacy Adobe cross-domain policy files.', 'volixta-ssl-security-headers'),
            'Access-Control-Allow-Methods' => __('Declares allowed HTTP methods for cross-origin requests.', 'volixta-ssl-security-headers'),
            'Access-Control-Allow-Headers' => __('Declares allowed request headers for cross-origin requests.', 'volixta-ssl-security-headers'),
            'Strict-Transport-Security' => __('Makes browsers remember HTTPS. Enable only when HTTPS is permanent for the required hostnames.', 'volixta-ssl-security-headers'),
        ];
    }

    public static function render_page(): void
    {
        if (! self::can_access_wizard()) {
            wp_die(esc_html__('You do not have permission to access this setup wizard.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
        }

        $step = sanitize_key(self::query_scalar('step', 'welcome'));
        $allowed = ['welcome', 'check', 'https', 'protection', 'alerts', 'ready'];
        if (! in_array($step, $allowed, true)) $step = 'welcome';

        $state = self::setup_state();
        if ($state['is_local'] && in_array($step, ['https', 'protection', 'alerts'], true)) {
            $step = 'check';
        }
        if (! $state['is_local'] && in_array($step, ['protection', 'alerts'], true) && (! $state['ssl_valid'] || ! $state['wp_https'])) {
            $step = 'https';
        }
        if (! $state['is_local'] && $step === 'alerts' && ! $state['headers_active']) {
            $step = 'protection';
        }
        if ($step === 'ready' && ! get_option('volissam_setup_completed', false)) $step = 'welcome';

        $error = self::pull_error();
        $notice = self::pull_notice();
        $alerts = is_array($state['alerts']) ? $state['alerts'] : [];
        $alert_email = sanitize_email((string) ($alerts['email'] ?? ''));
        if (! is_email($alert_email)) $alert_email = sanitize_email((string) get_option('admin_email', ''));
        ?>
        <div class="wrap volissam-setup-wrap">
            <div class="volissam-setup-shell">
                <div
                    class="volissam-setup-navigation-feedback"
                    data-volissam-navigation-feedback
                    data-label-loading="<?php echo esc_attr__('Loading next step…', 'volixta-ssl-security-headers'); ?>"
                    data-label-continuing="<?php echo esc_attr__('Continuing…', 'volixta-ssl-security-headers'); ?>"
                    data-label-back="<?php echo esc_attr__('Going back…', 'volixta-ssl-security-headers'); ?>"
                    data-label-working="<?php echo esc_attr__('Please wait…', 'volixta-ssl-security-headers'); ?>"
                    data-label-saving="<?php echo esc_attr__('Saving…', 'volixta-ssl-security-headers'); ?>"
                    data-label-checking="<?php echo esc_attr__('Checking…', 'volixta-ssl-security-headers'); ?>"
                    data-label-installing="<?php echo esc_attr__('Installing…', 'volixta-ssl-security-headers'); ?>"
                    data-label-exiting="<?php echo esc_attr__('Exiting setup…', 'volixta-ssl-security-headers'); ?>"
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                    hidden
                >
                    <span class="volissam-setup-navigation-spinner" aria-hidden="true"></span>
                    <span data-volissam-navigation-message><?php esc_html_e('Loading next step…', 'volixta-ssl-security-headers'); ?></span>
                </div>
                <header class="volissam-setup-header">
                    <div class="volissam-setup-brand">
                        <span class="volissam-setup-brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm0 4 4 1.5V11c0 3.2-1.8 6-4 7.3C9.8 17 8 14.2 8 11V7.5L12 6Z"/></svg></span>
                        <div><strong><?php esc_html_e('Volixta SSL & Security', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Guided Setup', 'volixta-ssl-security-headers'); ?></small></div>
                    </div>
                    <?php if ($step !== 'ready'): ?>
                        <form method="post" action="<?php echo esc_url(self::wizard_url($step)); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_action" value="skip">
                            <button type="submit" class="volissam-setup-skip"><?php esc_html_e('Exit setup', 'volixta-ssl-security-headers'); ?></button>
                        </form>
                    <?php endif; ?>
                </header>

                <?php self::progress($step, (bool) $state['is_local']); ?>

                <main class="volissam-setup-card" data-volissam-navigation-region>
                    <?php if ($error !== ''): ?><div class="volissam-setup-notice volissam-setup-notice--error" role="alert"><?php echo esc_html($error); ?></div><?php endif; ?>
                    <?php if ($notice !== ''): ?><div class="volissam-setup-notice volissam-setup-notice--success" role="status"><?php echo esc_html($notice); ?></div><?php endif; ?>

                    <?php if ($step === 'welcome'): ?>
                        <div class="volissam-setup-hero">
                            <span class="volissam-setup-kicker"><?php esc_html_e('Welcome', 'volixta-ssl-security-headers'); ?></span>
                            <h1><?php echo esc_html($state['is_local'] ? __('Local development detected.', 'volixta-ssl-security-headers') : __('Secure the site one action at a time.', 'volixta-ssl-security-headers')); ?></h1>
                            <p><?php echo esc_html($state['is_local'] ? __('Volixta will use a shorter local setup. Production-only actions such as public certificates, HTTPS redirects, Security Headers and monitoring alerts are not offered on localhost.', 'volixta-ssl-security-headers') : __('The wizard checks the result after every important action. Nothing is enabled just because an option was pre-selected, and you do not need to jump between plugin sections to finish the essential setup.', 'volixta-ssl-security-headers')); ?></p>
                        </div>
                        <div class="volissam-setup-benefits">
                            <?php if ($state['is_local']): ?>
                                <div><strong><?php esc_html_e('Short setup', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Only the local environment check is shown.', 'volixta-ssl-security-headers'); ?></span></div>
                                <div><strong><?php esc_html_e('No production rules', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('No redirects or Security Headers are installed locally.', 'volixta-ssl-security-headers'); ?></span></div>
                                <div><strong><?php esc_html_e('Local HTTPS stays optional', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Use mkcert or your local development tool only when you need HTTPS testing.', 'volixta-ssl-security-headers'); ?></span></div>
                            <?php else: ?>
                                <div><strong><?php esc_html_e('No guessing', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Volixta shows the next required action only.', 'volixta-ssl-security-headers'); ?></span></div>
                                <div><strong><?php esc_html_e('Verified progress', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Certificate and HTTPS status are checked before you move on.', 'volixta-ssl-security-headers'); ?></span></div>
                                <div><strong><?php esc_html_e('Your choice', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Recommended and manual protections are never selected for you.', 'volixta-ssl-security-headers'); ?></span></div>
                            <?php endif; ?>
                        </div>
                        <form method="post" action="<?php echo esc_url(self::wizard_url('welcome')); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="welcome">
                            <?php self::actions('welcome', __('Start setup', 'volixta-ssl-security-headers')); ?>
                        </form>

                    <?php elseif ($step === 'check'): ?>
                        <?php if ($state['is_local']): ?>
                            <div class="volissam-setup-title">
                                <span class="volissam-setup-kicker"><?php esc_html_e('Local development', 'volixta-ssl-security-headers'); ?></span>
                                <h1><?php esc_html_e('Nothing production-specific needs to be installed here.', 'volixta-ssl-security-headers'); ?></h1>
                                <p><?php esc_html_e('Volixta detected a local site and removed the setup steps that cannot provide a meaningful public result.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <div class="volissam-setup-section">
                                <?php self::status_row(__('Environment', 'volixta-ssl-security-headers'), __('Local development site detected.', 'volixta-ssl-security-headers'), true, __('Local', 'volixta-ssl-security-headers'), __('Local', 'volixta-ssl-security-headers')); ?>
                                <?php self::status_row(__('Local HTTPS', 'volixta-ssl-security-headers'), __('Optional. Configure HTTPS in your local development tool or with mkcert when you specifically need it for testing.', 'volixta-ssl-security-headers'), $state['wp_https'], __('Configured', 'volixta-ssl-security-headers'), __('Optional', 'volixta-ssl-security-headers')); ?>
                            </div>
                            <div class="volissam-setup-info-card"><span class="volissam-setup-info-icon" aria-hidden="true">⌂</span><div><strong><?php esc_html_e('Production-only actions are disabled locally', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('Let’s Encrypt certificates, forced HTTPS redirects, Security Headers, HSTS and certificate/protection alerts are intentionally skipped on localhost. Configure them after the site is available on a public or staging hostname.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('check')); ?>">
                                <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                                <input type="hidden" name="volissam_setup_step" value="check">
                                <?php self::actions('check', __('Finish local setup', 'volixta-ssl-security-headers'), 'finish_local'); ?>
                            </form>
                        <?php else: ?>
                        <div class="volissam-setup-title">
                            <span class="volissam-setup-kicker"><?php esc_html_e('Website check', 'volixta-ssl-security-headers'); ?></span>
                            <h1><?php esc_html_e('First, check what is already ready.', 'volixta-ssl-security-headers'); ?></h1>
                            <p><?php esc_html_e('No security setting is changed on this screen. If a recovery backup is useful, you decide whether to create it.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <div class="volissam-setup-section">
                            <?php self::status_row(__('SSL certificate', 'volixta-ssl-security-headers'), __('A trusted public certificate is required before HTTPS can be activated.', 'volixta-ssl-security-headers'), $state['ssl_valid'], __('Detected', 'volixta-ssl-security-headers'), __('Not detected', 'volixta-ssl-security-headers')); ?>
                            <?php self::status_row(__('WordPress HTTPS', 'volixta-ssl-security-headers'), __('Home and Site URLs should use HTTPS after the certificate is ready.', 'volixta-ssl-security-headers'), $state['wp_https'], __('Active', 'volixta-ssl-security-headers'), __('Not active', 'volixta-ssl-security-headers')); ?>
                            <?php self::status_row(__('Security headers', 'volixta-ssl-security-headers'), __('Browser protections can be configured later in this same wizard.', 'volixta-ssl-security-headers'), $state['headers_active'], __('Active', 'volixta-ssl-security-headers'), __('Not configured', 'volixta-ssl-security-headers')); ?>
                        </div>

                        <?php if ($state['can_backup'] && ! $state['backup_ready']): ?>
                            <div class="volissam-setup-decision-card">
                                <div><span class="volissam-setup-decision-badge"><?php esc_html_e('Recommended', 'volixta-ssl-security-headers'); ?></span><strong><?php esc_html_e('Create a .htaccess safety backup?', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('This gives you a recovery copy before Volixta later changes redirects or Apache security headers. It is not created unless you click the button.', 'volixta-ssl-security-headers'); ?></p></div>
                                <form method="post" action="<?php echo esc_url(self::wizard_url('check')); ?>">
                                    <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                                    <input type="hidden" name="volissam_setup_step" value="check">
                                    <input type="hidden" name="volissam_setup_choice" value="create_backup">
                                    <button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Create safety backup', 'volixta-ssl-security-headers'); ?></button>
                                </form>
                            </div>
                        <?php elseif ($state['backup_ready']): ?>
                            <p class="volissam-setup-footnote is-good">✓ <?php esc_html_e('A Volixta safety backup is already available.', 'volixta-ssl-security-headers'); ?></p>
                        <?php endif; ?>

                        <form method="post" action="<?php echo esc_url(self::wizard_url('check')); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="check">
                            <?php self::actions('check', __('Continue to HTTPS', 'volixta-ssl-security-headers'), 'continue'); ?>
                        </form>
                        <?php endif; ?>

                    <?php elseif ($step === 'https'): ?>
                        <div class="volissam-setup-title">
                            <span class="volissam-setup-kicker"><?php esc_html_e('HTTPS', 'volixta-ssl-security-headers'); ?></span>
                            <h1><?php esc_html_e('Secure the connection before anything else.', 'volixta-ssl-security-headers'); ?></h1>
                            <p><?php esc_html_e('This step changes depending on the site’s real SSL state. You will not be sent to another plugin section to figure out what to do.', 'volixta-ssl-security-headers'); ?></p>
                        </div>

                        <?php if ($state['is_local']): ?>
                            <div class="volissam-setup-info-card"><span class="volissam-setup-info-icon" aria-hidden="true">⌂</span><div><strong><?php esc_html_e('Local development environment', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('Enable HTTPS in your local development application first. Volixta will not force a local HTTP site to HTTPS.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="https"><?php self::actions('https', __('Continue', 'volixta-ssl-security-headers')); ?></form>
                        <?php elseif (! $state['ssl_valid']): ?>
                            <?php self::render_certificate_flow($state); ?>
                        <?php elseif (! $state['wp_https']): ?>
                            <div class="volissam-setup-success-card"><span aria-hidden="true">✓</span><div><strong><?php esc_html_e('Trusted certificate detected', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('The certificate is working on port 443. The next action is to tell WordPress to use HTTPS for its Home and Site URLs.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <div class="volissam-setup-guided-action"><span>1</span><div><strong><?php esc_html_e('Activate HTTPS in WordPress', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('Volixta will first verify the trusted certificate again, then change only http:// to https:// in the WordPress Home and Site URLs.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>">
                                <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                                <input type="hidden" name="volissam_setup_step" value="https">
                                <?php self::actions('https', __('Activate WordPress HTTPS', 'volixta-ssl-security-headers'), 'enable_wp_https'); ?>
                            </form>
                        <?php elseif (! $state['redirect_on']): ?>
                            <div class="volissam-setup-success-card"><span aria-hidden="true">✓</span><div><strong><?php esc_html_e('WordPress HTTPS is active', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('The secure URL is ready. Decide explicitly whether HTTP visitors should be redirected to HTTPS.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <div class="volissam-setup-decision-card is-large">
                                <div><span class="volissam-setup-decision-badge"><?php esc_html_e('Recommended', 'volixta-ssl-security-headers'); ?></span><strong><?php esc_html_e('Redirect all HTTP visits to HTTPS?', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('This keeps visitors and search engines on the secure version. Volixta uses .htaccess when safe and a WordPress fallback otherwise.', 'volixta-ssl-security-headers'); ?></p></div>
                            </div>
                            <div class="volissam-setup-actions volissam-setup-actions--split">
                                <?php self::previous_button('https'); ?>
                                <div class="volissam-setup-action-group">
                                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="https"><input type="hidden" name="volissam_setup_choice" value="skip_redirect"><button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Continue without redirect', 'volixta-ssl-security-headers'); ?></button></form>
                                    <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="https"><input type="hidden" name="volissam_setup_choice" value="enable_redirect"><button type="submit" class="volissam-setup-primary"><?php esc_html_e('Enable HTTPS redirect', 'volixta-ssl-security-headers'); ?></button></form>
                                </div>
                            </div>
                        <?php else: ?>
                            <div class="volissam-setup-success-card"><span aria-hidden="true">✓</span><div><strong><?php esc_html_e('HTTPS is fully ready', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('Trusted certificate detected, WordPress uses HTTPS and HTTP visitors are redirected securely.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('https')); ?>"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="https"><?php self::actions('https', __('Continue to protection', 'volixta-ssl-security-headers')); ?></form>
                        <?php endif; ?>

                    <?php elseif ($step === 'protection'): ?>
                        <div class="volissam-setup-title">
                            <span class="volissam-setup-kicker"><?php esc_html_e('Security headers', 'volixta-ssl-security-headers'); ?></span>
                            <h1><?php esc_html_e('Choose how browser protection should be configured.', 'volixta-ssl-security-headers'); ?></h1>
                            <p><?php esc_html_e('Nothing is selected automatically. Choose the recommended profile or configure the individual headers yourself without leaving the wizard.', 'volixta-ssl-security-headers'); ?></p>
                        </div>

                        <?php if ($state['headers_active']): ?>
                            <div class="volissam-setup-success-card"><span aria-hidden="true">✓</span><div><strong><?php esc_html_e('Security headers are already active', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('You can keep the current configuration or deliberately replace it with a new recommended/manual configuration.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('protection')); ?>" class="volissam-setup-keep-form"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="protection"><input type="hidden" name="volissam_setup_choice" value="keep_headers"><button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Keep current headers & continue', 'volixta-ssl-security-headers'); ?></button></form>
                        <?php endif; ?>

                        <form method="post" action="<?php echo esc_url(self::wizard_url('protection')); ?>" data-volissam-header-form>
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="protection">
                            <fieldset class="volissam-setup-choice-fieldset">
                                <legend><?php esc_html_e('Choose one configuration method', 'volixta-ssl-security-headers'); ?></legend>
                                <label class="volissam-setup-choice-card is-recommended">
                                    <input type="radio" name="volissam_header_mode" value="recommended" required data-volissam-header-mode="recommended">
                                    <span><strong><?php esc_html_e('Recommended protection', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Use Volixta’s compatibility-oriented defaults for MIME protection, framing, referrer privacy, permissions, CSP upgrade and cross-origin behavior.', 'volixta-ssl-security-headers'); ?></small><em><?php esc_html_e('HSTS stays off unless you explicitly choose it in Manual mode.', 'volixta-ssl-security-headers'); ?></em></span>
                                </label>
                                <label class="volissam-setup-choice-card">
                                    <input type="radio" name="volissam_header_mode" value="manual" required data-volissam-header-mode="manual">
                                    <span><strong><?php esc_html_e('Configure manually', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Choose each header yourself and edit its value. No header is pre-selected.', 'volixta-ssl-security-headers'); ?></small></span>
                                </label>
                            </fieldset>

                            <div class="volissam-setup-recommended-preview" data-volissam-recommended-preview hidden>
                                <strong><?php esc_html_e('What the recommended profile will enable', 'volixta-ssl-security-headers'); ?></strong>
                                <div><span>✓ X-Content-Type-Options</span><span>✓ X-Frame-Options</span><span>✓ Referrer-Policy</span><span>✓ Permissions-Policy</span><span>✓ CSP: upgrade-insecure-requests</span><span>✓ Compatible cross-origin defaults</span></div>
                            </div>

                            <div class="volissam-setup-manual-headers" data-volissam-manual-headers hidden>
                                <div class="volissam-setup-caution"><strong><?php esc_html_e('Manual mode', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('Enable only the headers you understand. Incorrect CSP or cross-origin values can break scripts, embeds, APIs or third-party services.', 'volixta-ssl-security-headers'); ?></p></div>
                                <?php $descriptions = self::manual_header_descriptions(); $defaults = function_exists('volissam_default_headers_config') ? volissam_default_headers_config() : []; ?>
                                <div class="volissam-setup-header-list">
                                    <?php foreach ($defaults as $name => $row): $token = sanitize_key($name); $is_hsts = $name === 'Strict-Transport-Security'; ?>
                                        <div class="volissam-setup-header-row <?php echo $is_hsts ? 'is-hsts' : ''; ?>">
                                            <label class="volissam-setup-header-toggle"><input type="checkbox" name="volissam_manual_headers[<?php echo esc_attr($token); ?>]" value="1" data-volissam-manual-header><span><strong><?php echo esc_html($name); ?></strong><small><?php echo esc_html((string) ($descriptions[$name] ?? '')); ?></small><?php if ($is_hsts): ?><em><?php esc_html_e('Persistent browser rule — enable only when HTTPS is permanent.', 'volixta-ssl-security-headers'); ?></em><?php endif; ?></span></label>
                                            <label class="volissam-setup-header-value"><span><?php esc_html_e('Value', 'volixta-ssl-security-headers'); ?></span><input type="text" name="volissam_manual_values[<?php echo esc_attr($token); ?>]" value="<?php echo esc_attr((string) ($row['value'] ?? '')); ?>" disabled data-volissam-manual-value></label>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>

                            <div class="volissam-setup-actions">
                                <?php self::previous_button('protection'); ?>
                                <button type="submit" class="volissam-setup-primary"><?php esc_html_e('Apply selected protection', 'volixta-ssl-security-headers'); ?></button>
                            </div>
                        </form>

                    <?php elseif ($step === 'alerts'): ?>
                        <div class="volissam-setup-title">
                            <span class="volissam-setup-kicker"><?php esc_html_e('Security alerts', 'volixta-ssl-security-headers'); ?></span>
                            <h1><?php esc_html_e('Decide whether Volixta should email you about important SSL changes.', 'volixta-ssl-security-headers'); ?></h1>
                            <p><?php esc_html_e('Alerts are optional and are not enabled for you automatically.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <?php if (! empty($alerts['enabled'])): ?>
                            <div class="volissam-setup-success-card"><span aria-hidden="true">✓</span><div><strong><?php esc_html_e('Security alerts are already enabled', 'volixta-ssl-security-headers'); ?></strong><p><?php esc_html_e('You can keep the current alert configuration or replace it below.', 'volixta-ssl-security-headers'); ?></p></div></div>
                            <form method="post" action="<?php echo esc_url(self::wizard_url('alerts')); ?>" class="volissam-setup-keep-form"><?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?><input type="hidden" name="volissam_setup_step" value="alerts"><input type="hidden" name="volissam_setup_choice" value="keep_alerts"><button type="submit" class="volissam-setup-secondary"><?php esc_html_e('Keep current alerts & finish', 'volixta-ssl-security-headers'); ?></button></form>
                        <?php endif; ?>
                        <form method="post" action="<?php echo esc_url(self::wizard_url('alerts')); ?>">
                            <?php wp_nonce_field(self::NONCE_ACTION, self::NONCE_NAME); ?>
                            <input type="hidden" name="volissam_setup_step" value="alerts">
                            <div class="volissam-setup-section">
                                <label class="volissam-setup-switch-row">
                                    <span><strong><?php esc_html_e('Enable security alerts', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Run a lightweight daily check for certificate expiry, renewal failures and important browser-security regressions.', 'volixta-ssl-security-headers'); ?></small><em><?php esc_html_e('Optional — not pre-selected', 'volixta-ssl-security-headers'); ?></em></span>
                                    <span class="volissam-setup-switch"><input type="checkbox" name="volissam_setup_alerts" value="1" data-volissam-setup-alerts><i aria-hidden="true"></i></span>
                                </label>
                                <label class="volissam-setup-field is-disabled" data-volissam-setup-alert-email-row>
                                    <span><strong><?php esc_html_e('Notification email', 'volixta-ssl-security-headers'); ?></strong><small><?php esc_html_e('Used only if you enable the alert option above.', 'volixta-ssl-security-headers'); ?></small></span>
                                    <input type="email" name="volissam_setup_alert_email" value="<?php echo esc_attr($alert_email); ?>" maxlength="254" autocomplete="email">
                                </label>
                            </div>
                            <?php self::actions('alerts', __('Finish setup', 'volixta-ssl-security-headers')); ?>
                        </form>

                    <?php else: ?>
                        <?php
                        $state = self::setup_state();
                        $analytics = function_exists('volissam_get_analytics_lite_promo_state')
                            ? volissam_get_analytics_lite_promo_state()
                            : [];
                        ?>
                        <div class="volissam-setup-hero">
                            <span class="volissam-setup-success" aria-hidden="true">✓</span>
                            <h1><?php echo esc_html($state['is_local'] ? __('Local setup complete.', 'volixta-ssl-security-headers') : __('Essential setup complete.', 'volixta-ssl-security-headers')); ?></h1>
                            <p><?php echo esc_html($state['is_local'] ? __('No production security rules were installed. When this site moves to a public or staging hostname, run the wizard there to configure SSL, redirects, Security Headers and alerts.', 'volixta-ssl-security-headers') : __('The wizard has guided the required SSL/HTTPS actions and your chosen browser protections. Advanced tools remain available in the normal interface when you need them.', 'volixta-ssl-security-headers')); ?></p>
                        </div>
                        <div class="volissam-setup-review-grid">
                            <?php if ($state['is_local']): ?>
                                <div><span><?php esc_html_e('Environment', 'volixta-ssl-security-headers'); ?></span><strong><?php esc_html_e('Local development', 'volixta-ssl-security-headers'); ?></strong></div>
                                <div><span><?php esc_html_e('Local HTTPS', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['wp_https'] ? __('Configured', 'volixta-ssl-security-headers') : __('Optional', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('Production protections', 'volixta-ssl-security-headers'); ?></span><strong><?php esc_html_e('Skipped locally', 'volixta-ssl-security-headers'); ?></strong></div>
                            <?php else: ?>
                                <div><span><?php esc_html_e('SSL certificate', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['ssl_valid'] ? __('Verified', 'volixta-ssl-security-headers') : __('Not verified', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('WordPress HTTPS', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['wp_https'] ? __('Active', 'volixta-ssl-security-headers') : __('Not active', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('HTTPS redirect', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['redirect_on'] ? __('Active', 'volixta-ssl-security-headers') : __('Not enabled', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('Security headers', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['headers_active'] ? __('Active', 'volixta-ssl-security-headers') : __('Not active', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('Security alerts', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html(! empty($state['alerts']['enabled']) ? __('Enabled', 'volixta-ssl-security-headers') : __('Off', 'volixta-ssl-security-headers')); ?></strong></div>
                                <div><span><?php esc_html_e('HSTS', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($state['hsts_active'] ? __('Active', 'volixta-ssl-security-headers') : __('Off', 'volixta-ssl-security-headers')); ?></strong></div>
                            <?php endif; ?>
                        </div>

                        <?php if (! empty($analytics) && empty($analytics['installed'])): ?>
                            <div class="volissam-setup-recommendation-intro" aria-label="<?php esc_attr_e('Optional recommendation', 'volixta-ssl-security-headers'); ?>">
                                <span><?php esc_html_e('Optional recommendation', 'volixta-ssl-security-headers'); ?></span>
                                <strong><?php esc_html_e('Recommended for your site', 'volixta-ssl-security-headers'); ?></strong>
                                <p><?php esc_html_e('Add simple, privacy-friendly analytics directly inside WordPress.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <section class="volissam-setup-analytics-card" aria-labelledby="volissam-setup-analytics-title">
                                <div class="volissam-setup-analytics-copy">
                                    <div class="volissam-setup-analytics-heading">
                                        <span class="volissam-setup-analytics-mark" aria-hidden="true">
                                            <svg viewBox="0 0 28 28" role="presentation"><path d="M4 22V12h4v10H4Zm8 0V6h4v16h-4Zm8 0V9h4v13h-4Z"/><path d="M3 24h22v2H3z"/></svg>
                                        </span>
                                        <div>
                                            <span class="volissam-setup-analytics-kicker"><?php esc_html_e('VOLIXTA ANALYTICS LITE', 'volixta-ssl-security-headers'); ?></span>
                                            <h2 id="volissam-setup-analytics-title"><?php esc_html_e('Understand your visitors, directly in WordPress.', 'volixta-ssl-security-headers'); ?></h2>
                                        </div>
                                    </div>
                                    <p class="volissam-setup-analytics-intro"><?php esc_html_e('See real-time activity, top pages and traffic sources while keeping analytics data on your own site.', 'volixta-ssl-security-headers'); ?></p>

                                    <div class="volissam-setup-analytics-benefits">
                                        <div><strong><?php esc_html_e('Real-time', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Active visitors and recent page views.', 'volixta-ssl-security-headers'); ?></span></div>
                                        <div><strong><?php esc_html_e('Traffic insights', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('Top pages, referrers and UTM campaigns.', 'volixta-ssl-security-headers'); ?></span></div>
                                        <div><strong><?php esc_html_e('Privacy-first', 'volixta-ssl-security-headers'); ?></strong><span><?php esc_html_e('No external analytics account required.', 'volixta-ssl-security-headers'); ?></span></div>
                                    </div>

                                    <div class="volissam-setup-analytics-actions">
                                        <a class="volissam-setup-primary volissam-setup-analytics-primary" href="<?php echo esc_url((string) $analytics['primary_url']); ?>"<?php echo ! empty($analytics['primary_external']) ? ' target="_blank" rel="noopener noreferrer"' : ''; ?>><?php echo esc_html((string) $analytics['primary_label']); ?></a>
                                        <a class="volissam-setup-analytics-details" href="<?php echo esc_url((string) $analytics['wordpress_org_url']); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e('View details', 'volixta-ssl-security-headers'); ?></a>
                                    </div>
                                </div>

                                <div class="volissam-setup-analytics-preview" aria-hidden="true">
                                    <div class="volissam-setup-analytics-preview-head"><span></span><span></span></div>
                                    <div class="volissam-setup-analytics-preview-kpis"><i></i><i></i><i></i></div>
                                    <svg viewBox="0 0 250 105" role="presentation"><path class="area" d="M0 86 C23 80 31 47 53 55 S85 80 105 55 S137 20 161 36 S192 76 216 47 S235 28 250 21 L250 105 L0 105Z"/><path class="line" d="M0 86 C23 80 31 47 53 55 S85 80 105 55 S137 20 161 36 S192 76 216 47 S235 28 250 21"/></svg>
                                    <div class="volissam-setup-analytics-preview-list"><span></span><span></span><span></span></div>
                                </div>
                            </section>
                        <?php endif; ?>

                        <div class="volissam-setup-actions is-finish"><a class="volissam-setup-previous" href="<?php echo esc_url(self::wizard_url($state['is_local'] ? 'check' : 'alerts')); ?>"><?php esc_html_e('Previous', 'volixta-ssl-security-headers'); ?></a><a class="volissam-setup-primary" href="<?php echo esc_url(self::admin_url('setup')); ?>"><?php esc_html_e('Open security overview', 'volixta-ssl-security-headers'); ?></a></div>
                    <?php endif; ?>
                </main>
            </div>
        </div>
        <?php
    }
}
