<?php
/**
 * Hosting/provider integration layer for Volixta SSL & Security Headers.
 *
 * The design mirrors the useful part of Really Simple SSL's hosting model:
 * distinguish provider-managed SSL from locally generated certificates and
 * only attempt automatic installation when a documented control-panel API is
 * available. Detection is advisory; credentials/permissions are still needed.
 */

if (! defined('ABSPATH')) exit;

if (! defined('VOLISSAM_OPT_HOSTING')) {
    define('VOLISSAM_OPT_HOSTING', 'volissam_hosting_settings');
}

function volissam_hosting_profiles(): array
{
    return [
        'unknown' => ['name' => 'Other / Unknown', 'panel' => '', 'ssl' => 'unknown', 'local_generation' => true, 'renewal_install' => true, 'api' => false, 'url' => ''],
        'hostinger' => ['name' => 'Hostinger', 'panel' => 'hPanel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://hpanel.hostinger.com/'],
        'siteground' => ['name' => 'SiteGround', 'panel' => 'Site Tools', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://tools.siteground.com/ssl'],
        'dreamhost' => ['name' => 'DreamHost', 'panel' => 'DreamHost Panel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://panel.dreamhost.com/'],
        'wpengine' => ['name' => 'WP Engine', 'panel' => 'User Portal', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.wpengine.com/'],
        'flywheel' => ['name' => 'Flywheel', 'panel' => 'Flywheel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://app.getflywheel.com/'],
        'kinsta' => ['name' => 'Kinsta', 'panel' => 'MyKinsta', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.kinsta.com/'],
        'pressable' => ['name' => 'Pressable', 'panel' => 'Pressable', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.pressable.com/'],
        'bluehost' => ['name' => 'Bluehost', 'panel' => 'Hosting Panel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.bluehost.com/'],
        'namecheap' => ['name' => 'Namecheap', 'panel' => 'cPanel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://www.namecheap.com/myaccount/login/'],
        'godaddy' => ['name' => 'GoDaddy', 'panel' => 'cPanel / Hosting', 'ssl' => 'custom', 'local_generation' => true, 'renewal_install' => true, 'api' => false, 'url' => 'https://account.godaddy.com/'],
        'godaddy_managed' => ['name' => 'GoDaddy Managed WordPress', 'panel' => 'GoDaddy', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://account.godaddy.com/'],
        'hostgator' => ['name' => 'HostGator', 'panel' => 'cPanel / AutoSSL', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://portal.hostgator.com/'],
        'inmotion' => ['name' => 'InMotion Hosting', 'panel' => 'cPanel / AutoSSL', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://secure1.inmotionhosting.com/'],
        'greengeeks' => ['name' => 'GreenGeeks', 'panel' => 'cPanel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.greengeeks.com/'],
        'ovh' => ['name' => 'OVHcloud', 'panel' => 'OVHcloud Manager', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://www.ovh.com/manager/'],
        'ionos' => ['name' => 'IONOS', 'panel' => 'IONOS', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://my.ionos.com/'],
        'onecom' => ['name' => 'one.com', 'panel' => 'Control Panel', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://www.one.com/admin/'],
        'infomaniak' => ['name' => 'Infomaniak', 'panel' => 'Manager', 'ssl' => 'provider', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://manager.infomaniak.com/'],
        'digitalocean' => ['name' => 'DigitalOcean', 'panel' => 'Cloud Control Panel', 'ssl' => 'external', 'local_generation' => true, 'renewal_install' => true, 'api' => false, 'url' => 'https://cloud.digitalocean.com/'],
        'cloudways' => ['name' => 'Cloudways', 'panel' => 'Cloudways Platform', 'ssl' => 'provider-api', 'local_generation' => false, 'renewal_install' => false, 'api' => false, 'url' => 'https://platform.cloudways.com/'],
        'cpanel' => ['name' => 'cPanel', 'panel' => 'cPanel', 'ssl' => 'custom-api', 'local_generation' => true, 'renewal_install' => true, 'api' => true, 'url' => ''],
        'plesk' => ['name' => 'Plesk', 'panel' => 'Plesk', 'ssl' => 'custom-api', 'local_generation' => true, 'renewal_install' => true, 'api' => true, 'url' => ''],
        'directadmin' => ['name' => 'DirectAdmin', 'panel' => 'DirectAdmin', 'ssl' => 'custom-api', 'local_generation' => true, 'renewal_install' => true, 'api' => true, 'url' => ''],
    ];
}

function volissam_hosting_default_settings(): array
{
    return [
        'provider' => 'auto',
        'auto_install' => false,
        'plesk_host' => '',
        'plesk_username' => '',
        'plesk_secret' => '',
        'directadmin_host' => '',
        'directadmin_username' => '',
        'directadmin_secret' => '',
    ];
}

function volissam_hosting_get_settings(): array
{
    $stored = get_option(VOLISSAM_OPT_HOSTING, []);
    if (! is_array($stored)) $stored = [];
    return array_merge(volissam_hosting_default_settings(), $stored);
}

function volissam_hosting_get_public_settings(): array
{
    $settings = volissam_hosting_get_settings();
    $settings['plesk_secret_set'] = ! empty($settings['plesk_secret']);
    $settings['directadmin_secret_set'] = ! empty($settings['directadmin_secret']);
    unset($settings['plesk_secret'], $settings['directadmin_secret']);
    return $settings;
}

function volissam_hosting_normalize_endpoint(string $value, int $default_port, array $allowed_ports): string
{
    $value = trim($value);
    if ($value === '') return '';
    if (strpos($value, '://') === false) $value = 'https://' . $value;
    $parts = wp_parse_url($value);
    if (! is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) {
        throw new InvalidArgumentException('Hosting control-panel endpoint must use HTTPS.');
    }
    if (! empty($parts['user']) || ! empty($parts['pass']) || ! empty($parts['query']) || ! empty($parts['fragment'])) {
        throw new InvalidArgumentException('Hosting control-panel endpoint must not contain credentials, a query, or a fragment.');
    }
    $host = strtolower((string)$parts['host']);
    $port = isset($parts['port']) ? (int)$parts['port'] : $default_port;
    if (! in_array($port, $allowed_ports, true)) {
        throw new InvalidArgumentException('Unexpected secure control-panel port.');
    }
    if ($host === '' || $host === 'localhost') {
        throw new InvalidArgumentException('Use the public control-panel hostname.');
    }
    return 'https://' . $host . ($port === 443 ? '' : ':' . $port);
}


function volissam_hosting_validate_auto_install(array $settings, string $panel): void
{
    if (empty($settings['auto_install'])) return;

    if ($panel === 'plesk') {
        $secret = volissam_acme_decrypt_secret((string)($settings['plesk_secret'] ?? ''));
        if (empty($settings['plesk_host']) || empty($settings['plesk_username']) || $secret === '') {
            throw new InvalidArgumentException('Plesk automatic installation needs the endpoint, username, and a valid encrypted password.');
        }
    } elseif ($panel === 'directadmin') {
        $secret = volissam_acme_decrypt_secret((string)($settings['directadmin_secret'] ?? ''));
        if (empty($settings['directadmin_host']) || empty($settings['directadmin_username']) || $secret === '') {
            throw new InvalidArgumentException('DirectAdmin automatic installation needs the endpoint, username, and a valid encrypted password/login key.');
        }
    }
}

function volissam_hosting_save_settings(array $post): array
{
    $current = volissam_hosting_get_settings();
    $profiles = volissam_hosting_profiles();
    $provider = sanitize_key((string)($post['hosting_provider'] ?? $current['provider'] ?? 'auto'));
    if ($provider !== 'auto' && ! isset($profiles[$provider])) $provider = 'auto';

    $plesk_secret = (string)($current['plesk_secret'] ?? '');
    if (! empty($post['hosting_plesk_clear_secret'])) $plesk_secret = '';
    $plesk_secret_input = trim((string)($post['hosting_plesk_secret'] ?? ''));
    if ($plesk_secret_input !== '') $plesk_secret = volissam_acme_encrypt_secret($plesk_secret_input);

    $da_secret = (string)($current['directadmin_secret'] ?? '');
    if (! empty($post['hosting_directadmin_clear_secret'])) $da_secret = '';
    $da_secret_input = trim((string)($post['hosting_directadmin_secret'] ?? ''));
    if ($da_secret_input !== '') $da_secret = volissam_acme_encrypt_secret($da_secret_input);

    $settings = [
        'provider' => $provider,
        'auto_install' => ! empty($post['hosting_auto_install']),
        'plesk_host' => volissam_hosting_normalize_endpoint((string)($post['hosting_plesk_host'] ?? $current['plesk_host'] ?? ''), 8443, [443, 8443]),
        'plesk_username' => sanitize_user((string)($post['hosting_plesk_username'] ?? $current['plesk_username'] ?? ''), true),
        'plesk_secret' => $plesk_secret,
        'directadmin_host' => volissam_hosting_normalize_endpoint((string)($post['hosting_directadmin_host'] ?? $current['directadmin_host'] ?? ''), 2222, [443, 2222]),
        'directadmin_username' => sanitize_user((string)($post['hosting_directadmin_username'] ?? $current['directadmin_username'] ?? ''), true),
        'directadmin_secret' => $da_secret,
    ];

    volissam_hosting_validate_auto_install($settings, $provider);
    update_option(VOLISSAM_OPT_HOSTING, $settings, false);
    return $settings;
}


function volissam_hosting_save_panel_credentials(array $post): array
{
    $current = volissam_hosting_get_settings();
    $panel = sanitize_key((string)($post['panel_type'] ?? $current['provider'] ?? 'auto'));
    if (! in_array($panel, ['cpanel', 'plesk', 'directadmin'], true)) {
        $panel = 'auto';
    }

    $plesk_secret = (string)($current['plesk_secret'] ?? '');
    if (! empty($post['hosting_plesk_clear_secret'])) {
        $plesk_secret = '';
    }
    $plesk_input = trim((string)($post['hosting_plesk_secret'] ?? ''));
    if ($plesk_input !== '') {
        $plesk_secret = volissam_acme_encrypt_secret($plesk_input);
    }

    $da_secret = (string)($current['directadmin_secret'] ?? '');
    if (! empty($post['hosting_directadmin_clear_secret'])) {
        $da_secret = '';
    }
    $da_input = trim((string)($post['hosting_directadmin_secret'] ?? ''));
    if ($da_input !== '') {
        $da_secret = volissam_acme_encrypt_secret($da_input);
    }

    $current['provider'] = $panel;
    $current['auto_install'] = ! empty($post['hosting_auto_install']);
    $current['plesk_host'] = volissam_hosting_normalize_endpoint(
        (string)($post['hosting_plesk_host'] ?? $current['plesk_host'] ?? ''),
        8443,
        [443, 8443]
    );
    $current['plesk_username'] = sanitize_user(
        (string)($post['hosting_plesk_username'] ?? $current['plesk_username'] ?? ''),
        true
    );
    $current['plesk_secret'] = $plesk_secret;
    $current['directadmin_host'] = volissam_hosting_normalize_endpoint(
        (string)($post['hosting_directadmin_host'] ?? $current['directadmin_host'] ?? ''),
        2222,
        [443, 2222]
    );
    $current['directadmin_username'] = sanitize_user(
        (string)($post['hosting_directadmin_username'] ?? $current['directadmin_username'] ?? ''),
        true
    );
    $current['directadmin_secret'] = $da_secret;

    volissam_hosting_validate_auto_install($current, $panel);
    update_option(VOLISSAM_OPT_HOSTING, $current, false);
    return $current;
}

function volissam_hosting_detect_plesk(): array
{
    $detected = @is_dir('/usr/local/psa') || @is_file('/usr/local/psa/version');
    $software = isset($_SERVER['SERVER_SOFTWARE'])
        ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE'])))
        : '';
    if (! $detected && strpos($software, 'plesk') !== false) $detected = true;
    return ['detected' => $detected, 'source' => $detected ? 'filesystem/server' : ''];
}

function volissam_hosting_detect_directadmin(): array
{
    $detected = @is_dir('/usr/local/directadmin') || @is_file('/usr/local/directadmin/directadmin');
    $software = isset($_SERVER['SERVER_SOFTWARE'])
        ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE'])))
        : '';
    if (! $detected && strpos($software, 'directadmin') !== false) $detected = true;
    return ['detected' => $detected, 'source' => $detected ? 'filesystem/server' : ''];
}

function volissam_hosting_detect_provider(): array
{
    $profiles = volissam_hosting_profiles();
    $settings = volissam_hosting_get_settings();
    $override = sanitize_key((string)($settings['provider'] ?? 'auto'));
    if ($override !== 'auto' && isset($profiles[$override])) {
        return array_merge(['id' => $override, 'detected' => false, 'confidence' => 'manual'], $profiles[$override]);
    }

    $paths = array_filter([
        wp_normalize_path(function_exists('volissam_acme_document_root') ? volissam_acme_document_root() : ''),
        wp_normalize_path(function_exists('volissam_acme_public_root') ? volissam_acme_public_root() : ''),
        wp_normalize_path(ABSPATH),
    ]);
    foreach ($paths as $path) {
        if (preg_match('#^/home/u[0-9]+/(?:domains/[^/]+/)?public_html(?:/|$)#i', $path)) {
            return array_merge(['id' => 'hostinger', 'detected' => true, 'confidence' => 'path'], $profiles['hostinger']);
        }
    }

    if (isset($_SERVER['IS_WPE'])) {
        return array_merge(['id' => 'wpengine', 'detected' => true, 'confidence' => 'server'], $profiles['wpengine']);
    }
    $software = isset($_SERVER['SERVER_SOFTWARE'])
        ? sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))
        : '';
    if (stripos($software, 'Flywheel/') === 0) {
        return array_merge(['id' => 'flywheel', 'detected' => true, 'confidence' => 'server'], $profiles['flywheel']);
    }
    if ((defined('IS_ATOMIC') && IS_ATOMIC) || (defined('IS_PRESSABLE') && IS_PRESSABLE)) {
        return array_merge(['id' => 'pressable', 'detected' => true, 'confidence' => 'constant'], $profiles['pressable']);
    }
    if (defined('KINSTA_CACHE_ZONE') || getenv('KINSTA_CACHE_ZONE')) {
        return array_merge(['id' => 'kinsta', 'detected' => true, 'confidence' => 'environment'], $profiles['kinsta']);
    }

    $plesk = volissam_hosting_detect_plesk();
    if (! empty($plesk['detected'])) {
        return array_merge(['id' => 'plesk', 'detected' => true, 'confidence' => $plesk['source']], $profiles['plesk']);
    }
    $da = volissam_hosting_detect_directadmin();
    if (! empty($da['detected'])) {
        return array_merge(['id' => 'directadmin', 'detected' => true, 'confidence' => $da['source']], $profiles['directadmin']);
    }
    if (function_exists('volissam_acme_detect_cpanel')) {
        $cpanel = volissam_acme_detect_cpanel();
        if (! empty($cpanel['detected'])) {
            $profile = array_merge(['id' => 'cpanel', 'detected' => true, 'confidence' => (string)($cpanel['source'] ?? '')], $profiles['cpanel']);
            if (! empty($cpanel['endpoint'])) $profile['url'] = (string)$cpanel['endpoint'];
            return $profile;
        }
    }

    return array_merge(['id' => 'unknown', 'detected' => false, 'confidence' => ''], $profiles['unknown']);
}

/** Backwards-compatible function name used by older Volixta views/code. */
function volissam_acme_detect_hosting_provider(): array
{
    return volissam_hosting_provider_compat();
}

function volissam_hosting_provider_compat(): array
{
    $host = volissam_hosting_detect_provider();
    return [
        'id' => $host['id'],
        'name' => $host['name'],
        'panel' => $host['panel'],
        'detected' => ! empty($host['detected']),
        'confidence' => (string)($host['confidence'] ?? ''),
        'auto_custom_ssl_install' => ! empty($host['api']),
        'dashboard_url' => (string)($host['url'] ?? ''),
        'local_ssl_generation_needed' => ! empty($host['local_generation']),
        'installation_renewal_required' => ! empty($host['renewal_install']),
        'ssl_mode' => (string)($host['ssl'] ?? 'unknown'),
        'api' => ! empty($host['api']),
    ];
}

function volissam_hosting_dashboard_url(array $host): string
{
    if (! empty($host['url'])) return (string)$host['url'];
    if (function_exists('wp_get_direct_update_https_url')) {
        $url = wp_get_direct_update_https_url();
        if (is_string($url) && $url !== '') return $url;
    }
    return '';
}

function volissam_hosting_allow_safe_port(int $port): callable
{
    return static function ($ports) use ($port) {
        $ports[] = $port;
        return array_values(array_unique(array_map('intval', (array)$ports)));
    };
}

function volissam_hosting_directadmin_install(string $domain, string $leaf, string $private_key, string $ca_bundle): array
{
    $settings = volissam_hosting_get_settings();
    $base = (string)($settings['directadmin_host'] ?? '');
    $user = sanitize_user((string)($settings['directadmin_username'] ?? ''), true);
    $secret = volissam_acme_decrypt_secret((string)($settings['directadmin_secret'] ?? ''));
    if ($base === '' || $user === '' || $secret === '') {
        throw new RuntimeException('DirectAdmin automatic installation needs the HTTPS endpoint, username, and password/login key.');
    }

    $filter = volissam_hosting_allow_safe_port(2222);
    add_filter('http_allowed_safe_ports', $filter);
    try {
        $response = wp_safe_remote_post($base . '/CMD_API_SSL', [
            'timeout' => 30,
            'redirection' => 0,
            'sslverify' => true,
            'headers' => ['Authorization' => 'Basic ' . base64_encode($user . ':' . $secret)],
            'body' => [
                'domain' => $domain,
                'action' => 'save',
                'type' => 'paste',
                'certificate' => rtrim($private_key) . "\n" . trim($leaf) . "\n",
            ],
        ]);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (is_wp_error($response)) throw new RuntimeException('DirectAdmin certificate installation failed: ' . sanitize_text_field($response->get_error_message()));
        $code = (int)wp_remote_retrieve_response_code($response);
        $body = (string)wp_remote_retrieve_body($response);
        if ($code < 200 || $code >= 300 || stripos($body, 'error=1') !== false) {
            throw new RuntimeException('DirectAdmin rejected the certificate installation.');
        }

        $response_ca = wp_safe_remote_post($base . '/CMD_SSL', [
            'timeout' => 30,
            'redirection' => 0,
            'sslverify' => true,
            'headers' => ['Authorization' => 'Basic ' . base64_encode($user . ':' . $secret)],
            'body' => [
                'domain' => $domain,
                'action' => 'save',
                'type' => 'cacert',
                'active' => 'yes',
                'cacert' => $ca_bundle,
            ],
        ]);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (is_wp_error($response_ca)) throw new RuntimeException('DirectAdmin CA bundle installation failed: ' . sanitize_text_field($response_ca->get_error_message()));
        $ca_code = (int)wp_remote_retrieve_response_code($response_ca);
        $ca_body = (string)wp_remote_retrieve_body($response_ca);
        if ($ca_code < 200 || $ca_code >= 300 || stripos($ca_body, 'error=1') !== false) {
            throw new RuntimeException('DirectAdmin rejected the CA bundle installation.');
        }
    } finally {
        remove_filter('http_allowed_safe_ports', $filter);
    }

    $verification = function_exists('volissam_tls_certificate_matches_expected')
        ? volissam_tls_certificate_matches_expected($domain, $leaf, 3)
        : ['match' => false, 'error' => 'Post-install TLS verification is unavailable.'];

    if (! empty($verification['match'])) {
        return ['provider' => 'directadmin', 'status' => 'installed', 'active' => true, 'tls_verified' => true];
    }

    return [
        'provider' => 'directadmin',
        'status' => 'activation-pending',
        'active' => false,
        'tls_verified' => false,
        'verification_error' => sanitize_text_field((string)($verification['error'] ?? 'The new certificate is not yet served on port 443.')),
    ];
}

function volissam_hosting_xml_escape(string $value): string
{
    return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
}

function volissam_hosting_plesk_install(string $domain, string $leaf, string $private_key, string $ca_bundle): array
{
    $settings = volissam_hosting_get_settings();
    $base = (string)($settings['plesk_host'] ?? '');
    $user = sanitize_user((string)($settings['plesk_username'] ?? ''), true);
    $secret = volissam_acme_decrypt_secret((string)($settings['plesk_secret'] ?? ''));
    if ($base === '' || $user === '' || $secret === '') {
        throw new RuntimeException('Plesk automatic installation needs the HTTPS endpoint, username, and password.');
    }

    $name = 'Volixta-' . preg_replace('/[^a-z0-9.-]+/i', '-', $domain) . '-' . gmdate('YmdHis');
    $xml = '<packet><certificate><install>'
        . '<name>' . volissam_hosting_xml_escape($name) . '</name>'
        . '<webspace>' . volissam_hosting_xml_escape($domain) . '</webspace>'
        . '<content><csr></csr>'
        . '<pvt>' . volissam_hosting_xml_escape($private_key) . '</pvt>'
        . '<cert>' . volissam_hosting_xml_escape($leaf) . '</cert>'
        . '<ca>' . volissam_hosting_xml_escape($ca_bundle) . '</ca>'
        . '</content></install></certificate></packet>';

    $filter = volissam_hosting_allow_safe_port(8443);
    add_filter('http_allowed_safe_ports', $filter);
    try {
        $response = wp_safe_remote_post($base . '/enterprise/control/agent.php', [
            'timeout' => 30,
            'redirection' => 0,
            'sslverify' => true,
            'headers' => [
                'HTTP_AUTH_LOGIN' => $user,
                'HTTP_AUTH_PASSWD' => $secret,
                'HTTP_PRETTY_PRINT' => 'TRUE',
                'Content-Type' => 'text/xml',
                'Accept' => 'text/xml',
            ],
            'body' => $xml,
        ]);
    } finally {
        remove_filter('http_allowed_safe_ports', $filter);
    }
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if (is_wp_error($response)) throw new RuntimeException('Plesk certificate installation failed: ' . sanitize_text_field($response->get_error_message()));
    $code = (int)wp_remote_retrieve_response_code($response);
    $body = (string)wp_remote_retrieve_body($response);
    if ($code < 200 || $code >= 300 || stripos($body, '<status>error</status>') !== false || stripos($body, '<status>ok</status>') === false) {
        $detail = '';
        if (preg_match('#<errtext>(.*?)</errtext>#s', $body, $m)) $detail = sanitize_text_field(html_entity_decode(wp_strip_all_tags($m[1])));
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException($detail !== '' ? 'Plesk rejected the certificate: ' . sanitize_text_field($detail) : 'Plesk rejected the certificate installation request.');
    }

    // Plesk XML API's certificate.install places the cert in the subscription repository.
    // It may still need assignment in Hosting Settings. If Plesk already started serving
    // this exact certificate, confirm that by fingerprint; otherwise keep repository status.
    $verification = function_exists('volissam_tls_certificate_matches_expected')
        ? volissam_tls_certificate_matches_expected($domain, $leaf, 2)
        : ['match' => false, 'error' => 'Post-install TLS verification is unavailable.'];

    if (! empty($verification['match'])) {
        return ['provider' => 'plesk', 'status' => 'installed', 'active' => true, 'tls_verified' => true, 'certificate_name' => $name];
    }

    return [
        'provider' => 'plesk',
        'status' => 'repository-installed',
        'active' => false,
        'tls_verified' => false,
        'certificate_name' => $name,
        'verification_error' => sanitize_text_field((string)($verification['error'] ?? 'The certificate is in the Plesk repository but is not yet served on port 443.')),
    ];
}

function volissam_hosting_install_certificate(string $domain, string $leaf, string $private_key, string $ca_bundle): array
{
    $host = volissam_hosting_detect_provider();
    $id = (string)($host['id'] ?? 'unknown');
    if ($id === 'cpanel') {
        volissam_acme_cpanel_install($domain, $leaf, $private_key, $ca_bundle, volissam_acme_get_settings());
        $verification = function_exists('volissam_tls_certificate_matches_expected')
            ? volissam_tls_certificate_matches_expected($domain, $leaf, 3)
            : ['match' => false, 'error' => 'Post-install TLS verification is unavailable.'];

        if (! empty($verification['match'])) {
            return ['provider' => 'cpanel', 'status' => 'installed', 'active' => true, 'tls_verified' => true];
        }

        return [
            'provider' => 'cpanel',
            'status' => 'activation-pending',
            'active' => false,
            'tls_verified' => false,
            'verification_error' => sanitize_text_field((string)($verification['error'] ?? 'The new certificate is not yet served on port 443.')),
        ];
    }
    if ($id === 'directadmin') return volissam_hosting_directadmin_install($domain, $leaf, $private_key, $ca_bundle);
    if ($id === 'plesk') return volissam_hosting_plesk_install($domain, $leaf, $private_key, $ca_bundle);

    $url = volissam_hosting_dashboard_url($host);
    $name = (string)($host['name'] ?? 'this hosting provider');
    $extra = $url !== '' ? ' Open the hosting dashboard shown by Volixta and import/enable SSL there.' : ' Install or enable SSL from the hosting control panel.';
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    throw new RuntimeException(sanitize_text_field($name) . ' is configured as provider-managed/manual SSL; Volixta will not send private-key material to an undocumented API.' . sanitize_text_field($extra));
}

function volissam_hosting_auto_install_available(): bool
{
    $host = volissam_hosting_detect_provider();
    return ! empty($host['api']) && in_array((string)$host['id'], ['cpanel', 'plesk', 'directadmin'], true);
}

function volissam_hosting_auto_install_enabled(): bool
{
    $settings = volissam_hosting_get_settings();
    $legacy = volissam_acme_get_settings();
    if (empty($settings['auto_install']) && empty($legacy['cpanel_auto_install'])) {
        return false;
    }

    $host = volissam_hosting_detect_provider();
    $id = (string)($host['id'] ?? 'unknown');

    if ($id === 'cpanel') {
        $detected = function_exists('volissam_acme_detect_cpanel') ? volissam_acme_detect_cpanel() : [];
        $endpoint = (string)($legacy['cpanel_url'] ?? '');
        if ($endpoint === '') $endpoint = (string)($detected['endpoint'] ?? '');
        $username = sanitize_user((string)($legacy['cpanel_username'] ?? ''), true);
        if ($username === '') $username = sanitize_user((string)($detected['username'] ?? ''), true);
        $token = volissam_acme_decrypt_secret((string)($legacy['cpanel_token'] ?? ''));
        return $endpoint !== '' && $username !== '' && $token !== '';
    }

    if ($id === 'plesk') {
        return ! empty($settings['plesk_host'])
            && ! empty($settings['plesk_username'])
            && volissam_acme_decrypt_secret((string)($settings['plesk_secret'] ?? '')) !== '';
    }

    if ($id === 'directadmin') {
        return ! empty($settings['directadmin_host'])
            && ! empty($settings['directadmin_username'])
            && volissam_acme_decrypt_secret((string)($settings['directadmin_secret'] ?? '')) !== '';
    }

    return false;
}
