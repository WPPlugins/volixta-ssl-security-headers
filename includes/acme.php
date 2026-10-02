<?php
/**
 * Let's Encrypt / ACME integration for Volixta SSL & Security Headers.
 */

if (! defined('ABSPATH')) exit;

require_once __DIR__ . '/acme/class-volissam-acme-client.php';

define('VOLISSAM_OPT_ACME', 'volissam_acme_settings');
define('VOLISSAM_OPT_ACME_META', 'volissam_acme_meta');
define('VOLISSAM_OPT_ACME_META_STAGING', 'volissam_acme_meta_staging');
define('VOLISSAM_OPT_ACME_ACCOUNT_KID', 'volissam_acme_account_kid');
define('VOLISSAM_OPT_ACME_STORAGE', 'volissam_acme_storage_dir');
define('VOLISSAM_ACME_CRON_HOOK', 'volissam_acme_daily_renewal');
define('VOLISSAM_OPT_ACME_DNS_PENDING', 'volissam_acme_dns_pending');

function volissam_acme_directory_url(string $environment): string
{
    return $environment === 'staging'
        ? 'https://acme-staging-v02.api.letsencrypt.org/directory'
        : 'https://acme-v02.api.letsencrypt.org/directory';
}

function volissam_acme_default_settings(): array
{
    return [
        'email'                 => sanitize_email((string) get_option('admin_email', '')),
        'include_alias'         => false,
        'challenge_mode'        => 'http-01',
        'include_wildcard'      => false,
        'environment'           => 'production',
        'terms_accepted_at'     => 0,
        'auto_renew'            => false,
        'auto_renew_opted_in_at' => 0,
        'cpanel_auto_install'   => false,
        'cpanel_url'            => '',
        'cpanel_username'       => '',
        'cpanel_token'          => '', // encrypted payload only
    ];
}

function volissam_acme_get_settings(): array
{
    $stored = get_option(VOLISSAM_OPT_ACME, []);
    if (! is_array($stored)) $stored = [];
    $settings = array_merge(volissam_acme_default_settings(), $stored);

    // Versions before 1.5.0 could expose automatic renewal as preselected.
    // Do not treat that historical value as consent. The administrator must
    // explicitly select automatic renewal once under the new consent model.
    if (empty($settings['auto_renew_opted_in_at'])) {
        $settings['auto_renew'] = false;
    }

    return $settings;
}

function volissam_acme_get_public_settings(): array
{
    $settings = volissam_acme_get_settings();
    $settings['cpanel_token_set'] = ! empty($settings['cpanel_token'])
        && volissam_acme_decrypt_secret((string)$settings['cpanel_token']) !== '';
    unset($settings['cpanel_token']);
    return $settings;
}

function volissam_acme_meta_option(string $environment = 'production'): string
{
    return $environment === 'staging' ? VOLISSAM_OPT_ACME_META_STAGING : VOLISSAM_OPT_ACME_META;
}

function volissam_acme_get_meta(string $environment = 'production'): array
{
    $stored = get_option(volissam_acme_meta_option($environment), []);
    if (! is_array($stored)) $stored = [];
    return array_merge([
        'last_attempt'        => 0,
        'last_success'        => 0,
        'last_error'          => '',
        'last_operation'      => '',
        'environment'         => $environment === 'staging' ? 'staging' : 'production',
        'domains'             => [],
        'valid_from'          => 0,
        'valid_to'            => 0,
        'issuer'              => '',
        'serial'              => '',
        'install_status'      => '',
        'storage_dir'         => '',
        'certificate_path'    => '',
        'private_key_path'    => '',
        'ca_bundle_path'      => '',
        'fullchain_path'      => '',
    ], $stored);
}

function volissam_acme_update_meta(string $environment, array $meta): void
{
    update_option(volissam_acme_meta_option($environment), $meta, false);
}


function volissam_acme_rate_limit_retry_after(string $message): int
{
    if ($message === '') return 0;

    if (preg_match('/retry after\\s+(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+UTC/i', $message, $matches)) {
        $timestamp = strtotime($matches[1] . ' UTC');
        return $timestamp !== false ? (int) $timestamp : 0;
    }

    return 0;
}

function volissam_acme_rate_limit_message(int $retry_after): string
{
    if ($retry_after <= time()) {
        return '';
    }

    $formatted = wp_date(
        get_option('date_format') . ' ' . get_option('time_format') . ' T',
        $retry_after,
        wp_timezone()
    );

    return sprintf(
        /* translators: %s: Date and time when Let’s Encrypt allows another certificate request. */
        __('Let’s Encrypt has temporarily limited certificate requests for this domain. Try again after %s.', 'volixta-ssl-security-headers'),
        $formatted
    );
}

function volissam_acme_canonical_host(): string
{
    $host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
    $host = strtolower(rtrim(trim($host), '.'));

    if ($host !== '' && function_exists('idn_to_ascii')) {
        $flags = defined('IDNA_DEFAULT') ? IDNA_DEFAULT : 0;
        $variant = defined('INTL_IDNA_VARIANT_UTS46') ? INTL_IDNA_VARIANT_UTS46 : 0;
        $ascii = @idn_to_ascii($host, $flags, $variant);
        if (is_string($ascii) && $ascii !== '') {
            $host = strtolower($ascii);
        }
    }
    return $host;
}

function volissam_acme_is_valid_dns_name(string $domain): bool
{
    $domain = strtolower(rtrim(trim($domain), '.'));
    if ($domain === '' || strlen($domain) > 253 || strpos($domain, '*') !== false || filter_var($domain, FILTER_VALIDATE_IP)) {
        return false;
    }

    if (defined('FILTER_VALIDATE_DOMAIN') && defined('FILTER_FLAG_HOSTNAME')) {
        return (bool) filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME);
    }

    return (bool) preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i', $domain);
}

function volissam_acme_domains_from_settings(array $settings): array
{
    $primary = volissam_acme_canonical_host();
    if (! volissam_acme_is_valid_dns_name($primary)) {
        throw new RuntimeException('The WordPress Home URL does not contain a public DNS hostname that can be certified.');
    }

    $domains = [$primary];
    if (! empty($settings['include_alias'])) {
        $alias = strpos($primary, 'www.') === 0 ? substr($primary, 4) : 'www.' . $primary;
        if ($alias !== '' && volissam_acme_is_valid_dns_name($alias)) {
            $domains[] = $alias;
        }
    }

    if (($settings['challenge_mode'] ?? 'http-01') === 'dns-01' && ! empty($settings['include_wildcard'])) {
        $wild_base = strpos($primary, 'www.') === 0 ? substr($primary, 4) : $primary;
        if ($wild_base !== '' && volissam_acme_is_valid_dns_name($wild_base)) {
            $domains[] = '*.' . $wild_base;
        }
    }

    return array_values(array_unique($domains));
}

function volissam_acme_crypto_key(): string
{
    return hash('sha256', wp_salt('auth') . '|' . wp_salt('secure_auth') . '|volissam-acme-v1', true);
}

function volissam_acme_encrypt_secret(string $plain): string
{
    if ($plain === '') return '';
    if (! function_exists('openssl_encrypt')) {
        throw new RuntimeException('OpenSSL encryption support is required to store hosting-control-panel secrets safely.');
    }

    $cipher = 'aes-256-gcm';
    if (! in_array($cipher, openssl_get_cipher_methods(), true)) {
        throw new RuntimeException('AES-256-GCM is unavailable; hosting-control-panel secrets will not be stored in plaintext.');
    }

    $iv = random_bytes(12);
    $tag = '';
    $encrypted = openssl_encrypt($plain, $cipher, volissam_acme_crypto_key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($encrypted === false || $tag === '') {
        throw new RuntimeException('Unable to encrypt the hosting-control-panel secret.');
    }

    return 'v1:' . base64_encode(wp_json_encode([
        'iv'  => base64_encode($iv),
        'tag' => base64_encode($tag),
        'ct'  => base64_encode($encrypted),
    ]));
}

function volissam_acme_decrypt_secret(string $stored): string
{
    if ($stored === '') return '';
    if (strpos($stored, 'v1:') !== 0 || ! function_exists('openssl_decrypt')) return '';

    $json = base64_decode(substr($stored, 3), true);
    $data = is_string($json) ? json_decode($json, true) : null;
    if (! is_array($data) || empty($data['iv']) || empty($data['tag']) || empty($data['ct'])) return '';

    $iv  = base64_decode((string) $data['iv'], true);
    $tag = base64_decode((string) $data['tag'], true);
    $ct  = base64_decode((string) $data['ct'], true);
    if (! is_string($iv) || ! is_string($tag) || ! is_string($ct)) return '';

    $plain = openssl_decrypt($ct, 'aes-256-gcm', volissam_acme_crypto_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return is_string($plain) ? $plain : '';
}

function volissam_acme_normalize_cpanel_url(string $value): string
{
    $value = trim($value);
    if ($value === '') return '';
    if (strpos($value, '://') === false) {
        $value = 'https://' . $value;
    }

    $parts = wp_parse_url($value);
    if (! is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) {
        throw new InvalidArgumentException('cPanel endpoint must use HTTPS.');
    }
    if (! empty($parts['user']) || ! empty($parts['pass']) || ! empty($parts['query']) || ! empty($parts['fragment']) || (! empty($parts['path']) && $parts['path'] !== '/')) {
        throw new InvalidArgumentException('cPanel endpoint must contain only the HTTPS host and optional secure port.');
    }

    $port = isset($parts['port']) ? (int) $parts['port'] : 2083;
    if (! in_array($port, [443, 2083], true)) {
        throw new InvalidArgumentException('cPanel endpoint must use secure port 2083 or 443.');
    }

    $host = strtolower((string) $parts['host']);
    $is_ip = filter_var($host, FILTER_VALIDATE_IP) !== false;
    if ($host === '' || $host === 'localhost'
        || ($is_ip && (! function_exists('volissam_ip_is_public_routable') || ! volissam_ip_is_public_routable($host)))) {
        throw new InvalidArgumentException('Use a publicly routable cPanel hostname or IP address with a trusted TLS certificate.');
    }

    $authority = strpos($host, ':') !== false ? '[' . $host . ']' : $host;
    return 'https://' . $authority . ($port === 443 ? '' : ':' . $port);
}

function volissam_acme_save_settings(array $post): array
{
    $current = volissam_acme_get_settings();
    $email = sanitize_email((string) ($post['acme_email'] ?? ''));
    if (! is_email($email)) {
        throw new InvalidArgumentException('Enter a valid Let’s Encrypt contact email address.');
    }

    $environment = (($post['acme_environment'] ?? '') === 'staging') ? 'staging' : 'production';
    // Hosting credentials/automatic installation are configured on the Certificate screen.
    // Preserve the legacy cPanel flag when this Let’s Encrypt form does not send it.
    $cpanel_auto = array_key_exists('acme_cpanel_auto_install', $post)
        ? ! empty($post['acme_cpanel_auto_install'])
        : ! empty($current['cpanel_auto_install']);
    $cpanel_url = volissam_acme_normalize_cpanel_url((string) ($post['acme_cpanel_url'] ?? $current['cpanel_url'] ?? ''));
    $cpanel_username = sanitize_user((string) ($post['acme_cpanel_username'] ?? $current['cpanel_username'] ?? ''), true);
    $token_input = trim((string) ($post['acme_cpanel_token'] ?? ''));
    $token_stored = (string) ($current['cpanel_token'] ?? '');

    if (! empty($post['acme_cpanel_clear_token'])) {
        $token_stored = '';
    }
    if ($token_input !== '') {
        $token_stored = volissam_acme_encrypt_secret($token_input);
    }

    if ($cpanel_auto) {
        $detected = volissam_acme_detect_cpanel();
        $local_available = ! empty($detected['local_cli']);
        $remote_complete = $cpanel_url !== '' && $cpanel_username !== '' && $token_stored !== '';
        if (! $local_available && ! $remote_complete) {
            throw new InvalidArgumentException('Automatic cPanel installation needs the HTTPS endpoint, username, and API token.');
        }
        if (! $local_available && $token_input === '' && $token_stored !== '' && volissam_acme_decrypt_secret($token_stored) === '') {
            throw new InvalidArgumentException('The stored cPanel API token can no longer be decrypted. Enter the token again.');
        }
    }

    $challenge_mode = (($post['acme_challenge_mode'] ?? '') === 'dns-01') ? 'dns-01' : 'http-01';
    $auto_renew = $challenge_mode === 'http-01' && ! empty($post['acme_auto_renew']);
    $renewal_opted_in_at = $auto_renew
        ? max(1, (int) ($current['auto_renew_opted_in_at'] ?? 0), time())
        : 0;
    $settings = [
        'email'                  => $email,
        'include_alias'          => ! empty($post['acme_include_alias']),
        'challenge_mode'         => $challenge_mode,
        'include_wildcard'       => $challenge_mode === 'dns-01' && ! empty($post['acme_include_wildcard']),
        'environment'            => $environment,
        'terms_accepted_at'      => (int) ($current['terms_accepted_at'] ?? 0),
        'auto_renew'             => $auto_renew,
        'auto_renew_opted_in_at' => $renewal_opted_in_at,
        'cpanel_auto_install'    => $cpanel_auto,
        'cpanel_url'          => $cpanel_url,
        'cpanel_username'     => $cpanel_username,
        'cpanel_token'        => $token_stored,
    ];

    update_option(VOLISSAM_OPT_ACME, $settings, false);
    // Automatic renewal is opt-in. Keep the scheduled event in sync with the
    // administrator's explicit choice instead of creating it by default.
    if (function_exists('volissam_acme_schedule_cron')) {
        volissam_acme_schedule_cron();
    }
    // Do not change hosting credentials or the automatic-install preference here.
    // Those settings have their own dedicated form on Certificate > Advanced tools.
    return $settings;
}


function volissam_acme_save_cpanel_credentials(array $post): array
{
    $current = volissam_acme_get_settings();

    $url = volissam_acme_normalize_cpanel_url((string)($post['acme_cpanel_url'] ?? $current['cpanel_url'] ?? ''));
    $username = sanitize_user((string)($post['acme_cpanel_username'] ?? $current['cpanel_username'] ?? ''), true);
    $token = (string)($current['cpanel_token'] ?? '');

    if (! empty($post['acme_cpanel_clear_token'])) {
        $token = '';
    }

    $token_input = trim((string)($post['acme_cpanel_token'] ?? ''));
    if ($token_input !== '') {
        $token = volissam_acme_encrypt_secret($token_input);
    }

    $current['cpanel_auto_install'] = ! empty($post['hosting_auto_install']);
    $current['cpanel_url'] = $url;
    $current['cpanel_username'] = $username;
    $current['cpanel_token'] = $token;

    if ($current['cpanel_auto_install']) {
        $detected = volissam_acme_detect_cpanel();
        $local_available = ! empty($detected['local_cli']);
        $remote_complete = $url !== '' && $username !== '' && $token !== '' && volissam_acme_decrypt_secret($token) !== '';
        if (! $local_available && ! $remote_complete) {
            throw new InvalidArgumentException('cPanel automatic installation needs the HTTPS endpoint, username, and a valid API token.');
        }
    }

    update_option(VOLISSAM_OPT_ACME, $current, false);
    return $current;
}

function volissam_acme_public_root(): string
{
    if (! function_exists('get_home_path')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    $root = function_exists('get_home_path') ? get_home_path() : ABSPATH;
    return trailingslashit($root);
}

function volissam_acme_document_root(): string
{
    $server_root = volissam_server_value('DOCUMENT_ROOT');
    if ($server_root !== '' && is_dir($server_root)) {
        $real = realpath($server_root);
        if (is_string($real) && $real !== '') {
            return untrailingslashit($real);
        }
    }

    $fallback = realpath(volissam_acme_public_root());
    return untrailingslashit(is_string($fallback) && $fallback !== '' ? $fallback : volissam_acme_public_root());
}

function volissam_acme_path_is_in_document_root(string $path): bool
{
    $docroot = wp_normalize_path(volissam_acme_document_root());
    $candidate = realpath($path);
    $candidate = wp_normalize_path(is_string($candidate) && $candidate !== '' ? $candidate : $path);
    return $candidate === $docroot || strpos($candidate, trailingslashit($docroot)) === 0;
}

function volissam_acme_require_private_permissions(string $path, int $mode, string $label): void
{
    volissam_fs_chmod($path, $mode);

    // Windows does not expose POSIX permission bits consistently. On Unix-like
    // hosting, fail closed if group/other permissions remain on sensitive data.
    if (DIRECTORY_SEPARATOR !== '\\') {
        clearstatcache(true, $path);
        $perms = @fileperms($path);
        if ($perms === false || (($perms & 0077) !== 0)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('Unable to enforce private permissions on ' . sanitize_text_field($label) . '.');
        }
    }
}

function volissam_acme_protect_storage_dir(string $dir): bool
{
    if (! volissam_acme_path_is_in_document_root($dir)) {
        return true;
    }

    $deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
    $index = "<?php\nhttp_response_code(404);\nexit;\n";
    $htaccess = trailingslashit($dir) . '.htaccess';
    $index_path = trailingslashit($dir) . 'index.php';

    // Always place a non-indexable PHP guard. Apache/LiteSpeed additionally use
    // the deny-all .htaccess. New ACME private material is never written to a
    // public-root fallback on servers that cannot enforce this .htaccess file;
    // this helper may still inspect/protect legacy storage for download/removal.
    $index_written = volissam_fs_create_or_verify_exact($index_path, $index, 0644);
    if (! $index_written) return false;
    volissam_fs_chmod($index_path, 0644);

    $htaccess_capable = function_exists('volissam_server_supports_htaccess') && volissam_server_supports_htaccess();
    if ($htaccess_capable) {
        $deny_written = volissam_fs_create_or_verify_exact($htaccess, $deny, 0644);
        if (! $deny_written) return false;
        volissam_fs_chmod($htaccess, 0644);
    } else {
        // Keep the deny file as portable guidance if possible, but never claim
        // that it protects Nginx/other servers.
        if (volissam_fs_create_or_verify_exact($htaccess, $deny, 0644)) {
            volissam_fs_chmod($htaccess, 0644);
        }
    }
    return true;
}


/**
 * Return the only ACME storage roots Volixta is allowed to own.
 * This deliberately does not accept arbitrary paths from wp_options.
 */
function volissam_acme_allowed_storage_roots(): array
{
    $roots = [];
    $docroot = volissam_acme_document_root();
    $parent = dirname($docroot);
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $roots[] = trailingslashit($parent) . '.volixta-ssl';
    }
    $roots[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-ssl';

    return array_values(array_unique(array_map(
        static fn($path) => untrailingslashit(wp_normalize_path((string) $path)),
        $roots
    )));
}

/** Recognize only the fixed file layout produced by legacy Volixta SSL storage. */
function volissam_acme_legacy_storage_shape_is_known(string $dir): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;
    $entries = @scandir($dir);
    if (! is_array($entries)) return false;

    $fixed_files = ['.htaccess', 'index.php', 'account-private.pem'];
    $fixed_dirs  = ['production', 'staging', 'dns-pending'];
    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..' || $entry === '.volixta-owner') continue;
        $path = trailingslashit($dir) . $entry;
        if (in_array($entry, $fixed_files, true)) {
            if (is_link($path) || ! is_file($path)) return false;
            continue;
        }
        if (in_array($entry, $fixed_dirs, true)) {
            if (is_link($path) || ! is_dir($path)) return false;
            $children = @scandir($path);
            if (! is_array($children)) return false;
            $allowed_children = $entry === 'dns-pending'
                ? ['.', '..', 'private-key.pem', 'request.csr.der']
                : ['.', '..', 'private-key.pem', 'certificate.pem', 'ca-bundle.pem', 'fullchain.pem', '.generation-pending'];
            foreach ($children as $child) {
                if (! in_array($child, $allowed_children, true)) return false;
                if ($child === '.' || $child === '..') continue;
                $child_path = trailingslashit($path) . $child;
                if (is_link($child_path) || ! is_file($child_path)) return false;
            }
            continue;
        }
        if (preg_match('/^csr-[A-Za-z0-9._-]+\.cnf$/', (string) $entry)) {
            if (is_link($path) || ! is_file($path)) return false;
            continue;
        }
        return false;
    }
    return true;
}

function volissam_acme_owner_marker_contents(string $dir): string
{
    $normalized = untrailingslashit(wp_normalize_path((string) (realpath($dir) ?: $dir)));
    $secret = function_exists('wp_salt') ? wp_salt('auth') : (defined('AUTH_KEY') ? AUTH_KEY : 'volixta');
    $signature = hash_hmac('sha256', 'volixta-ssl-storage|' . $normalized, (string) $secret);
    return "Volixta SSL Storage\n" . $signature . "\n";
}

/**
 * Validate that a storage root is one of Volixta's two fixed locations,
 * is not a symlink, and carries the ownership marker for this installation.
 * $create_marker is used only for a valid legacy Volixta 1.3.4/current fixed storage directory.
 */
function volissam_acme_validate_storage_root(string $dir, bool $create_marker = false): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;

    $normalized = untrailingslashit(wp_normalize_path($dir));
    if (basename($normalized) !== '.volixta-ssl') return false;
    if (! in_array($normalized, volissam_acme_allowed_storage_roots(), true)) return false;

    $real = realpath($dir);
    if (! is_string($real) || $real === '') return false;
    $real_normalized = untrailingslashit(wp_normalize_path($real));
    if (basename($real_normalized) !== '.volixta-ssl') return false;

    $marker = trailingslashit($dir) . '.volixta-owner';
    $expected = volissam_acme_owner_marker_contents($dir);
    if (! is_file($marker)) {
        if (! $create_marker || ! volissam_acme_legacy_storage_shape_is_known($dir)) return false;
        if (is_link($marker) || ! volissam_fs_create_or_verify_exact($marker, $expected, 0600)) return false;
        volissam_fs_chmod($marker, 0600);
    }
    if (is_link($marker) || ! is_file($marker) || ! volissam_fs_is_readable($marker)) return false;
    $actual = volissam_fs_get_contents($marker);
    if (! is_string($actual)) return false;
    if (hash_equals(hash('sha256', $expected), hash('sha256', $actual))) return true;

    // WordPress salts may legitimately be rotated. Re-sign only a marker that
    // is unmistakably a prior Volixta marker and only when the entire storage
    // layout still matches the fixed legacy/current Volixta structure.
    if ($create_marker
        && preg_match('/^Volixta SSL Storage\n[a-f0-9]{64}\n$/', $actual)
        && volissam_acme_legacy_storage_shape_is_known($dir)
        && function_exists('volissam_fs_replace_exact_existing')
        && volissam_fs_replace_exact_existing($marker, $expected, 0600)) {
        return true;
    }

    return false;
}

/**
 * Validate a path below the owned ACME root and reject symlink traversal.
 */
function volissam_acme_validate_child_path(string $root, string $path, bool $must_exist = false): bool
{
    if (! volissam_acme_validate_storage_root($root, true) || $path === '') return false;

    $root_real = realpath($root);
    if (! is_string($root_real) || $root_real === '') return false;
    $root_real = untrailingslashit(wp_normalize_path($root_real));

    $normalized = wp_normalize_path($path);
    if ($normalized === $root_real || strpos($normalized, trailingslashit($root_real)) !== 0) {
        // The configured path can use an unresolved spelling while the real root
        // is canonical; compare against the configured root as a second safe form.
        $configured = untrailingslashit(wp_normalize_path($root));
        if ($normalized === $configured || strpos($normalized, trailingslashit($configured)) !== 0) return false;
    }

    if (is_link($path)) return false;
    if ($must_exist && ! file_exists($path)) return false;

    $parent = dirname($path);
    $parent_real = realpath($parent);
    if (! is_string($parent_real) || $parent_real === '') return false;
    $parent_real = untrailingslashit(wp_normalize_path($parent_real));
    if ($parent_real !== $root_real && strpos($parent_real, trailingslashit($root_real)) !== 0) return false;

    // Reject a symlink at any existing segment below the storage root.
    $relative = ltrim(substr($parent_real, strlen($root_real)), '/');
    $cursor = $root_real;
    if ($relative !== '') {
        foreach (explode('/', $relative) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') return false;
            $cursor .= '/' . $segment;
            if (is_link($cursor)) return false;
        }
    }

    if (file_exists($path)) {
        $real = realpath($path);
        if (! is_string($real) || $real === '') return false;
        $real = wp_normalize_path($real);
        if (strpos($real, trailingslashit($root_real)) !== 0) return false;
    }
    return true;
}

function volissam_acme_dns_pending_dir(bool $create = false): string
{
    $root = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($root === '' || ! volissam_acme_validate_storage_root($root, true)) return '';
    $dir = trailingslashit($root) . 'dns-pending';
    if ($create && ! is_dir($dir)) {
        if (is_link($dir) || ! wp_mkdir_p($dir)) return '';
        volissam_acme_require_private_permissions($dir, 0700, 'the DNS challenge storage directory');
    }
    if (! is_dir($dir) || is_link($dir) || ! volissam_acme_validate_child_path($root, $dir, true)) return '';
    return $dir;
}

function volissam_acme_storage_dir(): string
{
    $stored = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($stored !== '' && volissam_fs_is_dir($stored) && volissam_acme_validate_storage_root($stored, true)) {
        // Never silently abandon an existing owned storage directory. Doing so
        // could leave a legacy private key behind while moving the option to a
        // different path, making the old secret less visible to the administrator.
        if (! volissam_fs_is_writable($stored)) {
            throw new RuntimeException('The existing Volixta ACME storage directory is not writable. Fix its permissions or delete Local SSL Storage explicitly before creating a new storage location.');
        }

        $stored_inside_public = volissam_acme_path_is_in_document_root($stored);
        $stored_web_protected = ! $stored_inside_public
            || (function_exists('volissam_server_supports_htaccess') && volissam_server_supports_htaccess());
        if (! $stored_web_protected) {
            throw new RuntimeException('The existing Volixta ACME storage is inside the public web root on a server that does not enforce .htaccess protection. Download any certificate files you need, then delete Local SSL Storage before issuing or renewing a certificate.');
        }
        if (! volissam_acme_protect_storage_dir($stored)) {
            throw new RuntimeException('The existing Volixta ACME storage could not be protected safely. No new certificate material was created.');
        }
        volissam_acme_require_private_permissions($stored, 0700, 'the ACME storage directory');
        return $stored;
    }

    // Only these fixed plugin-owned locations are ever eligible. The first is
    // outside DOCUMENT_ROOT when the hosting layout permits it; the second is
    // the compatibility fallback requested for restricted hosting accounts.
    foreach (volissam_acme_allowed_storage_roots() as $candidate) {
        if (is_link($candidate)) continue;
        $inside_public = volissam_acme_path_is_in_document_root($candidate);
        if ($inside_public && (! function_exists('volissam_server_supports_htaccess') || ! volissam_server_supports_htaccess())) {
            // A 0700/0600 permission model is not a reliable web-access control
            // boundary on every shared-hosting stack. Fail closed when the only
            // available location is publicly addressable and .htaccess is ignored.
            continue;
        }
        if (! is_dir($candidate) && ! wp_mkdir_p($candidate)) continue;
        if (! volissam_fs_is_dir($candidate) || ! volissam_fs_is_writable($candidate)) continue;

        try {
            volissam_acme_require_private_permissions($candidate, 0700, 'the ACME storage directory');
        } catch (Throwable $e) {
            continue;
        }
        if (! volissam_acme_protect_storage_dir($candidate)) continue;

        update_option(VOLISSAM_OPT_ACME_STORAGE, $candidate, false);
        if (! volissam_acme_validate_storage_root($candidate, true)) {
            delete_option(VOLISSAM_OPT_ACME_STORAGE);
            continue;
        }
        return $candidate;
    }

    throw new RuntimeException('Unable to create a protected writable directory for ACME private keys outside the public web root, or inside a web root protected by an effective .htaccess deny rule.');
}

/**
 * Return the currently configured ACME storage directory without creating it.
 */
function volissam_acme_storage_security_status(?string $dir = null): array
{
    if ($dir === null || $dir === '') {
        $location = volissam_acme_storage_location();
        $dir = (string) ($location['path'] ?? '');
    }
    $inside_public = $dir !== '' && volissam_acme_path_is_in_document_root($dir);
    $htaccess_effective = ! $inside_public || (function_exists('volissam_server_supports_htaccess') && volissam_server_supports_htaccess());
    return [
        'path' => $dir,
        'inside_public' => $inside_public,
        'htaccess_effective' => $htaccess_effective,
        'requires_cleanup' => $inside_public,
        'higher_risk' => $inside_public && ! $htaccess_effective,
    ];
}

function volissam_acme_storage_cleanup_warning(): string
{
    $status = volissam_acme_storage_security_status();
    if (empty($status['requires_cleanup'])) return '';
    if (! empty($status['higher_risk'])) {
        return __('Important: legacy Volixta SSL files are inside the public web root on a server that does not enforce .htaccess protection. Volixta will not create or renew private ACME material in this location. Download the certificate files if needed, then delete Local SSL Storage and configure private storage before using automatic renewal.', 'volixta-ssl-security-headers');
    }
    return __('Important: this server could not use storage outside the public web root. Volixta added deny rules and restrictive file permissions, but the safer option is to download/install the certificate and then delete Local SSL Storage. If you need Volixta-managed automatic renewal, move the ACME state to private storage instead of keeping the public-root fallback. Deleting local storage disables automatic renewal until ACME storage is created again.', 'volixta-ssl-security-headers');
}

function volissam_acme_append_storage_warning(string $message): string
{
    $warning = volissam_acme_storage_cleanup_warning();
    return $warning !== '' ? trim($message) . ' ' . $warning : $message;
}

function volissam_acme_storage_location(): array
{
    $dir = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    $valid = $dir !== '' && volissam_acme_validate_storage_root($dir, true);
    $dir = $dir !== '' ? wp_normalize_path($dir) : '';

    return [
        'path'   => $dir,
        'exists' => $valid,
    ];
}


/**
 * Return server paths that help an administrator locate WordPress in a hosting file manager.
 */
function volissam_acme_server_paths(): array
{
    $document_root = wp_normalize_path(volissam_acme_document_root());
    $wordpress_root = wp_normalize_path(untrailingslashit(volissam_acme_public_root()));

    return [
        'document_root' => $document_root,
        'wordpress_root' => $wordpress_root,
        'same_root' => $document_root === $wordpress_root,
    ];
}

/**
 * Build a temporary ZIP containing only the production certificate installation files.
 * The caller is responsible for deleting the returned temporary file.
 */
function volissam_acme_create_storage_zip(): array
{
    $location = volissam_acme_storage_location();
    $stored = (string) ($location['path'] ?? '');
    if ($stored === '' || empty($location['exists'])) {
        throw new RuntimeException('No Volixta SSL storage folder is available to download.');
    }

    $normalized = untrailingslashit(wp_normalize_path($stored));
    if (! volissam_acme_validate_storage_root($stored, true)) {
        throw new RuntimeException('Refusing to download an unexpected or unowned SSL storage path.');
    }
    if (! volissam_acme_existing_certificate_ready('production')) {
        throw new RuntimeException('The production certificate bundle is incomplete or failed cryptographic validation.');
    }

    if (! class_exists('ZipArchive')) {
        throw new RuntimeException('ZIP support is not available on this server. Enable the PHP Zip extension to download SSL storage as a ZIP archive.');
    }

    if (! function_exists('wp_tempnam')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    $tmp = wp_tempnam('volixta-ssl-storage.zip');
    if (! is_string($tmp) || $tmp === '' || is_link($tmp) || ! is_file($tmp)) {
        if (is_string($tmp) && $tmp !== '' && ! is_link($tmp)) volissam_fs_delete($tmp);
        throw new RuntimeException('Unable to create a safe temporary ZIP file.');
    }

    volissam_fs_chmod($tmp, 0600);

    $zip = new ZipArchive();
    if ($zip->open($tmp, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        volissam_fs_delete($tmp);
        throw new RuntimeException('Unable to create the SSL storage ZIP archive.');
    }

    // Export only files needed to install the production certificate. Never
    // include the ACME account private key, staging material, ownership marker,
    // deny rules, CSR configuration, or other internal state in a user download.
    $files = [
        'production/private-key.pem',
        'production/certificate.pem',
        'production/ca-bundle.pem',
        'production/fullchain.pem',
    ];

    $added = 0;
    foreach ($files as $relative) {
        $path = trailingslashit($stored) . str_replace('/', DIRECTORY_SEPARATOR, $relative);
        if (is_file($path) && volissam_acme_validate_child_path($stored, $path, true)) {
            if ($zip->addFile($path, '.volixta-ssl/' . $relative)) {
                $added++;
            }
        }
    }


    $zip->close();

    if ($added !== count($files) || ! volissam_fs_is_file($tmp) || volissam_fs_size($tmp) === 0) {
        volissam_fs_delete($tmp);
        throw new RuntimeException('The production SSL certificate files are incomplete or unavailable for download.');
    }

    return [
        'path' => $tmp,
        'filename' => 'volixta-ssl-certificate-files-' . gmdate('Y-m-d-His') . '.zip',
        'files' => $added,
    ];
}

/** Delete a managed file and verify disappearance across all supported WordPress versions. */
function volissam_acme_delete_file_verified(string $path): bool
{
    if ($path === '' || is_link($path)) return false;
    if (! is_file($path)) return true;
    wp_delete_file($path);
    clearstatcache(true, $path);
    return ! is_file($path);
}

/**
 * Remove only files and directories managed by Volixta inside .volixta-ssl.
 * The root directory is removed only when it is empty afterwards.
 */
function volissam_acme_delete_storage(): array
{
    $stored = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($stored === '') {
        delete_option(VOLISSAM_OPT_ACME_META);
        delete_option(VOLISSAM_OPT_ACME_META_STAGING);
        return ['removed' => false, 'path' => ''];
    }

    $normalized = untrailingslashit(wp_normalize_path($stored));
    if (! volissam_acme_validate_storage_root($stored, true)) {
        throw new RuntimeException('Refusing to delete an unexpected or unowned certificate storage path.');
    }

    if (is_dir($stored)) {
        // Clear a DNS-01 order first. This removes only the two fixed pending
        // files after validating them under the owned storage root.
        volissam_acme_dns_clear_pending();
        // Private key is unequivocally Volixta-managed. Protection files are
        // removed only if their bytes still exactly match what Volixta created.
        $account_key = trailingslashit($stored) . 'account-private.pem';
        if (is_file($account_key)) {
            if (! volissam_acme_validate_child_path($stored, $account_key, true)
                || ! volissam_acme_delete_file_verified($account_key)) {
                throw new RuntimeException('Unable to delete the managed SSL account key.');
            }
        }

        $expected_protection = [
            '.htaccess' => "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n",
            'index.php' => "<?php\nhttp_response_code(404);\nexit;\n",
        ];
        foreach ($expected_protection as $name => $expected_contents) {
            $path = trailingslashit($stored) . $name;
            if (! is_file($path) || is_link($path)) continue;
            $actual = volissam_fs_get_contents($path);
            if ($actual === false || ! hash_equals(hash('sha256', $expected_contents), hash('sha256', $actual))) {
                // Never delete an .htaccess/index.php that was changed by the user/server.
                continue;
            }
            if (! volissam_acme_delete_file_verified($path)) {
                throw new RuntimeException('Unable to delete a Volixta SSL storage protection file.');
            }
        }

        $known_cert_files = ['private-key.pem', 'certificate.pem', 'ca-bundle.pem', 'fullchain.pem', '.generation-pending'];
        foreach (['production', 'staging'] as $environment) {
            $subdir = trailingslashit($stored) . $environment;
            if (is_link($subdir)) {
                throw new RuntimeException('Refusing to follow a symbolic link inside SSL storage.');
            }
            foreach ($known_cert_files as $name) {
                $path = trailingslashit($subdir) . $name;
                if (is_file($path)
                    && (! volissam_acme_validate_child_path($stored, $path, true)
                        || ! volissam_acme_delete_file_verified($path))) {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                    throw new RuntimeException('Unable to delete a managed certificate file: ' . sanitize_key($environment) . '/' . sanitize_text_field($name));
                }
            }
            if (volissam_fs_is_dir($subdir) && ! volissam_fs_delete($subdir, false, 'd')) {
                // Do not recursively remove unknown files. Fail closed instead.
                $remaining = @scandir($subdir);
                if (is_array($remaining) && count(array_diff($remaining, ['.', '..'])) > 0) {
                    throw new RuntimeException('The SSL storage contains unexpected files. They were left untouched.');
                }
                throw new RuntimeException('Unable to remove the certificate directory.');
            }
        }

        foreach ((array) glob(trailingslashit($stored) . 'csr-*.cnf', GLOB_NOSORT) as $path) {
            if (is_file($path) && volissam_acme_validate_child_path($stored, $path, true) && ! volissam_acme_delete_file_verified($path)) {
                throw new RuntimeException('Unable to delete a temporary CSR file.');
            }
        }

        // Keep the ownership marker until we know no unknown files remain. If
        // cleanup must stop, the directory stays attributable to this install.
        $owner_marker = trailingslashit($stored) . '.volixta-owner';
        $remaining = @scandir($stored);
        $allowed_remaining = ['.', '..', '.volixta-owner'];
        if (is_array($remaining) && count(array_diff($remaining, $allowed_remaining)) > 0) {
            throw new RuntimeException('The SSL storage contains unexpected files. Managed files were removed, but the folder was kept.');
        }
        if (is_file($owner_marker)) {
            if (! volissam_acme_validate_child_path($stored, $owner_marker, true)
                || ! volissam_acme_delete_file_verified($owner_marker)) {
                throw new RuntimeException('Unable to delete the Volixta SSL storage ownership marker.');
            }
        }
        if (! volissam_fs_delete($stored, false, 'd')) {
            throw new RuntimeException('Unable to remove the SSL storage directory.');
        }
    }

    delete_option(VOLISSAM_OPT_ACME_STORAGE);
    delete_option(VOLISSAM_OPT_ACME_META);
    delete_option(VOLISSAM_OPT_ACME_META_STAGING);

    return ['removed' => true, 'path' => $normalized];
}

function volissam_acme_write_private_file(string $path, string $contents): void
{
    $root = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($root === '' || ! volissam_acme_validate_storage_root($root, true)) {
        throw new RuntimeException('The ACME storage root is not valid or is not owned by this Volixta installation.');
    }

    $dir = dirname($path);
    if (! is_dir($dir) && ! wp_mkdir_p($dir)) {
        throw new RuntimeException('Unable to create the certificate storage directory.');
    }
    if (! volissam_acme_validate_child_path($root, $path, false)) {
        throw new RuntimeException('Refusing to write certificate data outside Volixta-owned SSL storage or through a symbolic link.');
    }
    volissam_acme_require_private_permissions($dir, 0700, 'the certificate storage directory');

    if (is_file($path)) {
        $tmp = $path . '.tmp-' . wp_generate_password(8, false, false);
        if (! volissam_fs_create_or_verify_exact($tmp, $contents, 0600)) {
            throw new RuntimeException('Unable to create temporary certificate data exclusively.');
        }
        try {
            volissam_acme_require_private_permissions($tmp, 0600, 'temporary certificate data');
            if (! volissam_fs_atomic_replace_existing_no_delete($tmp, $path)) {
                throw new RuntimeException('Unable to atomically replace the certificate file.');
            }
        } finally {
            if (is_file($tmp) && ! is_link($tmp)) volissam_fs_delete($tmp);
        }
    } else {
        // For a new destination, create the final path exclusively instead of
        // moving a temporary file into an absent name (which would reintroduce
        // a check-then-rename race with another local process).
        if (! volissam_fs_create_or_verify_exact($path, $contents, 0600)) {
            throw new RuntimeException('Unable to create certificate data exclusively.');
        }
    }
    volissam_acme_require_private_permissions($path, 0600, 'certificate data');
    $stored_contents = volissam_fs_get_contents($path);
    if ($stored_contents === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $stored_contents))) {
        throw new RuntimeException('Stored certificate data failed post-write verification.');
    }
}

function volissam_acme_account_key(): string
{
    $dir = volissam_acme_storage_dir();
    $path = trailingslashit($dir) . 'account-private.pem';
    if (is_file($path)) {
        if (! volissam_acme_validate_child_path($dir, $path, true)) {
            throw new RuntimeException('The ACME account key path failed storage validation.');
        }
        volissam_acme_require_private_permissions($path, 0600, 'the ACME account private key');
        $pem = volissam_fs_get_contents($path);
        if (is_string($pem) && strpos($pem, 'PRIVATE KEY') !== false) {
            return $pem;
        }
    }

    $key = openssl_pkey_new([
        'private_key_bits' => 3072,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if (! $key) {
        throw new RuntimeException('Unable to generate the ACME account key.');
    }

    $pem = '';
    if (! openssl_pkey_export($key, $pem) || $pem === '') {
        throw new RuntimeException('Unable to export the ACME account key.');
    }
    volissam_acme_write_private_file($path, $pem);
    return $pem;
}

function volissam_acme_generate_certificate_key(): array
{
    $key = openssl_pkey_new([
        'private_key_bits' => 3072,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if (! $key) {
        throw new RuntimeException('Unable to generate the certificate private key.');
    }

    $pem = '';
    if (! openssl_pkey_export($key, $pem) || $pem === '') {
        throw new RuntimeException('Unable to export the certificate private key.');
    }
    return [$key, $pem];
}

function volissam_acme_create_csr_der(array $domains, $private_key): string
{
    $dir = volissam_acme_storage_dir();
    $config_path = trailingslashit($dir) . 'csr-' . wp_generate_password(10, false, false) . '.cnf';

    $lines = [
        '[ req ]',
        'distinguished_name = req_dn',
        'prompt = no',
        'req_extensions = req_ext',
        '',
        '[ req_dn ]',
        'CN = ' . $domains[0],
        '',
        '[ req_ext ]',
        'subjectAltName = @alt_names',
        '',
        '[ alt_names ]',
    ];
    foreach (array_values($domains) as $i => $domain) {
        $lines[] = 'DNS.' . ($i + 1) . ' = ' . $domain;
    }

    volissam_acme_write_private_file($config_path, implode("\n", $lines) . "\n");

    try {
        $csr = openssl_csr_new(
            ['commonName' => $domains[0]],
            $private_key,
            [
                'config'         => $config_path,
                'digest_alg'     => 'sha256',
                'req_extensions' => 'req_ext',
            ]
        );
        if (! $csr) {
            throw new RuntimeException('Unable to create the certificate signing request.');
        }

        $pem = '';
        if (! openssl_csr_export($csr, $pem) || $pem === '') {
            throw new RuntimeException('Unable to export the certificate signing request.');
        }

        $base64 = preg_replace('/-----BEGIN CERTIFICATE REQUEST-----|-----END CERTIFICATE REQUEST-----|\s+/', '', $pem);
        $der = base64_decode((string) $base64, true);
        if (! is_string($der) || $der === '') {
            throw new RuntimeException('Unable to convert the certificate signing request to DER.');
        }
        return $der;
    } finally {
        volissam_fs_delete($config_path);
    }
}

function volissam_acme_challenge_dir(): string
{
    return trailingslashit(volissam_acme_public_root()) . '.well-known/acme-challenge';
}

function volissam_acme_write_challenge(string $token, string $key_authorization): string
{
    if (! preg_match('/^[A-Za-z0-9_-]+$/', $token)) {
        throw new RuntimeException('The ACME challenge token is invalid.');
    }

    $public_root = realpath(volissam_acme_public_root());
    if (! is_string($public_root) || $public_root === '' || is_link(volissam_acme_public_root())) {
        throw new RuntimeException('The public web root could not be validated safely for HTTP-01.');
    }
    $well_known = trailingslashit($public_root) . '.well-known';
    $dir = trailingslashit($well_known) . 'acme-challenge';
    foreach ([$well_known, $dir] as $component) {
        if (is_link($component)) {
            throw new RuntimeException('Refusing to use a symbolic link inside the HTTP-01 challenge path.');
        }
        if (! is_dir($component) && ! wp_mkdir_p($component)) {
            throw new RuntimeException('Unable to create /.well-known/acme-challenge/.');
        }
        $real_component = realpath($component);
        if (! is_string($real_component) || strpos(wp_normalize_path($real_component), trailingslashit(wp_normalize_path($public_root))) !== 0) {
            throw new RuntimeException('The HTTP-01 challenge directory resolved outside the public web root.');
        }
    }
    volissam_fs_chmod($well_known, 0755);
    volissam_fs_chmod($dir, 0755);

    $path = trailingslashit($dir) . $token;
    // Never overwrite an existing path in the public challenge directory. A
    // collision, symlink or unexpected pre-existing file fails closed; an exact
    // file from the same in-flight authorization may be reused safely.
    if (! volissam_fs_create_or_verify_exact($path, $key_authorization, 0644)) {
        throw new RuntimeException('Unable to create the HTTP-01 challenge file safely.');
    }
    volissam_fs_chmod($path, 0644);
    return $path;
}

function volissam_acme_resolve_http01_redirect(string $current_url, string $location): string
{
    $location = trim($location);
    if ($location === '') return '';
    if (preg_match('#^https?://#i', $location)) return $location;

    $base = wp_parse_url($current_url);
    if (! is_array($base) || empty($base['scheme']) || empty($base['host'])) return '';
    $scheme = strtolower((string) $base['scheme']);
    $host = strtolower((string) $base['host']);
    $port = isset($base['port']) ? ':' . (int) $base['port'] : '';

    if (strpos($location, '//') === 0) return $scheme . ':' . $location;
    if ($location[0] === '/') return $scheme . '://' . $host . $port . $location;

    $path = (string) ($base['path'] ?? '/');
    $dir = rtrim(str_replace('\\', '/', dirname($path)), '/');
    $combined = ($dir === '' ? '' : $dir) . '/' . $location;
    $segments = [];
    foreach (explode('/', $combined) as $segment) {
        if ($segment === '' || $segment === '.') continue;
        if ($segment === '..') {
            array_pop($segments);
            continue;
        }
        $segments[] = $segment;
    }
    return $scheme . '://' . $host . $port . '/' . implode('/', $segments);
}

function volissam_acme_self_check_challenge(string $domain, string $token, string $expected): void
{
    if (! preg_match('/^[A-Za-z0-9_-]+$/', $token)) {
        throw new RuntimeException('The ACME challenge token is invalid.');
    }

    $domain = strtolower(rtrim($domain, '.'));
    $url = 'http://' . $domain . '/.well-known/acme-challenge/' . rawurlencode($token);
    $last_code = 0;

    // Match Let's Encrypt's HTTP-01 redirect behavior: up to ten redirects,
    // HTTP/HTTPS only and ports 80/443. wp_safe_remote_get() validates every
    // destination against SSRF/private-network targets. HTTPS certificate
    // verification is intentionally disabled only for this bootstrap probe,
    // matching the CA's documented validation behavior; the returned body must
    // still equal the unpredictable ACME key authorization exactly.
    for ($redirects = 0; $redirects <= 10; $redirects++) {
        $scheme = strtolower((string) wp_parse_url($url, PHP_URL_SCHEME));
        $response = wp_safe_remote_get($url, [
            'timeout'             => 10,
            'redirection'         => 0,
            'sslverify'           => $scheme !== 'https',
            'reject_unsafe_urls'  => true,
            'limit_response_size' => 8192,
            'headers'             => ['Cache-Control' => 'no-cache'],
        ]);

        if (is_wp_error($response)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at final output boundary.
            throw new RuntimeException('HTTP-01 preflight failed for ' . sanitize_text_field($domain) . ': ' . sanitize_text_field($response->get_error_message()));
        }

        $last_code = (int) wp_remote_retrieve_response_code($response);
        $body = trim((string) wp_remote_retrieve_body($response));
        if ($last_code === 200) {
            if (hash_equals($expected, $body)) return;
            throw new RuntimeException('HTTP-01 preflight reached the final URL, but the challenge body did not match the expected token.');
        }

        if (! in_array($last_code, [301, 302, 303, 307, 308], true)) break;
        if ($redirects >= 10) throw new RuntimeException('HTTP-01 preflight exceeded the allowed redirect limit.');

        $location = (string) wp_remote_retrieve_header($response, 'location');
        $next = volissam_acme_resolve_http01_redirect($url, $location);
        $parts = $next !== '' ? wp_parse_url($next) : false;
        $next_scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $next_host = is_array($parts) ? strtolower(rtrim((string) ($parts['host'] ?? ''), '.')) : '';
        $port = is_array($parts) && isset($parts['port']) ? (int) $parts['port'] : ($next_scheme === 'https' ? 443 : 80);

        if (! in_array($next_scheme, ['http', 'https'], true) || $next_host === '' || ! in_array($port, [80, 443], true)) {
            throw new RuntimeException('HTTP-01 preflight was redirected to an unsupported host, scheme, or port.');
        }
        $url = $next;
    }

    throw new RuntimeException('HTTP-01 preflight did not return the expected challenge response. HTTP status: ' . (int) $last_code . '.');
}

function volissam_acme_split_chain(string $fullchain): array
{
    preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $fullchain, $matches);
    $certs = $matches[0] ?? [];
    if (empty($certs)) {
        throw new RuntimeException('The issued certificate chain is invalid.');
    }

    $leaf = trim((string) array_shift($certs)) . "\n";
    $ca = '';
    foreach ($certs as $cert) {
        $ca .= trim((string) $cert) . "\n";
    }
    return [$leaf, $ca];
}

function volissam_acme_validate_issued_certificate(string $leaf, string $private_key_pem, array $domains): array
{
    $private_key = openssl_pkey_get_private($private_key_pem);
    $cert = openssl_x509_read($leaf);
    if (! $private_key || ! $cert || ! openssl_x509_check_private_key($cert, $private_key)) {
        throw new RuntimeException('The issued certificate does not match the generated private key.');
    }

    $parsed = openssl_x509_parse($cert);
    if (! is_array($parsed)) {
        throw new RuntimeException('Unable to parse the issued certificate.');
    }

    foreach ($domains as $domain) {
        if (! volissam_hostname_matches_cert($domain, $parsed)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('The issued certificate does not cover ' . sanitize_text_field($domain) . '.');
        }
    }

    $from = (int) ($parsed['validFrom_time_t'] ?? 0);
    $to = (int) ($parsed['validTo_time_t'] ?? 0);
    if ($to <= time() || $from <= 0 || $to <= $from) {
        throw new RuntimeException('The issued certificate validity period is invalid.');
    }

    return $parsed;
}

function volissam_acme_function_available(string $name): bool
{
    if (! function_exists($name)) return false;
    $disabled = array_filter(array_map('trim', explode(',', (string) ini_get('disable_functions'))));
    return ! in_array($name, $disabled, true);
}

function volissam_acme_detect_cpanel_username(): string
{
    $candidates = [];

    // On cPanel the document root is normally /home/ACCOUNT/public_html. Prefer
    // that account name over generic USER/LOGNAME values that may belong to PHP-FPM.
    if (defined('ABSPATH')) {
        $path = wp_normalize_path(ABSPATH);
        if (preg_match('#^/home(?:[0-9]+)?/([^/]+)/#', $path, $m)) {
            $candidates[] = $m[1];
        }
    }

    $cpanel_user = getenv('CPANEL_USER');
    if (is_string($cpanel_user) && $cpanel_user !== '') $candidates[] = $cpanel_user;

    if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
        $pw = @posix_getpwuid(@posix_geteuid());
        if (is_array($pw) && ! empty($pw['name'])) $candidates[] = $pw['name'];
    }

    foreach (['USER', 'LOGNAME'] as $key) {
        $value = getenv($key);
        if (is_string($value) && $value !== '') $candidates[] = $value;
    }

    $owner = @get_current_user();
    if (is_string($owner) && $owner !== '') $candidates[] = $owner;

    foreach ($candidates as $candidate) {
        $candidate = sanitize_user((string) $candidate, true);
        if ($candidate !== '' && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/', $candidate)) {
            return $candidate;
        }
    }

    return '';
}

function volissam_acme_detect_cpanel_endpoint(): string
{
    $hosts = [];
    if (volissam_acme_function_available('gethostname')) {
        $host = @gethostname();
        if (is_string($host) && $host !== '') $hosts[] = $host;
    }
    $uname = @php_uname('n');
    if (is_string($uname) && $uname !== '') $hosts[] = $uname;

    foreach ($hosts as $host) {
        $host = strtolower(rtrim(trim($host), '.'));
        if ($host === '' || $host === 'localhost' || strpos($host, '.') === false) continue;
        if (! volissam_acme_is_valid_dns_name($host)) continue;
        try {
            return volissam_acme_normalize_cpanel_url('https://' . $host . ':2083');
        } catch (Throwable $e) {
            // Continue with other candidates.
        }
    }
    return '';
}

/**
 * Detect hosting environments only when Volixta has a reasonably strong local
 * signal. Hostinger documents shared/Web/Cloud roots in the forms
 * /home/u12345678/domains/domain.tld/public_html and /home/u12345678/public_html.
 * A provider hint must never be used as authentication or as permission to
 * modify hosting configuration.
 */
function volissam_acme_detect_hosting_provider_legacy(): array
{
    $document_root = wp_normalize_path(volissam_acme_document_root());
    $wordpress_root = wp_normalize_path(volissam_acme_public_root());
    $paths = array_filter([$document_root, $wordpress_root, wp_normalize_path(ABSPATH)]);

    foreach ($paths as $path) {
        if (preg_match('#^/home/u[0-9]+/(?:domains/[^/]+/)?public_html(?:/|$)#i', $path)) {
            return [
                'id' => 'hostinger',
                'name' => 'Hostinger',
                'panel' => 'hPanel',
                'detected' => true,
                'confidence' => 'path',
                'auto_custom_ssl_install' => false,
                'dashboard_url' => 'https://hpanel.hostinger.com/',
            ];
        }
    }

    $cpanel = volissam_acme_detect_cpanel();
    if (! empty($cpanel['detected'])) {
        return [
            'id' => 'cpanel',
            'name' => 'cPanel',
            'panel' => 'cPanel',
            'detected' => true,
            'confidence' => (string) ($cpanel['source'] ?? ''),
            'auto_custom_ssl_install' => ! empty($cpanel['local_cli']),
            'dashboard_url' => (string) ($cpanel['endpoint'] ?? ''),
        ];
    }

    return [
        'id' => 'unknown',
        'name' => 'Unknown',
        'panel' => '',
        'detected' => false,
        'confidence' => '',
        'auto_custom_ssl_install' => false,
        'dashboard_url' => '',
    ];
}

function volissam_acme_detect_cpanel(): array
{
    $cpanel_dir = @is_dir('/usr/local/cpanel');
    $uapi_binary = '';

    // open_basedir may hide these paths; the probes are intentionally read-only.
    if (@is_file('/usr/local/cpanel/bin/uapi') && @is_executable('/usr/local/cpanel/bin/uapi')) {
        $uapi_binary = '/usr/local/cpanel/bin/uapi';
    }

    $server_software = isset($_SERVER['SERVER_SOFTWARE'])
        ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE'])))
        : '';
    $software_hint = strpos($server_software, 'cpanel') !== false;

    // WordPress.org plugins should not probe local ports with fsockopen().
    // Filesystem and server-software hints are sufficient for local cPanel detection.
    $detected = $cpanel_dir || $software_hint;
    $username = $detected ? volissam_acme_detect_cpanel_username() : '';
    $endpoint = $detected ? volissam_acme_detect_cpanel_endpoint() : '';
    // Local process execution (proc_open/exec) is intentionally not used in the
    // WordPress.org build. Certificate installation uses the authenticated UAPI endpoint.
    $local_cli = false;

    return [
        'detected'       => $detected,
        'source'         => $cpanel_dir ? 'filesystem' : ($software_hint ? 'server-software' : ''),
        'username'       => $username,
        'endpoint'       => $endpoint,
        'uapi_binary'    => $uapi_binary,
        'local_cli'      => $local_cli,
    ];
}

function volissam_acme_parse_cpanel_uapi_response(string $body, int $http_code = 200): void
{
    $json = json_decode($body, true);
    if ($http_code < 200 || $http_code >= 300 || ! is_array($json)) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException('cPanel installation returned an invalid response' . ($http_code ? ' (HTTP ' . absint($http_code) . ')' : '') . '.');
    }

    $payload = isset($json['result']) && is_array($json['result']) ? $json['result'] : $json;
    $ok = false;
    $errors = [];

    if (array_key_exists('status', $payload)) {
        $ok = (bool) $payload['status'];
        if (isset($payload['errors'])) {
            $errors = is_array($payload['errors']) ? $payload['errors'] : [$payload['errors']];
        }
        if (! empty($payload['messages'])) {
            $messages = is_array($payload['messages']) ? $payload['messages'] : [$payload['messages']];
            $errors = array_merge($errors, $messages);
        }
    } elseif (isset($payload['metadata']['result'])) {
        $ok = (bool) $payload['metadata']['result'];
        if (! empty($payload['metadata']['reason'])) $errors[] = $payload['metadata']['reason'];
    }

    if (! $ok) {
        $errors = array_values(array_filter(array_map(static function ($item) {
            return is_scalar($item) ? trim((string) $item) : '';
        }, $errors)));
        $message = ! empty($errors[0]) ? sanitize_text_field($errors[0]) : 'cPanel rejected the SSL installation request.';
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(sanitize_text_field($message));
    }
}

function volissam_acme_cpanel_install(string $domain, string $leaf, string $private_key, string $ca_bundle, array $settings): void
{
    $detected = volissam_acme_detect_cpanel();
    $configured_url = (string) ($settings['cpanel_url'] ?? '');
    $base = $configured_url !== ''
        ? volissam_acme_normalize_cpanel_url($configured_url)
        : (string) ($detected['endpoint'] ?? '');
    $username = sanitize_user((string) ($settings['cpanel_username'] ?? ''), true);
    if ($username === '') $username = sanitize_user((string) ($detected['username'] ?? ''), true);
    $token = volissam_acme_decrypt_secret((string) ($settings['cpanel_token'] ?? ''));

    $missing = [];
    if ($base === '') $missing[] = 'cPanel endpoint';
    if ($username === '') $missing[] = 'cPanel username';
    if ($token === '') $missing[] = 'cPanel API token';

    if (! empty($missing)) {
        $prefix = ! empty($detected['detected'])
            ? 'cPanel was detected.'
            : 'cPanel could not be detected automatically.';
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(sanitize_text_field($prefix) . ' Configure the missing remote UAPI field(s): ' . sanitize_text_field(implode(', ', $missing)) . '.');
    }

    $endpoint = $base . '/execute/SSL/install_ssl';
    $allow_cpanel_port = static function ($ports) {
        $ports[] = 2083;
        return array_values(array_unique(array_map('intval', (array) $ports)));
    };
    add_filter('http_allowed_safe_ports', $allow_cpanel_port);
    try {
        $response = wp_safe_remote_post($endpoint, [
            'timeout'     => 30,
            'redirection' => 0,
            'sslverify'   => true,
            'limit_response_size' => 1024 * 1024,
            'headers'     => [
                'Authorization' => 'cpanel ' . $username . ':' . $token,
                'Accept'        => 'application/json',
            ],
            'body'        => [
                'domain'   => $domain,
                'cert'     => $leaf,
                'key'      => $private_key,
                'cabundle' => $ca_bundle,
            ],
        ]);
    } finally {
        remove_filter('http_allowed_safe_ports', $allow_cpanel_port);
    }

    if (is_wp_error($response)) {
        $message = 'cPanel installation failed: ' . $response->get_error_message();
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(sanitize_text_field($message));
    }

    $code = (int) wp_remote_retrieve_response_code($response);
    volissam_acme_parse_cpanel_uapi_response(wp_remote_retrieve_body($response), $code);
}



function volissam_acme_generation_marker_path(string $storage): string
{
    return trailingslashit($storage) . '.generation-pending';
}

function volissam_acme_begin_certificate_generation(string $storage): string
{
    $root = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($root === '' || ! volissam_acme_validate_storage_root($root, true) || ! volissam_acme_validate_child_path($root, $storage, true)) {
        throw new RuntimeException('The certificate storage directory failed validation before generation.');
    }
    $marker = volissam_acme_generation_marker_path($storage);
    $token = wp_generate_password(40, false, false);
    if (is_link($marker) || (is_file($marker) && ! volissam_acme_delete_file_verified($marker))) {
        throw new RuntimeException('A previous certificate generation is still marked as incomplete.');
    }
    if (! volissam_fs_create_or_verify_exact($marker, $token . "\n", 0600)) {
        throw new RuntimeException('Unable to create the certificate generation transaction marker.');
    }
    return $marker;
}

function volissam_acme_validate_saved_certificate_bundle(string $storage, array $domains): void
{
    $private = volissam_fs_get_contents(trailingslashit($storage) . 'private-key.pem');
    $leaf = volissam_fs_get_contents(trailingslashit($storage) . 'certificate.pem');
    $ca = volissam_fs_get_contents(trailingslashit($storage) . 'ca-bundle.pem');
    $fullchain = volissam_fs_get_contents(trailingslashit($storage) . 'fullchain.pem');
    if (! is_string($private) || ! is_string($leaf) || ! is_string($ca) || ! is_string($fullchain)
        || $private === '' || $leaf === '' || $ca === '' || $fullchain === '') {
        throw new RuntimeException('The saved certificate bundle is incomplete.');
    }
    volissam_acme_validate_issued_certificate($leaf, $private, $domains);
    if (strpos($fullchain, trim($leaf)) === false) {
        throw new RuntimeException('The saved full chain does not contain the issued leaf certificate.');
    }
}

function volissam_acme_finish_certificate_generation(string $storage, string $marker, array $domains): void
{
    volissam_acme_validate_saved_certificate_bundle($storage, $domains);
    if (! is_file($marker) || is_link($marker) || ! volissam_acme_delete_file_verified($marker)) {
        throw new RuntimeException('The certificate files were written, but the generation transaction could not be finalized safely.');
    }
}

function volissam_acme_existing_certificate_files(string $environment = 'production'): array
{
    $environment = $environment === 'staging' ? 'staging' : 'production';
    $meta = volissam_acme_get_meta($environment);
    $required = [
        'certificate_path' => ['file' => 'certificate.pem', 'marker' => 'CERTIFICATE'],
        'private_key_path' => ['file' => 'private-key.pem', 'marker' => 'PRIVATE KEY'],
        'ca_bundle_path'   => ['file' => 'ca-bundle.pem', 'marker' => 'CERTIFICATE'],
        'fullchain_path'    => ['file' => 'fullchain.pem', 'marker' => 'CERTIFICATE'],
    ];

    $result = [
        'ready' => true,
        'paths' => [],
        'missing' => [],
    ];

    $storage = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($storage === '' || ! volissam_acme_validate_storage_root($storage, true)) {
        $result['ready'] = false;
        $result['missing'] = array_keys($required);
        return $result;
    }

    $subdir = trailingslashit($storage) . $environment;

    // Metadata is informational only. Never let option values redirect reads to
    // another directory; all files are reconstructed from the owned fixed root.
    // Since 1.3.4 (and current issuance code) stores storage_dir as the
    // environment directory, validate it against .volixta-ssl/{environment},
    // not against the .volixta-ssl root itself.
    if (! empty($meta['storage_dir'])
        && untrailingslashit(wp_normalize_path((string) $meta['storage_dir'])) !== untrailingslashit(wp_normalize_path($subdir))) {
        $result['ready'] = false;
        $result['missing'] = array_keys($required);
        return $result;
    }

    $pending_marker = volissam_acme_generation_marker_path($subdir);
    if (is_file($pending_marker) || is_link($pending_marker)) {
        $result['ready'] = false;
        $result['missing'][] = 'generation_complete';
        return $result;
    }

    if (! is_dir($subdir) || is_link($subdir) || ! volissam_acme_validate_child_path($storage, $subdir, true)) {
        $result['ready'] = false;
        $result['missing'] = array_keys($required);
        return $result;
    }

    foreach ($required as $key => $spec) {
        $path = trailingslashit($subdir) . $spec['file'];
        $saved = isset($meta[$key]) ? (string) $meta[$key] : '';
        if ($saved !== '' && wp_normalize_path($saved) !== wp_normalize_path($path)) {
            $result['ready'] = false;
            $result['missing'][] = $key;
            continue;
        }
        if (! is_file($path) || ! is_readable($path) || ! volissam_acme_validate_child_path($storage, $path, true)) {
            $result['ready'] = false;
            $result['missing'][] = $key;
            continue;
        }

        $contents = volissam_fs_get_contents($path);
        if (! is_string($contents) || $contents === '' || strpos($contents, $spec['marker']) === false) {
            $result['ready'] = false;
            $result['missing'][] = $key;
            continue;
        }
        $result['paths'][$key] = $path;
    }

    if (! empty($result['ready'])) {
        try {
            $domains = array_values(array_filter(array_map('strval', (array) ($meta['domains'] ?? []))));
            if (empty($domains)) throw new RuntimeException('Certificate metadata has no domains.');
            volissam_acme_validate_saved_certificate_bundle($subdir, $domains);
        } catch (Throwable $e) {
            $result['ready'] = false;
            $result['missing'][] = 'bundle_validation';
        }
    }

    return $result;
}

function volissam_acme_existing_certificate_ready(string $environment = 'production'): bool
{
    $files = volissam_acme_existing_certificate_files($environment);
    return ! empty($files['ready']);
}

function volissam_acme_install_existing_certificate(): array
{
    $hosting = function_exists('volissam_hosting_detect_provider')
        ? volissam_hosting_detect_provider()
        : volissam_acme_detect_hosting_provider_legacy();

    $environment = 'production';
    $meta = volissam_acme_get_meta($environment);

    if (empty($meta['last_success'])) {
        throw new RuntimeException('No generated production certificate is available for installation.');
    }

    if (! empty($meta['valid_to']) && (int) $meta['valid_to'] <= time()) {
        throw new RuntimeException('The generated certificate has expired. Request a new certificate before installing it.');
    }

    $domains = array_values(array_filter(array_map('strval', (array) ($meta['domains'] ?? []))));
    if (empty($domains)) {
        throw new RuntimeException('The generated certificate does not contain a valid domain list.');
    }

    $files = volissam_acme_existing_certificate_files($environment);
    if (empty($files['ready'])) {
        throw new RuntimeException('The generated certificate files are incomplete or no longer readable. Request a new certificate first.');
    }

    $leaf = volissam_fs_get_contents($files['paths']['certificate_path']);
    $private_key = volissam_fs_get_contents($files['paths']['private_key_path']);
    $ca_bundle = volissam_fs_get_contents($files['paths']['ca_bundle_path']);

    if (! is_string($leaf) || ! is_string($private_key) || ! is_string($ca_bundle)) {
        throw new RuntimeException('Unable to read the generated certificate files.');
    }

    // Revalidate the saved material before sending anything to the hosting control panel.
    volissam_acme_validate_issued_certificate($leaf, $private_key, $domains);

    if (! function_exists('volissam_hosting_install_certificate')) {
        throw new RuntimeException('The hosting integration layer is unavailable.');
    }
    $meta['last_attempt'] = time();
    $meta['last_error'] = '';
    $meta['last_operation'] = 'manual_install';
    volissam_acme_update_meta($environment, $meta);
    try {
        $result = volissam_hosting_install_certificate($domains[0], $leaf, $private_key, $ca_bundle);
    } catch (Throwable $e) {
        $meta = volissam_acme_get_meta($environment);
        $meta['last_attempt'] = time();
        $meta['last_error'] = sanitize_text_field($e->getMessage());
        $meta['last_operation'] = 'manual_install';
        volissam_acme_update_meta($environment, $meta);
        throw $e;
    }
    $provider = sanitize_key((string)($result['provider'] ?? ($hosting['id'] ?? 'hosting')));
    $status = sanitize_key((string)($result['status'] ?? 'installed'));
    $meta['install_status'] = $provider . '-' . $status;
    if ($status === 'installed') {
        $meta['installed_at'] = time();
    } else {
        unset($meta['installed_at']);
    }
    $meta['last_error'] = '';
    $meta['install_note'] = ! empty($result['verification_error'])
        ? sanitize_text_field((string)$result['verification_error'])
        : '';
    if (! empty($result['certificate_name'])) {
        $meta['hosting_certificate_name'] = sanitize_text_field((string)$result['certificate_name']);
    }
    volissam_acme_update_meta($environment, $meta);

    return $meta;
}

function volissam_acme_acquire_lock(): string
{
    $key = 'volissam_acme_issue_lock';
    $token = wp_generate_password(24, false, false);
    $lock = ['token' => $token, 'ts' => time()];

    if (add_option($key, $lock, '', false)) {
        return $token;
    }

    $existing = get_option($key, false);
    $existing_ts = is_array($existing) ? (int) ($existing['ts'] ?? 0) : 0;
    if ($existing_ts > 0 && (time() - $existing_ts) < 900) {
        throw new RuntimeException('Another certificate operation is already running.');
    }

    // Recover an expired/malformed lock only if it is still exactly the value
    // observed above. This prevents deleting a fresh lock created concurrently.
    if ($existing === false
        || ! function_exists('volissam_delete_option_if_value')
        || ! volissam_delete_option_if_value($key, $existing)
        || ! add_option($key, $lock, '', false)) {
        throw new RuntimeException('Unable to acquire the certificate operation lock.');
    }

    return $token;
}

function volissam_acme_release_lock(string $token): void
{
    $key = 'volissam_acme_issue_lock';
    $existing = get_option($key, false);
    if (is_array($existing)
        && isset($existing['token'])
        && hash_equals((string) $existing['token'], $token)
        && function_exists('volissam_delete_option_if_value')) {
        volissam_delete_option_if_value($key, $existing);
    }
}

function volissam_acme_issue_certificate(bool $terms_agreed = false, bool $from_cron = false): array
{
    if (is_multisite() && ! is_main_site()) {
        throw new RuntimeException('Certificate management is available only from the main site of a WordPress multisite network.');
    }
    if (volissam_is_localhost()) {
        throw new RuntimeException('Let’s Encrypt issuance is unavailable for local environments.');
    }
    if (! function_exists('openssl_pkey_new') || ! function_exists('openssl_csr_new')) {
        throw new RuntimeException('The PHP OpenSSL extension is required.');
    }

    $settings = volissam_acme_get_settings();
    if (! $from_cron) {
        if (! $terms_agreed && empty($settings['terms_accepted_at'])) {
            throw new RuntimeException('Accept the Let’s Encrypt terms before requesting a certificate.');
        }
        if ($terms_agreed && empty($settings['terms_accepted_at'])) {
            $settings['terms_accepted_at'] = time();
            update_option(VOLISSAM_OPT_ACME, $settings, false);
        }
    } elseif (empty($settings['terms_accepted_at'])) {
        throw new RuntimeException('Automatic renewal is disabled until the certificate authority terms have been accepted once.');
    }

    $environment = $from_cron
        ? 'production'
        : (((string) $settings['environment'] === 'staging') ? 'staging' : 'production');

    $rate_meta = volissam_acme_get_meta($environment);
    $rate_limited_until = (int) ($rate_meta['rate_limited_until'] ?? 0);
    if ($rate_limited_until > time()) {
        $rate_message = volissam_acme_rate_limit_message($rate_limited_until);
        throw new RuntimeException($rate_message !== '' ? esc_html($rate_message) : esc_html__('Let’s Encrypt certificate requests are temporarily limited for this domain.', 'volixta-ssl-security-headers'));
    }
    if ($rate_limited_until > 0) {
        $rate_meta['rate_limited_until'] = 0;
        $rate_meta['rate_limit_detail'] = '';
        volissam_acme_update_meta($environment, $rate_meta);
    }

    // Scheduled renewal must renew the certificate that is actually installed,
    // not whatever temporary staging/domain choices happen to be open in the UI.
    // If the canonical WordPress host changed, fall back to the current settings
    // so an old domain can never be silently renewed and reinstalled.
    $domains = volissam_acme_domains_from_settings($settings);
    if ($from_cron) {
        $production_meta = volissam_acme_get_meta('production');
        $previous_domains = isset($production_meta['domains']) && is_array($production_meta['domains'])
            ? array_values(array_filter(array_map('strval', $production_meta['domains']), 'volissam_acme_is_valid_dns_name'))
            : [];
        if (! empty($previous_domains) && strtolower($previous_domains[0]) === volissam_acme_canonical_host()) {
            $domains = array_values(array_unique(array_map('strtolower', $previous_domains)));
        }
    }

    $lock = volissam_acme_acquire_lock();
    $challenge_files = [];
    $meta = volissam_acme_get_meta($environment);
    $operation = $from_cron ? 'automatic_renewal' : 'manual_issue';
    $meta['last_attempt'] = time();
    $meta['last_error'] = '';
    $meta['last_operation'] = $operation;
    volissam_acme_update_meta($environment, $meta);

    try {
        volissam_maybe_extend_time(300);

        $account_key = volissam_acme_account_key();
        $kid = (string) get_option(VOLISSAM_OPT_ACME_ACCOUNT_KID, '');
        $client = new Volissam_ACME_Client(volissam_acme_directory_url($environment), $account_key, $kid);
        $kid = $client->ensure_account((string) $settings['email'], true);
        update_option(VOLISSAM_OPT_ACME_ACCOUNT_KID, $kid, false);

        list($cert_key_resource, $cert_private_pem) = volissam_acme_generate_certificate_key();
        $csr_der = volissam_acme_create_csr_der($domains, $cert_key_resource);
        $order = $client->create_order($domains);

        foreach ((array) $order['authorizations'] as $auth_url) {
            $authorization = $client->get_authorization((string) $auth_url);
            if (($authorization['status'] ?? '') === 'valid') {
                continue;
            }

            $identifier = strtolower((string) ($authorization['identifier']['value'] ?? ''));
            if (! in_array($identifier, $domains, true)) {
                throw new RuntimeException('The ACME server requested authorization for an unexpected identifier.');
            }

            $challenge = $client->find_http_challenge($authorization);
            $token = (string) $challenge['token'];
            $key_authorization = $client->key_authorization($token);
            $path = volissam_acme_write_challenge($token, $key_authorization);
            $challenge_files[] = $path;

            volissam_acme_self_check_challenge($identifier, $token, $key_authorization);
            $client->trigger_challenge((string) $challenge['url']);
            $client->wait_for_authorization((string) $auth_url);

            volissam_fs_delete($path);
            $challenge_files = array_values(array_diff($challenge_files, [$path]));
        }

        $client->finalize_order((string) $order['finalize'], $csr_der);
        $completed = $client->wait_for_order((string) $order['_order_url']);
        $fullchain = $client->download_certificate((string) $completed['certificate']);
        list($leaf, $ca_bundle) = volissam_acme_split_chain($fullchain);
        $parsed = volissam_acme_validate_issued_certificate($leaf, $cert_private_pem, $domains);

        $storage_root = volissam_acme_storage_dir();
        $storage = trailingslashit($storage_root) . $environment;
        if (! is_dir($storage) && ! wp_mkdir_p($storage)) {
            throw new RuntimeException('Unable to create the environment-specific certificate directory.');
        }
        volissam_acme_require_private_permissions($storage, 0700, 'the environment-specific certificate directory');

        $private_path = trailingslashit($storage) . 'private-key.pem';
        $certificate_path = trailingslashit($storage) . 'certificate.pem';
        $ca_path = trailingslashit($storage) . 'ca-bundle.pem';
        $fullchain_path = trailingslashit($storage) . 'fullchain.pem';

        $generation_marker = volissam_acme_begin_certificate_generation($storage);
        volissam_acme_write_private_file($private_path, $cert_private_pem);
        volissam_acme_write_private_file($certificate_path, $leaf);
        volissam_acme_write_private_file($ca_path, $ca_bundle);
        volissam_acme_write_private_file($fullchain_path, $fullchain);
        volissam_acme_finish_certificate_generation($storage, $generation_marker, $domains);

        $auto_install = $environment === 'production'
            && function_exists('volissam_hosting_auto_install_enabled')
            && volissam_hosting_auto_install_enabled();
        $hosting_now = function_exists('volissam_hosting_detect_provider') ? volissam_hosting_detect_provider() : ['id' => 'hosting'];
        $install_status = $environment === 'staging'
            ? 'staging-only'
            : ($auto_install ? sanitize_key((string)($hosting_now['id'] ?? 'hosting')) . '-pending' : 'manual');

        $issuer_arr = $parsed['issuer'] ?? [];
        $issuer = is_array($issuer_arr) ? implode(', ', array_map('strval', $issuer_arr)) : (string) $issuer_arr;

        // Persist successful issuance before any server-installation step. This way a cPanel
        // failure never discards a certificate that Let’s Encrypt already issued successfully.
        $meta = [
            'last_attempt'       => time(),
            'last_success'       => time(),
            'last_error'         => '',
            'last_operation'     => $operation,
            'environment'        => $environment,
            'domains'            => $domains,
            'valid_from'         => (int) ($parsed['validFrom_time_t'] ?? 0),
            'valid_to'           => (int) ($parsed['validTo_time_t'] ?? 0),
            'issuer'             => sanitize_text_field($issuer),
            'serial'             => sanitize_text_field((string) ($parsed['serialNumberHex'] ?? $parsed['serialNumber'] ?? '')),
            'install_status'     => $install_status,
            'storage_dir'        => $storage,
            'certificate_path'   => $certificate_path,
            'private_key_path'   => $private_path,
            'ca_bundle_path'     => $ca_path,
            'fullchain_path'     => $fullchain_path,
            'rate_limited_until' => 0,
            'rate_limit_detail'  => '',
        ];
        volissam_acme_update_meta($environment, $meta);

        if ($environment === 'production' && $auto_install) {
            try {
                $install_result = volissam_hosting_install_certificate($domains[0], $leaf, $cert_private_pem, $ca_bundle);
                $provider = sanitize_key((string)($install_result['provider'] ?? ($hosting_now['id'] ?? 'hosting')));
                $status = sanitize_key((string)($install_result['status'] ?? 'installed'));
                $meta['install_status'] = $provider . '-' . $status;
                $meta['last_error'] = '';
                if ($status === 'installed') {
                    $meta['installed_at'] = time();
                } else {
                    unset($meta['installed_at']);
                }
                $meta['install_note'] = ! empty($install_result['verification_error'])
                    ? sanitize_text_field((string)$install_result['verification_error'])
                    : '';
                if (! empty($install_result['certificate_name'])) {
                    $meta['hosting_certificate_name'] = sanitize_text_field((string)$install_result['certificate_name']);
                }
                volissam_acme_update_meta($environment, $meta);
            } catch (Throwable $install_error) {
                $provider = sanitize_key((string)($hosting_now['id'] ?? 'hosting'));
                $meta['install_status'] = $provider . '-failed';
                $meta['last_error'] = sanitize_text_field($install_error->getMessage());
                volissam_acme_update_meta($environment, $meta);
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException('Certificate issued successfully, but hosting installation failed: ' . sanitize_text_field($install_error->getMessage()));
            }
        }

        return $meta;
    } catch (Throwable $e) {
        $meta = volissam_acme_get_meta($environment);
        $meta['last_attempt'] = time();
        $meta['last_operation'] = $operation;
        $error_message = sanitize_text_field($e->getMessage());
        $retry_after = volissam_acme_rate_limit_retry_after($error_message);
        if ($retry_after > time()) {
            $meta['rate_limited_until'] = $retry_after;
            $meta['rate_limit_detail'] = $error_message;
            $friendly_rate_message = volissam_acme_rate_limit_message($retry_after);
            $meta['last_error'] = $friendly_rate_message !== '' ? $friendly_rate_message : $error_message;
        } else {
            $meta['last_error'] = $error_message;
        }
        volissam_acme_update_meta($environment, $meta);
        throw $e;
    } finally {
        foreach ($challenge_files as $file) {
            if (is_string($file) && strpos(wp_normalize_path($file), trailingslashit(wp_normalize_path(volissam_acme_challenge_dir()))) === 0) {
                volissam_fs_delete($file);
            }
        }
        volissam_acme_release_lock($lock);
    }
}


/**
 * Manual DNS-01 flow. The order and pending key stay private on this WordPress site;
 * the administrator only needs to publish the TXT records shown in the UI.
 */
function volissam_acme_dns_get_pending(): array
{
    $state = get_option(VOLISSAM_OPT_ACME_DNS_PENDING, []);
    return is_array($state) ? $state : [];
}

function volissam_acme_dns_clear_pending(): void
{
    $root = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
    if ($root !== '' && volissam_acme_validate_storage_root($root, true)) {
        $pending_dir = volissam_acme_dns_pending_dir(false);
        if ($pending_dir !== '') {
            foreach (['private-key.pem', 'request.csr.der'] as $name) {
                $path = trailingslashit($pending_dir) . $name;
                if (is_file($path) && volissam_acme_validate_child_path($root, $path, true)) {
                    volissam_acme_delete_file_verified($path);
                }
            }
            if (is_dir($pending_dir) && ! is_link($pending_dir)) {
                // Non-recursive on purpose: unexpected files keep the directory in place.
                volissam_fs_delete($pending_dir, false, 'd');
            }
        }
    }
    delete_option(VOLISSAM_OPT_ACME_DNS_PENDING);
}

function volissam_acme_dns_txt_records_ready(array $state): array
{
    $results = [];
    foreach ((array) ($state['records'] ?? []) as $record) {
        $name = strtolower(rtrim((string) ($record['name'] ?? ''), '.'));
        $expected = trim((string) ($record['value'] ?? ''));
        $found = false;
        $values = [];
        if ($name !== '' && function_exists('dns_get_record') && defined('DNS_TXT')) {
            $dns = @dns_get_record($name, DNS_TXT);
            if (is_array($dns)) {
                foreach ($dns as $row) {
                    $txt = isset($row['txt']) ? (string) $row['txt'] : '';
                    if ($txt !== '') $values[] = $txt;
                    if (hash_equals($expected, $txt)) $found = true;
                }
            }
        }
        $results[] = [
            'name' => $name,
            'value' => $expected,
            'found' => $found,
            'seen' => array_values(array_unique(array_map('sanitize_text_field', $values))),
        ];
    }
    return $results;
}

function volissam_acme_store_completed_order(string $environment, array $domains, string $private_pem, string $fullchain): array
{
    list($leaf, $ca_bundle) = volissam_acme_split_chain($fullchain);
    $parsed = volissam_acme_validate_issued_certificate($leaf, $private_pem, $domains);

    $storage_root = volissam_acme_storage_dir();
    $storage = trailingslashit($storage_root) . $environment;
    if (! is_dir($storage) && ! wp_mkdir_p($storage)) {
        throw new RuntimeException('Unable to create the environment-specific certificate directory.');
    }
    volissam_acme_require_private_permissions($storage, 0700, 'the environment-specific certificate directory');

    $private_path = trailingslashit($storage) . 'private-key.pem';
    $certificate_path = trailingslashit($storage) . 'certificate.pem';
    $ca_path = trailingslashit($storage) . 'ca-bundle.pem';
    $fullchain_path = trailingslashit($storage) . 'fullchain.pem';
    $generation_marker = volissam_acme_begin_certificate_generation($storage);
    volissam_acme_write_private_file($private_path, $private_pem);
    volissam_acme_write_private_file($certificate_path, $leaf);
    volissam_acme_write_private_file($ca_path, $ca_bundle);
    volissam_acme_write_private_file($fullchain_path, $fullchain);
    volissam_acme_finish_certificate_generation($storage, $generation_marker, $domains);

    $auto_install = $environment === 'production'
        && function_exists('volissam_hosting_auto_install_enabled')
        && volissam_hosting_auto_install_enabled();
    $hosting_now = function_exists('volissam_hosting_detect_provider') ? volissam_hosting_detect_provider() : ['id' => 'hosting'];
    $install_status = $environment === 'staging'
        ? 'staging-only'
        : ($auto_install ? sanitize_key((string)($hosting_now['id'] ?? 'hosting')) . '-pending' : 'manual');
    $issuer_arr = $parsed['issuer'] ?? [];
    $issuer = is_array($issuer_arr) ? implode(', ', array_map('strval', $issuer_arr)) : (string) $issuer_arr;
    $meta = [
        'last_attempt'       => time(),
        'last_success'       => time(),
        'last_error'         => '',
        'last_operation'     => 'dns_issue',
        'environment'        => $environment,
        'domains'            => $domains,
        'valid_from'         => (int) ($parsed['validFrom_time_t'] ?? 0),
        'valid_to'           => (int) ($parsed['validTo_time_t'] ?? 0),
        'issuer'             => sanitize_text_field($issuer),
        'serial'             => sanitize_text_field((string) ($parsed['serialNumberHex'] ?? $parsed['serialNumber'] ?? '')),
        'install_status'     => $install_status,
        'storage_dir'        => $storage,
        'certificate_path'   => $certificate_path,
        'private_key_path'   => $private_path,
        'ca_bundle_path'     => $ca_path,
        'fullchain_path'     => $fullchain_path,
        'rate_limited_until' => 0,
        'rate_limit_detail'  => '',
    ];
    volissam_acme_update_meta($environment, $meta);

    if ($environment === 'production' && $auto_install) {
        try {
            $install_result = volissam_hosting_install_certificate($domains[0], $leaf, $private_pem, $ca_bundle);
            $provider = sanitize_key((string)($install_result['provider'] ?? ($hosting_now['id'] ?? 'hosting')));
            $status = sanitize_key((string)($install_result['status'] ?? 'installed'));
            $meta['install_status'] = $provider . '-' . $status;
            $meta['last_error'] = '';
            if ($status === 'installed') $meta['installed_at'] = time();
            $meta['install_note'] = ! empty($install_result['verification_error']) ? sanitize_text_field((string)$install_result['verification_error']) : '';
            if (! empty($install_result['certificate_name'])) $meta['hosting_certificate_name'] = sanitize_text_field((string)$install_result['certificate_name']);
            volissam_acme_update_meta($environment, $meta);
        } catch (Throwable $install_error) {
            $provider = sanitize_key((string)($hosting_now['id'] ?? 'hosting'));
            $meta['install_status'] = $provider . '-failed';
            $meta['last_error'] = sanitize_text_field($install_error->getMessage());
            volissam_acme_update_meta($environment, $meta);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('Certificate issued successfully, but hosting installation failed: ' . sanitize_text_field($install_error->getMessage()));
        }
    }
    return $meta;
}

function volissam_acme_begin_dns_order(bool $terms_agreed = false): array
{
    if (is_multisite() && ! is_main_site()) throw new RuntimeException('Certificate management is available only from the main site of a WordPress multisite network.');
    if (volissam_is_localhost()) throw new RuntimeException('Let’s Encrypt issuance is unavailable for local environments.');
    if (! function_exists('openssl_pkey_new') || ! function_exists('openssl_csr_new')) throw new RuntimeException('The PHP OpenSSL extension is required.');

    $settings = volissam_acme_get_settings();
    if (($settings['challenge_mode'] ?? 'http-01') !== 'dns-01') throw new RuntimeException('Select DNS-01 validation before starting a DNS challenge.');
    if (! $terms_agreed && empty($settings['terms_accepted_at'])) throw new RuntimeException('Accept the Let’s Encrypt terms before requesting a certificate.');
    if ($terms_agreed && empty($settings['terms_accepted_at'])) {
        $settings['terms_accepted_at'] = time();
        update_option(VOLISSAM_OPT_ACME, $settings, false);
    }

    $environment = (($settings['environment'] ?? '') === 'staging') ? 'staging' : 'production';
    $domains = volissam_acme_domains_from_settings($settings);
    $lock = volissam_acme_acquire_lock();
    // Clear an older pending request only after the operation lock is held.
    volissam_acme_dns_clear_pending();
    $meta = volissam_acme_get_meta($environment);
    $meta['last_attempt'] = time();
    $meta['last_error'] = '';
    $meta['last_operation'] = 'dns_issue';
    volissam_acme_update_meta($environment, $meta);

    try {
        volissam_maybe_extend_time(120);
        $account_key = volissam_acme_account_key();
        $kid = (string) get_option(VOLISSAM_OPT_ACME_ACCOUNT_KID, '');
        $client = new Volissam_ACME_Client(volissam_acme_directory_url($environment), $account_key, $kid);
        $kid = $client->ensure_account((string) $settings['email'], true);
        update_option(VOLISSAM_OPT_ACME_ACCOUNT_KID, $kid, false);
        list($cert_key_resource, $cert_private_pem) = volissam_acme_generate_certificate_key();
        $csr_der = volissam_acme_create_csr_der($domains, $cert_key_resource);
        $order = $client->create_order($domains);
        $records = [];
        $auths = [];
        foreach ((array) $order['authorizations'] as $auth_url) {
            $authorization = $client->get_authorization((string) $auth_url);
            if (($authorization['status'] ?? '') === 'valid') continue;
            $identifier = strtolower((string) ($authorization['identifier']['value'] ?? ''));
            $wild = ! empty($authorization['wildcard']);
            $requested = $wild ? '*.' . $identifier : $identifier;
            if (! in_array($requested, $domains, true) && ! in_array($identifier, $domains, true)) throw new RuntimeException('The ACME server requested authorization for an unexpected identifier.');
            $challenge = $client->find_dns_challenge($authorization);
            $token = (string) $challenge['token'];
            $record_name = '_acme-challenge.' . ltrim($identifier, '*.');
            $record_value = $client->dns_txt_value($token);
            $records[] = ['domain' => $requested, 'name' => $record_name, 'value' => $record_value];
            $auths[] = ['url' => esc_url_raw((string) $auth_url), 'challenge_url' => esc_url_raw((string) $challenge['url']), 'domain' => $requested];
        }
        if (empty($auths)) throw new RuntimeException('The ACME order is already authorized; start a new request to continue.');
        // Ensure the root exists first, then create the fixed pending directory
        // through the path validator. Arbitrary paths from options are never used.
        volissam_acme_storage_dir();
        $pending_dir = volissam_acme_dns_pending_dir(true);
        if ($pending_dir === '') throw new RuntimeException('Unable to create or validate private DNS challenge storage.');
        $private_path = trailingslashit($pending_dir) . 'private-key.pem';
        $csr_path = trailingslashit($pending_dir) . 'request.csr.der';
        volissam_acme_write_private_file($private_path, $cert_private_pem);
        volissam_acme_write_private_file($csr_path, $csr_der);
        $state = [
            'created_at' => time(),
            'environment' => $environment,
            'domains' => $domains,
            'order_url' => esc_url_raw((string) $order['_order_url']),
            'finalize_url' => esc_url_raw((string) $order['finalize']),
            'kid' => esc_url_raw($kid),
            'records' => $records,
            'authorizations' => $auths,
            'private_key_path' => $private_path,
            'csr_path' => $csr_path,
        ];
        update_option(VOLISSAM_OPT_ACME_DNS_PENDING, $state, false);
        return $state;
    } catch (Throwable $e) {
        // If pending state was not committed yet, remove any partially written
        // private material from the protected temporary directory.
        if (empty(get_option(VOLISSAM_OPT_ACME_DNS_PENDING, []))) {
            volissam_acme_dns_clear_pending();
        }
        $meta = volissam_acme_get_meta($environment);
        $meta['last_attempt'] = time();
        $meta['last_error'] = sanitize_text_field($e->getMessage());
        $meta['last_operation'] = 'dns_issue';
        volissam_acme_update_meta($environment, $meta);
        throw $e;
    } finally {
        volissam_acme_release_lock($lock);
    }
}

function volissam_acme_complete_dns_order(): array
{
    // Lock before reading pending state/files so cancellation or a new DNS order
    // cannot replace/delete the private material while completion is in progress.
    $lock = volissam_acme_acquire_lock();
    $state = [];
    $environment = 'production';
    try {
        $state = volissam_acme_dns_get_pending();
        if (empty($state['order_url']) || empty($state['finalize_url']) || empty($state['records']) || empty($state['authorizations'])) {
            throw new RuntimeException('No pending DNS-01 certificate request was found.');
        }
        if ((int) ($state['created_at'] ?? 0) < time() - DAY_IN_SECONDS) {
            volissam_acme_dns_clear_pending();
            throw new RuntimeException('The pending DNS challenge is too old. Start a new certificate request.');
        }
        $dns = volissam_acme_dns_txt_records_ready($state);
        foreach ($dns as $record) {
            if (empty($record['found'])) throw new RuntimeException('DNS TXT record not detected yet: ' . sanitize_text_field((string) $record['name']));
        }

        $environment = (($state['environment'] ?? '') === 'staging') ? 'staging' : 'production';
        $domains = array_values(array_map('strval', (array) ($state['domains'] ?? [])));
        $root = (string) get_option(VOLISSAM_OPT_ACME_STORAGE, '');
        $pending_dir = volissam_acme_dns_pending_dir(false);
        if ($root === '' || $pending_dir === '') throw new RuntimeException('The pending DNS storage is unavailable or failed ownership validation. Start a new request.');

        $private_path = trailingslashit($pending_dir) . 'private-key.pem';
        $csr_path = trailingslashit($pending_dir) . 'request.csr.der';
        // Reject tampered state that attempts to point Volixta at another file, even
        // though the implementation no longer trusts these option values for reads.
        if ((string) ($state['private_key_path'] ?? '') !== $private_path || (string) ($state['csr_path'] ?? '') !== $csr_path) {
            throw new RuntimeException('The pending DNS certificate state failed path validation. Start a new request.');
        }
        if (! volissam_acme_validate_child_path($root, $private_path, true)
            || ! volissam_acme_validate_child_path($root, $csr_path, true)) {
            throw new RuntimeException('The pending private certificate data failed storage validation. Start a new request.');
        }
        $private_pem = volissam_fs_get_contents($private_path);
        $csr_der = volissam_fs_get_contents($csr_path);
        if (! is_string($private_pem) || $private_pem === '' || ! is_string($csr_der) || $csr_der === '') {
            throw new RuntimeException('The pending private certificate data is unavailable. Start a new request.');
        }

        volissam_maybe_extend_time(300);
        $account_key = volissam_acme_account_key();
        $client = new Volissam_ACME_Client(volissam_acme_directory_url($environment), $account_key, (string) ($state['kid'] ?? ''));
        foreach ((array) $state['authorizations'] as $auth) {
            $auth_url = (string) ($auth['url'] ?? '');
            $challenge_url = (string) ($auth['challenge_url'] ?? '');
            if ($auth_url === '' || $challenge_url === '') continue;
            $authorization = $client->get_authorization($auth_url);
            if (($authorization['status'] ?? '') === 'valid') continue;
            $client->trigger_challenge($challenge_url);
            $client->wait_for_authorization($auth_url, 20);
        }
        $client->finalize_order((string) $state['finalize_url'], $csr_der);
        $completed = $client->wait_for_order((string) $state['order_url'], 20);
        $fullchain = $client->download_certificate((string) $completed['certificate']);
        $meta = volissam_acme_store_completed_order($environment, $domains, $private_pem, $fullchain);
        volissam_acme_dns_clear_pending();
        return $meta;
    } catch (Throwable $e) {
        if (! empty($state)) {
            $meta = volissam_acme_get_meta($environment);
            $meta['last_attempt'] = time();
            $meta['last_error'] = sanitize_text_field($e->getMessage());
            $meta['last_operation'] = 'dns_issue';
            volissam_acme_update_meta($environment, $meta);
            // Certificate issuance may have succeeded even when the hosting-panel
            // installation step failed. In that case the issued files are already
            // stored and the ACME order must not remain presented as pending.
            if (! empty($meta['last_success']) && (int) $meta['last_success'] >= (int) ($state['created_at'] ?? 0) && ! empty($meta['fullchain_path'])) {
                volissam_acme_dns_clear_pending();
            }
        }
        throw $e;
    } finally {
        volissam_acme_release_lock($lock);
    }
}

function volissam_acme_auto_renew_available(): bool
{
    $settings = volissam_acme_get_settings();
    if (empty($settings['auto_renew']) || empty($settings['auto_renew_opted_in_at']) || empty($settings['terms_accepted_at'])) return false;
    if (($settings['challenge_mode'] ?? 'http-01') === 'dns-01') return false; // Manual DNS confirmation is required.

    $meta = volissam_acme_get_meta('production');
    if (empty($meta['last_success']) || empty($meta['valid_to'])) return false;

    $hosting = function_exists('volissam_hosting_detect_provider') ? volissam_hosting_detect_provider() : ['id' => 'unknown'];
    $profiles = function_exists('volissam_hosting_profiles') ? volissam_hosting_profiles() : [];
    $profile = isset($profiles[$hosting['id'] ?? '']) ? $profiles[$hosting['id']] : [];

    // Provider-managed SSL renews outside WordPress, so Volixta must not claim
    // that its own unattended ACME renewal is active for those environments.
    if (! empty($profile) && empty($profile['local_generation'])) return false;

    // Locally generated certificates that require reinstallation are only safe
    // to renew unattended when an authenticated hosting installer is enabled.
    if (! empty($profile['renewal_install'])) {
        if (! function_exists('volissam_hosting_auto_install_enabled') || ! volissam_hosting_auto_install_enabled()) return false;
    }

    return true;
}

function volissam_acme_should_auto_renew(): bool
{
    if (! volissam_acme_auto_renew_available()) return false;
    $meta = volissam_acme_get_meta('production');
    return ((int) $meta['valid_to'] - time()) <= 30 * DAY_IN_SECONDS;
}

function volissam_acme_run_scheduled_renewal(): void
{
    // Server-level ACME storage is shared by a Multisite installation. Even if
    // a stale/manual cron event exists on a subsite, never renew from there.
    if (is_multisite() && ! is_main_site()) return;
    if (! volissam_acme_should_auto_renew()) return;
    try {
        volissam_acme_issue_certificate(false, true);
    } catch (Throwable $e) {
        // Error is already stored in VOLISSAM_OPT_ACME_META. Avoid leaking secrets to logs.
    }
}
add_action(VOLISSAM_ACME_CRON_HOOK, 'volissam_acme_run_scheduled_renewal');

function volissam_acme_schedule_cron(): void
{
    if (is_multisite() && ! is_main_site()) return;

    $settings = volissam_acme_get_settings();
    if (empty($settings['auto_renew']) || empty($settings['auto_renew_opted_in_at'])) {
        wp_clear_scheduled_hook(VOLISSAM_ACME_CRON_HOOK);
        return;
    }

    if (! wp_next_scheduled(VOLISSAM_ACME_CRON_HOOK)) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', VOLISSAM_ACME_CRON_HOOK);
    }
}
add_action('admin_init', static function (): void {
    if (is_multisite() && ! is_main_site()) return;
    if (function_exists('volissam_can_manage_server_security') && ! volissam_can_manage_server_security()) return;
    volissam_acme_schedule_cron();
}, 5);

function volissam_acme_clear_cron(): void
{
    wp_clear_scheduled_hook(VOLISSAM_ACME_CRON_HOOK);
}

function volissam_is_acme_challenge_request(): bool
{
    $uri = volissam_server_value('REQUEST_URI');
    return $uri !== '' && strpos($uri, '/.well-known/acme-challenge/') === 0;
}
