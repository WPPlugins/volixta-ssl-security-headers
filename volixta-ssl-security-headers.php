<?php

/**
 * Plugin Name: Volixta SSL & Security Headers
 * Description: Activate SSL/HTTPS, apply modern Security Headers (incl. HSTS), secure cookies, and fix mixed content — simple & safe.
 * Version: 1.5.0
 * Author: HELLO SITE LLC
 * Author URI: https://www.agence-hello-site.com/
 * Text Domain: volixta-ssl-security-headers
 * Domain Path: /languages
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Requires at least: 5.8
 * Requires PHP: 7.4
 */

if (! defined('ABSPATH')) exit;

define('VOLISSAM_VERSION', '1.5.0');
define('VOLISSAM_FILE', __FILE__);
define('VOLISSAM_PATH', plugin_dir_path(__FILE__));
define('VOLISSAM_URL', plugin_dir_url(__FILE__));
define('VOLISSAM_MARKER', 'Volixta Security Headers');
define('VOLISSAM_REDIRECT_MARKER', 'Volixta HTTPS Redirect');
define('VOLISSAM_OPT_PHP_REDIRECT', 'volissam_php_redirect_enabled');
define('VOLISSAM_OPT_HEADERS', 'volissam_headers_options'); // stores custom header config (enabled/value)
define('VOLISSAM_OPT_HEADERS_ACTIVE', 'volissam_headers_active'); // explicit activation gate for runtime/server headers
define('VOLISSAM_OPT_HTACCESS_SAFETY', 'volissam_htaccess_safety_backup'); // user-created restore point metadata
define('VOLISSAM_OPT_MCF_LAST', 'volissam_mcf_last_scan'); // stocke le dernier résultat du scan
define('VOLISSAM_OPT_MCF_RUNTIME', 'volissam_mcf_runtime_enabled'); // frontend output-buffer fixer
define('VOLISSAM_OPT_LOCAL_HTTPS_SKIPPED', 'volissam_local_https_skipped'); // local-only guided setup preference
define('VOLISSAM_OPT_SECURE_COOKIES', 'volissam_secure_cookies_enabled');
define('VOLISSAM_OPT_PLUGIN_VERSION', 'volissam_plugin_version');
define('VOLISSAM_OPT_NETWORK_VERSION', 'volissam_network_plugin_version');
define('VOLISSAM_WPCONFIG_COOKIE_MARKER', 'Volixta Secure Cookie Protection');

require_once plugin_dir_path(__FILE__) . 'includes/helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/fs-helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/browser-security.php';
require_once plugin_dir_path(__FILE__) . 'includes/acme.php';
require_once plugin_dir_path(__FILE__) . 'includes/hosting-integrations.php';
require_once plugin_dir_path(__FILE__) . 'includes/security-center.php';
require_once plugin_dir_path(__FILE__) . 'includes/class-volissam-setup-wizard.php';


// Mixed Content Fixer is needed on both admin (scanner/cleanup) and frontend (live output fixer).
$volissam_mcf_file = plugin_dir_path(__FILE__) . 'includes/mixed-content-fixer.php';
if (file_exists($volissam_mcf_file)) {
    require_once $volissam_mcf_file;
}

$volissam_deep_scan_file = plugin_dir_path(__FILE__) . 'includes/deep-mixed-content-scan.php';
if (file_exists($volissam_deep_scan_file)) {
    require_once $volissam_deep_scan_file;
}

/**
 * Detect whether this site already contains Volixta state from a release that
 * predates the version marker introduced in 1.5.0. This is intentionally based
 * only on Volixta-owned options; it never changes server files.
 */
function volissam_has_legacy_install_state(): bool
{
    $keys = [
        VOLISSAM_OPT_PHP_REDIRECT,
        VOLISSAM_OPT_HEADERS,
        VOLISSAM_OPT_HEADERS_ACTIVE,
        VOLISSAM_OPT_HTACCESS_SAFETY,
        VOLISSAM_OPT_MCF_LAST,
        VOLISSAM_OPT_MCF_RUNTIME,
        VOLISSAM_OPT_LOCAL_HTTPS_SKIPPED,
        VOLISSAM_OPT_SECURE_COOKIES,
        defined('VOLISSAM_OPT_ACME') ? VOLISSAM_OPT_ACME : 'volissam_acme_settings',
        defined('VOLISSAM_OPT_ACME_META') ? VOLISSAM_OPT_ACME_META : 'volissam_acme_meta',
        defined('VOLISSAM_OPT_ACME_STORAGE') ? VOLISSAM_OPT_ACME_STORAGE : 'volissam_acme_storage_dir',
        defined('VOLISSAM_OPT_ALERTS') ? VOLISSAM_OPT_ALERTS : 'volissam_alert_settings',
        'volissam_hosting_settings',
        'volissam_mcf_deep_scan',
        'volissam_mcf_deep_ignored',
    ];

    $missing = '__volissam_missing__';
    foreach ($keys as $key) {
        if (get_option((string) $key, $missing) !== $missing) return true;
    }
    return false;
}

/**
 * Infer the previous release for installations created before 1.5.0 started
 * storing a dedicated plugin-version option. 1.5.x installations always had
 * wizard state; otherwise an existing active installation is treated as 1.4.x.
 */
function volissam_infer_previous_version(): string
{
    $stored = get_option(VOLISSAM_OPT_PLUGIN_VERSION, '');
    if (is_string($stored) && preg_match('/^\d+\.\d+(?:\.\d+)?(?:[-+].*)?$/', $stored)) {
        return $stored;
    }

    $completed_version = get_option('volissam_setup_completed_version', '');
    if (is_string($completed_version) && preg_match('/^\d+\.\d+(?:\.\d+)?(?:[-+].*)?$/', $completed_version)) {
        return $completed_version;
    }

    $missing = '__volissam_missing__';
    foreach (['volissam_setup_wizard_pending', 'volissam_setup_wizard_seen', 'volissam_setup_completed'] as $key) {
        if (get_option($key, $missing) !== $missing) return '1.5.0';
    }

    return '1.4.0';
}

/**
 * Run conservative, versioned migrations for one WordPress site. Existing SSL,
 * redirect, headers, cookie, alert, certificate, hosting, mixed-content and
 * backup settings are intentionally preserved.
 */
function volissam_upgrade_site(string $from_version): void
{
    if (version_compare($from_version, VOLISSAM_VERSION, '>=')) return;

    // Existing 1.4.x users already configured the plugin through the classic
    // interface. Do not force the new 1.5 wizard after an ordinary update; it
    // remains available manually from the Volixta header.
    if (version_compare($from_version, '1.5.0', '<')) {
        delete_option('volissam_setup_wizard_pending');
        update_option('volissam_setup_wizard_seen', 1, false);
    }

    // Releases before 1.5.0 could expose ACME automatic renewal as selected by
    // default. That historical value cannot prove opt-in consent, so preserve
    // every ACME/certificate field but pause renewal until the administrator
    // explicitly enables it again.
    if (version_compare($from_version, '1.5.0', '<') && defined('VOLISSAM_OPT_ACME')) {
        $missing = '__volissam_missing__';
        $acme = get_option(VOLISSAM_OPT_ACME, $missing);
        if ($acme === $missing) {
            if (defined('VOLISSAM_ACME_CRON_HOOK')) wp_clear_scheduled_hook(VOLISSAM_ACME_CRON_HOOK);
        } elseif (is_array($acme) && empty($acme['auto_renew_opted_in_at'])) {
            $acme['auto_renew'] = false;
            $acme['auto_renew_opted_in_at'] = 0;
            update_option(VOLISSAM_OPT_ACME, $acme, false);
            if (defined('VOLISSAM_ACME_CRON_HOOK')) wp_clear_scheduled_hook(VOLISSAM_ACME_CRON_HOOK);
        }
    }

    update_option(VOLISSAM_OPT_PLUGIN_VERSION, VOLISSAM_VERSION, false);
}

/** Run the site migration lazily after a normal WordPress plugin update. */
function volissam_maybe_upgrade_site(): void
{
    if (! is_admin() || wp_doing_ajax() || wp_doing_cron()) return;
    if (! current_user_can('manage_options')) return;

    $stored = get_option(VOLISSAM_OPT_PLUGIN_VERSION, '');
    if ($stored === VOLISSAM_VERSION) return;
    if (is_string($stored) && $stored !== '' && version_compare($stored, VOLISSAM_VERSION, '>')) return;

    volissam_upgrade_site(volissam_infer_previous_version());
}
add_action('admin_init', 'volissam_maybe_upgrade_site', 1);

/**
 * Network-active upgrades need the same migration on every blog because plugin
 * activation hooks are not fired during a normal WordPress update.
 */
function volissam_maybe_upgrade_network(): void
{
    if (! is_multisite() || ! is_network_admin() || ! current_user_can('manage_network_options')) return;
    if (wp_doing_ajax() || wp_doing_cron()) return;

    if (! function_exists('is_plugin_active_for_network')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    if (! is_plugin_active_for_network(plugin_basename(VOLISSAM_FILE))) return;

    $network_version = (string) get_site_option(VOLISSAM_OPT_NETWORK_VERSION, '');
    if ($network_version === VOLISSAM_VERSION) return;
    if ($network_version !== '' && version_compare($network_version, VOLISSAM_VERSION, '>')) return;

    $page = 1;
    do {
        $ids = get_sites([
            'fields' => 'ids',
            'number' => 200,
            'offset' => ($page - 1) * 200,
        ]);
        foreach ($ids as $blog_id) {
            switch_to_blog($blog_id);
            $stored = get_option(VOLISSAM_OPT_PLUGIN_VERSION, '');
            if ($stored !== VOLISSAM_VERSION && ! ($stored !== '' && version_compare((string) $stored, VOLISSAM_VERSION, '>'))) {
                volissam_upgrade_site(volissam_infer_previous_version());
            }
            restore_current_blog();
        }
        $page++;
    } while (! empty($ids) && count($ids) === 200);

    update_site_option(VOLISSAM_OPT_NETWORK_VERSION, VOLISSAM_VERSION);
}
add_action('admin_init', 'volissam_maybe_upgrade_network', 2);


/**
 * Try to fetch SSL certificate details for the current host.
 * Returns null if not HTTPS, local, or if the cert can't be parsed.
 */
function volissam_get_ssl_info(): ?array
{
    if (volissam_is_localhost()) return null;
    if (! function_exists('volissam_probe_public_ssl')) return null;

    $probe = volissam_probe_public_ssl();
    return ! empty($probe['info']) && is_array($probe['info']) ? $probe['info'] : null;
}






/** -----------------------------
 * Core helpers
 * ----------------------------- */

// Autoriser l'écriture .htaccess seulement sur le site principal en multisite
function volissam_can_write_htaccess_here(): bool
{
    if (is_multisite() && !is_main_site()) {
        return false; // sous-site : pas d'écriture .htaccess
    }
    return true; // site simple ou site principal
}


/**
 * Runtime headers (for Nginx/other) — applied on each response.
 * Respecte la config sauvegardée, et évite HSTS si pas HTTPS.
 * On n’envoie rien si le bloc .htaccess d’headers est présent sur Apache
 * (pour éviter les duplicats).
 */
function volissam_htaccess_has_marker_text(string $marker): bool
{
    $file = volissam_htaccess_path();
    if (! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) return false;
    $contents = volissam_fs_get_contents($file);
    if (! is_string($contents)) return false;
    return strpos($contents, '# BEGIN ' . $marker) !== false || strpos($contents, '# END ' . $marker) !== false;
}

function volissam_htaccess_state_ambiguous(): bool
{
    if (function_exists('volissam_server_supports_htaccess') && ! volissam_server_supports_htaccess()) return false;
    $file = volissam_htaccess_path();
    if (! volissam_fs_exists($file)) return false;
    return is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file);
}

function volissam_headers_htaccess_matches_config(): bool
{
    $actual = volissam_extract_block(VOLISSAM_MARKER);
    if (empty($actual)) return false;
    $expected = volissam_build_headers_from_config(volissam_get_headers_config());
    $normalize = static function (array $lines): array {
        return array_values(array_filter(array_map(static function ($line) {
            return rtrim((string) $line, "\r\n");
        }, $lines), static function ($line) { return $line !== ''; }));
    };
    return $normalize($actual) === $normalize($expected);
}

function volissam_headers_are_applied(): bool
{
    if (volissam_htaccess_state_ambiguous()) return false;
    if (volissam_headers_htaccess_matches_config()) return true;
    // Any managed marker (including malformed/stale markers) makes server state
    // ambiguous. Fail closed instead of claiming the PHP fallback is effective.
    if (volissam_htaccess_has_marker_text(VOLISSAM_MARKER)) return false;
    return (bool) get_option(VOLISSAM_OPT_HEADERS_ACTIVE, false);
}

add_action('send_headers', function () {
    // Never emit CSP/HSTS merely because values are configured. Activation must
    // be an explicit administrator action. This prevents accidental HSTS rollout.
    if (! (bool) get_option(VOLISSAM_OPT_HEADERS_ACTIVE, false)) {
        return;
    }

    if (volissam_htaccess_state_ambiguous()) return;
    $has_ht_block = volissam_htaccess_has_marker_text(VOLISSAM_MARKER);
    if ($has_ht_block) {
        // Apache/LiteSpeed is already applying the persisted block. Avoid duplicates.
        return;
    }

    $cfg = volissam_get_headers_config();
    $https = volissam_request_is_https();
    $already_set = [];
    foreach (headers_list() as $existing_header) {
        $parts = explode(':', (string) $existing_header, 2);
        if (! empty($parts[0])) $already_set[] = strtolower(trim((string) $parts[0]));
    }

    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;
        if (function_exists('volissam_header_is_managed_externally') && volissam_header_is_managed_externally((string) $name)) continue;
        if (in_array(strtolower((string) $name), $already_set, true)) continue;

        $val = (string) ($row['value'] ?? '');
        if ($val === '') continue;

        if ($name === 'Strict-Transport-Security' && !$https) continue;
        if (in_array($name, ['Content-Security-Policy', 'Content-Security-Policy-Report-Only'], true) && !$https) continue;

        header(sprintf('%s: %s', $name, $val), false);
    }

}, 999);




/** -----------------------------
 * Filesystem / .htaccess
 * ----------------------------- */

function volissam_htaccess_path(): string
{
    if (! function_exists('get_home_path')) require_once ABSPATH . 'wp-admin/includes/file.php';
    return trailingslashit(get_home_path()) . '.htaccess';
}

function volissam_htaccess_backup_allowed_dirs(): array
{
    $htaccess = volissam_htaccess_path();
    $docroot  = dirname($htaccess);
    $parent   = dirname($docroot);

    $candidates = [];
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $candidates[] = trailingslashit($parent) . '.volixta-backups';
    }
    $candidates[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';

    return array_values(array_unique(array_map(
        static function ($path) { return untrailingslashit(wp_normalize_path((string) $path)); },
        $candidates
    )));
}

function volissam_htaccess_backup_owner_contents(string $dir): string
{
    $normalized = untrailingslashit(wp_normalize_path((string) (realpath($dir) ?: $dir)));
    $secret = function_exists('wp_salt') ? wp_salt('auth') : (defined('AUTH_KEY') ? AUTH_KEY : 'volixta');
    $signature = hash_hmac('sha256', 'volixta-backup-storage|' . $normalized, (string) $secret);
    return "Volixta Backup Storage\n" . $signature . "\n";
}

/** Recognize only files that Volixta 1.3.x/1.4.x could have placed here. */
function volissam_htaccess_backup_legacy_shape_is_known(string $dir): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;
    $entries = @scandir($dir);
    if (! is_array($entries)) return false;

    foreach ($entries as $entry) {
        if (in_array($entry, ['.', '..', '.volixta-owner'], true)) continue;
        $path = trailingslashit($dir) . $entry;
        if (in_array($entry, ['.htaccess', 'index.php'], true)) {
            if (is_link($path) || ! is_file($path)) return false;
            continue;
        }
        if (preg_match('/^(?:htaccess-auto|htaccess-safety|htaccess-safety-uninstall|wpconfig-auto|wpconfig-uninstall)-[A-Za-z0-9-]+\.txt$/', (string) $entry)) {
            if (is_link($path) || ! is_file($path)) return false;
            continue;
        }
        return false;
    }
    return true;
}

function volissam_validate_htaccess_backup_dir(string $dir, bool $create_marker = false): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;
    $normalized = untrailingslashit(wp_normalize_path($dir));
    if (! in_array($normalized, volissam_htaccess_backup_allowed_dirs(), true)) return false;

    $real = realpath($dir);
    if (! is_string($real) || basename(wp_normalize_path($real)) !== '.volixta-backups') return false;

    $marker = trailingslashit($dir) . '.volixta-owner';
    $expected = volissam_htaccess_backup_owner_contents($dir);
    if (! is_file($marker)) {
        if (! $create_marker || ! volissam_htaccess_backup_legacy_shape_is_known($dir)) return false;
        if (is_link($marker) || ! volissam_fs_create_or_verify_exact($marker, $expected, 0600)) return false;
        volissam_fs_chmod($marker, 0600);
    }
    if (is_link($marker) || ! is_file($marker) || ! volissam_fs_is_readable($marker)) return false;
    $actual = volissam_fs_get_contents($marker);
    if (! is_string($actual)) return false;
    if (hash_equals(hash('sha256', $expected), hash('sha256', $actual))) return true;

    // Keep owned backup storage usable after a normal WordPress salts rotation,
    // but never adopt an arbitrary same-named directory on marker mismatch.
    if ($create_marker
        && preg_match('/^Volixta Backup Storage\n[a-f0-9]{64}\n$/', $actual)
        && volissam_htaccess_backup_legacy_shape_is_known($dir)
        && function_exists('volissam_fs_replace_exact_existing')
        && volissam_fs_replace_exact_existing($marker, $expected, 0600)) {
        return true;
    }
    return false;
}

function volissam_htaccess_backup_storage_dir(): ?string
{
    $docroot = dirname(volissam_htaccess_path());

    foreach (volissam_htaccess_backup_allowed_dirs() as $dir) {
        $normalized_dir = untrailingslashit(wp_normalize_path($dir));
        $normalized_doc = untrailingslashit(wp_normalize_path($docroot));
        $inside_public = $normalized_dir === $normalized_doc
            || strpos($normalized_dir, trailingslashit($normalized_doc)) === 0;
        if ($inside_public && (! function_exists('volissam_server_supports_htaccess') || ! volissam_server_supports_htaccess())) {
            // A backup may contain secrets or rewrite rules. Never create a new
            // web-addressable backup on a stack that ignores .htaccess deny rules.
            continue;
        }
        if (is_link($dir)) continue;
        if (! is_dir($dir) && ! wp_mkdir_p($dir)) continue;
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) continue;
        // Never chmod, prune, or write into a same-named directory that Volixta
        // cannot prove it owns (or safely recognize as a 1.3.x legacy layout).
        if (! volissam_validate_htaccess_backup_dir($dir, true)) continue;

        volissam_fs_chmod($dir, 0700);
        if (DIRECTORY_SEPARATOR !== '\\') {
            clearstatcache(true, $dir);
            $perms = @fileperms($dir);
            if ($perms === false || (($perms & 0077) !== 0)) continue;
        }

        // If fallback storage sits under the public document root, deny web access.
        $real_dir = realpath($dir);
        $real_doc = realpath($docroot);
        $inside_public = is_string($real_dir) && is_string($real_doc)
            && ($real_dir === $real_doc || strpos(wp_normalize_path($real_dir), trailingslashit(wp_normalize_path($real_doc))) === 0);
        if ($inside_public) {
            $deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
            $index = "<?php\nhttp_response_code(404);\nexit;\n";
            if (! volissam_fs_create_or_verify_exact(trailingslashit($dir) . '.htaccess', $deny, 0644)) continue;
            if (! volissam_fs_create_or_verify_exact(trailingslashit($dir) . 'index.php', $index, 0644)) continue;
            volissam_fs_chmod(trailingslashit($dir) . '.htaccess', 0644);
            volissam_fs_chmod(trailingslashit($dir) . 'index.php', 0644);
        }
        return $dir;
    }
    return null;
}

/** Describe whether the current .htaccess backup directory is under the public web root. */
function volissam_htaccess_backup_security_status(?string $dir = null): array
{
    if ($dir === null || $dir === '') {
        $meta = get_option(VOLISSAM_OPT_HTACCESS_SAFETY, []);
        $dir = is_array($meta) && ! empty($meta['path']) ? dirname((string) $meta['path']) : '';
    }
    $inside_public = $dir !== '' && function_exists('volissam_path_is_inside_public_root')
        ? volissam_path_is_inside_public_root($dir)
        : false;
    $htaccess_effective = ! $inside_public || (function_exists('volissam_server_supports_htaccess') && volissam_server_supports_htaccess());
    return [
        'path' => $dir,
        'inside_public' => $inside_public,
        'htaccess_effective' => $htaccess_effective,
        'requires_cleanup' => $inside_public && ! $htaccess_effective,
    ];
}

function volissam_htaccess_backup_cleanup_warning(array $meta): string
{
    if (empty($meta['inside_public'])) return '';
    if (empty($meta['htaccess_effective'])) {
        return __('This backup is inside the public web root and this server does not enforce .htaccess protection. Keep the downloaded copy somewhere private, then use Delete Server Copy.', 'volixta-ssl-security-headers');
    }
    return __('This backup is inside the public web root. Volixta added Apache access protection, but after downloading the recovery copy, use Delete Server Copy when you no longer need it on the server.', 'volixta-ssl-security-headers');
}

/** Validate the current safety-backup metadata, path and recorded digest. */
function volissam_validate_htaccess_safety_backup_meta(array $meta): array
{
    if (empty($meta['path']) || empty($meta['sha256']) || ! preg_match('/^[a-f0-9]{64}$/i', (string) $meta['sha256'])) {
        return [];
    }

    $path = (string) $meta['path'];
    $real = realpath($path);
    if (! is_string($real) || $real === '' || is_link($path) || ! is_file($real) || ! is_readable($real)) return [];

    $basename = basename($real);
    if (! preg_match('/^htaccess-safety-[A-Za-z0-9-]+\.txt$/', $basename)) return [];

    $real_normalized = wp_normalize_path($real);
    $allowed = false;
    foreach (volissam_htaccess_backup_allowed_dirs() as $dir) {
        if (! volissam_validate_htaccess_backup_dir($dir, true)) continue;
        $root = realpath($dir);
        if (! is_string($root) || $root === '') continue;
        $root = untrailingslashit(wp_normalize_path($root));
        if (strpos($real_normalized, trailingslashit($root)) === 0) {
            $allowed = true;
            break;
        }
    }
    if (! $allowed) return [];

    $contents = volissam_fs_get_contents($real);
    if ($contents === false || ! hash_equals(strtolower((string) $meta['sha256']), hash('sha256', $contents))) return [];

    $meta['path'] = $real;
    return $meta;
}

/** Delete the current user-created .htaccess safety backup only after validating its managed path and digest. */
function volissam_delete_htaccess_safety_backup(): bool
{
    $raw = get_option(VOLISSAM_OPT_HTACCESS_SAFETY, []);
    if (! is_array($raw) || empty($raw['path'])) {
        delete_option(VOLISSAM_OPT_HTACCESS_SAFETY);
        return true;
    }

    $meta = volissam_validate_htaccess_safety_backup_meta($raw);
    if (empty($meta['path'])) return false;

    $real = (string) $meta['path'];
    wp_delete_file($real);
    clearstatcache(true, $real);
    if (is_file($real)) return false;

    delete_option(VOLISSAM_OPT_HTACCESS_SAFETY);
    return true;
}

function volissam_prune_htaccess_backups(string $prefix, int $keep = 3): void
{
    $dir = volissam_htaccess_backup_storage_dir();
    if ($dir === null) return;
    $files = glob(trailingslashit($dir) . $prefix . '*.txt') ?: [];
    rsort($files, SORT_STRING);
    foreach (array_slice($files, max(1, $keep)) as $old) {
        $real = realpath($old);
        $root = realpath($dir);
        if ($real && $root && strpos(wp_normalize_path($real), trailingslashit(wp_normalize_path($root))) === 0 && is_file($real) && ! is_link($real)) {
            wp_delete_file($real);
        }
    }
}

/**
 * Automatic rollback backup created immediately before Volixta edits .htaccess.
 * Stored outside the document root whenever possible so backups are not web-readable.
 */
function volissam_backup_htaccess(): ?string
{
    $file = volissam_htaccess_path();
    if (! volissam_fs_exists($file) || is_link($file) || ! is_readable($file)) return null;

    $dir = volissam_htaccess_backup_storage_dir();
    if ($dir === null) return null;

    $backup = trailingslashit($dir) . 'htaccess-auto-' . gmdate('Ymd-His') . '-' . wp_generate_password(6, false, false) . '.txt';
    $contents = volissam_fs_get_contents($file);
    if ($contents === false) return null;
    // Never overwrite an existing path, even on an extremely unlikely random-name collision.
    $written = volissam_fs_create_or_verify_exact($backup, $contents, 0600);
    if (! $written) {
        return null;
    }
    volissam_fs_chmod($backup, 0600);
    $copy = volissam_fs_get_contents($backup);
    if ($copy === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $copy))) {
        if (volissam_fs_exists($backup) && ! is_link($backup)) volissam_fs_delete($backup);
        return null;
    }
    volissam_prune_htaccess_backups('htaccess-auto-', 3);
    return $backup;
}

/** Create a user-visible safety restore point before configuration changes. */
function volissam_create_htaccess_safety_backup(): array
{
    $file = volissam_htaccess_path();
    if (! file_exists($file)) {
        throw new RuntimeException('No existing .htaccess file was found. There is nothing to back up yet.');
    }
    if (is_link($file) || ! is_file($file) || ! is_readable($file)) {
        throw new RuntimeException('The current .htaccess file cannot be backed up safely.');
    }

    $dir = volissam_htaccess_backup_storage_dir();
    if ($dir === null) {
        throw new RuntimeException('Volixta could not create a protected backup directory. No backup was created.');
    }

    $stamp = gmdate('Ymd-His');
    $backup = trailingslashit($dir) . 'htaccess-safety-' . $stamp . '-' . wp_generate_password(6, false, false) . '.txt';
    $contents = volissam_fs_get_contents($file);
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if ($contents === false) throw new RuntimeException('Volixta could not read the current .htaccess file.');

    // Never overwrite an existing path, even on an extremely unlikely random-name collision.
    $written = volissam_fs_create_or_verify_exact($backup, $contents, 0600);
    if (! $written) {
        throw new RuntimeException('Volixta could not write the safety backup.');
    }
    volissam_fs_chmod($backup, 0600);
    $backup_copy = volissam_fs_get_contents($backup);
    if ($backup_copy === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $backup_copy))) {
        if (volissam_fs_exists($backup) && ! is_link($backup)) volissam_fs_delete($backup);
        throw new RuntimeException('The .htaccess safety backup could not be verified. The original file was not changed.');
    }

    $security = volissam_htaccess_backup_security_status($dir);
    $meta = [
        'path'          => $backup,
        'created_at'    => time(),
        'original_path' => $file,
        'sha256'        => hash('sha256', $contents),
        'size'          => strlen($contents),
        'inside_public' => ! empty($security['inside_public']),
        'htaccess_effective' => ! empty($security['htaccess_effective']),
    ];
    update_option(VOLISSAM_OPT_HTACCESS_SAFETY, $meta, false);
    volissam_prune_htaccess_backups('htaccess-safety-', 3);
    return $meta;
}

function volissam_get_htaccess_safety_backup(): array
{
    $meta = get_option(VOLISSAM_OPT_HTACCESS_SAFETY, []);
    return is_array($meta) ? volissam_validate_htaccess_safety_backup_meta($meta) : [];
}

/**
 * Locate exactly one Volixta marker block without normalizing any unrelated
 * bytes in .htaccess. Malformed/duplicate markers fail closed.
 *
 * @return array{found:bool,start:int,end:int}|WP_Error
 */
function volissam_locate_marker_block(string $contents, string $marker)
{
    if ($marker === '' || preg_match('/[\r\n]/', $marker)) {
        return new WP_Error('invalid_marker', 'Invalid .htaccess marker.');
    }

    $quoted = preg_quote($marker, '/');
    $begin_pattern = '/^# BEGIN ' . $quoted . '[ \t]*\r?$/m';
    $end_pattern   = '/^# END ' . $quoted . '[ \t]*\r?$/m';

    preg_match_all($begin_pattern, $contents, $begins, PREG_OFFSET_CAPTURE);
    preg_match_all($end_pattern, $contents, $ends, PREG_OFFSET_CAPTURE);

    $begin_count = isset($begins[0]) ? count($begins[0]) : 0;
    $end_count   = isset($ends[0]) ? count($ends[0]) : 0;

    if ($begin_count === 0 && $end_count === 0) {
        return ['found' => false, 'start' => 0, 'end' => 0];
    }
    if ($begin_count !== 1 || $end_count !== 1) {
        return new WP_Error('ambiguous_markers', 'Duplicate or incomplete Volixta markers were found in .htaccess. No changes were made.');
    }

    $start = (int) $begins[0][0][1];
    $end_line_start = (int) $ends[0][0][1];
    if ($end_line_start <= $start) {
        return new WP_Error('invalid_marker_order', 'The Volixta .htaccess markers are malformed. No changes were made.');
    }

    $end_line_len = strlen((string) $ends[0][0][0]);
    $end = $end_line_start + $end_line_len;
    // Treat the line ending after # END as part of the Volixta-owned block.
    if (substr($contents, $end, 2) === "\r\n") {
        $end += 2;
    } elseif (substr($contents, $end, 1) === "\n" || substr($contents, $end, 1) === "\r") {
        $end += 1;
    }

    return ['found' => true, 'start' => $start, 'end' => $end];
}

/** Build a marker block while rejecting multiline directives. */
function volissam_build_marker_block(string $marker, array $lines, string $eol): ?string
{
    $safe = [];
    foreach ($lines as $line) {
        if (! is_scalar($line)) return null;
        $line = (string) $line;
        if (strpos($line, "\r") !== false || strpos($line, "\n") !== false || strpos($line, "\0") !== false) {
            return null;
        }
        $safe[] = $line;
    }
    return '# BEGIN ' . $marker . $eol
        . implode($eol, $safe)
        . (! empty($safe) ? $eol : '')
        . '# END ' . $marker . $eol;
}

/**
 * Acquire an exclusive Volixta-only lock for .htaccess mutations.
 *
 * This prevents two Volixta requests from preparing/replacing .htaccess at the
 * same time. The SHA-256 snapshot checks remain authoritative for detecting
 * edits made by WordPress, the hosting panel, or another process.
 *
 * @return resource|false
 */
function volissam_acquire_htaccess_lock()
{
    $lock_dir = function_exists('get_temp_dir') ? get_temp_dir() : sys_get_temp_dir();
    $lock_dir = trailingslashit((string) $lock_dir);
    if ($lock_dir === '' || ! is_dir($lock_dir) || ! volissam_fs_is_writable($lock_dir)) {
        volissam_set_last_error('Volixta could not acquire a safe .htaccess lock directory. No changes were made.');
        return false;
    }

    $key = substr(hash('sha256', wp_normalize_path(volissam_htaccess_path())), 0, 24);
    $path = $lock_dir . 'volixta-htaccess-' . $key . '.lock';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flock requires a native local file handle; WP_Filesystem does not expose advisory locking.
    $handle = @fopen($path, 'c+b');
    if (! is_resource($handle)) {
        volissam_set_last_error('Volixta could not open its .htaccess lock. No changes were made.');
        return false;
    }
    if (! @flock($handle, LOCK_EX)) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
        volissam_set_last_error('Volixta could not acquire its .htaccess lock. No changes were made.');
        return false;
    }
    return $handle;
}

function volissam_release_htaccess_lock($handle): void
{
    if (is_resource($handle)) {
        @flock($handle, LOCK_UN);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
    }
}

/**
 * Atomically replace a file in the same directory. The current contents must
 * still match the snapshot hash immediately before rename, otherwise the edit
 * is aborted to avoid clobbering hosting/WordPress changes made concurrently.
 */
function volissam_atomic_replace_htaccess(string $file, string $snapshot, string $replacement, bool $existed): bool
{
    $dir = dirname($file);
    if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) {
        volissam_set_last_error('.htaccess directory is not writable. No changes were made.');
        return false;
    }
    if (is_link($file)) {
        volissam_set_last_error('Volixta refuses to modify a symlinked .htaccess file.');
        return false;
    }

    // Re-check just before writing to avoid overwriting another process' edit.
    if ($existed) {
        if (! volissam_fs_is_file($file) || is_link($file) || ! volissam_fs_is_readable($file)) {
            volissam_set_last_error('.htaccess changed or became unavailable before the update. No changes were made.');
            return false;
        }
        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $snapshot), hash('sha256', $current))) {
            volissam_set_last_error('.htaccess changed while Volixta was preparing the update. Reload the page and try again; no changes were made.');
            return false;
        }
    } elseif (volissam_fs_exists($file)) {
        volissam_set_last_error('.htaccess was created by another process while Volixta was preparing the update. No changes were made.');
        return false;
    }

    // A missing .htaccess is created with exclusive no-overwrite semantics.
    // If another process creates it first, Volixta fails closed instead of
    // replacing that newer file. Existing .htaccess files continue through the
    // verified-backup + atomic-replacement path below.
    if (! $existed) {
        if (! volissam_fs_create_or_verify_exact($file, $replacement, 0644)) {
            volissam_set_last_error('.htaccess could not be created exclusively. Another process may have created it; Volixta preserved that file and aborted.');
            return false;
        }
        return true;
    }

    // Keep the temporary file in the same directory so WP_Filesystem_Direct::move()
    // uses a same-filesystem rename on normal WordPress hosting.
    $tmp = trailingslashit($dir) . '.volixta-htaccess-' . wp_generate_password(12, false, false) . '.tmp';

    $mode = $existed ? (@fileperms($file) & 0777) : 0644;
    if (! $mode) $mode = 0644;

    // Create the temporary inode exclusively. Never delete/recreate or use an
    // overwrite-capable write here: that would leave a small symlink/race window
    // between the existence check and the write of sensitive server config.
    if (! volissam_fs_create_or_verify_exact($tmp, $replacement, $mode)) {
        volissam_set_last_error('Could not create the temporary .htaccess file exclusively. No changes were made.');
        return false;
    }
    $tmp_contents = volissam_fs_get_contents($tmp);
    if ($tmp_contents === false || ! hash_equals(hash('sha256', $replacement), hash('sha256', $tmp_contents))) {
        volissam_fs_delete($tmp);
        volissam_set_last_error('The temporary .htaccess content could not be verified. The original file was not changed.');
        return false;
    }

    // Preserve ownership/group expectations before replacing an existing inode.
    // If the hosting setup would change ownership/group, fail closed instead.
    if ($existed) {
        $orig_owner = @fileowner($file);
        $tmp_owner  = @fileowner($tmp);
        if ($orig_owner !== false && $tmp_owner !== false && $orig_owner !== $tmp_owner) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('This hosting uses different ownership for .htaccess. Volixta refused the replacement to avoid changing file ownership.');
            return false;
        }
        $orig_group = @filegroup($file);
        $tmp_group  = @filegroup($tmp);
        if ($orig_group !== false && $tmp_group !== false && $orig_group !== $tmp_group) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('Volixta could not preserve the .htaccess file group on this hosting. No changes were made.');
            return false;
        }
    }

    // One last concurrency check immediately before replacement.
    if ($existed) {
        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $snapshot), hash('sha256', $current))) {
            volissam_fs_delete($tmp);
            volissam_set_last_error('.htaccess changed before the final write. Volixta aborted to preserve the newer server configuration.');
            return false;
        }
    } elseif (volissam_fs_exists($file)) {
        volissam_fs_delete($tmp);
        volissam_set_last_error('.htaccess appeared before the final write. Volixta aborted to preserve it.');
        return false;
    }

    if (! function_exists('volissam_fs_atomic_replace_existing_no_delete')
        || ! volissam_fs_atomic_replace_existing_no_delete($tmp, $file)) {
        if (volissam_fs_exists($tmp)) volissam_fs_delete($tmp);
        volissam_set_last_error('The atomic .htaccess replacement failed on this hosting. The original file was left untouched.');
        return false;
    }

    clearstatcache(true, $file);
    $final = volissam_fs_get_contents($file);
    if ($final === false || ! hash_equals(hash('sha256', $replacement), hash('sha256', $final))) {
        // Do not auto-restore here. A mismatch after the atomic move can mean
        // another process wrote a newer .htaccess immediately afterward. Restoring
        // the old snapshot could overwrite that newer server configuration.
        // The verified pre-change backup remains available for manual recovery.
        volissam_set_last_error('Post-write verification did not match the prepared .htaccess content. Volixta did not perform a second overwrite; the verified pre-change backup was preserved.');
        return false;
    }
    return true;
}

/**
 * Safely write only a Volixta-owned marker block. All bytes outside that block
 * are copied unchanged from the latest verified .htaccess snapshot.
 */
function volissam_write_block(string $marker, array $lines): bool
{
    $volissam_lock = volissam_acquire_htaccess_lock();
    if (! is_resource($volissam_lock)) return false;
    try {
        if (! volissam_can_write_htaccess_here()) {
            volissam_set_last_error('Multisite: only main site may write .htaccess.');
            return false;
        }
    
        $file = volissam_htaccess_path();
        if (is_link($file)) {
            volissam_set_last_error('Volixta refuses to modify a symlinked .htaccess file.');
            return false;
        }
    
        $existed = file_exists($file);
        if ($existed && (! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file))) {
            volissam_set_last_error('.htaccess is not a readable/writable regular file. No changes were made.');
            return false;
        }
        if (! $existed && (! volissam_fs_is_dir(dirname($file)) || ! volissam_fs_is_writable(dirname($file)))) {
            volissam_set_last_error('.htaccess cannot be created safely in this document root.');
            return false;
        }
    
        $original = $existed ? volissam_fs_get_contents($file) : '';
        if ($original === false) {
            volissam_set_last_error('Volixta could not read .htaccess. No changes were made.');
            return false;
        }
    
        $loc = volissam_locate_marker_block($original, $marker);
        if (is_wp_error($loc)) {
            volissam_set_last_error($loc->get_error_message());
            return false;
        }
    
        // Backup the exact file snapshot before any modification. Existing files
        // must always have a rollback copy or the operation fails closed.
        if ($existed) {
            $backup = volissam_backup_htaccess();
            if ($backup === null) {
                volissam_set_last_error('Cannot create a .htaccess backup; no changes were made.');
                return false;
            }
            // Ensure the backup represents the same snapshot we are about to edit.
            $backup_contents = volissam_fs_get_contents($backup);
            if ($backup_contents === false || ! hash_equals(hash('sha256', $original), hash('sha256', $backup_contents))) {
                volissam_set_last_error('The .htaccess backup could not be verified; no changes were made.');
                return false;
            }
        }
    
        $eol = strpos($original, "\r\n") !== false ? "\r\n" : "\n";
        $block = volissam_build_marker_block($marker, $lines, $eol);
        if ($block === null) {
            volissam_set_last_error('A Volixta .htaccess directive contained an invalid line break. No changes were made.');
            return false;
        }
    
        if (! empty($loc['found'])) {
            $prefix = substr($original, 0, (int) $loc['start']);
            $suffix = substr($original, (int) $loc['end']);
            $replacement = $prefix . $block . $suffix;
        } else {
            // Append only; never normalize/truncate/reformat pre-existing content.
            $separator = ($original === '' || preg_match('/(?:\r\n|\r|\n)$/', $original)) ? '' : $eol;
            $replacement = $original . $separator . $block;
        }

        // Strong invariant: after stripping the one managed block from both
        // snapshots, every unrelated byte must remain identical.
        if (! function_exists('volissam_fs_marker_only_replacement_is_safe')
            || ! volissam_fs_marker_only_replacement_is_safe($original, $replacement, $marker)) {
            volissam_set_last_error('Unrelated .htaccess content verification failed. No changes were made.');
            return false;
        }
    
        if (! volissam_atomic_replace_htaccess($file, $original, $replacement, $existed)) {
            return false;
        }
    
        $final = volissam_fs_get_contents($file);
        if ($final === false) return false;
        $final_loc = volissam_locate_marker_block($final, $marker);
        if (is_wp_error($final_loc) || empty($final_loc['found'])) {
            volissam_set_last_error('Volixta could not verify its .htaccess block after writing.');
            return false;
        }
        return true;
    } finally {
        volissam_release_htaccess_lock($volissam_lock);
    }
}

/** Remove only one exact Volixta marker block and preserve all other bytes. */
function volissam_remove_block(string $marker): bool
{
    $volissam_lock = volissam_acquire_htaccess_lock();
    if (! is_resource($volissam_lock)) return false;
    try {
        if (! volissam_can_write_htaccess_here()) {
            volissam_set_last_error('Multisite: only main site may modify .htaccess.');
            return false;
        }
        $file = volissam_htaccess_path();
        if (! file_exists($file)) return true;
        if (is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file)) {
            volissam_set_last_error('.htaccess cannot be modified safely for block removal.');
            return false;
        }
    
        $original = volissam_fs_get_contents($file);
        if ($original === false) {
            volissam_set_last_error('Volixta could not read .htaccess for block removal.');
            return false;
        }
        $loc = volissam_locate_marker_block($original, $marker);
        if (is_wp_error($loc)) {
            volissam_set_last_error($loc->get_error_message());
            return false;
        }
        if (empty($loc['found'])) return true;
    
        $backup = volissam_backup_htaccess();
        if ($backup === null) {
            volissam_set_last_error('Cannot create a .htaccess backup; no changes were made.');
            return false;
        }
        $backup_contents = volissam_fs_get_contents($backup);
        if ($backup_contents === false || ! hash_equals(hash('sha256', $original), hash('sha256', $backup_contents))) {
            volissam_set_last_error('The .htaccess backup could not be verified; no changes were made.');
            return false;
        }
    
        $prefix = substr($original, 0, (int) $loc['start']);
        $suffix = substr($original, (int) $loc['end']);
        $replacement = $prefix . $suffix;
        if (! function_exists('volissam_fs_marker_only_replacement_is_safe')
            || ! volissam_fs_marker_only_replacement_is_safe($original, $replacement, $marker)) {
            volissam_set_last_error('Unrelated .htaccess content verification failed. No changes were made.');
            return false;
        }
    
        return volissam_atomic_replace_htaccess($file, $original, $replacement, true);
    } finally {
        volissam_release_htaccess_lock($volissam_lock);
    }
}

function volissam_extract_block(string $marker): array
{
    $file = volissam_htaccess_path();
    if (! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) return [];
    $contents = volissam_fs_get_contents($file);
    if ($contents === false) return [];
    $loc = volissam_locate_marker_block($contents, $marker);
    if (is_wp_error($loc) || empty($loc['found'])) return [];
    $block = substr($contents, (int) $loc['start'], (int) $loc['end'] - (int) $loc['start']);
    $lines = preg_split('/\r\n|\r|\n/', $block) ?: [];
    if (count($lines) >= 2) {
        array_shift($lines); // # BEGIN
        while (! empty($lines) && end($lines) === '') array_pop($lines);
        if (! empty($lines)) array_pop($lines); // # END
    }
    return array_values(array_filter($lines, static fn($line) => $line !== ''));
}


/** -----------------------------
 * Defaults + Custom headers config
 * ----------------------------- */
function volissam_default_headers_config(): array
{
    return [
        // Access-Control
        'Access-Control-Allow-Methods'              => ['enabled' => true,  'value' => 'GET,POST'],
        'Access-Control-Allow-Headers'              => ['enabled' => true,  'value' => 'Content-Type, Authorization'],

        // CSP
        'Content-Security-Policy'                   => ['enabled' => true,  'value' => "upgrade-insecure-requests;"],
        'Content-Security-Policy-Report-Only'       => ['enabled' => false, 'value' => "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; media-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"],
        'X-Content-Security-Policy'                 => ['enabled' => false, 'value' => "default-src 'self'; img-src *; media-src * data:;"],

        // Permissions & Referrer
        'Permissions-Policy'                        => ['enabled' => true,  'value' => "accelerometer=(), autoplay=(), camera=(), cross-origin-isolated=(), display-capture=(self), encrypted-media=(), fullscreen=*, geolocation=(self), gyroscope=(), keyboard-map=(), magnetometer=(), microphone=(), midi=(), payment=*, picture-in-picture=*, publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=*, usb=(), xr-spatial-tracking=(), gamepad=(), serial=()"],
        'Referrer-Policy'                           => ['enabled' => true,  'value' => 'strict-origin-when-cross-origin'],

        // Cross-Origin isolation
        'Cross-Origin-Opener-Policy'                => ['enabled' => true,  'value' => 'unsafe-none'],
        'Cross-Origin-Opener-Policy-Report-Only'    => ['enabled' => false, 'value' => "unsafe-none; report-to='default'"],
        'Cross-Origin-Embedder-Policy'              => ['enabled' => true,  'value' => "unsafe-none; report-to='default'"],
        'Cross-Origin-Embedder-Policy-Report-Only'  => ['enabled' => false, 'value' => "unsafe-none; report-to='default'"],
        'Cross-Origin-Resource-Policy'              => ['enabled' => true,  'value' => 'cross-origin'],

        // Security headers
        'X-Content-Type-Options'                    => ['enabled' => true,  'value' => 'nosniff'],
        'X-Frame-Options'                           => ['enabled' => true,  'value' => 'SAMEORIGIN'],
        'X-Permitted-Cross-Domain-Policies'         => ['enabled' => true,  'value' => 'none'],

        // HSTS (activé uniquement si HTTPS)
        'Strict-Transport-Security'                 => ['enabled' => true,  'value' => 'max-age=31536000'],
    ];
}


function volissam_get_headers_config(): array
{
    $defaults = volissam_default_headers_config();
    $stored   = get_option(VOLISSAM_OPT_HEADERS, []);
    if (! is_array($stored)) $stored = [];

    // Only return headers that Volixta explicitly knows how to manage. This is
    // deliberately rebuilt from the defaults instead of returning the stored
    // array wholesale, so stale/corrupted option data cannot inject an
    // arbitrary header name. Stored values are also normalized to a single
    // bounded HTTP line before they can reach header() or .htaccess.
    $out = [];
    foreach ($defaults as $k => $def) {
        $row = (isset($stored[$k]) && is_array($stored[$k])) ? $stored[$k] : [];
        $enabled = array_key_exists('enabled', $row) ? (bool) $row['enabled'] : (bool) $def['enabled'];
        $value = array_key_exists('value', $row) ? (string) $row['value'] : (string) $def['value'];
        $value = preg_replace('/[\r\n\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/', ' ', trim($value));
        $value = substr((string) $value, 0, 4096);
        $out[$k] = ['enabled' => $enabled, 'value' => $value];
    }
    return $out;
}
function volissam_sanitize_headers_config(array $input): array
{
    $defaults = volissam_default_headers_config();
    $out = [];
    foreach ($defaults as $name => $def) {
        $key = strtolower(str_replace([' ', '-', '_'], '', $name));
        $enabled = !empty($input["enable_$key"]);
        // Header values may be complex (CSP), but must remain one HTTP/.htaccess line.
        $value = isset($input["value_$key"]) ? sanitize_text_field((string)$input["value_$key"]) : $def['value'];
        $value = preg_replace('/[\r\n\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/', ' ', trim((string)$value));
        $value = substr((string)$value, 0, 4096);
        $out[$name] = ['enabled' => $enabled, 'value' => $value];
    }
    return $out;
}
function volissam_build_headers_from_config(array $cfg): array
{
    $lines = ['<IfModule mod_headers.c>'];
    $https = volissam_has_valid_ssl() || volissam_request_is_https();

    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;
        if (function_exists('volissam_header_is_managed_externally') && volissam_header_is_managed_externally((string) $name)) continue;

        // Defense in depth: skip HSTS if not on HTTPS
        if ($name === 'Strict-Transport-Security' && ! $https) {
            continue;
        }

        $val = (string) $row['value'];
        if ($val === '') continue;
        $lines[] = 'Header set ' . $name . ' "' . addcslashes($val, '\\"') . '"';
    }


    $lines[] = '</IfModule>';
    return $lines;
}



/** -----------------------------
 * Rules content (redirect)
 * ----------------------------- */
function volissam_redirect_htaccess_matches_config(): bool
{
    if (function_exists('volissam_htaccess_state_ambiguous') && volissam_htaccess_state_ambiguous()) {
        return false;
    }

    $block = volissam_extract_block(VOLISSAM_REDIRECT_MARKER);
    if (empty($block)) {
        return false;
    }

    $expected = volissam_redirect_block();
    return ! empty($expected) && array_values($block) === array_values($expected);
}

function volissam_redirect_is_applied(): bool
{
    if (volissam_redirect_htaccess_matches_config()) {
        return true;
    }

    // A stale or malformed managed marker is an ambiguous server state. Do not
    // claim the PHP fallback is the effective redirect until the server block
    // has been inspected/repaired.
    if (function_exists('volissam_htaccess_has_marker_text')
        && volissam_htaccess_has_marker_text(VOLISSAM_REDIRECT_MARKER)) {
        return false;
    }

    return (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false);
}

function volissam_redirect_block(): array
{
    // Persist redirects only to the canonical configured host; never write a request Host header to .htaccess.
    $endpoint = function_exists('volissam_https_endpoint_for_url')
        ? volissam_https_endpoint_for_url((string) home_url('/'))
        : ['host' => function_exists('volissam_home_host') ? volissam_home_host() : '', 'port' => 443];
    $host = (string) ($endpoint['host'] ?? '');
    $port = (int) ($endpoint['port'] ?? 443);
    if ($host === '') return [];
    $authority_host = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '[' . $host . ']' : $host;
    $authority = $authority_host . ($port !== 443 ? ':' . $port : '');

    return [
        '<IfModule mod_rewrite.c>',
        'RewriteEngine On',
        // Do not trust client-controlled forwarding headers in persisted server
        // rules. Trusted reverse-proxy sites use Volixta's PHP redirect path.
        'RewriteCond %{HTTPS} !=on [NC]',
        'RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/',
        'RewriteRule ^ https://' . $authority . '%{REQUEST_URI} [R=301,L,NE]',
        '</IfModule>',
    ];
}

/** -----------------------------
 * Capability detection
 * ----------------------------- */
function volissam_has_mod_rewrite(): bool
{
    // Si dispo, c'est la source la plus fiable
    if (function_exists('apache_get_modules')) {
        $mods = @apache_get_modules(); // peut être masqué chez certains hébergeurs
        if (is_array($mods) && in_array('mod_rewrite', $mods, true)) {
            return true;
        }
        // Même si non listé, certains hébergeurs masquent le module → on poursuit l’heuristique.
    }

    // Heuristique serveur (via helper : unslash + sanitize)
    $ss = strtolower(volissam_server_value('SERVER_SOFTWARE'));

    // Apache + variantes compatibles .htaccess (LiteSpeed / OpenLiteSpeed)
    if (
        strpos($ss, 'apache') !== false ||
        strpos($ss, 'litespeed') !== false ||
        strpos($ss, 'openlitespeed') !== false ||
        strpos($ss, 'lsws') !== false
    ) {
        // Sur ces stacks, mod_rewrite est quasi toujours présent
        return true;
    }

    // Sinon (nginx, iis, caddy, etc.) on considère non dispo
    return false;
}

// Mets à jour ces fonctions :
function volissam_htaccess_writable_or_creatable(): bool
{
    if (!volissam_can_write_htaccess_here()) return false;
    if (volissam_server_is_nginx()) return false;
    $file = volissam_htaccess_path();
    if (volissam_fs_exists($file)) return volissam_fs_is_writable($file);
    $dir = dirname($file);
    return is_dir($dir) && volissam_fs_is_writable($dir);
}


function volissam_can_htaccess_redirect(): array
{
    if (volissam_server_is_nginx()) return [false, 'Nginx detected']; // <-- pas de .htaccess
    if (volissam_is_localhost()) return [false, 'Local environment'];
    if (! volissam_has_valid_ssl() && ! volissam_is_localhost()) return [false, 'No valid public SSL'];
    // A reverse proxy that terminates TLS may send HTTP to the origin. Persisted
    // .htaccess rules cannot safely trust arbitrary forwarding headers, so use
    // the PHP redirect path where Volixta can validate the proxy hop first.
    if (function_exists('volissam_proxy_headers_are_trusted') && volissam_proxy_headers_are_trusted()) {
        return [false, 'Trusted reverse proxy detected'];
    }
    if (! volissam_htaccess_writable_or_creatable()) return [false, '.htaccess not writable/creatable'];
    if (! volissam_has_mod_rewrite()) return [false, 'mod_rewrite not available / non-Apache'];
    return [true, 'OK'];
}

/** -----------------------------
 * Front-end: PHP fallback redirect only
 * ----------------------------- */
if (! is_admin()) {
    add_action('template_redirect', function () {

        $enabled = (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false);
        if (! $enabled) return;
        if (volissam_is_localhost()) return;
        if (volissam_request_is_https()) return;
        if (function_exists('volissam_is_acme_challenge_request') && volissam_is_acme_challenge_request()) return;

        $endpoint = function_exists('volissam_https_endpoint_for_url')
            ? volissam_https_endpoint_for_url((string) home_url('/'))
            : ['host' => (string) wp_parse_url(home_url('/'), PHP_URL_HOST), 'port' => 443];
        $host = strtolower(rtrim(trim((string) ($endpoint['host'] ?? '')), '.'));
        $port = (int) ($endpoint['port'] ?? 443);
        $uri  = volissam_server_value('REQUEST_URI');

        if ($uri === '') $uri = '/';

        if ($host) {
            $authority_host = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '[' . $host . ']' : $host;
            $authority = $authority_host . ($port !== 443 ? ':' . $port : '');
            wp_safe_redirect('https://' . $authority . $uri, 301);
            exit;
        }
    }, 0);
}

/** -----------------------------
 * Volixta admin screen isolation
 * ----------------------------- */

/**
 * Return true only for Volixta SSL & Security Headers admin screens.
 *
 * Keep this list explicit so suppressing third-party notices can never leak
 * into unrelated WordPress, WooCommerce or plugin administration pages.
 */
function volissam_is_plugin_admin_page(): bool
{
    $page_input = filter_input(INPUT_GET, 'page', FILTER_UNSAFE_RAW);
    $page = is_string($page_input) ? sanitize_key($page_input) : '';

    return in_array($page, [
        'volixta-ssl-security-headers',
        'volixta-ssl-security-headers-analytics-lite',
    ], true);
}

/**
 * Keep Volixta screens free from core and third-party admin notices.
 *
 * Volixta renders its own feedback directly inside its views, so removing the
 * global notice hooks does not hide the plugin's action results. The setup
 * wizard has an equivalent, stricter page-specific handler of its own.
 */
function volissam_suppress_external_admin_notices(): void
{
    if (! volissam_is_plugin_admin_page() || ! current_user_can('manage_options')) {
        return;
    }

    remove_all_actions('admin_notices');
    remove_all_actions('all_admin_notices');
    remove_all_actions('user_admin_notices');
    remove_all_actions('network_admin_notices');
}
add_action('admin_head', 'volissam_suppress_external_admin_notices', PHP_INT_MAX - 1);

/** -----------------------------
 * Admin assets (CSS/JS)
 * ----------------------------- */
add_action('admin_enqueue_scripts', function () {
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen) return;

    $volissam_page_raw = filter_input(INPUT_GET, 'page', FILTER_UNSAFE_RAW);
    $volissam_page = is_scalar($volissam_page_raw) ? sanitize_key((string) $volissam_page_raw) : '';
    if ($volissam_page === Volissam_Setup_Wizard::page_slug()) {
        return;
    }

    // Load assets on all plugin pages (top-level + submenus)
    if (strpos($screen->id, 'volixta-ssl-security-headers') === false) {
        return;
    }

    // Include the asset modification time so refreshed plugin files cannot be
    // paired with an older browser-cached stylesheet or script.
    $admin_css_path = plugin_dir_path(__FILE__) . 'assets/css/admin.css';
    $admin_js_path  = plugin_dir_path(__FILE__) . 'assets/js/admin.js';
    $admin_css_ver  = is_file($admin_css_path) ? VOLISSAM_VERSION . '.' . (string) filemtime($admin_css_path) : VOLISSAM_VERSION;
    $admin_js_ver   = is_file($admin_js_path) ? VOLISSAM_VERSION . '.' . (string) filemtime($admin_js_path) : VOLISSAM_VERSION;

    // CSS
    wp_register_style('volissam-admin', plugins_url('assets/css/admin.css', __FILE__), [], $admin_css_ver);
    wp_enqueue_style('volissam-admin');

    // JS
    wp_register_script(
        'volissam-admin',
        plugins_url('assets/js/admin.js', __FILE__),
        ['wp-i18n'],
        $admin_js_ver,
        true
    );

    if (function_exists('wp_set_script_translations')) {
        wp_set_script_translations(
            'volissam-admin',
            'volixta-ssl-security-headers',
            plugin_dir_path(__FILE__) . 'languages'
        );
    }

    // Keep the localized JavaScript state intentionally small and compute
    // only values that are still consumed by admin.js.
    $state = [
        'ajaxUrl'  => admin_url('admin-ajax.php'),
        'nonce'    => wp_create_nonce('volissam_action'),
        'mcfDeep'  => function_exists('volissam_mcf_deep_get_state') ? volissam_mcf_deep_public_state(volissam_mcf_deep_get_state()) : [],
        'acmeMeta' => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [],
    ];

    wp_localize_script('volissam-admin', 'VOLISSAM_STATE', $state);
    wp_enqueue_script('volissam-admin');
});


/** -----------------------------
 * Admin menu & actions
 * ----------------------------- */
add_action('admin_menu', function () {
    // menu principal
    add_menu_page(
        __('Volixta SSL & Security Headers', 'volixta-ssl-security-headers'),
        __('Volixta SSL & Security', 'volixta-ssl-security-headers'),
        'manage_options',
        'volixta-ssl-security-headers',
        'volissam_render_admin_page',
        'dashicons-shield-alt',
        80
    );

    Volissam_Setup_Wizard::register_page();

    // Submenu: Volixta Analytics Lite
    add_submenu_page(
        'volixta-ssl-security-headers',
        __('Volixta Analytics Lite', 'volixta-ssl-security-headers'),
        __('Volixta Analytics Lite', 'volixta-ssl-security-headers'),
        'manage_options',
        'volixta-ssl-security-headers-analytics-lite',
        'volissam_render_analytics_lite_page'
    );

});

/**
 * Resolve the current installation state and safest native WordPress action
 * for Volixta Analytics Lite. Shared by the presentation page and setup wizard.
 */
function volissam_get_analytics_lite_promo_state(): array
{
    $analytics_slug        = 'volixta-analytics-lite';
    $analytics_plugin_file = 'volixta-analytics-lite/volixta-analytics-lite.php';
    $wordpress_org_url     = 'https://wordpress.org/plugins/volixta-analytics-lite/';

    if (! function_exists('get_plugins') || ! function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    $installed_plugins   = function_exists('get_plugins') ? get_plugins() : [];
    $analytics_installed = isset($installed_plugins[$analytics_plugin_file]);
    $analytics_active    = function_exists('is_plugin_active') && is_plugin_active($analytics_plugin_file);

    if (
        is_multisite()
        && function_exists('is_plugin_active_for_network')
        && is_plugin_active_for_network($analytics_plugin_file)
    ) {
        $analytics_active = true;
    }

    $primary_url      = $wordpress_org_url;
    $primary_label    = __('View on WordPress.org', 'volixta-ssl-security-headers');
    $primary_external = true;
    $status_label     = __('Available on WordPress.org', 'volixta-ssl-security-headers');
    $status_class     = 'is-available';

    if ($analytics_active) {
        $primary_url      = admin_url('admin.php?page=volixta-analytics-lite');
        $primary_label    = __('Open Analytics', 'volixta-ssl-security-headers');
        $primary_external = false;
        $status_label     = __('Active on this site', 'volixta-ssl-security-headers');
        $status_class     = 'is-active';
    } elseif ($analytics_installed) {
        $status_label = __('Installed, not active', 'volixta-ssl-security-headers');
        $status_class = 'is-installed';

        if (is_multisite()) {
            $primary_url      = network_admin_url('plugins.php');
            $primary_label    = __('Open Network Plugins', 'volixta-ssl-security-headers');
            $primary_external = false;
        } elseif (current_user_can('activate_plugins')) {
            $primary_url = wp_nonce_url(
                admin_url('plugins.php?action=activate&plugin=' . rawurlencode($analytics_plugin_file) . '&plugin_status=all&paged=1&s'),
                'activate-plugin_' . $analytics_plugin_file
            );
            $primary_label    = __('Activate Analytics Lite', 'volixta-ssl-security-headers');
            $primary_external = false;
        } else {
            $primary_url      = admin_url('plugins.php');
            $primary_label    = __('Open Plugins', 'volixta-ssl-security-headers');
            $primary_external = false;
        }
    } elseif (current_user_can('install_plugins')) {
        $install_admin_url = is_multisite() ? network_admin_url('update.php') : admin_url('update.php');
        $primary_url = wp_nonce_url(
            add_query_arg(
                [
                    'action' => 'install-plugin',
                    'plugin' => $analytics_slug,
                ],
                $install_admin_url
            ),
            'install-plugin_' . $analytics_slug
        );
        $primary_label    = __('Install Analytics Lite', 'volixta-ssl-security-headers');
        $primary_external = false;
    }

    return [
        'slug'             => $analytics_slug,
        'plugin_file'      => $analytics_plugin_file,
        'wordpress_org_url'=> $wordpress_org_url,
        'installed'        => $analytics_installed,
        'active'           => $analytics_active,
        'primary_url'      => $primary_url,
        'primary_label'    => $primary_label,
        'primary_external' => $primary_external,
        'status_label'     => $status_label,
        'status_class'     => $status_class,
    ];
}

// Volixta Analytics Lite presentation page.
function volissam_render_analytics_lite_page()
{
    if (! current_user_can('manage_options')) {
        return;
    }

    $analytics_state   = volissam_get_analytics_lite_promo_state();
    $wordpress_org_url  = (string) $analytics_state['wordpress_org_url'];
    $primary_url        = (string) $analytics_state['primary_url'];
    $primary_label      = (string) $analytics_state['primary_label'];
    $primary_external   = (bool) $analytics_state['primary_external'];
    $status_label       = (string) $analytics_state['status_label'];
    $status_class       = (string) $analytics_state['status_class'];
    ?>
    <div class="wrap volissam-wrap volissam-brand-page volissam-analytics-promo-page">
        <div class="volissam-brand-shell">
            <header class="volissam-brand-hero volissam-analytics-hero">
                <div class="volissam-brand-hero-copy">
                    <span class="volissam-brand-eyebrow"><?php echo esc_html__('VOLIXTA ANALYTICS LITE', 'volixta-ssl-security-headers'); ?></span>
                    <h1><?php echo esc_html__('Understand your visitors without leaving WordPress.', 'volixta-ssl-security-headers'); ?></h1>
                    <p><?php echo esc_html__('A focused, self-hosted analytics dashboard for real-time activity, traffic performance, acquisition and audience insights — with your analytics records kept inside your own WordPress installation.', 'volixta-ssl-security-headers'); ?></p>

                    <div class="volissam-analytics-hero-actions">
                        <a class="button button-primary button-hero" href="<?php echo esc_url($primary_url); ?>"<?php echo $primary_external ? ' target="_blank" rel="noopener noreferrer"' : ''; ?>>
                            <?php echo esc_html($primary_label); ?>
                        </a>
                        <a class="button button-secondary button-hero" href="<?php echo esc_url($wordpress_org_url); ?>" target="_blank" rel="noopener noreferrer">
                            <?php echo esc_html__('Plugin details', 'volixta-ssl-security-headers'); ?>
                        </a>
                    </div>

                    <div class="volissam-brand-hero-meta volissam-analytics-hero-meta">
                        <span class="volissam-analytics-status <?php echo esc_attr($status_class); ?>"><i></i><?php echo esc_html($status_label); ?></span>
                        <span><?php echo esc_html__('No external analytics account required', 'volixta-ssl-security-headers'); ?></span>
                        <span><?php echo esc_html__('Guided setup included', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                </div>

                <div class="volissam-analytics-visual" aria-hidden="true">
                    <div class="volissam-analytics-mini-head">
                        <span></span><span></span>
                    </div>
                    <div class="volissam-analytics-mini-kpis">
                        <i></i><i></i><i></i>
                    </div>
                    <svg viewBox="0 0 220 92" role="presentation"><path class="area" d="M0 76 C20 68 25 42 45 48 S75 72 92 50 S118 16 140 31 S170 69 190 42 S207 24 220 18 L220 92 L0 92Z"/><path class="line" d="M0 76 C20 68 25 42 45 48 S75 72 92 50 S118 16 140 31 S170 69 190 42 S207 24 220 18"/></svg>
                    <div class="volissam-analytics-mini-list"><span></span><span></span><span></span></div>
                </div>
            </header>

            <section class="volissam-brand-section">
                <div class="volissam-brand-section-head">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('ANALYTICS THAT STAY IN WORDPRESS', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('See what is happening, then understand why.', 'volixta-ssl-security-headers'); ?></h2>
                    </div>
                    <p><?php echo esc_html__('From the visitor who is on your site right now to the campaigns and pages that drive traffic over time, the important reports live in one clear dashboard.', 'volixta-ssl-security-headers'); ?></p>
                </div>

                <div class="volissam-analytics-feature-grid">
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 9 9h-2a7 7 0 1 1-2.1-5L14 10h7V3l-2.7 2.7A8.9 8.9 0 0 0 12 3Zm-1 4v6l5 3 1-1.7-4-2.3V7h-2Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Real-time activity', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('See active visitors, recent page views, current pages and live activity with automatic refresh.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 19h16v2H4v-2Zm1-3 4-5 3 3 5-7 2 1.2-6.5 9-3.2-3.1L6.6 17 5 16Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Performance reports', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Follow visitors, page views, sessions, average visit duration, top pages, entry pages, exit pages and navigation journeys.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M3 5h18v4H3V5Zm2 6h14v8H5v-8Zm3 2v2h3v-2H8Zm5 0v2h3v-2h-3Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Acquisition & campaigns', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Understand traffic channels, referring domains and UTM campaigns without switching to another platform.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm6.9 9h-3a15 15 0 0 0-1.2-5A8 8 0 0 1 18.9 11ZM12 4c1.2 1.5 1.8 3.9 1.9 7h-3.8c.1-3.1.7-5.5 1.9-7ZM9.3 6A15 15 0 0 0 8.1 11h-3A8 8 0 0 1 9.3 6Zm-4.2 7h3a15 15 0 0 0 1.2 5A8 8 0 0 1 5.1 13Zm6.9 7c-1.2-1.5-1.8-3.9-1.9-7h3.8c-.1 3.1-.7 5.5-1.9 7Zm2.7-2a15 15 0 0 0 1.2-5h3a8 8 0 0 1-4.2 5Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Audience & technology', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Explore countries, languages, device types and browsers to understand how people reach and use your site.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 2.2 5.8 2.2V11c0 3.9-2.4 7.4-5.8 8.7C8.6 18.4 6.2 14.9 6.2 11V6.4L12 4.2Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Privacy-conscious measurement', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Pseudonymous measurement, no stored raw visitor IP addresses, no analytics cookies for visitor/session identifiers, and Do Not Track support.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-analytics-feature-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M3 5h18v14H3V5Zm2 2v1l7 5 7-5V7H5Zm14 10v-6l-7 4.7L5 11v6h14Z"/></svg></div>
                        <div><h3><?php echo esc_html__('Daily & monthly summaries', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Optional aggregate email reports keep key traffic, pages, sources and device insights within easy reach.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                </div>
            </section>

            <section class="volissam-brand-section volissam-analytics-privacy-section">
                <div class="volissam-analytics-split">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('PRIVACY-CONSCIOUS BY DESIGN', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('Your analytics records remain on your WordPress site.', 'volixta-ssl-security-headers'); ?></h2>
                        <p class="volissam-analytics-lead"><?php echo esc_html__('Volixta Analytics Lite works independently and does not require a Google Analytics account or another hosted analytics account.', 'volixta-ssl-security-headers'); ?></p>
                        <ul class="volissam-analytics-checks">
                            <li><?php echo esc_html__('Raw visitor IP addresses are not persisted in the analytics table.', 'volixta-ssl-security-headers'); ?></li>
                            <li><?php echo esc_html__('Raw User-Agent strings are not persisted in the analytics table.', 'volixta-ssl-security-headers'); ?></li>
                            <li><?php echo esc_html__('Query strings are removed from stored page URLs.', 'volixta-ssl-security-headers'); ?></li>
                            <li><?php echo esc_html__('Administrators are excluded from tracking by default.', 'volixta-ssl-security-headers'); ?></li>
                            <li><?php echo esc_html__('Optional DB-IP country detection runs locally on your server after explicit installation.', 'volixta-ssl-security-headers'); ?></li>
                        </ul>
                    </div>
                    <div class="volissam-analytics-privacy-card">
                        <div class="volissam-analytics-privacy-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M17 9h-1V7a4 4 0 0 0-8 0v2H7a2 2 0 0 0-2 2v9h14v-9a2 2 0 0 0-2-2Zm-7-2a2 2 0 0 1 4 0v2h-4V7Zm7 11H7v-7h10v7Zm-6-5h2v3h-2v-3Z"/></svg></div>
                        <strong><?php echo esc_html__('Self-hosted analytics', 'volixta-ssl-security-headers'); ?></strong>
                        <p><?php echo esc_html__('Analytics records are stored in your WordPress installation and are not sent to Volixta as a hosted analytics service.', 'volixta-ssl-security-headers'); ?></p>
                        <span><?php echo esc_html__('You remain responsible for the privacy and consent requirements that apply to your site and jurisdiction.', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                </div>
            </section>

            <section class="volissam-brand-section">
                <div class="volissam-brand-section-head">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('EASY TO START', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('From install to useful data in a guided flow.', 'volixta-ssl-security-headers'); ?></h2>
                    </div>
                    <p><?php echo esc_html__('The built-in setup wizard walks through tracking, data, country detection and optional notifications without making a new user hunt through settings.', 'volixta-ssl-security-headers'); ?></p>
                </div>

                <div class="volissam-analytics-steps">
                    <article><span>1</span><div><strong><?php echo esc_html__('Install & activate', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Install the free plugin directly from the official WordPress.org plugin directory.', 'volixta-ssl-security-headers'); ?></p></div></article>
                    <article><span>2</span><div><strong><?php echo esc_html__('Complete the wizard', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Choose the tracking and privacy options that fit your site, with clear explanations at each step.', 'volixta-ssl-security-headers'); ?></p></div></article>
                    <article><span>3</span><div><strong><?php echo esc_html__('Open your dashboard', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Watch live activity and explore performance, acquisition, audience and technology reports from WordPress.', 'volixta-ssl-security-headers'); ?></p></div></article>
                </div>
            </section>

            <section class="volissam-analytics-cta">
                <div>
                    <span class="volissam-brand-eyebrow"><?php echo esc_html__('VOLIXTA ANALYTICS LITE', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo esc_html__('Add clear, self-hosted analytics to WordPress.', 'volixta-ssl-security-headers'); ?></h2>
                    <p><?php echo esc_html__('Free on WordPress.org. Works independently and can also be used alongside other analytics tools.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <div class="volissam-analytics-cta-actions">
                    <a class="button button-primary" href="<?php echo esc_url($primary_url); ?>"<?php echo $primary_external ? ' target="_blank" rel="noopener noreferrer"' : ''; ?>><?php echo esc_html($primary_label); ?></a>
                    <a class="button button-secondary" href="<?php echo esc_url($wordpress_org_url); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('View on WordPress.org', 'volixta-ssl-security-headers'); ?></a>
                </div>
            </section>

            <footer class="volissam-brand-footer">
                <span><?php echo esc_html__('Volixta · HELLO SITE LLC', 'volixta-ssl-security-headers'); ?></span>
                <span><?php echo esc_html__('WordPress software', 'volixta-ssl-security-headers'); ?></span>
            </footer>
        </div>
    </div>
    <?php
}



/**
 * Stream the current user-controlled .htaccess safety backup.
 * Caller must have already verified capability + nonce.
 */
function volissam_stream_htaccess_safety_backup(): void
{
    // Safety backups can contain server directives and paths. Do not expose them
    // over a plaintext administrator connection.
    if (! function_exists('volissam_request_is_https') || ! volissam_request_is_https()) {
        wp_die(
            esc_html__('For security reasons, .htaccess backups can only be downloaded over HTTPS.', 'volixta-ssl-security-headers'),
            '',
            ['response' => 403]
        );
    }

    $meta = volissam_get_htaccess_safety_backup();
    if (empty($meta['path'])) {
        wp_die(esc_html__('No valid .htaccess safety backup is currently available.', 'volixta-ssl-security-headers'), '', ['response' => 404]);
    }

    $path = (string) $meta['path'];
    if (! volissam_fs_is_file($path) || ! volissam_fs_is_readable($path)) {
        wp_die(esc_html__('The .htaccess safety backup is no longer readable.', 'volixta-ssl-security-headers'), '', ['response' => 404]);
    }

    $stamp = ! empty($meta['created_at']) ? gmdate('Ymd-His', (int) $meta['created_at']) : gmdate('Ymd-His');
    $download_name = 'volixta-htaccess-backup-' . $stamp . '.txt';
    $size = volissam_fs_size($path);

    nocache_headers();
    header('Content-Type: text/plain; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('Content-Disposition: attachment; filename="' . $download_name . '"');
    if ($size !== false) {
        header('Content-Length: ' . (string) $size);
    }
    $download_contents = volissam_fs_get_contents($path);
    if ($download_contents === false) {
        wp_die(esc_html__('The .htaccess safety backup could not be read.', 'volixta-ssl-security-headers'), '', ['response' => 500]);
    }
    // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Exact plain-text backup bytes must not be HTML-escaped.
    echo $download_contents;
    exit;
}

// JS-enhanced safety-backup flow: create first, then trigger an authenticated download.
add_action('wp_ajax_volissam_create_htaccess_safety_backup', function () {
    if (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security()) {
        wp_send_json_error(['message' => __('You are not allowed to create this backup.', 'volixta-ssl-security-headers')], 403);
    }
    check_ajax_referer('volissam_action', 'nonce');

    try {
        $meta = volissam_create_htaccess_safety_backup();
        $created_at = isset($meta['created_at']) ? (int) $meta['created_at'] : time();
        $download_name = 'volixta-htaccess-backup-' . gmdate('Ymd-His', $created_at) . '.txt';
        $backup_warning = volissam_htaccess_backup_cleanup_warning($meta);
        wp_send_json_success([
            'message'       => trim(__('Safety backup created. Download starting automatically…', 'volixta-ssl-security-headers') . ($backup_warning !== '' ? ' ' . $backup_warning : '')),
            'download_name' => $download_name,
            'created_at'    => $created_at,
            'sha256'        => isset($meta['sha256']) ? (string) $meta['sha256'] : '',
        ]);
    } catch (Throwable $e) {
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 400);
    }
});

// Download through authenticated admin-ajax and stream only the verified backup file.
add_action('wp_ajax_volissam_download_htaccess_safety_backup', function () {
    if (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security()) {
        wp_die(esc_html__('You are not allowed to download this backup.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }
    check_ajax_referer('volissam_action', 'nonce');
    volissam_stream_htaccess_safety_backup();
});

// Remove the server-side safety copy after the administrator has downloaded it.
add_action('wp_ajax_volissam_delete_htaccess_safety_backup', function () {
    if (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security()) {
        wp_send_json_error(['message' => __('You are not allowed to delete this backup.', 'volixta-ssl-security-headers')], 403);
    }
    check_ajax_referer('volissam_action', 'nonce');
    if (! volissam_delete_htaccess_safety_backup()) {
        wp_send_json_error(['message' => __('Volixta could not safely delete the server-side .htaccess backup.', 'volixta-ssl-security-headers')], 500);
    }
    wp_send_json_success(['message' => __('Server-side .htaccess safety backup deleted.', 'volixta-ssl-security-headers')]);
});

/**
 * AJAX: explicitly check the rendered frontend for mixed content.
 * This endpoint is called only after an administrator clicks the check button.
 */
add_action('wp_ajax_volissam_mcf_frontend_check', function () {
    if (! current_user_can('manage_options')) {
        wp_send_json_error(['message' => __('You are not allowed to check the rendered frontend.', 'volixta-ssl-security-headers')], 403);
    }

    check_ajax_referer('volissam_action', 'nonce');

    if (! function_exists('volissam_mcf_live_check')) {
        wp_send_json_error(['message' => __('The frontend mixed-content checker is unavailable.', 'volixta-ssl-security-headers')], 500);
    }

    try {
        delete_transient('volissam_mcf_live_check');
        $check = volissam_mcf_live_check(true);

        $secure_context = ! empty($check['secure_context']);
        $reachable      = ! empty($check['reachable']);
        $remaining      = max(0, (int)($check['remaining'] ?? 0));

        if (! $secure_context) {
            $status = 'https_inactive';
        } elseif ($reachable && $remaining > 0) {
            $status = 'mixed';
        } elseif ($reachable) {
            $status = 'clean';
        } else {
            $status = 'attention';
        }

        wp_send_json_success([
            'status'         => $status,
            'secure_context' => $secure_context,
            'reachable'      => $reachable,
            'remaining'      => $remaining,
            'fixer_detected' => ! empty($check['fixer_detected']),
            'error'          => isset($check['error']) ? sanitize_text_field((string)$check['error']) : '',
        ]);
    } catch (Throwable $e) {
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 500);
    }
});


/**
 * Save the latest permanent database-cleanup scan in a normalized shape.
 */
function volissam_mcf_store_last_scan(array $scan): array {
    $stored = [
        'posts'    => (int)($scan['posts'] ?? 0),
        'postmeta' => (int)($scan['postmeta'] ?? 0),
        'options'  => (int)($scan['options'] ?? 0),
        'total'    => (int)($scan['total'] ?? 0),
        'ts'       => time(),
    ];
    update_option(VOLISSAM_OPT_MCF_LAST, $stored, false);
    return $stored;
}

/**
 * AJAX: read-only scan of canonical internal HTTP URLs stored in WordPress.
 */
add_action('wp_ajax_volissam_mcf_db_scan', function () {
    if (! current_user_can('manage_options')) {
        wp_send_json_error(['message' => __('You are not allowed to run this database scan.', 'volixta-ssl-security-headers')], 403);
    }
    check_ajax_referer('volissam_action', 'nonce');

    try {
        $scan = volissam_mcf_store_last_scan(volissam_mcf_scan());
        wp_send_json_success([
            'scan' => $scan,
            'message' => $scan['total'] > 0
                ? sprintf(
                    /* translators: %d: number of matching database entries */
                    _n('%d database entry contains an old internal HTTP URL.', '%d database entries contain old internal HTTP URLs.', $scan['total'], 'volixta-ssl-security-headers'),
                    $scan['total']
                )
                : __('No relevant internal HTTP URLs were found.', 'volixta-ssl-security-headers'),
        ]);
    } catch (Throwable $e) {
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 500);
    }
});

/**
 * AJAX: permanent cleanup. Requires an explicit database-backup confirmation
 * and a recent unchanged scan before any write is attempted.
 */
add_action('wp_ajax_volissam_mcf_db_cleanup', function () {
    if (! current_user_can('manage_options')) {
        wp_send_json_error(['message' => __('You are not allowed to modify stored WordPress URLs.', 'volixta-ssl-security-headers')], 403);
    }
    check_ajax_referer('volissam_action', 'nonce');

    $backup_confirmed = isset($_POST['backup_confirmed']) ? absint(wp_unslash($_POST['backup_confirmed'])) : 0;
    if (1 !== $backup_confirmed) {
        wp_send_json_error(['message' => __('Create a recent database backup and confirm the checkbox before permanent cleanup.', 'volixta-ssl-security-headers')], 400);
    }

    if (volissam_is_localhost() || ! volissam_has_valid_ssl()) {
        wp_send_json_error(['message' => __('Permanent cleanup requires a valid public SSL certificate and is not available in local mode.', 'volixta-ssl-security-headers')], 400);
    }

    $last = get_option(VOLISSAM_OPT_MCF_LAST, []);
    $last_ts = (int)($last['ts'] ?? 0);
    $expected_ts = isset($_POST['scan_ts']) ? absint(wp_unslash($_POST['scan_ts'])) : 0;
    $expected_total = isset($_POST['expected_total']) ? absint(wp_unslash($_POST['expected_total'])) : -1;

    if (!$last_ts || !$expected_ts || $last_ts !== $expected_ts || (time() - $last_ts) > 15 * MINUTE_IN_SECONDS) {
        wp_send_json_error([
            'code' => 'scan_expired',
            'message' => __('The database scan is no longer current. Run Scan Again before making permanent changes.', 'volixta-ssl-security-headers'),
        ], 409);
    }

    if ((int)($last['total'] ?? 0) <= 0 || $expected_total !== (int)($last['total'] ?? 0)) {
        wp_send_json_error([
            'code' => 'scan_mismatch',
            'message' => __('The saved scan does not match this cleanup request. Run Scan Again.', 'volixta-ssl-security-headers'),
        ], 409);
    }

    try {
        // Re-scan immediately before writing. If the database changed since the
        // reviewed scan, fail closed and ask the administrator to review again.
        $fresh = volissam_mcf_scan();
        $same = (int)$fresh['posts'] === (int)($last['posts'] ?? -1)
            && (int)$fresh['postmeta'] === (int)($last['postmeta'] ?? -1)
            && (int)$fresh['options'] === (int)($last['options'] ?? -1)
            && (int)$fresh['total'] === (int)($last['total'] ?? -1);

        if (!$same) {
            $fresh = volissam_mcf_store_last_scan($fresh);
            wp_send_json_error([
                'code' => 'scan_changed',
                'message' => __('The matching database entries changed since your last scan. Volixta refreshed the results and made no changes. Review them before cleaning.', 'volixta-ssl-security-headers'),
                'scan' => $fresh,
            ], 409);
        }

        $fixed = volissam_mcf_fix();
        $remaining = volissam_mcf_store_last_scan(volissam_mcf_scan());

        wp_send_json_success([
            'fixed' => [
                'posts' => (int)($fixed['posts'] ?? 0),
                'postmeta' => (int)($fixed['postmeta'] ?? 0),
                'options' => (int)($fixed['options'] ?? 0),
                'total' => (int)($fixed['total'] ?? 0),
            ],
            'scan' => $remaining,
            'message' => $remaining['total'] === 0
                ? sprintf(
                    /* translators: %d: number of database entries updated */
                    _n('Cleanup complete. %d database entry was updated and verification found no remaining internal HTTP URLs.', 'Cleanup complete. %d database entries were updated and verification found no remaining internal HTTP URLs.', (int)($fixed['total'] ?? 0), 'volixta-ssl-security-headers'),
                    (int)($fixed['total'] ?? 0)
                )
                : sprintf(
                    /* translators: 1: entries updated, 2: entries remaining */
                    __('Cleanup updated %1$d database entries. %2$d matching entries still require review.', 'volixta-ssl-security-headers'),
                    (int)($fixed['total'] ?? 0),
                    (int)$remaining['total']
                ),
        ]);
    } catch (Throwable $e) {
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 500);
    }
});


add_action('wp_ajax_volissam_check_dns_records', function () {
    if (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security()) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    try {
        $pending = function_exists('volissam_acme_dns_get_pending') ? volissam_acme_dns_get_pending() : [];
        if (empty($pending)) throw new RuntimeException(__('No pending DNS challenge was found.', 'volixta-ssl-security-headers'));
        $records = volissam_acme_dns_txt_records_ready($pending);
        $ready = ! empty($records);
        foreach ($records as $record) if (empty($record['found'])) $ready = false;
        wp_send_json_success(['records' => $records, 'ready' => $ready]);
    } catch (Throwable $e) {
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 500);
    }
});



/** Build a deterministic admin URL for interfaces that live in a sub-tab. */
function volissam_admin_page_url(string $fragment = '', array $args = []): string
{
    $url = menu_page_url('volixta-ssl-security-headers', false);
    if ($args) $url = add_query_arg($args, $url);
    if ($fragment !== '') $url .= '#' . ltrim($fragment, '#/');
    return $url;
}

add_action('admin_init', function () {
    if (! current_user_can('manage_options')) return;

    $volissam_post_action = isset($_POST['volissam_action']) ? sanitize_key(wp_unslash($_POST['volissam_action'])) : '';

    // Operations that can alter network/server state or expose private material
    // require network-level authority on Multisite, not just main-site manage_options.
    $volissam_server_actions = [
        'enable_hsts_preload_profile', 'complete_dns_certificate', 'cancel_dns_certificate',
        'create_htaccess_safety_backup', 'download_htaccess_safety_backup', 'delete_htaccess_safety_backup',
        'download_wpconfig_backup', 'save_acme_settings', 'save_panel_credentials',
        'issue_acme_certificate', 'install_acme_certificate', 'download_acme_storage', 'delete_acme_storage',
        'activate_wp_ssl', 'enable_https_redirect', 'disable_https_redirect',
        'apply_headers_hsts', 'remove_headers_hsts', 'save_custom_headers', 'save_csp_headers', 'reset_headers_defaults',
    ];
    if (in_array($volissam_post_action, $volissam_server_actions, true)
        && (! function_exists('volissam_can_manage_server_security') || ! volissam_can_manage_server_security())) {
        wp_die(esc_html__('This operation changes server-wide SSL or security configuration and requires Network Administrator permission on WordPress Multisite.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }

    if ($volissam_post_action === 'save_alert_settings') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            volissam_alert_save_settings(wp_unslash($_POST));
            volissam_set_flash('success', __('Alert preferences saved.', 'volixta-ssl-security-headers'));
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false) . '#ssl/certificate');
        exit;
    }

    if ($volissam_post_action === 'send_test_alert_email') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $sent = volissam_alert_send_test();
            volissam_set_flash(
                $sent ? 'success' : 'error',
                $sent
                    ? __('Test email handed to WordPress successfully. Check the saved notification inbox and your mail delivery configuration.', 'volixta-ssl-security-headers')
                    : __('WordPress could not hand off the test email. Review your site mail/SMTP configuration and try again.', 'volixta-ssl-security-headers')
            );
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false) . '#ssl/certificate');
        exit;
    }

    if ($volissam_post_action === 'enable_hsts_preload_profile') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('HSTS is disabled for local development environments.', 'volixta-ssl-security-headers'));
        } elseif (! volissam_has_valid_ssl() || ! volissam_wp_urls_are_https()) {
            volissam_set_flash('error', __('HSTS preload mode requires a valid certificate and WordPress HTTPS first.', 'volixta-ssl-security-headers'));
        } else {
            $cfg = volissam_get_headers_config();
            if (isset($cfg['Strict-Transport-Security'])) {
                $old_cfg = $cfg;
                $cfg['Strict-Transport-Security'] = ['enabled' => true, 'value' => 'max-age=31536000; includeSubDomains; preload'];
                update_option(VOLISSAM_OPT_HEADERS, $cfg, false);

                // If Volixta already manages an Apache/LiteSpeed header block,
                // update that exact managed block now so the dashboard cannot
                // report a preload-ready value that has not reached the server.
                $has_managed_block = volissam_htaccess_has_marker_text(VOLISSAM_MARKER);
                if ($has_managed_block && ! volissam_server_is_nginx()) {
                    $applied = volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($cfg));
                    if (! $applied) {
                        update_option(VOLISSAM_OPT_HEADERS, $old_cfg, false);
                        $err = volissam_pop_last_error();
                        volissam_set_flash('error', __('The HSTS profile was not changed because the managed server header block could not be updated safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false) . '#security/hsts');
                        exit;
                    }
                }
                volissam_set_flash('warning', $has_managed_block || (bool) get_option(VOLISSAM_OPT_HEADERS_ACTIVE, false)
                    ? __('The one-year HSTS profile was applied to Volixta’s active protection. Open Security Headers → HSTS after server/CDN caches update to verify the public response. Confirm every current and future subdomain supports HTTPS. Volixta does not submit your domain to the browser preload list.', 'volixta-ssl-security-headers')
                    : __('The one-year HSTS profile was saved. Apply Security Headers, then open Security Headers → HSTS after server/CDN caches update to verify the public response. Confirm every current and future subdomain supports HTTPS. Volixta does not submit your domain to the browser preload list.', 'volixta-ssl-security-headers'));
            }
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false) . '#security/hsts');
        exit;
    }

    if ($volissam_post_action === 'complete_dns_certificate') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $meta = volissam_acme_complete_dns_order();
            $status = (string) ($meta['install_status'] ?? '');
            $dns_message = substr($status, -10) === '-installed'
                ? __('DNS-01 validation completed. The certificate was issued, installed, and verified.', 'volixta-ssl-security-headers')
                : __('DNS-01 validation completed and the certificate was issued successfully.', 'volixta-ssl-security-headers');
            if (function_exists('volissam_acme_append_storage_warning')) $dns_message = volissam_acme_append_storage_warning($dns_message);
            volissam_set_flash('success', $dns_message);
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        $dns_files_ready = function_exists('volissam_acme_existing_certificate_ready')
            && volissam_acme_existing_certificate_ready('production');
        wp_safe_redirect(volissam_admin_page_url($dns_files_ready ? 'ssl/files' : 'ssl/letsencrypt'));
        exit;
    }

    if ($volissam_post_action === 'cancel_dns_certificate') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $acme_lock = '';
        try {
            $acme_lock = volissam_acme_acquire_lock();
            volissam_acme_dns_clear_pending();
            volissam_set_flash('success', __('Pending DNS-01 certificate request cleared.', 'volixta-ssl-security-headers'));
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        } finally {
            if ($acme_lock !== '') volissam_acme_release_lock($acme_lock);
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/letsencrypt'));
        exit;
    }

    if ($volissam_post_action === 'set_local_https_preference') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        if (! volissam_is_localhost()) {
            volissam_set_flash('error', __('Local HTTPS preferences are available only for local development sites.', 'volixta-ssl-security-headers'));
        } else {
            $volissam_local_choice = isset($_POST['local_https_choice']) ? sanitize_key(wp_unslash($_POST['local_https_choice'])) : '';
            if ($volissam_local_choice === 'skip') {
                update_option(VOLISSAM_OPT_LOCAL_HTTPS_SKIPPED, 1, false);
                volissam_set_flash('success', __('Local HTTPS was intentionally skipped for this development environment.', 'volixta-ssl-security-headers'));
            } elseif ($volissam_local_choice === 'configure') {
                delete_option(VOLISSAM_OPT_LOCAL_HTTPS_SKIPPED);
                volissam_set_flash('success', __('Local HTTPS is available again in the guided setup.', 'volixta-ssl-security-headers'));
            }
        }
        wp_safe_redirect(volissam_admin_page_url('setup'));
        exit;
    }

    if ($volissam_post_action === 'create_htaccess_safety_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $meta = volissam_create_htaccess_safety_backup();
            $when = ! empty($meta['created_at']) ? date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $meta['created_at']) : '';
            $message = sprintf(
                /* translators: %s: Optional formatted date and time when the .htaccess safety backup was created. */
                __('Safety backup created successfully%s. You can download it from Setup before making server changes.', 'volixta-ssl-security-headers'),
                $when ? ' — ' . $when : ''
            );
            $backup_warning = volissam_htaccess_backup_cleanup_warning($meta);
            if ($backup_warning !== '') $message .= ' ' . $backup_warning;
            volissam_set_flash('success', $message);
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(volissam_admin_page_url('setup'));
        exit;
    }

    if ($volissam_post_action === 'download_htaccess_safety_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        volissam_stream_htaccess_safety_backup();
    }

    if ($volissam_post_action === 'delete_htaccess_safety_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $ok = volissam_delete_htaccess_safety_backup();
        volissam_set_flash($ok ? 'success' : 'error', $ok
            ? __('Server-side .htaccess safety backup deleted.', 'volixta-ssl-security-headers')
            : __('Volixta could not safely delete the server-side .htaccess backup.', 'volixta-ssl-security-headers'));
        wp_safe_redirect(volissam_admin_page_url('setup'));
        exit;
    }

    if ($volissam_post_action === 'download_wpconfig_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        if (! function_exists('volissam_stream_wpconfig_download')) {
            wp_die(esc_html__('The wp-config.php download helper is unavailable.', 'volixta-ssl-security-headers'), '', ['response' => 500]);
        }
        volissam_stream_wpconfig_download();
    }

    // Save Let's Encrypt / ACME and hosting-integration settings. Secrets are encrypted before storage.
    if ($volissam_post_action === 'save_acme_settings') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            volissam_acme_save_settings(wp_unslash($_POST));
            volissam_set_flash('success', __('Certificate settings saved.', 'volixta-ssl-security-headers'));
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/letsencrypt'));
        exit;
    }

    // Save optional hosting control-panel credentials without touching ACME account settings.
    if ($volissam_post_action === 'save_panel_credentials') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $old_acme = get_option(VOLISSAM_OPT_ACME, null);
        $old_hosting = get_option(VOLISSAM_OPT_HOSTING, null);
        try {
            $post = wp_unslash($_POST);
            $panel = sanitize_key((string)($post['panel_type'] ?? ''));
            if ($panel === 'cpanel') {
                volissam_acme_save_cpanel_credentials($post);
            }
            volissam_hosting_save_panel_credentials($post);
            volissam_set_flash('success', __('Control-panel credentials saved securely.', 'volixta-ssl-security-headers'));
        } catch (Throwable $e) {
            // The cPanel token and generic hosting preferences live in two
            // options. Restore both snapshots if either validation/write fails.
            if ($old_acme === null) delete_option(VOLISSAM_OPT_ACME);
            else update_option(VOLISSAM_OPT_ACME, $old_acme, false);
            if ($old_hosting === null) delete_option(VOLISSAM_OPT_HOSTING);
            else update_option(VOLISSAM_OPT_HOSTING, $old_hosting, false);
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/letsencrypt'));
        exit;
    }

    // Request a Let's Encrypt certificate and optionally install it through a supported hosting integration.
    if ($volissam_post_action === 'issue_acme_certificate') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            // Save the visible settings first so issuance always uses exactly what the admin submitted.
            $saved_acme_settings = volissam_acme_save_settings(wp_unslash($_POST));
            $terms = isset($_POST['acme_terms_agreed']) && 1 === absint(wp_unslash($_POST['acme_terms_agreed']));
            if (($saved_acme_settings['challenge_mode'] ?? 'http-01') === 'dns-01') {
                $pending = volissam_acme_begin_dns_order($terms);
                $dns_record_count = count((array) ($pending['records'] ?? []));
                volissam_set_flash(
                    'info',
                    sprintf(
                        /* translators: %d: Number of DNS TXT records that must be published. */
                        _n('DNS-01 challenge created. Publish the %d TXT record shown in Let’s Encrypt, then click Verify DNS & Issue.', 'DNS-01 challenge created. Publish the %d TXT records shown in Let’s Encrypt, then click Verify DNS & Issue.', $dns_record_count, 'volixta-ssl-security-headers'),
                        $dns_record_count
                    ),
                    ['label' => __('Open DNS challenge', 'volixta-ssl-security-headers'), 'main' => 'ssl', 'sub' => 'letsencrypt']
                );
                wp_safe_redirect(volissam_admin_page_url('ssl/letsencrypt'));
                exit;
            }
            $auto_install_requested = function_exists('volissam_hosting_auto_install_enabled') && volissam_hosting_auto_install_enabled();
            $meta = volissam_acme_issue_certificate($terms, false);
            $install_status = (string)($meta['install_status'] ?? '');

            if (substr($install_status, -10) === '-installed' && strpos($install_status, 'repository-installed') === false) {
                // 'installed' is returned only after the hosting integration has accepted
                // the certificate and Volixta's public TLS fingerprint check matches it.
                volissam_set_flash(
                    'success',
                    volissam_acme_append_storage_warning(__('Let’s Encrypt certificate issued, installed automatically, and verified successfully.', 'volixta-ssl-security-headers')),
                    [
                        'label' => __('View Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif (strpos($install_status, 'plesk-repository-installed') !== false) {
                volissam_set_flash(
                    'warning',
                    volissam_acme_append_storage_warning(__('Certificate issued and uploaded automatically to Plesk. Plesk has not yet been confirmed as serving this certificate on port 443.', 'volixta-ssl-security-headers')),
                    [
                        'label' => __('Check Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif (substr($install_status, -19) === '-activation-pending') {
                volissam_set_flash(
                    'warning',
                    volissam_acme_append_storage_warning(__('Certificate issued and sent to the hosting panel. Volixta has not yet confirmed that the new certificate is being served on port 443.', 'volixta-ssl-security-headers')),
                    [
                        'label' => __('Check Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif ($install_status === 'staging-only') {
                volissam_set_flash('success', volissam_acme_append_storage_warning(__('Let’s Encrypt staging certificate issued successfully for testing. It was not installed on the live site.', 'volixta-ssl-security-headers')));
            } elseif ($install_status === 'manual' && ! $auto_install_requested) {
                volissam_set_flash(
                    'success',
                    volissam_acme_append_storage_warning(__('Let’s Encrypt certificate issued successfully. Install it manually from Files & Paths.', 'volixta-ssl-security-headers')),
                    [
                        'label' => __('Manual Installation', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'files',
                        'target' => 'ssl-files-installation',
                    ]
                );
            } else {
                // Fail closed: if automatic installation was requested, never present a
                // manual-success message unless the automatic step actually failed.
                volissam_set_flash(
                    'warning',
                    volissam_acme_append_storage_warning(__('Certificate issued, but the automatic installation result could not be confirmed. Review the certificate status before continuing.', 'volixta-ssl-security-headers')),
                    [
                        'label' => __('Review Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            }
        } catch (Throwable $e) {
            // ACME issuance is persisted before the optional hosting installation step.
            // If the certificate exists and the install status is "*-failed", present a
            // safe manual fallback instead of reporting the whole request as a total failure.
            $failed_meta = function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [];
            $failed_status = is_array($failed_meta) ? (string)($failed_meta['install_status'] ?? '') : '';
            $files_ready = function_exists('volissam_acme_existing_certificate_ready') && volissam_acme_existing_certificate_ready('production');
            if ($files_ready && substr($failed_status, -7) === '-failed') {
                $detail = sanitize_text_field((string)($failed_meta['last_error'] ?? $e->getMessage()));
                $message = __('Certificate issued successfully, but automatic hosting installation failed. Your certificate files are safe and can be installed manually.', 'volixta-ssl-security-headers');
                if ($detail !== '') {
                    $message .= ' ' . sprintf(
                        /* translators: %s: Error message returned by the hosting-panel certificate installation attempt. */
                        __('Installation error: %s', 'volixta-ssl-security-headers'),
                        $detail
                    );
                }
                if (function_exists('volissam_acme_append_storage_warning')) $message = volissam_acme_append_storage_warning($message);
                volissam_set_flash(
                    'warning',
                    $message,
                    [
                        'label' => __('Manual Installation', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'files',
                        'target' => 'ssl-files-installation',
                    ]
                );
            } else {
                $request_settings = function_exists('volissam_acme_get_settings') ? volissam_acme_get_settings() : [];
                $request_environment = (($request_settings['environment'] ?? 'production') === 'staging') ? 'staging' : 'production';
                $request_meta = function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta($request_environment) : [];
                $rate_limited_until = is_array($request_meta) ? (int) ($request_meta['rate_limited_until'] ?? 0) : 0;
                if ($rate_limited_until > time() && function_exists('volissam_acme_rate_limit_message')) {
                    $rate_message = volissam_acme_rate_limit_message($rate_limited_until);
                    volissam_set_flash('warning', $rate_message !== '' ? $rate_message : __('Let’s Encrypt certificate requests are temporarily limited for this domain.', 'volixta-ssl-security-headers'));
                } else {
                    volissam_set_flash('error', sanitize_text_field($e->getMessage()));
                }
            }
        }
        $issued_files_ready = function_exists('volissam_acme_existing_certificate_ready')
            && volissam_acme_existing_certificate_ready('production');
        wp_safe_redirect(volissam_admin_page_url($issued_files_ready ? 'ssl/files' : 'ssl/letsencrypt'));
        exit;
    }

    // Install a previously generated production certificate without issuing a new ACME order.
    if ($volissam_post_action === 'install_acme_certificate') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            // Install the already-generated certificate using settings already saved.
            // Do not revalidate unrelated ACME fields (such as account email) here.
            $installed_meta = volissam_acme_install_existing_certificate();
            $install_status = (string)($installed_meta['install_status'] ?? '');
            if (strpos($install_status, 'plesk-repository-installed') !== false) {
                volissam_set_flash('success', __('Certificate uploaded to the Plesk repository. Check/assign it in Plesk if the public TLS probe does not switch to the new certificate.', 'volixta-ssl-security-headers'));
            } elseif (substr($install_status, -19) === '-activation-pending') {
                volissam_set_flash('warning', __('The hosting panel accepted the existing certificate, but Volixta has not yet confirmed that the same certificate is being served on port 443.', 'volixta-ssl-security-headers'));
            } else {
                volissam_set_flash('success', __('Existing Let’s Encrypt certificate installed and verified on port 443 successfully.', 'volixta-ssl-security-headers'));
            }
        } catch (Throwable $e) {
            $meta = volissam_acme_get_meta('production');
            if (! empty($meta['last_success'])) {
                $hosting = function_exists('volissam_hosting_detect_provider') ? volissam_hosting_detect_provider() : ['id' => 'hosting'];
                $meta['install_status'] = sanitize_key((string)($hosting['id'] ?? 'hosting')) . '-failed';
                $meta['last_error'] = sanitize_text_field($e->getMessage());
                volissam_acme_update_meta('production', $meta);
            }
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/certificate'));
        exit;
    }


    // Download a ZIP of Volixta-managed SSL storage. This can contain private keys.
    if ($volissam_post_action === 'download_acme_storage') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $zip_path = '';
        $acme_lock = '';
        $cleanup_download = static function () use (&$zip_path, &$acme_lock): void {
            if ($zip_path !== '' && volissam_fs_is_file($zip_path)) {
                volissam_fs_delete($zip_path);
            }
            $zip_path = '';
            if ($acme_lock !== '' && function_exists('volissam_acme_release_lock')) {
                volissam_acme_release_lock($acme_lock);
            }
            $acme_lock = '';
        };
        // A fatal error after ZIP creation must not leave a private-key archive
        // or a stale certificate-operation lock behind.
        register_shutdown_function($cleanup_download);

        try {
            $acme_lock = volissam_acme_acquire_lock();
            $archive = volissam_acme_create_storage_zip();
            $zip_path = (string) ($archive['path'] ?? '');
            $filename = sanitize_file_name((string) ($archive['filename'] ?? 'volixta-ssl-storage.zip'));
            if ($zip_path === '' || ! volissam_fs_is_file($zip_path)) {
                throw new RuntimeException('The SSL storage ZIP could not be created.');
            }

            // Read a consistent snapshot while issuance/renewal is locked, then
            // remove the server-side archive before any bytes are streamed.
            $zip_contents = volissam_fs_get_contents($zip_path);
            if ($zip_contents === false) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException(__('The SSL storage ZIP could not be read.', 'volixta-ssl-security-headers'));
            }
            $content_length = strlen($zip_contents);
            $cleanup_download();

            while (ob_get_level()) {
                ob_end_clean();
            }
            nocache_headers();
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $filename . '"');
            header('Content-Length: ' . (string) $content_length);
            header('X-Content-Type-Options: nosniff');
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Binary ZIP bytes must be streamed unchanged.
            echo $zip_contents;
            exit;
        } catch (Throwable $e) {
            $cleanup_download();
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
            wp_safe_redirect(volissam_admin_page_url('ssl/files'));
            exit;
        }
    }


    // Delete Volixta-managed ACME certificate storage and reset its certificate metadata.
    if ($volissam_post_action === 'delete_acme_storage') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $acme_lock = '';
        try {
            $acme_lock = volissam_acme_acquire_lock();
            $result = volissam_acme_delete_storage();
            if (! empty($result['removed'])) {
                volissam_set_flash('success', __('SSL certificate storage and Volixta-managed certificate files were deleted successfully.', 'volixta-ssl-security-headers'));
            } else {
                volissam_set_flash('success', __('No Volixta SSL storage folder was present. Certificate metadata was cleared.', 'volixta-ssl-security-headers'));
            }
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        } finally {
            if ($acme_lock !== '') volissam_acme_release_lock($acme_lock);
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/files'));
        exit;
    }

    // Save custom headers. If Volixta already owns an Apache/LiteSpeed block,
    // update that exact block atomically or roll the option back.
    if ($volissam_post_action === 'save_custom_headers') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('Security Header configuration is disabled for local development environments.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('security/headers'));
            exit;
        }

        $old_cfg = volissam_get_headers_config();
        $cfg = volissam_sanitize_headers_config(wp_unslash($_POST));
        update_option(VOLISSAM_OPT_HEADERS, $cfg, false);

        $has_managed_block = volissam_htaccess_has_marker_text(VOLISSAM_MARKER);
        if ($has_managed_block && ! volissam_server_is_nginx()) {
            if (! volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($cfg))) {
                update_option(VOLISSAM_OPT_HEADERS, $old_cfg, false);
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('Header settings were not changed because the managed server block could not be updated safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                wp_safe_redirect(volissam_admin_page_url('security/headers'));
                exit;
            }
        }
            wp_safe_redirect(esc_url_raw(volissam_admin_page_url('security/headers', ['msg' => 'headers_saved'])));
        exit;
    }


    // Save only Content Security Policy headers without changing unrelated header settings.
    if ($volissam_post_action === 'save_csp_headers') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('Security Header configuration is disabled for local development environments.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('security/csp'));
            exit;
        }

        $cfg = volissam_get_headers_config();
        $old_cfg = $cfg;
        $input = wp_unslash($_POST);
        foreach (['Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'X-Content-Security-Policy'] as $name) {
            if (! isset($cfg[$name])) continue;
            $key = strtolower(str_replace([' ', '-', '_'], '', $name));
            $enabled = ! empty($input["enable_$key"]);
            $value = isset($input["value_$key"])
                ? sanitize_text_field((string) $input["value_$key"])
                : (string) ($cfg[$name]['value'] ?? '');
            $value = preg_replace('/[\r\n\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/', ' ', trim((string) $value));
            $value = substr((string) $value, 0, 4096);
            $cfg[$name] = ['enabled' => $enabled, 'value' => $value];
        }
        update_option(VOLISSAM_OPT_HEADERS, $cfg, false);
        $has_managed_block = volissam_htaccess_has_marker_text(VOLISSAM_MARKER);
        if ($has_managed_block && ! volissam_server_is_nginx()) {
            if (! volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($cfg))) {
                update_option(VOLISSAM_OPT_HEADERS, $old_cfg, false);
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('CSP settings were not changed because the managed server block could not be updated safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                wp_safe_redirect(volissam_admin_page_url('security/csp'));
                exit;
            }
        }
            wp_safe_redirect(esc_url_raw(volissam_admin_page_url('security/csp', ['msg' => 'headers_saved'])));
        exit;
    }

    // Reset headers to defaults. The default profile itself is intentionally
    // unchanged; when a managed server block exists, keep disk and option state
    // in sync or roll the reset back.
    if ($volissam_post_action === 'reset_headers_defaults') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('Security Header configuration is disabled for local development environments.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('security/headers'));
            exit;
        }

        $old_cfg = volissam_get_headers_config();
        $defaults = volissam_default_headers_config();
        update_option(VOLISSAM_OPT_HEADERS, $defaults, false);

        $has_managed_block = volissam_htaccess_has_marker_text(VOLISSAM_MARKER);
        if ($has_managed_block && ! volissam_server_is_nginx()) {
            if (! volissam_write_block(VOLISSAM_MARKER, volissam_build_headers_from_config($defaults))) {
                update_option(VOLISSAM_OPT_HEADERS, $old_cfg, false);
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('Header defaults were not restored because the managed server block could not be updated safely.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
                wp_safe_redirect(volissam_admin_page_url('security/headers'));
                exit;
            }
        }

        wp_safe_redirect(volissam_admin_page_url('security/headers', ['msg' => 'headers_reset']));
        exit;
    }



    // --- Enable / disable Live Mixed Content Fixer (non-destructive frontend output buffer)
    if (in_array($volissam_post_action, ['enable_live_mixed_fixer', 'disable_live_mixed_fixer'], true)) {
        check_admin_referer('volissam_action', 'volissam_nonce');
        $enable = $volissam_post_action === 'enable_live_mixed_fixer';

        if ($enable && function_exists('volissam_mcf_live_check')) {
            delete_transient('volissam_mcf_live_check');
            $frontend_check = volissam_mcf_live_check(true);
            $mixed_detected = !empty($frontend_check['secure_context'])
                && !empty($frontend_check['reachable'])
                && (int)($frontend_check['remaining'] ?? 0) > 0;

            if (!$mixed_detected) {
                volissam_set_flash(
                    'warning',
                    !empty($frontend_check['secure_context']) && !empty($frontend_check['reachable'])
                        ? __('Live Fixer was not enabled because Volixta did not detect mixed content on the rendered homepage.', 'volixta-ssl-security-headers')
                        : __('Live Fixer was not enabled because Volixta could not confirm mixed content on an HTTPS frontend.', 'volixta-ssl-security-headers')
                );
                wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
                exit;
            }
        }

        update_option(VOLISSAM_OPT_MCF_RUNTIME, $enable ? 1 : 0, false);
        delete_transient('volissam_mcf_live_check');
        // Verification after enabling is part of the explicit administrator action,
        // never an automatic request caused by opening the plugin screen.
        if ($enable && function_exists('volissam_mcf_live_check')) {
            volissam_mcf_live_check(true);
        }
        volissam_set_flash('success', $enable
            ? __('Live Mixed Content Fixer enabled. Volixta now repairs detected insecure resource URLs in rendered pages without changing the database.', 'volixta-ssl-security-headers')
            : __('Live Mixed Content Fixer disabled. Your database has not been changed.', 'volixta-ssl-security-headers'));
        wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
        exit;
    }

    // --- Scan Mixed Content (read-only)
    if ($volissam_post_action === 'scan_mixed') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (function_exists('wp_raise_memory_limit')) wp_raise_memory_limit('admin');
        volissam_maybe_extend_time(300);

        $res = volissam_mcf_store_last_scan(volissam_mcf_scan());

        volissam_set_flash('success', sprintf(
            /* translators: 1: number of posts, 2: number of post meta entries, 3: number of options, 4: total items */
            __('Scan complete. Relevant database entries found — Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
            (int)$res['posts'],
            (int)$res['postmeta'],
            (int)$res['options'],
            (int)$res['total']
        ));
        wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
        exit;
    }

    // --- Fix Mixed Content
    if ($volissam_post_action === 'fix_mixed') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $db_backup_confirmed = isset($_POST['volissam_db_backup_confirmed']) ? absint(wp_unslash($_POST['volissam_db_backup_confirmed'])) : 0;
        if (1 !== $db_backup_confirmed) {
            volissam_set_flash('error', __('Database cleanup blocked. Create a recent database backup and confirm that you have a restore point before running a permanent cleanup.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
            exit;
        }

        if (volissam_is_localhost() || ! volissam_has_valid_ssl()) {
            volissam_set_flash('error', __('Fix denied: requires a valid public SSL and is not allowed in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
            exit;
        }

        // Fail closed unless the administrator is cleaning the exact recent scan
        // they reviewed. The AJAX UI enforces the same policy.
        $last = get_option(VOLISSAM_OPT_MCF_LAST, ['total' => 0, 'ts' => 0]);
        $submitted_ts = isset($_POST['volissam_db_scan_ts']) ? absint(wp_unslash($_POST['volissam_db_scan_ts'])) : 0;
        $submitted_total = isset($_POST['volissam_db_expected_total']) ? absint(wp_unslash($_POST['volissam_db_expected_total'])) : -1;
        if (
            empty($last['total'])
            || empty($last['ts'])
            || $submitted_ts !== (int)$last['ts']
            || $submitted_total !== (int)$last['total']
            || (time() - (int)$last['ts']) > 15 * MINUTE_IN_SECONDS
        ) {
            volissam_set_flash('warning', __('The reviewed database scan is no longer current. Run Scan Again before permanent cleanup.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
            exit;
        }

        $fresh = volissam_mcf_scan();
        if (
            (int)$fresh['posts'] !== (int)$last['posts']
            || (int)$fresh['postmeta'] !== (int)$last['postmeta']
            || (int)$fresh['options'] !== (int)$last['options']
            || (int)$fresh['total'] !== (int)$last['total']
        ) {
            volissam_mcf_store_last_scan($fresh);
            volissam_set_flash('warning', __('The matching database entries changed since your last scan. Volixta refreshed the results and made no changes. Review them before cleaning.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
            exit;
        }

        if (function_exists('wp_raise_memory_limit')) wp_raise_memory_limit('admin');
        volissam_maybe_extend_time(180);

        $res = volissam_mcf_fix();
        $remaining = volissam_mcf_store_last_scan(volissam_mcf_scan());

        if ((int) $remaining['total'] === 0) {
            volissam_set_flash('success', sprintf(
                /* translators: 1: total database entries fixed */
                __('Mixed content cleanup complete. %1$s database entries were updated and a verification scan found no remaining internal HTTP URLs.', 'volixta-ssl-security-headers'),
                (int) $res['total']
            ));
        } else {
            volissam_set_flash('warning', sprintf(
                /* translators: 1: fixed entries, 2: remaining entries */
                __('Cleanup updated %1$s database entries, but %2$s matching entries still remain. Review the scan before running the fixer again.', 'volixta-ssl-security-headers'),
                (int) $res['total'],
                (int) $remaining['total']
            ));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/mixed'));
        exit;
    }


    // The rest of actions
    if ($volissam_post_action === '') return;
    check_admin_referer('volissam_action', 'volissam_nonce');
    $action = $volissam_post_action;

    if ($action === 'activate_wp_ssl') {
        $is_local = volissam_is_localhost();
        $targets_ok = true;
        $target_error = '';

        if (! $is_local) {
            $checked = [];
            foreach ([(string) home_url('/'), (string) site_url('/')] as $effective_url) {
                $endpoint = function_exists('volissam_https_endpoint_for_url')
                    ? volissam_https_endpoint_for_url($effective_url)
                    : ['host' => (string) wp_parse_url($effective_url, PHP_URL_HOST), 'port' => 443];
                $host = (string) ($endpoint['host'] ?? '');
                $port = (int) ($endpoint['port'] ?? 443);
                if ($host === '') {
                    $targets_ok = false;
                    $target_error = __('WordPress HTTPS was not activated because the configured Home or Site URL does not contain a valid hostname.', 'volixta-ssl-security-headers');
                    break;
                }
                $key = $host . ':' . $port;
                if (isset($checked[$key])) continue;
                $checked[$key] = true;

                $probe = function_exists('volissam_probe_ssl_host')
                    ? volissam_probe_ssl_host($host, $port)
                    : ['valid' => ($host === volissam_home_host() && volissam_has_valid_ssl()), 'error' => 'TLS verification unavailable.'];
                if (empty($probe['valid'])) {
                    $targets_ok = false;
                    $target_error = sprintf(
                        /* translators: 1: hostname, 2: TLS port, 3: verification error */
                        __('WordPress HTTPS was not activated because %1$s:%2$d does not currently present a valid trusted certificate. %3$s', 'volixta-ssl-security-headers'),
                        $host,
                        $port,
                        sanitize_text_field((string) ($probe['error'] ?? ''))
                    );
                    break;
                }
            }
        }

        if ($is_local || $targets_ok) {
            $home    = (string) get_option('home');
            $siteurl = (string) get_option('siteurl');
            $h2 = preg_replace('#^http://#i', 'https://', $home);
            $s2 = preg_replace('#^http://#i', 'https://', $siteurl);
            $home_changed = is_string($h2) && $h2 !== $home;
            $site_changed = is_string($s2) && $s2 !== $siteurl;
            if ($home_changed) update_option('home', $h2);
            if ($site_changed) update_option('siteurl', $s2);

            if (volissam_wp_urls_are_https()) {
                wp_safe_redirect(esc_url_raw(volissam_admin_page_url('ssl/setup', ['msg' => 'wp_ssl_ok'])));
            } else {
                // Constants/filters may override the database. Roll back our own
                // option writes so a failed activation does not leave hidden state.
                if ($home_changed) update_option('home', $home);
                if ($site_changed) update_option('siteurl', $siteurl);
                volissam_set_flash('error', __('WordPress still reports an HTTP Home or Site URL. Check WP_HOME/WP_SITEURL constants or URL filters before enabling the redirect.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
            }
        } else {
            if ($target_error !== '') volissam_set_flash('error', $target_error);
            wp_safe_redirect(esc_url_raw(volissam_admin_page_url('ssl/setup', ['msg' => 'wp_ssl_denied'])));
        }
        exit;
    }

    if ($action === 'enable_https_redirect') {
        if (!volissam_can_write_htaccess_here()) {
            volissam_set_flash('error', __('Multisite: only the main site can modify .htaccess.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
            exit;
        }

        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Redirect is not available in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
            exit;
        }
        if (! volissam_has_valid_ssl() && ! volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Redirect denied: no valid public SSL detected.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
            exit;
        }

        [$can_ht] = volissam_can_htaccess_redirect();
        $ok_ht = false;
        if ($can_ht) {
            $ok_ht = volissam_write_block(VOLISSAM_REDIRECT_MARKER, volissam_redirect_block());
        }
        if ($ok_ht) {
            delete_option(VOLISSAM_OPT_PHP_REDIRECT);
            volissam_set_flash('success', __('✅ HTTPS 301 redirect enabled via .htaccess (backup created).', 'volixta-ssl-security-headers'));
        } else {
            // fallback PHP
            update_option(VOLISSAM_OPT_PHP_REDIRECT, true, false);
            $err = volissam_pop_last_error();
            volissam_set_flash('success', __('✅ HTTPS redirect enabled via PHP fallback.', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
        exit;
    }


    if ($action === 'disable_https_redirect') {
        $ok_ht = volissam_remove_block(VOLISSAM_REDIRECT_MARKER);
        delete_option(VOLISSAM_OPT_PHP_REDIRECT);
        if ($ok_ht) {
            volissam_set_flash('success', __('✅ HTTPS redirect disabled.', 'volixta-ssl-security-headers'));
        } else {
            $err = volissam_pop_last_error();
            volissam_set_flash('error', __('❌ Failed disabling redirect (permissions?).', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
        }
        wp_safe_redirect(volissam_admin_page_url('ssl/setup'));
        exit;
    }


    if ($action === 'apply_headers_hsts') {
        $is_local = volissam_is_localhost();
        if ($is_local) {
            volissam_set_flash('error', __('Security Headers cannot be applied in local development mode. Apply them on a public or staging site instead.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('security/headers'));
            exit;
        }
        if (! volissam_has_valid_ssl()) {
            volissam_set_flash('error', __('❌ Denied: no valid public SSL.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(volissam_admin_page_url('security/headers'));
            exit;
        }

        if (! volissam_headers_are_applied() && function_exists('volissam_detect_external_security_headers')) {
            volissam_detect_external_security_headers();
        }
        $cfg = volissam_get_headers_config();
        $use_runtime = volissam_server_is_nginx() || ! volissam_htaccess_writable_or_creatable();

        if (! $use_runtime && volissam_can_write_htaccess_here()) {
            $lines = volissam_build_headers_from_config($cfg);
            $ok = volissam_write_block(VOLISSAM_MARKER, $lines);
            if ($ok) {
                update_option(VOLISSAM_OPT_HEADERS_ACTIVE, true, false);
                volissam_set_flash('success', __('✅ Security Headers applied through .htaccess (backup created).', 'volixta-ssl-security-headers'));
            } else {
                $err = volissam_pop_last_error();
                volissam_set_flash('error', __('❌ Failed writing headers (permissions?).', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
            }
        } else {
            // Nginx and restricted Apache environments: protect WordPress/PHP responses.
            update_option(VOLISSAM_OPT_HEADERS_ACTIVE, true, false);
            volissam_set_flash('success', __('✅ Security Headers enabled for WordPress responses through the PHP runtime.', 'volixta-ssl-security-headers'));
        }
        wp_safe_redirect(volissam_admin_page_url('security/headers'));
        exit;
    }


    if ($action === 'remove_headers_hsts') {
        $has_block = ! empty(volissam_extract_block(VOLISSAM_MARKER));
        $ok = $has_block ? volissam_remove_block(VOLISSAM_MARKER) : true;
        if ($ok) {
            delete_option(VOLISSAM_OPT_HEADERS_ACTIVE);
            if (defined('VOLISSAM_OPT_EXTERNAL_HEADERS')) delete_option(VOLISSAM_OPT_EXTERNAL_HEADERS);
            volissam_set_flash('success', __('✅ Security Headers removed.', 'volixta-ssl-security-headers'));
        } else {
            $err = volissam_pop_last_error();
            volissam_set_flash('error', __('❌ Failed removing headers (permissions?).', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
        }
        wp_safe_redirect(volissam_admin_page_url('security/headers'));
        exit;
    }
});

/** -----------------------------
 * Admin page (view)
 * ----------------------------- */
function volissam_render_admin_page()
{
    if (! current_user_can('manage_options')) {
        wp_die(esc_html__('You are not allowed to access this page.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }
    $server_sw = volissam_server_software();

    // Valeurs "scan_*" et "fix_*" pour l'affichage des messages (lecture non-sensible).
    $scan_posts = volissam_get_qs_int('scan_posts');
    $scan_meta  = volissam_get_qs_int('scan_meta');
    $scan_opts  = volissam_get_qs_int('scan_opts');
    $scan_total = volissam_get_qs_int('scan_total');

    $fix_posts  = volissam_get_qs_int('fix_posts');
    $fix_meta   = volissam_get_qs_int('fix_meta');
    $fix_opts   = volissam_get_qs_int('fix_opts');
    $fix_total  = volissam_get_qs_int('fix_total');

    $state = [
        'host'           => volissam_current_host(),
        'isLocal'        => volissam_is_localhost(),
        'httpsRequest'   => volissam_request_is_https(),
        'sslValid'       => volissam_has_valid_ssl(),
        'sslInfo'        => volissam_get_ssl_info(),
        'wpHttps'        => volissam_wp_urls_are_https(),
        'phpRedirectOn'  => (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false),

        // 👇 Infos serveur correctement nettoyées
        'server'         => function_exists('volissam_server_signature') ? volissam_server_signature() : $server_sw,
        'isApache'       => function_exists('volissam_server_is_apache') ? volissam_server_is_apache() : (strpos(strtolower($server_sw), 'apache') !== false),
        'isNginx'        => function_exists('volissam_server_is_nginx')  ? volissam_server_is_nginx()  : (strpos(strtolower($server_sw), 'nginx') !== false || strpos(strtolower($server_sw), 'openresty') !== false),

        'mrAvail'        => volissam_has_mod_rewrite(),
        'htWritable'     => volissam_htaccess_writable_or_creatable(),
        'htHeaders'      => volissam_headers_are_applied(),
        'htRedirect'     => volissam_redirect_htaccess_matches_config(),
        'headersConfig'  => volissam_get_headers_config(),
        'secureCookies'  => function_exists('volissam_secure_cookie_status') ? volissam_secure_cookie_status() : [],
        'acmeSettings'    => function_exists('volissam_acme_get_public_settings') ? volissam_acme_get_public_settings() : [],
        'acmeMeta'        => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [],
        'acmeStagingMeta' => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('staging') : [],
        'acmeHost'        => function_exists('volissam_acme_canonical_host') ? volissam_acme_canonical_host() : '',
        'hstsStatus'      => function_exists('volissam_hsts_status') ? volissam_hsts_status() : [],
        'alertSettings'   => function_exists('volissam_alert_get_settings') ? volissam_alert_get_settings() : [],
        'dnsPending'      => function_exists('volissam_acme_dns_get_pending') ? volissam_acme_dns_get_pending() : [],
    ];

    $messages = [
        // SSL / redirect / headers
        'wp_ssl_ok'            => ['success', __('✅ WordPress URLs switched to HTTPS.', 'volixta-ssl-security-headers')],
        'wp_ssl_denied'        => ['error',   __('❌ Could not activate SSL: no valid certificate (or not allowed here).', 'volixta-ssl-security-headers')],
        'redir_htaccess'       => ['success', __('✅ HTTPS 301 redirect enabled via .htaccess (backup created).', 'volixta-ssl-security-headers')],
        'redir_php'            => ['success', __('✅ HTTPS redirect enabled via PHP fallback.', 'volixta-ssl-security-headers')],
        'redir_denied_local'   => ['error',   __('❌ Redirect is not available in local mode.', 'volixta-ssl-security-headers')],
        'redir_denied_ssl'     => ['error',   __('❌ Redirect denied: no valid public SSL detected.', 'volixta-ssl-security-headers')],
        'redir_disabled'       => ['success', __('✅ HTTPS redirect disabled.', 'volixta-ssl-security-headers')],
        'redir_disable_fail'   => ['error',   __('❌ Failed disabling redirect (permissions?).', 'volixta-ssl-security-headers')],
        'headers_ok'           => ['success', __('✅ Security Headers applied (backup created).', 'volixta-ssl-security-headers')],
        'headers_fail'         => ['error',   __('❌ Failed writing headers (permissions?).', 'volixta-ssl-security-headers')],
        'headers_denied_local' => ['error',   __('❌ Not allowed in local mode.', 'volixta-ssl-security-headers')],
        'headers_denied_ssl'   => ['error',   __('❌ Denied: no valid public SSL.', 'volixta-ssl-security-headers')],
        'headers_removed'      => ['success', __('✅ Security Headers removed.', 'volixta-ssl-security-headers')],
        'headers_remove_fail'  => ['error',   __('❌ Failed removing headers (permissions?).', 'volixta-ssl-security-headers')],
        'headers_saved'        => ['success', __('✅ Custom headers saved (not yet applied).', 'volixta-ssl-security-headers')],
        'headers_reset'        => ['success', __('All headers were reset to their safe default values. Click Apply Security Headers to make the defaults active on the server.', 'volixta-ssl-security-headers')],

        // Mixed content (utilise les entiers déjà lus et castés)
        'scan_ok' => [
            'success',
            sprintf(
                /* translators: 1: Number of posts scanned, 2: Number of post meta entries scanned, 3: Number of options scanned, 4: Total number of items scanned */
                __('Scan complete. Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
                (int) $scan_posts,
                (int) $scan_meta,
                (int) $scan_opts,
                (int) $scan_total
            ),
        ],
        'fix_ok' => [
            'success',
            sprintf(
                /* translators: 1: Number of posts fixed, 2: Number of post meta entries fixed, 3: Number of options fixed, 4: Total number of items fixed */
                __('Mixed content fixed. Updated — Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
                (int) $fix_posts,
                (int) $fix_meta,
                (int) $fix_opts,
                (int) $fix_total
            ),
        ],
        'fix_denied' => ['error', __('Fix denied: requires a valid public SSL and is not allowed in local mode.', 'volixta-ssl-security-headers')],
    ];

    $state['mcf'] = get_option(VOLISSAM_OPT_MCF_LAST, ['posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0, 'ts' => 0]);

    // 1) Priorité au flash (actions récentes via POST + redirect)
    $flash = volissam_get_flash();
    if ($flash && isset($flash['type'], $flash['text'])) {
        $type = in_array($flash['type'], ['success', 'error', 'warning', 'info'], true) ? $flash['type'] : 'info';
        $state['notice'] = [$type, $flash['text']];
        if (!empty($flash['action']) && is_array($flash['action'])) {
            $state['noticeAction'] = $flash['action'];
        }
    } else {
        // 2) Rétrocompat via query-string ?msg=...
        /* phpcs:ignore WordPress.Security.NonceVerification.Recommended */
        $msg = isset($_GET['msg']) ? sanitize_text_field(wp_unslash($_GET['msg'])) : '';

        // (optionnel) whitelist pour être encore plus strict
        $allowed_msgs = array_keys($messages);
        if ($msg && ! in_array($msg, $allowed_msgs, true)) {
            $msg = '';
        }

        $state['notice'] = ($msg && isset($messages[$msg])) ? $messages[$msg] : null;
    }

    $view = plugin_dir_path(__FILE__) . 'views/admin-page.php';
    if (file_exists($view)) {
        include $view;
    } else {
        echo '<div class="wrap"><h1>' . esc_html__('Volixta Security Headers', 'volixta-ssl-security-headers') . '</h1><p>' . esc_html__('Missing view file.', 'volixta-ssl-security-headers') . '</p></div>';
    }
}


add_action('admin_enqueue_scripts', ['Volissam_Setup_Wizard', 'enqueue']);
add_filter('admin_body_class', ['Volissam_Setup_Wizard', 'admin_body_class']);
add_action('admin_head', ['Volissam_Setup_Wizard', 'suppress_external_notices'], PHP_INT_MAX);
add_action('admin_init', ['Volissam_Setup_Wizard', 'handle_request'], 5);
add_action('admin_init', ['Volissam_Setup_Wizard', 'maybe_redirect'], 20);

/** -----------------------------
 * Deactivation: stop active protections while preserving certificate data
 * ----------------------------- */
function volissam_activate_plugin($network_wide = false)
{
    $schedule_site = static function (): void {
        $stored_version = (string) get_option(VOLISSAM_OPT_PLUGIN_VERSION, '');
        if ($stored_version === '') {
            $inferred = volissam_infer_previous_version();
            $has_wizard_state = $inferred !== '1.4.0';
            if ($has_wizard_state || volissam_has_legacy_install_state()) {
                volissam_upgrade_site($inferred);
            } else {
                // Brand-new installation: record the version before deciding
                // whether the one-time onboarding should be offered.
                update_option(VOLISSAM_OPT_PLUGIN_VERSION, VOLISSAM_VERSION, false);
            }
        } elseif (version_compare($stored_version, VOLISSAM_VERSION, '<')) {
            volissam_upgrade_site($stored_version);
        }

        // The guided wizard performs server-wide SSL operations. On Multisite it
        // belongs only to the main site / Network Administrator context. Legacy
        // upgrades are marked as seen above, so they are never redirected into it.
        if (is_multisite() && ! is_main_site()) {
            delete_option('volissam_setup_wizard_pending');
        } elseif (! get_option('volissam_setup_completed', false) && ! get_option('volissam_setup_wizard_seen', false)) {
            update_option('volissam_setup_wizard_pending', 1, false);
        } else {
            delete_option('volissam_setup_wizard_pending');
        }

        if (function_exists('volissam_acme_schedule_cron')) {
            volissam_acme_schedule_cron();
        }
        if (function_exists('volissam_notification_schedule') && function_exists('volissam_alert_get_settings')) {
            $volissam_activation_alerts = volissam_alert_get_settings();
            if (! empty($volissam_activation_alerts['enabled'])) volissam_notification_schedule();
        }
    };

    if (is_multisite() && $network_wide) {
        $page = 1;
        do {
            $ids = get_sites([
                'fields' => 'ids',
                'number' => 200,
                'offset' => ($page - 1) * 200,
            ]);
            foreach ($ids as $blog_id) {
                switch_to_blog($blog_id);
                $schedule_site();
                restore_current_blog();
            }
            $page++;
        } while (! empty($ids) && count($ids) === 200);
        update_site_option(VOLISSAM_OPT_NETWORK_VERSION, VOLISSAM_VERSION);
    } else {
        $schedule_site();
    }
}
register_activation_hook(__FILE__, 'volissam_activate_plugin');

function volissam_deactivate_plugin($network_deactivating = false)
{
    // Server-level markers are shared by the installation. On Multisite, a
    // site Administrator may be allowed to deactivate a site-activated plugin
    // but must never gain authority to edit the shared .htaccess/wp-config.php.
    $can_cleanup_server = ! is_multisite()
        || (bool) $network_deactivating
        || (function_exists('volissam_can_manage_server_security') && volissam_can_manage_server_security());

    $redirect_removed = false;
    $headers_removed  = false;
    if ($can_cleanup_server && (! is_multisite() || $network_deactivating || is_main_site())) {
        $redirect_removed = volissam_remove_block(VOLISSAM_REDIRECT_MARKER);
        $headers_removed  = volissam_remove_block(VOLISSAM_MARKER);

        // A wp-config.php marker continues running even while the plugin is inactive,
        // so remove it with the same atomic fail-closed helper used by the settings UI.
        if (function_exists('volissam_wpconfig_disable_secure_cookies')) {
            volissam_wpconfig_disable_secure_cookies();
        }
    }

    $persistent_cookie_block = function_exists('volissam_wpconfig_secure_cookie_block_present')
        && volissam_wpconfig_secure_cookie_block_present();

    $cleanup_site = static function () use ($persistent_cookie_block, $redirect_removed, $headers_removed): void {
        // Clear runtime activation flags only after the corresponding persistent
        // server block was actually removed. If a protected file could not be
        // changed safely, preserve state so reactivation reflects reality.
        if ($redirect_removed || empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER))) {
            delete_option(VOLISSAM_OPT_PHP_REDIRECT);
        }
        if ($headers_removed || empty(volissam_extract_block(VOLISSAM_MARKER))) {
            delete_option(VOLISSAM_OPT_HEADERS_ACTIVE);
        }
        if (! $persistent_cookie_block) delete_option(VOLISSAM_OPT_SECURE_COOKIES);
        if (function_exists('volissam_acme_clear_cron')) volissam_acme_clear_cron();
        if (function_exists('volissam_notification_clear_schedule')) volissam_notification_clear_schedule();
        if (defined('VOLISSAM_OPT_NOTIFICATION_BASELINE')) delete_option(VOLISSAM_OPT_NOTIFICATION_BASELINE);
    };

    if (is_multisite() && $network_deactivating) {
        $page = 1;
        do {
            $ids = get_sites([
                'fields' => 'ids',
                'number' => 200,
                'offset' => ($page - 1) * 200,
            ]);
            foreach ($ids as $blog_id) {
                switch_to_blog($blog_id);
                $cleanup_site();
                restore_current_blog();
            }
            $page++;
        } while (! empty($ids) && count($ids) === 200);
    } else {
        $cleanup_site();
    }
    // Keep certificate settings and generated files on deactivation so renewal can resume after reactivation.
}
register_deactivation_hook(__FILE__, 'volissam_deactivate_plugin');
