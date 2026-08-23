<?php

/**
 * Plugin Name: Volixta SSL & Security Headers
 * Description: Activate SSL/HTTPS, apply modern Security Headers (incl. HSTS), secure cookies, and fix mixed content — simple & safe.
 * Version: 1.3.4
 * Author: HELLO SITE LLC
 * Author URI: https://www.agence-hello-site.com/
 * Text Domain: volixta-ssl-security-headers
 * Domain Path: /languages
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Requires at least: 5.8
 * Tested up to: 7.1
 * Requires PHP: 7.4
 */

if (! defined('ABSPATH')) exit;

define('VOLISSAM_VERSION', '1.3.4');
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
define('VOLISSAM_OPT_CSP_REPORTING', 'volissam_csp_reporting_enabled');
define('VOLISSAM_OPT_CSP_REPORTS', 'volissam_csp_violation_reports');
define('VOLISSAM_WPCONFIG_COOKIE_MARKER', 'Volixta Secure Cookie Protection');

require_once plugin_dir_path(__FILE__) . 'includes/helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/fs-helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/browser-security.php';
require_once plugin_dir_path(__FILE__) . 'includes/acme.php';
require_once plugin_dir_path(__FILE__) . 'includes/hosting-integrations.php';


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
 * Retourne true si l'endpoint REST /wp/v2/users est publiquement listable (visiteur non loggé).
 */
function volissam_rest_users_publicly_listable(): bool
{
    $cached = get_transient('volissam_rest_users_public');
    if ($cached === '1') return true;
    if ($cached === '0') return false;
    // Teste vraiment l’URL publique, sans auth.
    $url  = home_url('/wp-json/wp/v2/users?per_page=1&_fields=id');
    $args = [
        'timeout'     => 5,
        'redirection' => 2,
        'headers'     => ['Accept' => 'application/json'],
        // 'sslverify' => false, // inutile sauf environnements très exotiques
    ];
    $res = wp_safe_remote_get($url, $args);

    if (!is_wp_error($res)) {
        $code = (int) wp_remote_retrieve_response_code($res);

        // 401/403/404 => non listable publiquement
        if (in_array($code, [401, 403, 404], true)) {
            set_transient('volissam_rest_users_public', '0', 5 * MINUTE_IN_SECONDS);
            return false;
        }

        if ($code === 200) {
            $body = wp_remote_retrieve_body($res);
            $json = json_decode($body, true);

            // Si c'est un tableau d'objets utilisateurs => public
            if (is_array($json) && isset($json[0]) && is_array($json[0]) && array_key_exists('id', $json[0])) {
                set_transient('volissam_rest_users_public', '1', 5 * MINUTE_IN_SECONDS);
                return true;
            }

            // Certaines réponses 200 peuvent être des erreurs JSON stylées : on reste prudent
            if (is_array($json) && isset($json['code'])) {
                set_transient('volissam_rest_users_public', '0', 5 * MINUTE_IN_SECONDS);
                return false;
            }

            // Cas ambigu mais 200: on considère public
            set_transient('volissam_rest_users_public', '1', 5 * MINUTE_IN_SECONDS);
            return true;
        }
    }

    // En cas d’erreur réseau, on retombe sur l’heuristique interne (facultatif)
    if (! class_exists('WP_REST_Server')) {
        require_once ABSPATH . 'wp-includes/rest-api.php';
        rest_get_server();
    }
    $server = rest_get_server();
    if (!$server) return false;

    $endpoints = $server->get_routes();
    if (isset($endpoints['/wp/v2/users']) && is_array($endpoints['/wp/v2/users'])) {
        foreach ($endpoints['/wp/v2/users'] as $handler) {
            if (!empty($handler['permission_callback']) && is_callable($handler['permission_callback'])) {
                try {
                    $req = class_exists('WP_REST_Request') ? new WP_REST_Request('GET', '/wp/v2/users') : null;
                    $allowed = $req ? (bool) call_user_func($handler['permission_callback'], $req)
                        : (bool) call_user_func($handler['permission_callback']);
                    if ($allowed) return true;
                } catch (\Throwable $e) { /* ignore */
                }
            }
        }
    }
    return false;
}


/**
 * Runtime headers (for Nginx/other) — applied on each response.
 * Respecte la config sauvegardée, et évite HSTS si pas HTTPS.
 * On n’envoie rien si le bloc .htaccess d’headers est présent sur Apache
 * (pour éviter les duplicats).
 */
function volissam_headers_are_applied(): bool
{
    // Existing .htaccess blocks remain authoritative for upgrades from older versions.
    if (! empty(volissam_extract_block(VOLISSAM_MARKER))) {
        return true;
    }
    return (bool) get_option(VOLISSAM_OPT_HEADERS_ACTIVE, false);
}

add_action('send_headers', function () {
    // Never emit CSP/HSTS merely because values are configured. Activation must
    // be an explicit administrator action. This prevents accidental HSTS rollout.
    if (! (bool) get_option(VOLISSAM_OPT_HEADERS_ACTIVE, false)) {
        return;
    }

    $has_ht_block = ! empty(volissam_extract_block(VOLISSAM_MARKER));
    if ($has_ht_block) {
        // Apache/LiteSpeed is already applying the persisted block. Avoid duplicates.
        return;
    }

    $cfg = volissam_get_headers_config();
    $https = volissam_request_is_https();

    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;

        $val = (string) ($row['value'] ?? '');
        if (function_exists('volissam_effective_header_value')) {
            $val = volissam_effective_header_value($name, $val);
        }
        if ($val === '') continue;

        if ($name === 'Strict-Transport-Security' && !$https) continue;
        if (in_array($name, ['Content-Security-Policy', 'Content-Security-Policy-Report-Only'], true) && !$https) continue;

        header(sprintf('%s: %s', $name, $val), true);
    }

    if (function_exists('volissam_reporting_endpoints_header_value')) {
        $reporting = volissam_reporting_endpoints_header_value();
        if ($reporting !== '') {
            header('Reporting-Endpoints: ' . $reporting, true);
        }
    }
}, 11);




/** -----------------------------
 * Filesystem / .htaccess
 * ----------------------------- */

function volissam_htaccess_path(): string
{
    if (! function_exists('get_home_path')) require_once ABSPATH . 'wp-admin/includes/file.php';
    return trailingslashit(get_home_path()) . '.htaccess';
}

function volissam_htaccess_backup_storage_dir(): ?string
{
    $htaccess = volissam_htaccess_path();
    $docroot  = dirname($htaccess);
    $parent   = dirname($docroot);

    $candidates = [];
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $candidates[] = trailingslashit($parent) . '.volixta-backups';
    }
    $candidates[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';

    foreach (array_unique($candidates) as $dir) {
        if (is_link($dir)) continue;
        if (! is_dir($dir) && ! wp_mkdir_p($dir)) continue;
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) continue;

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
    $written = volissam_fs_put_contents($backup, $contents, 0600);
    if (! $written) {
        if (is_file($backup)) wp_delete_file($backup);
        return null;
    }
    volissam_fs_chmod($backup, 0600);
    $copy = volissam_fs_get_contents($backup);
    if ($copy === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $copy))) {
        wp_delete_file($backup);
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

    $written = volissam_fs_put_contents($backup, $contents, 0600);
    if (! $written) {
        if (is_file($backup)) wp_delete_file($backup);
        throw new RuntimeException('Volixta could not write the safety backup.');
    }
    volissam_fs_chmod($backup, 0600);
    $backup_copy = volissam_fs_get_contents($backup);
    if ($backup_copy === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $backup_copy))) {
        wp_delete_file($backup);
        throw new RuntimeException('The .htaccess safety backup could not be verified. The original file was not changed.');
    }

    $meta = [
        'path'          => $backup,
        'created_at'    => time(),
        'original_path' => $file,
        'sha256'        => hash('sha256', $contents),
        'size'          => strlen($contents),
    ];
    update_option(VOLISSAM_OPT_HTACCESS_SAFETY, $meta, false);
    volissam_prune_htaccess_backups('htaccess-safety-', 3);
    return $meta;
}

function volissam_get_htaccess_safety_backup(): array
{
    $meta = get_option(VOLISSAM_OPT_HTACCESS_SAFETY, []);
    if (! is_array($meta) || empty($meta['path'])) return [];

    $path = (string) $meta['path'];
    $dir  = volissam_htaccess_backup_storage_dir();
    $real = realpath($path);
    $root = $dir !== null ? realpath($dir) : false;
    if (! $real || ! $root || is_link($real) || ! is_file($real) || ! is_readable($real)
        || strpos(wp_normalize_path($real), trailingslashit(wp_normalize_path($root))) !== 0) {
        return [];
    }
    $meta['path'] = $real;
    return $meta;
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
    if (volissam_fs_exists($tmp)) {
        volissam_fs_delete($tmp);
    }

    $mode = $existed ? (@fileperms($file) & 0777) : 0644;
    if (! $mode) $mode = 0644;

    if (! volissam_fs_put_contents($tmp, $replacement, $mode)) {
        volissam_fs_delete($tmp);
        volissam_set_last_error('Could not write the temporary .htaccess file. No changes were made.');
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

    if (! volissam_fs_move($tmp, $file, true)) {
        volissam_fs_delete($tmp);
        volissam_set_last_error('The .htaccess replacement failed on this hosting. The original file was left untouched.');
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
            // Strong invariant: removing the Volixta block from the proposed file
            // must yield exactly the same unrelated bytes as before.
            if ($prefix . $suffix !== substr($original, 0, (int) $loc['start']) . substr($original, (int) $loc['end'])) {
                volissam_set_last_error('Unrelated .htaccess content verification failed. No changes were made.');
                return false;
            }
        } else {
            // Append only; never normalize/truncate/reformat pre-existing content.
            $separator = ($original === '' || preg_match('/(?:\r\n|\r|\n)$/', $original)) ? '' : $eol;
            $replacement = $original . $separator . $block;
            if (substr($replacement, 0, strlen($original)) !== $original) {
                volissam_set_last_error('Unrelated .htaccess content verification failed. No changes were made.');
                return false;
            }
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
        if ($replacement !== $prefix . $suffix) {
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
        'Content-Security-Policy-Report-Only'       => ['enabled' => false, 'value' => function_exists('volissam_default_csp_report_only_policy') ? volissam_default_csp_report_only_policy() : "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"],
        'X-Content-Security-Policy'                 => ['enabled' => true,  'value' => "default-src 'self'; img-src *; media-src * data:;"],

        // Permissions & Referrer
        'Permissions-Policy'                        => ['enabled' => true,  'value' => "accelerometer=(), autoplay=(), camera=(), cross-origin-isolated=(), display-capture=(self), encrypted-media=(), fullscreen=*, geolocation=(self), gyroscope=(), keyboard-map=(), magnetometer=(), microphone=(), midi=(), payment=*, picture-in-picture=*, publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=*, usb=(), xr-spatial-tracking=(), gamepad=(), serial=()"],
        'Referrer-Policy'                           => ['enabled' => true,  'value' => 'strict-origin-when-cross-origin'],

        // Cross-Origin isolation
        'Cross-Origin-Opener-Policy'                => ['enabled' => true,  'value' => 'unsafe-none'],
        'Cross-Origin-Opener-Policy-Report-Only'    => ['enabled' => true,  'value' => "unsafe-none; report-to='default'"],
        'Cross-Origin-Embedder-Policy'              => ['enabled' => true,  'value' => "unsafe-none; report-to='default'"],
        'Cross-Origin-Embedder-Policy-Report-Only'  => ['enabled' => true,  'value' => "unsafe-none; report-to='default'"],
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
    foreach ($defaults as $k => $def) {
        if (!isset($stored[$k]) || !is_array($stored[$k])) {
            $stored[$k] = $def;
        } else {
            $stored[$k]['enabled'] = isset($stored[$k]['enabled']) ? (bool)$stored[$k]['enabled'] : $def['enabled'];
            $stored[$k]['value']   = isset($stored[$k]['value'])   ? (string)$stored[$k]['value']   : $def['value'];
        }
    }
    return $stored;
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

        // Defense in depth: skip HSTS if not on HTTPS
        if ($name === 'Strict-Transport-Security' && ! $https) {
            continue;
        }

        $val = (string) $row['value'];
        if (function_exists('volissam_effective_header_value')) {
            $val = volissam_effective_header_value($name, $val);
        }
        if ($val === '') continue;
        $lines[] = 'Header set ' . $name . ' "' . addcslashes($val, '\\"') . '"';
    }

    if (function_exists('volissam_reporting_endpoints_header_value')) {
        $reporting = volissam_reporting_endpoints_header_value();
        if ($reporting !== '') {
            $lines[] = 'Header set Reporting-Endpoints "' . addcslashes($reporting, '\\"') . '"';
        }
    }

    $lines[] = '</IfModule>';
    return $lines;
}

// --- Nginx snippets (affichage uniquement) ---
function volissam_nginx_headers_snippet(array $cfg): string
{
    $https = volissam_request_is_https();
    $lines = [];
    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;
        if ($name === 'Strict-Transport-Security' && !$https) continue;
        $val = trim((string)($row['value'] ?? ''));
        if (function_exists('volissam_effective_header_value')) {
            $val = volissam_effective_header_value($name, $val);
        }
        if ($val === '') continue;
        $lines[] = 'add_header ' . $name . ' "' . addcslashes($val, '\\"') . "\" always;";
    }
    if (function_exists('volissam_reporting_endpoints_header_value')) {
        $reporting = volissam_reporting_endpoints_header_value();
        if ($reporting !== '') {
            $lines[] = 'add_header Reporting-Endpoints "' . addcslashes($reporting, '\\"') . "\" always;";
        }
    }
    return implode("\n", $lines);
}
function volissam_nginx_redirect_snippet(): string
{
    return implode("\n", [
        '# Redirect HTTP -> HTTPS',
        'server {',
        '    listen 80;',
        '    listen [::]:80;',
        '    server_name example.com www.example.com; # ← replace with your domain',
        '    return 301 https://$host$request_uri;',
        '}',
    ]);
}


/** -----------------------------
 * Rules content (redirect)
 * ----------------------------- */
function volissam_redirect_block(): array
{
    // Persist redirects only to the canonical configured host; never write a request Host header to .htaccess.
    $host = function_exists('volissam_home_host') ? volissam_home_host() : '';
    if ($host === '') {
        return [];
    }

    return [
        '<IfModule mod_rewrite.c>',
        'RewriteEngine On',
        'RewriteCond %{HTTPS} !=on [NC]',
        'RewriteCond %{HTTP:X-Forwarded-Proto} !^https$ [NC]',
        'RewriteCond %{HTTP:X-Forwarded-SSL} !^on$ [NC]',
        'RewriteCond %{HTTP:X-Forwarded-Scheme} !^https$ [NC]',
        'RewriteCond %{HTTP:CF-Visitor} !https [NC]',
        'RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/',
        'RewriteRule ^ https://' . $host . '%{REQUEST_URI} [R=301,L,NE]',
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
    if (! volissam_htaccess_writable_or_creatable()) return [false, '.htaccess not writable/creatable'];
    if (! volissam_has_mod_rewrite()) return [false, 'mod_rewrite not available / non-Apache'];
    return [true, 'OK'];
}
function volissam_php_fallback_available(): array
{
    if (volissam_is_localhost()) return [false, 'Local environment'];
    if (! volissam_has_valid_ssl() && ! volissam_is_localhost()) return [false, 'No valid public SSL'];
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

        $host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
        $host = strtolower(rtrim(trim($host), '.'));
        $uri  = volissam_server_value('REQUEST_URI');

        if ($uri === '') $uri = '/';

        if ($host) {
            wp_safe_redirect('https://' . $host . $uri, 301);
            exit;
        }
    }, 0);
}

/** -----------------------------
 * Admin assets (CSS/JS)
 * ----------------------------- */
add_action('admin_enqueue_scripts', function () {
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen) return;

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

    // State for JS
    $mcf_last = get_option(VOLISSAM_OPT_MCF_LAST, ['posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0, 'ts' => 0]);
    $state = [
        'isLocal'          => volissam_is_localhost(),
        'httpsRequest'     => volissam_request_is_https(),
        'sslValid'         => volissam_has_valid_ssl(),
        'sslInfo'          => volissam_get_ssl_info(),
        'wpHttps'          => volissam_wp_urls_are_https(),
        'phpRedirectOn'    => (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false),
        'htaccessHeaders'  => volissam_headers_are_applied(),
        'htaccessRedirect' => !empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER)),
        'canHtaccess'      => volissam_can_htaccess_redirect()[0],
        'phpAvail'         => volissam_php_fallback_available()[0],
        'mcf'              => $mcf_last,
        'mcfRuntime'       => (bool) get_option(VOLISSAM_OPT_MCF_RUNTIME, false),
        'mcfLiveCheck'     => function_exists('volissam_mcf_get_cached_live_check') ? volissam_mcf_get_cached_live_check() : [],
        'mcfDeep'          => function_exists('volissam_mcf_deep_get_state') ? volissam_mcf_deep_public_state(volissam_mcf_deep_get_state()) : [],
        'ajaxUrl'          => admin_url('admin-ajax.php'),
        'isNginx'          => volissam_server_is_nginx(),
        'isApache'         => volissam_server_is_apache(),
        'serverSig'        => volissam_server_signature(),
        'nonce'            => wp_create_nonce('volissam_action'),
        'acmeMeta'         => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [],
        'acmeStagingMeta'  => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('staging') : [],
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

    // sous-menu : Pro Version
    add_submenu_page(
        'volixta-ssl-security-headers',
        __('VOLIXTA Toolkit', 'volixta-ssl-security-headers'),
        __('VOLIXTA Toolkit', 'volixta-ssl-security-headers'),
        'manage_options',
        'volixta-ssl-security-headers-pro',
        'volissam_render_pro_page'
    );

});

// Pro Page
function volissam_render_pro_page()
{
    if (! current_user_can('manage_options')) {
        return;
    }
    ?>
    <div class="wrap volissam-wrap volissam-brand-page">
        <div class="volissam-brand-shell">
            <header class="volissam-brand-hero volissam-brand-hero-pro">
                <div class="volissam-brand-hero-copy">
                    <span class="volissam-brand-eyebrow"><?php echo esc_html__('VOLIXTA TOOLKIT', 'volixta-ssl-security-headers'); ?></span>
                    <h1><?php echo esc_html__('More tools. One Volixta experience.', 'volixta-ssl-security-headers'); ?></h1>
                    <p><?php echo esc_html__('A broader WordPress toolkit is taking shape around the same guided, modern experience. This page shows only the directions already planned.', 'volixta-ssl-security-headers'); ?></p>
                    <div class="volissam-brand-hero-meta">
                        <span class="volissam-brand-status-dot"><i></i><?php echo esc_html__('In development', 'volixta-ssl-security-headers'); ?></span>
                        <span><?php echo esc_html__('Features may evolve before release', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                </div>
                <div class="volissam-brand-symbol" aria-hidden="true">
                    <svg viewBox="0 0 64 64"><path d="M14 16h10l8 24 8-24h10L37 50H27L14 16Z"/></svg>
                </div>
            </header>

            <section class="volissam-brand-section">
                <div class="volissam-brand-section-head">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('PLANNED MODULES', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('Planned for Volixta Toolkit', 'volixta-ssl-security-headers'); ?></h2>
                    </div>
                    <p><?php echo esc_html__('A focused set of security, access and WordPress management tools. Each module stays marked Planned until it is ready.', 'volixta-ssl-security-headers'); ?></p>
                </div>

                <div class="volissam-pro-grid">
                    <div class="volissam-suite-group-title">
                        <span><?php echo esc_html__('Access & Accounts', 'volixta-ssl-security-headers'); ?></span>
                    </div>

                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 2.2 5.8 2.2V11c0 3.9-2.4 7.4-5.8 8.7C8.6 18.4 6.2 14.9 6.2 11V6.4L12 4.2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Geo Protection', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Country-based access controls for WordPress.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a5 5 0 0 0-5 5v3H5v12h14V10h-2V7a5 5 0 0 0-5-5Zm-3 8V7a3 3 0 0 1 6 0v3H9Zm3 4a2 2 0 0 1 1 3.7V20h-2v-2.3A2 2 0 0 1 12 14Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Two-Factor Authentication (2FA)', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Add a second verification step to protect WordPress accounts.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm0-6a2 2 0 1 1 0 4 2 2 0 0 1 0-4Zm7 7a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm0-4a1 1 0 1 1 0 2 1 1 0 0 1 0-2ZM9 13c-4 0-7 2-7 5v3h14v-3c0-3-3-5-7-5Zm-5 6v-1c0-1.6 2.1-3 5-3s5 1.4 5 3v1H4Zm12.5-5c2.9 0 5.5 1.5 5.5 4v3h-4v-2h2v-1c0-1-1.5-2-3.5-2V14Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('User Management', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Manage WordPress users, roles, account status and essential profile details from one dedicated workspace.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a7 7 0 0 0-7 7v3H3v10h18V12h-2V9a7 7 0 0 0-7-7Zm0 2a5 5 0 0 1 5 5v3H7V9a5 5 0 0 1 5-5Zm-7 10h14v6H5v-6Zm3 1v2h2v-2H8Zm6 0v2h2v-2h-2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Login Security Rules', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Control login protections such as user enumeration, XML-RPC authentication and related access rules.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 3h10a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3Zm5 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6Zm-5 9h10c-1.2-1.7-2.9-2.5-5-2.5S8.2 15.3 7 17Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Login & Registration Forms', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Create cleaner login and registration experiences for WordPress users.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm0 5a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm0 12c-2.6 0-4.9-1.2-6.4-3 1.5-1.5 3.7-2.4 6.4-2.4s4.9.9 6.4 2.4c-1.5 1.8-3.8 3-6.4 3Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('New User Approval', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Require approval for new registrations or selected user roles before activation.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M6 3h12v2H6V3Zm-2 4h16v14H4V7Zm3 3v2h10v-2H7Zm0 4v2h7v-2H7Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('User Notifications', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Control useful account, registration and security notifications sent to users.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 4h16v16H4V4Zm3 3v3h10V7H7Zm0 5v5h4v-5H7Zm6 0v2h4v-2h-4Zm0 4v1h4v-1h-4Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Login Customization', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Brand and customize the WordPress login experience.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>

                    <div class="volissam-suite-group-title">
                        <span><?php echo esc_html__('Security & Monitoring', 'volixta-ssl-security-headers'); ?></span>
                    </div>

                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 3h16v18H4V3Zm2 2v14h12V5H6Zm2 2h8v2H8V7Zm0 4h5v2H8v-2Zm0 4h8v2H8v-2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('File Permissions Management', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Review and manage important WordPress file and directory permissions.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 2 20h20L12 2Zm0 5.2L18.6 18H5.4L12 7.2ZM11 10v4h2v-4h-2Zm0 5.5v2h2v-2h-2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Security Alerts', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Surface important security events and changes that need attention.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 4h16v16H4V4Zm2 2v12h12V6H6Zm3 2h6v2H9V8Zm-1 4h8v2H8v-2Zm2 4h4v1h-4v-1Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Activity Log', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Track important administrative, account and security activity in WordPress.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a7 7 0 0 0-7 7v4H3v9h18v-9h-2V9a7 7 0 0 0-7-7Zm0 2a5 5 0 0 1 5 5v4H7V9a5 5 0 0 1 5-5Zm-5 11h10v5H7v-5Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('User Blocking', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Temporarily or permanently block selected WordPress accounts when needed.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3c-4.4 0-8 1.3-8 3v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6c0-1.7-3.6-3-8-3Zm0 2c3.5 0 5.6.8 6 1-.4.2-2.5 1-6 1s-5.6-.8-6-1c.4-.2 2.5-1 6-1ZM6 9c1.5.6 3.6 1 6 1s4.5-.4 6-1v3c-.5.4-2.7 1-6 1s-5.5-.6-6-1V9Zm0 6c1.5.6 3.6 1 6 1s4.5-.4 6-1v3c-.5.4-2.7 1-6 1s-5.5-.6-6-1v-3Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Database Security', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Review important WordPress database security settings and surface risky configuration without unsafe automatic changes.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 2.2 5.8 2.2V11c0 3.9-2.4 7.4-5.8 8.7C8.6 18.4 6.2 14.9 6.2 11V6.4L12 4.2Zm-3 5.3h6v2H9v-2Zm0 4h4v2H9v-2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Security Hardening', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Manage WordPress hardening controls, including REST API exposure, XML-RPC, file editing and other optional protections.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M3 5h18v14H3V5Zm2 2v.4l7 5 7-5V7H5Zm14 10V9.8l-7 5-7-5V17h14Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('SMTP', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Email delivery configuration and practical SMTP tools inside WordPress.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 3h14v18H5V3Zm2 2v14h10V5H7Zm2 3h6v2H9V8Zm0 4h6v2H9v-2Zm0 4h4v1H9v-1Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Error Logs', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('View useful WordPress and PHP error information from one clearer interface.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>

                    <div class="volissam-suite-group-title">
                        <span><?php echo esc_html__('WordPress Management', 'volixta-ssl-security-headers'); ?></span>
                    </div>

                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 4h7v7H4V4Zm2 2v3h3V6H6Zm7-2h7v7h-7V4Zm2 2v3h3V6h-3ZM4 13h7v7H4v-7Zm2 2v3h3v-3H6Zm9-1h3v2h-3v3h-2v-3h-1v-2h1v-2h2v2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('WordPress Setup Wizard', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('A guided setup for useful WordPress configuration without hunting through multiple screens.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 8.5 12h-2.2A7 7 0 1 1 17 7.1L14 10h7V3l-2.5 2.5A8.9 8.9 0 0 0 12 3Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('WordPress Update Control', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Control WordPress core, plugin and theme update behavior from one place.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2Zm1 5v4.6l3.2 1.9-1 1.7L11 12.7V7h2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('WP-Cron Control', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Inspect scheduled WordPress events and manage cron behavior more clearly.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 5h16v14H4V5Zm2 2v10h12V7H6Zm3 2h6v2H9V9Zm0 4h4v2H9v-2Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Maintenance Mode', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Temporarily place the site in maintenance mode with clear visitor messaging and administrator access.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                    <article class="volissam-pro-card">
                        <div class="volissam-pro-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 3h10v4h3l-4 4-4-4h3V5H9v4H7V3Zm10 18H7v-4H4l4-4 4 4H9v2h6v-4h2v6Z"/></svg></div>
                        <div class="volissam-pro-card-copy"><div class="volissam-pro-card-title"><h3><?php echo esc_html__('Import / Export Settings', 'volixta-ssl-security-headers'); ?></h3><span><?php echo esc_html__('Planned', 'volixta-ssl-security-headers'); ?></span></div><p><?php echo esc_html__('Export Volixta configuration and reuse compatible settings across WordPress sites.', 'volixta-ssl-security-headers'); ?></p></div>
                    </article>
                </div>
            </section>

            <section class="volissam-brand-note">
                <div class="volissam-brand-note-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M11 7h2v2h-2V7Zm0 4h2v6h-2v-6Zm1-9a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm0 18a8 8 0 1 1 0-16 8 8 0 0 1 0 16Z"/></svg></div>
                <div>
                    <strong><?php echo esc_html__('Built as one Volixta Toolkit', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php echo esc_html__('These modules are planned to share the same clear Volixta experience while remaining focused and manageable inside WordPress.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <a class="button button-secondary" href="https://volixta.com/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('Visit Volixta', 'volixta-ssl-security-headers'); ?></a>
            </section>


            <section class="volissam-brand-section volissam-brand-about-merged">
                <div class="volissam-brand-section-head">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('ABOUT VOLIXTA', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('Built by HELLO SITE LLC', 'volixta-ssl-security-headers'); ?></h2>
                    </div>
                    <p><?php echo esc_html__('Volixta is a growing family of WordPress tools focused on clear interfaces, practical controls and a smoother WordPress admin experience.', 'volixta-ssl-security-headers'); ?></p>
                </div>

                <div class="volissam-about-grid">
                    <article class="volissam-about-card">
                        <div class="volissam-about-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 5h16v2H4V5Zm0 6h10v2H4v-2Zm0 6h13v2H4v-2Z"/></svg></div>
                        <h3><?php echo esc_html__('Clear by default', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Guided screens first, technical controls only when they are needed.', 'volixta-ssl-security-headers'); ?></p>
                    </article>
                    <article class="volissam-about-card">
                        <div class="volissam-about-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 2.2 5.8 2.2V11c0 3.9-2.4 7.4-5.8 8.7C8.6 18.4 6.2 14.9 6.2 11V6.4L12 4.2Z"/></svg></div>
                        <h3><?php echo esc_html__('Practical controls', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Built around real WordPress administration tasks rather than decorative complexity.', 'volixta-ssl-security-headers'); ?></p>
                    </article>
                    <article class="volissam-about-card">
                        <div class="volissam-about-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 3h14v18H5V3Zm2 2v14h10V5H7Zm2 3h6v2H9V8Zm0 4h6v2H9v-2Z"/></svg></div>
                        <h3><?php echo esc_html__('WordPress-native', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Designed to fit naturally inside WordPress while keeping the Volixta experience consistent.', 'volixta-ssl-security-headers'); ?></p>
                    </article>
                </div>

                <div class="volissam-brand-actions">
                    <a class="button button-primary" href="https://volixta.com/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('Visit Volixta', 'volixta-ssl-security-headers'); ?></a>
                    <a class="button button-secondary" href="https://www.agence-hello-site.com/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('HELLO SITE LLC', 'volixta-ssl-security-headers'); ?></a>
                </div>
            </section>

            <section class="volissam-brand-section volissam-brand-products">
                <div class="volissam-brand-section-head">
                    <div>
                        <span class="volissam-brand-eyebrow"><?php echo esc_html__('VOLIXTA PLUGINS', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('Explore Volixta plugins', 'volixta-ssl-security-headers'); ?></h2>
                    </div>
                    <p><?php echo esc_html__('WordPress tools built around the same clear and guided Volixta experience.', 'volixta-ssl-security-headers'); ?></p>
                </div>

                <div class="volissam-product-row">
                    <div class="volissam-product-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Z"/></svg></div>
                    <div><strong><?php echo esc_html__('Volixta SSL & Security Headers', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('HTTPS, certificates, mixed content and browser security controls.', 'volixta-ssl-security-headers'); ?></span></div>
                    <span class="volissam-product-badge"><?php echo esc_html__('Installed', 'volixta-ssl-security-headers'); ?></span>
                </div>
                <div class="volissam-product-row">
                    <div class="volissam-product-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 3h10v2H7V3Zm-2 4h14v14H5V7Zm2 2v10h10V9H7Zm2 2h6v2H9v-2Zm0 4h4v2H9v-2Z"/></svg></div>
                    <div><strong><?php echo esc_html__('Volixta Booking', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Booking and appointment management for WordPress businesses.', 'volixta-ssl-security-headers'); ?></span></div>
                    <a class="volissam-product-link" href="https://volixta.com/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('Explore', 'volixta-ssl-security-headers'); ?> →</a>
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
    if (! current_user_can('manage_options')) {
        wp_send_json_error(['message' => __('You are not allowed to create this backup.', 'volixta-ssl-security-headers')], 403);
    }
    check_ajax_referer('volissam_action', 'nonce');

    try {
        $meta = volissam_create_htaccess_safety_backup();
        $created_at = isset($meta['created_at']) ? (int) $meta['created_at'] : time();
        $download_name = 'volixta-htaccess-backup-' . gmdate('Ymd-His', $created_at) . '.txt';
        wp_send_json_success([
            'message'       => __('Safety backup created. Download starting automatically…', 'volixta-ssl-security-headers'),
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
    if (! current_user_can('manage_options')) {
        wp_die(esc_html__('You are not allowed to download this backup.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }
    check_ajax_referer('volissam_action', 'nonce');
    volissam_stream_htaccess_safety_backup();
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


add_action('admin_init', function () {
    if (! current_user_can('manage_options')) return;

    $volissam_post_action = isset($_POST['volissam_action']) ? sanitize_key(wp_unslash($_POST['volissam_action'])) : '';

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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    if ($volissam_post_action === 'create_htaccess_safety_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $meta = volissam_create_htaccess_safety_backup();
            $when = ! empty($meta['created_at']) ? date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $meta['created_at']) : '';
            volissam_set_flash(
                'success',
                sprintf(
                    /* translators: %s: Optional formatted date and time when the .htaccess safety backup was created. */
                    __('Safety backup created successfully%s. You can download it from Setup before making server changes.', 'volixta-ssl-security-headers'),
                    $when ? ' — ' . $when : ''
                )
            );
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    if ($volissam_post_action === 'download_htaccess_safety_backup') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        volissam_stream_htaccess_safety_backup();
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    // Save optional hosting control-panel credentials without touching ACME account settings.
    if ($volissam_post_action === 'save_panel_credentials') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $post = wp_unslash($_POST);
            $panel = sanitize_key((string)($post['panel_type'] ?? ''));
            // For cPanel, validate/encrypt the token before committing the generic
            // hosting preference so a failed validation cannot leave auto-install
            // half-enabled across two option records.
            if ($panel === 'cpanel') {
                volissam_acme_save_cpanel_credentials($post);
            }
            volissam_hosting_save_panel_credentials($post);
            volissam_set_flash('success', __('Control-panel credentials saved securely.', 'volixta-ssl-security-headers'));
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    // Request a Let's Encrypt certificate and optionally install it through a supported hosting integration.
    if ($volissam_post_action === 'issue_acme_certificate') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            // Save the visible settings first so issuance always uses exactly what the admin submitted.
            volissam_acme_save_settings(wp_unslash($_POST));
            $terms = isset($_POST['acme_terms_agreed']) && 1 === absint(wp_unslash($_POST['acme_terms_agreed']));
            $auto_install_requested = function_exists('volissam_hosting_auto_install_enabled') && volissam_hosting_auto_install_enabled();
            $meta = volissam_acme_issue_certificate($terms, false);
            $install_status = (string)($meta['install_status'] ?? '');

            if (substr($install_status, -10) === '-installed' && strpos($install_status, 'repository-installed') === false) {
                // 'installed' is returned only after the hosting integration has accepted
                // the certificate and Volixta's public TLS fingerprint check matches it.
                volissam_set_flash(
                    'success',
                    __('Let’s Encrypt certificate issued, installed automatically, and verified successfully.', 'volixta-ssl-security-headers'),
                    [
                        'label' => __('View Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif (strpos($install_status, 'plesk-repository-installed') !== false) {
                volissam_set_flash(
                    'warning',
                    __('Certificate issued and uploaded automatically to Plesk. Plesk has not yet been confirmed as serving this certificate on port 443.', 'volixta-ssl-security-headers'),
                    [
                        'label' => __('Check Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif (substr($install_status, -19) === '-activation-pending') {
                volissam_set_flash(
                    'warning',
                    __('Certificate issued and sent to the hosting panel. Volixta has not yet confirmed that the new certificate is being served on port 443.', 'volixta-ssl-security-headers'),
                    [
                        'label' => __('Check Certificate Status', 'volixta-ssl-security-headers'),
                        'main'  => 'ssl',
                        'sub'   => 'certificate',
                    ]
                );
            } elseif ($install_status === 'staging-only') {
                volissam_set_flash('success', __('Let’s Encrypt staging certificate issued successfully for testing. It was not installed on the live site.', 'volixta-ssl-security-headers'));
            } elseif ($install_status === 'manual' && ! $auto_install_requested) {
                volissam_set_flash(
                    'success',
                    __('Let’s Encrypt certificate issued successfully. Install it manually from Files & Paths.', 'volixta-ssl-security-headers'),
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
                    __('Certificate issued, but the automatic installation result could not be confirmed. Review the certificate status before continuing.', 'volixta-ssl-security-headers'),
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    // Download a ZIP of Volixta-managed SSL storage. This can contain private keys.
    if ($volissam_post_action === 'download_acme_storage') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $archive = volissam_acme_create_storage_zip();
            $zip_path = (string) ($archive['path'] ?? '');
            $filename = sanitize_file_name((string) ($archive['filename'] ?? 'volixta-ssl-storage.zip'));
            if ($zip_path === '' || ! volissam_fs_is_file($zip_path)) {
                throw new RuntimeException('The SSL storage ZIP could not be created.');
            }

            while (ob_get_level()) {
                ob_end_clean();
            }
            nocache_headers();
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $filename . '"');
            header('Content-Length: ' . (string) volissam_fs_size($zip_path));
            header('X-Content-Type-Options: nosniff');
            $zip_contents = volissam_fs_get_contents($zip_path);
            if ($zip_contents === false) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException(__('The SSL storage ZIP could not be read.', 'volixta-ssl-security-headers'));
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Binary ZIP bytes must be streamed unchanged.
            echo $zip_contents;
            volissam_fs_delete($zip_path);
            exit;
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }
    }

    // Delete Volixta-managed ACME certificate storage and reset its certificate metadata.
    if ($volissam_post_action === 'delete_acme_storage') {
        check_admin_referer('volissam_action', 'volissam_nonce');
        try {
            $result = volissam_acme_delete_storage();
            if (! empty($result['removed'])) {
                volissam_set_flash('success', __('SSL certificate storage and Volixta-managed certificate files were deleted successfully.', 'volixta-ssl-security-headers'));
            } else {
                volissam_set_flash('success', __('No Volixta SSL storage folder was present. Certificate metadata was cleared.', 'volixta-ssl-security-headers'));
            }
        } catch (Throwable $e) {
            volissam_set_flash('error', sanitize_text_field($e->getMessage()));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    // Save custom headers (does not apply to .htaccess yet)
    if ($volissam_post_action === 'save_custom_headers') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $cfg = volissam_sanitize_headers_config(wp_unslash($_POST));

        update_option(VOLISSAM_OPT_HEADERS, $cfg, false);
        wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'headers_saved', menu_page_url('volixta-ssl-security-headers', false))));
        exit;
    }


    // Save only Content Security Policy headers without changing unrelated header settings.
    if ($volissam_post_action === 'save_csp_headers') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $cfg = volissam_get_headers_config();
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
        wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'headers_saved', menu_page_url('volixta-ssl-security-headers', false))));
        exit;
    }

    // Reset headers to defaults
    if ($volissam_post_action === 'reset_headers_defaults') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        // Always reset to a clean copy of defaults
        delete_option(VOLISSAM_OPT_HEADERS);
        update_option(VOLISSAM_OPT_HEADERS, volissam_default_headers_config(), false);

        wp_safe_redirect(add_query_arg('msg', 'headers_reset', menu_page_url('volixta-ssl-security-headers', false)));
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
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    // --- Fix Mixed Content
    if ($volissam_post_action === 'fix_mixed') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $db_backup_confirmed = isset($_POST['volissam_db_backup_confirmed']) ? absint(wp_unslash($_POST['volissam_db_backup_confirmed'])) : 0;
        if (1 !== $db_backup_confirmed) {
            volissam_set_flash('error', __('Database cleanup blocked. Create a recent database backup and confirm that you have a restore point before running a permanent cleanup.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        if (volissam_is_localhost() || ! volissam_has_valid_ssl()) {
            volissam_set_flash('error', __('Fix denied: requires a valid public SSL and is not allowed in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    // The rest of actions
    if ($volissam_post_action === '') return;
    check_admin_referer('volissam_action', 'volissam_nonce');
    $action = $volissam_post_action;

    if ($action === 'activate_wp_ssl') {
        $allowed = volissam_has_valid_ssl() || volissam_is_localhost();
        if ($allowed) {
            $home    = (string) get_option('home');
            $siteurl = (string) get_option('siteurl');
            $h2 = preg_replace('#^http://#i', 'https://', $home);
            $s2 = preg_replace('#^http://#i', 'https://', $siteurl);
            if (is_string($h2) && $h2 !== $home) update_option('home', $h2);
            if (is_string($s2) && $s2 !== $siteurl) update_option('siteurl', $s2);

            if (volissam_wp_urls_are_https()) {
                wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'wp_ssl_ok', menu_page_url('volixta-ssl-security-headers', false))));
            } else {
                volissam_set_flash('error', __('WordPress still reports an HTTP Home or Site URL. Check WP_HOME/WP_SITEURL constants or URL filters before enabling the redirect.', 'volixta-ssl-security-headers'));
                wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            }
        } else {
            wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'wp_ssl_denied', menu_page_url('volixta-ssl-security-headers', false))));
        }
        exit;
    }

    if ($action === 'enable_https_redirect') {
        if (!volissam_can_write_htaccess_here()) {
            volissam_set_flash('error', __('Multisite: only the main site can modify .htaccess.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Redirect is not available in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }
        if (! volissam_has_valid_ssl() && ! volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Redirect denied: no valid public SSL detected.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    if ($action === 'apply_headers_hsts') {
        $is_local = volissam_is_localhost();
        if (! $is_local && ! volissam_has_valid_ssl()) {
            volissam_set_flash('error', __('❌ Denied: no valid public SSL.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        $cfg = volissam_get_headers_config();
        // Local testing is intentionally runtime-only: it exercises the browser
        // policies without persisting production server rules in .htaccess.
        $use_runtime = $is_local || volissam_server_is_nginx() || ! volissam_htaccess_writable_or_creatable();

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
            volissam_set_flash('success', $is_local
                ? __('Security Headers enabled for local testing through the PHP runtime. No .htaccess rules were changed.', 'volixta-ssl-security-headers')
                : __('✅ Security Headers enabled for WordPress responses through the PHP runtime.', 'volixta-ssl-security-headers'));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    if ($action === 'remove_headers_hsts') {
        $has_block = ! empty(volissam_extract_block(VOLISSAM_MARKER));
        $ok = $has_block ? volissam_remove_block(VOLISSAM_MARKER) : true;
        if ($ok) {
            delete_option(VOLISSAM_OPT_HEADERS_ACTIVE);
            volissam_set_flash('success', __('✅ Security Headers removed.', 'volixta-ssl-security-headers'));
        } else {
            $err = volissam_pop_last_error();
            volissam_set_flash('error', __('❌ Failed removing headers (permissions?).', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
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
        'htRedirect'     => ! empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER)),
        'headersConfig'  => volissam_get_headers_config(),
        'secureCookies'  => function_exists('volissam_secure_cookie_status') ? volissam_secure_cookie_status() : [],
        'cspReporting'   => function_exists('volissam_csp_reporting_enabled') ? volissam_csp_reporting_enabled() : false,
        'cspReports'     => function_exists('volissam_csp_reports_get') ? volissam_csp_reports_get() : [],
        'acmeSettings'    => function_exists('volissam_acme_get_public_settings') ? volissam_acme_get_public_settings() : [],
        'acmeMeta'        => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('production') : [],
        'acmeStagingMeta' => function_exists('volissam_acme_get_meta') ? volissam_acme_get_meta('staging') : [],
        'acmeHost'        => function_exists('volissam_acme_canonical_host') ? volissam_acme_canonical_host() : '',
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
    $state['restUsersPublic'] = volissam_rest_users_publicly_listable();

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

// --- Site Health integration ---
add_filter('site_status_tests', function ($tests) {
    $tests['direct']['volissam_ssl_valid'] = [
        'label' => __('Volixta: Public SSL validity', 'volixta-ssl-security-headers'),
        'test'  => 'volissam_site_health_ssl',
    ];
    $tests['direct']['volissam_https_redirect'] = [
        'label' => __('Volixta: HTTPS redirect', 'volixta-ssl-security-headers'),
        'test'  => 'volissam_site_health_redirect',
    ];
    $tests['direct']['volissam_headers_applied'] = [
        'label' => __('Volixta: Security headers presence', 'volixta-ssl-security-headers'),
        'test'  => 'volissam_site_health_headers',
    ];
    $tests['direct']['volissam_secure_cookies'] = [
        'label' => __('Volixta: Secure cookies', 'volixta-ssl-security-headers'),
        'test'  => 'volissam_site_health_secure_cookies',
    ];
    return $tests;
});

function volissam_site_health_ssl()
{
    $ok = volissam_has_valid_ssl();
    return [
        'label'       => __('Public SSL certificate validation', 'volixta-ssl-security-headers'),
        'status'      => $ok ? 'good' : 'critical',
        'description' => $ok
            ? __('A valid public SSL is detected.', 'volixta-ssl-security-headers')
            : __('No valid public SSL detected on this domain.', 'volixta-ssl-security-headers'),
        'badge'       => ['label' => 'Volixta', 'color' => 'blue'],
        'test'        => 'volissam_site_health_ssl',
    ];
}
function volissam_site_health_redirect()
{
    $isNginx = volissam_server_is_nginx();
    $redir   = !empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER)) || (bool) get_option(VOLISSAM_OPT_PHP_REDIRECT, false);
    return [
        'label'       => __('HTTPS redirect check', 'volixta-ssl-security-headers'),
        'status'      => $redir ? 'good' : ($isNginx ? 'recommended' : 'critical'),
        'description' => $redir
            ? __('HTTPS redirect is enabled (.htaccess or PHP fallback).', 'volixta-ssl-security-headers')
            : ($isNginx
                ? __('Nginx detected. Configure an HTTP→HTTPS redirect in your server block (snippet provided on the plugin page).', 'volixta-ssl-security-headers')
                : __('No HTTPS redirect configured.', 'volixta-ssl-security-headers')),
        'badge'       => ['label' => 'Volixta', 'color' => 'blue'],
        'test'        => 'volissam_site_health_redirect',
    ];
}
function volissam_site_health_headers()
{
    $isNginx = volissam_server_is_nginx();
    $htBlock = !empty(volissam_extract_block(VOLISSAM_MARKER));
    $status  = $htBlock ? 'good' : ($isNginx ? 'recommended' : 'critical');
    $desc    = $htBlock
        ? __('Security headers are applied via .htaccess.', 'volixta-ssl-security-headers')
        : ($isNginx
            ? __('Nginx detected. Apply headers in Nginx using the snippets provided on the plugin page.', 'volixta-ssl-security-headers')
            : __('No .htaccess security headers block detected.', 'volixta-ssl-security-headers'));
    return [
        'label'       => __('Security headers presence', 'volixta-ssl-security-headers'),
        'status'      => $status,
        'description' => $desc,
        'badge'       => ['label' => 'Volixta', 'color' => 'blue'],
        'test'        => 'volissam_site_health_headers',
    ];
}


function volissam_site_health_secure_cookies()
{
    $status = function_exists('volissam_secure_cookie_status') ? volissam_secure_cookie_status() : [];
    $enabled = ! empty($status['enabled']);
    $wp_ok = ! empty($status['wp_auth_secure']) && ! empty($status['wp_auth_httponly']);
    $php_ok = ! empty($status['php_secure']) && ! empty($status['php_httponly']);
    $same_site = strtolower((string) ($status['php_samesite'] ?? ''));
    $same_site_ok = in_array($same_site, ['lax', 'strict'], true);
    $ok = $enabled && $wp_ok && $php_ok && $same_site_ok;

    if (! $enabled) {
        $health_status = 'recommended';
        $description = __('Volixta Secure Cookie Protection is not enabled. Enable it to force Secure WordPress authentication cookies and harden PHP session cookies.', 'volixta-ssl-security-headers');
    } elseif ($ok) {
        $health_status = 'good';
        $description = __('WordPress authentication cookies are protected and PHP session cookies use Secure, HttpOnly, and SameSite protection.', 'volixta-ssl-security-headers');
    } else {
        $health_status = 'recommended';
        $description = __('Secure Cookie Protection is enabled, but one or more PHP session settings could not be confirmed. Check the Volixta Browser & Session Security panel.', 'volixta-ssl-security-headers');
    }

    return [
        'label'       => __('Secure cookie protection', 'volixta-ssl-security-headers'),
        'status'      => $health_status,
        'description' => $description,
        'badge'       => ['label' => 'Volixta', 'color' => 'blue'],
        'test'        => 'volissam_site_health_secure_cookies',
    ];
}


/** -----------------------------
 * Deactivation: stop active protections while preserving certificate data
 * ----------------------------- */
function volissam_activate_plugin()
{
    if (function_exists('volissam_acme_schedule_cron')) {
        volissam_acme_schedule_cron();
    }
}
register_activation_hook(__FILE__, 'volissam_activate_plugin');

function volissam_deactivate_plugin()
{
    volissam_remove_block(VOLISSAM_REDIRECT_MARKER);
    volissam_remove_block(VOLISSAM_MARKER);
    delete_option(VOLISSAM_OPT_PHP_REDIRECT);
    // Prevent previously active runtime headers from silently returning on the
    // next activation after their .htaccess block was removed here.
    delete_option(VOLISSAM_OPT_HEADERS_ACTIVE);

    // A wp-config.php marker continues running even while the plugin is inactive,
    // so remove it with the same atomic fail-closed helper used by the settings UI.
    if (function_exists('volissam_wpconfig_disable_secure_cookies') && volissam_wpconfig_disable_secure_cookies()) {
        delete_option(VOLISSAM_OPT_SECURE_COOKIES);
    }
    if (function_exists('volissam_acme_clear_cron')) {
        volissam_acme_clear_cron();
    }
    // Keep certificate settings and generated files on deactivation so renewal can resume after reactivation.
}
register_deactivation_hook(__FILE__, 'volissam_deactivate_plugin');
