<?php
// Exit if uninstall not called from WordPress.
if (! defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// Markers
defined('VOLISSAM_MARKER')          || define('VOLISSAM_MARKER', 'Volixta Security Headers');
defined('VOLISSAM_REDIRECT_MARKER') || define('VOLISSAM_REDIRECT_MARKER', 'Volixta HTTPS Redirect');
defined('VOLISSAM_WPCONFIG_COOKIE_MARKER') || define('VOLISSAM_WPCONFIG_COOKIE_MARKER', 'Volixta Secure Cookie Protection');

// WP includes
if (! function_exists('trailingslashit')) {
    require_once ABSPATH . 'wp-includes/formatting.php';
}
if (! function_exists('get_home_path')) {
    require_once ABSPATH . 'wp-admin/includes/file.php';
}
require_once __DIR__ . '/includes/fs-helpers.php';

// --- Helpers
function volissam_uninstall_htaccess_path(): string
{
    $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
    return trailingslashit($home_path) . '.htaccess';
}

function volissam_uninstall_backup_allowed_dirs(): array
{
    $ht = volissam_uninstall_htaccess_path();
    $docroot = dirname($ht);
    $parent = dirname($docroot);
    $dirs = [];
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $dirs[] = trailingslashit($parent) . '.volixta-backups';
    }
    if (defined('WP_CONTENT_DIR')) {
        $dirs[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';
    }
    return array_values(array_unique(array_map(
        static function ($path) { return untrailingslashit(wp_normalize_path((string)$path)); },
        $dirs
    )));
}

function volissam_uninstall_backup_owner_contents(string $dir): string
{
    $normalized = untrailingslashit(wp_normalize_path((string)(realpath($dir) ?: $dir)));
    $secret = function_exists('wp_salt') ? wp_salt('auth') : (defined('AUTH_KEY') ? AUTH_KEY : 'volixta');
    $signature = hash_hmac('sha256', 'volixta-backup-storage|' . $normalized, (string)$secret);
    return "Volixta Backup Storage\n" . $signature . "\n";
}

function volissam_uninstall_backup_legacy_shape_is_known(string $dir): bool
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
        if (preg_match('/^(?:htaccess-auto|htaccess-safety|htaccess-safety-uninstall|wpconfig-auto|wpconfig-uninstall)-[A-Za-z0-9-]+\.txt$/', (string)$entry)) {
            if (is_link($path) || ! is_file($path)) return false;
            continue;
        }
        return false;
    }
    return true;
}

function volissam_uninstall_validate_backup_dir(string $dir, bool $create_marker = false): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;
    $normalized = untrailingslashit(wp_normalize_path($dir));
    if (! in_array($normalized, volissam_uninstall_backup_allowed_dirs(), true)) return false;
    $real = realpath($dir);
    if (! is_string($real) || basename(wp_normalize_path($real)) !== '.volixta-backups') return false;

    $marker = trailingslashit($dir) . '.volixta-owner';
    $expected = volissam_uninstall_backup_owner_contents($dir);
    if (! is_file($marker)) {
        if (! $create_marker || ! volissam_uninstall_backup_legacy_shape_is_known($dir)) return false;
        if (is_link($marker) || ! volissam_fs_create_or_verify_exact($marker, $expected, 0600)) return false;
        volissam_fs_chmod($marker, 0600);
    }
    if (is_link($marker) || ! is_file($marker) || ! volissam_fs_is_readable($marker)) return false;
    $actual = volissam_fs_get_contents($marker);
    if (! is_string($actual)) return false;
    if (hash_equals(hash('sha256', $expected), hash('sha256', $actual))) return true;
    if ($create_marker
        && preg_match('/^Volixta Backup Storage\n[a-f0-9]{64}\n$/', $actual)
        && volissam_uninstall_backup_legacy_shape_is_known($dir)
        && function_exists('volissam_fs_replace_exact_existing')
        && volissam_fs_replace_exact_existing($marker, $expected, 0600)) {
        return true;
    }
    return false;
}

function volissam_uninstall_server_is_nginx(): bool
{
    $signature = isset($_SERVER['SERVER_SOFTWARE'])
        ? strtolower(sanitize_text_field((string) wp_unslash($_SERVER['SERVER_SOFTWARE'])))
        : '';
    return strpos($signature, 'nginx') !== false || strpos($signature, 'openresty') !== false;
}


/** Return true only when an exact single Volixta marker block exists. */

/** Return true when any Volixta marker text is still present, including malformed/duplicate blocks. */
function volissam_uninstall_marker_text_present(string $marker): bool
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file || ! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) return false;
    $contents = volissam_fs_get_contents($file);
    if ($contents === false || $marker === '' || preg_match('/[\r\n]/', $marker)) return false;
    return strpos($contents, '# BEGIN ' . $marker) !== false || strpos($contents, '# END ' . $marker) !== false;
}

/**
 * Create and verify an exact temporary safety snapshot before uninstall edits .htaccess.
 * Returns the verified backup path, or an empty string when no safe snapshot can be made.
 */
function volissam_uninstall_create_htaccess_snapshot(): string
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file || ! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) {
        return '';
    }
    $contents = volissam_fs_get_contents($file);
    if ($contents === false) return '';

    $docroot = dirname($file);
    foreach (volissam_uninstall_backup_allowed_dirs() as $dir) {
        if (is_link($dir)) continue;
        if (! is_dir($dir) && ! wp_mkdir_p($dir)) continue;
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) continue;
        if (! volissam_uninstall_validate_backup_dir($dir, true)) continue;
        volissam_fs_chmod($dir, 0700);

        $real_dir = realpath($dir);
        $real_doc = realpath($docroot);
        $inside_public = is_string($real_dir) && is_string($real_doc)
            && ($real_dir === $real_doc || strpos(wp_normalize_path($real_dir), trailingslashit(wp_normalize_path($real_doc))) === 0);
        if ($inside_public) {
            // During uninstall there will be no Volixta UI left to warn the user
            // about a retained recovery copy. Nginx/OpenResty ignores .htaccess,
            // so fail closed instead of creating an uninstall snapshot in the
            // public tree when no safer outside-webroot candidate is available.
            if (volissam_uninstall_server_is_nginx()) continue;

            $deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
            $index = "<?php\nhttp_response_code(404);\nexit;\n";
            if (! volissam_fs_create_or_verify_exact(trailingslashit($dir) . '.htaccess', $deny, 0644)) continue;
            if (! volissam_fs_create_or_verify_exact(trailingslashit($dir) . 'index.php', $index, 0644)) continue;
        }

        $backup = trailingslashit($dir) . 'htaccess-safety-uninstall-' . gmdate('Ymd-His') . '-' . wp_generate_password(6, false, false) . '.txt';
        // Never overwrite a pre-existing path during uninstall. A collision or
        // unexpected file causes this candidate to fail closed.
        if (! volissam_fs_create_or_verify_exact($backup, $contents, 0600)) {
            continue;
        }
        volissam_fs_chmod($backup, 0600);
        $copy = volissam_fs_get_contents($backup);
        if ($copy !== false && hash_equals(hash('sha256', $contents), hash('sha256', $copy))) {
            return $backup;
        }
        // Do not delete on a verification mismatch: another process may have
        // changed the path after creation. Preserve it rather than risk data loss.
    }
    return '';
}

/** @return resource|false */
function volissam_uninstall_acquire_htaccess_lock()
{
    $file = volissam_uninstall_htaccess_path();
    $lock_dir = function_exists('get_temp_dir') ? get_temp_dir() : sys_get_temp_dir();
    $lock_dir = trailingslashit((string) $lock_dir);
    if ($lock_dir === '' || ! is_dir($lock_dir) || ! volissam_fs_is_writable($lock_dir)) return false;
    $key = substr(hash('sha256', wp_normalize_path($file)), 0, 24);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flock requires a native local file handle; WP_Filesystem does not expose advisory locking.
    $handle = @fopen($lock_dir . 'volixta-htaccess-' . $key . '.lock', 'c+b');
    if (! is_resource($handle)) return false;
    if (! @flock($handle, LOCK_EX)) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
        return false;
    }
    return $handle;
}

function volissam_uninstall_release_htaccess_lock($handle): void
{
    if (is_resource($handle)) {
        @flock($handle, LOCK_UN);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
    }
}

/**
 * Remove exactly one Volixta block during uninstall without normalizing or
 * rewriting any unrelated .htaccess bytes. Malformed/duplicate markers fail closed.
 */
function volissam_uninstall_remove_block_fully(string $marker): void
{
    $volissam_lock = volissam_uninstall_acquire_htaccess_lock();
    if (! is_resource($volissam_lock)) return;
    try {
        $file = volissam_uninstall_htaccess_path();
        if (! $file || ! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file)) {
            return;
        }
    
        $contents = volissam_fs_get_contents($file);
        if ($contents === false || $marker === '' || preg_match('/[\r\n]/', $marker)) {
            return;
        }
    
        $quoted = preg_quote($marker, '/');
        preg_match_all('/^# BEGIN ' . $quoted . '[ \t]*\r?$/m', $contents, $begins, PREG_OFFSET_CAPTURE);
        preg_match_all('/^# END ' . $quoted . '[ \t]*\r?$/m', $contents, $ends, PREG_OFFSET_CAPTURE);
        if (count($begins[0] ?? []) !== 1 || count($ends[0] ?? []) !== 1) {
            return; // absent, duplicate or malformed: preserve the file untouched.
        }
    
        $start = (int) $begins[0][0][1];
        $end_start = (int) $ends[0][0][1];
        if ($end_start <= $start) return;
        $end = $end_start + strlen((string) $ends[0][0][0]);
        if (substr($contents, $end, 2) === "\r\n") $end += 2;
        elseif (substr($contents, $end, 1) === "\n" || substr($contents, $end, 1) === "\r") $end += 1;
    
        $new = substr($contents, 0, $start) . substr($contents, $end);

        if (! function_exists('volissam_fs_marker_only_replacement_is_safe')
            || ! volissam_fs_marker_only_replacement_is_safe($contents, $new, $marker)) {
            return;
        }
    
        // Re-check the source just before replacement so another process is never clobbered.
        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) return;
    
        $dir = dirname($file);
        $tmp = trailingslashit($dir) . '.volixta-uninstall-' . wp_generate_password(12, false, false) . '.tmp';
        $mode = @fileperms($file) & 0777;
        if (! $mode) $mode = 0644;
        if (! volissam_fs_create_or_verify_exact($tmp, $new, $mode)) {
            volissam_fs_delete($tmp);
            return;
        }

        $tmp_contents = volissam_fs_get_contents($tmp);
        if ($tmp_contents === false || ! hash_equals(hash('sha256', $new), hash('sha256', $tmp_contents))) {
            volissam_fs_delete($tmp);
            return;
        }

        // Replacing an inode must not silently change its owner/group. Mirror the
        // same fail-closed checks used by the normal .htaccess update path.
        $orig_owner = @fileowner($file);
        $tmp_owner  = @fileowner($tmp);
        $orig_group = @filegroup($file);
        $tmp_group  = @filegroup($tmp);
        if (($orig_owner !== false && $tmp_owner !== false && $orig_owner !== $tmp_owner)
            || ($orig_group !== false && $tmp_group !== false && $orig_group !== $tmp_group)) {
            volissam_fs_delete($tmp);
            return;
        }
    
        // Last concurrency check immediately before replacement.
        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) {
            volissam_fs_delete($tmp);
            return;
        }
        if (! volissam_fs_atomic_replace_existing_no_delete($tmp, $file)) {
            volissam_fs_delete($tmp);
            return;
        }

        clearstatcache(true, $file);
        $final = volissam_fs_get_contents($file);
        if ($final === false || ! hash_equals(hash('sha256', $new), hash('sha256', $final))) return;
    } finally {
        volissam_uninstall_release_htaccess_lock($volissam_lock);
    }
}

function volissam_uninstall_wpconfig_path(): string
{
    $inside = trailingslashit(ABSPATH) . 'wp-config.php';
    if (is_file($inside) && ! is_link($inside)) return $inside;
    $root = rtrim(wp_normalize_path(ABSPATH), '/');
    $parent = dirname($root) . '/wp-config.php';
    return (is_file($parent) && ! is_link($parent)) ? $parent : '';
}

/** Remove only the exact Volixta secure-cookie block from wp-config.php. */
function volissam_uninstall_remove_wpconfig_cookie_block(): void
{
    $file = volissam_uninstall_wpconfig_path();
    if ($file === '' || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file) || ! volissam_fs_is_writable($file)) return;

    $lock = function_exists('volissam_fs_acquire_path_lock')
        ? volissam_fs_acquire_path_lock($file, 'volixta-wpconfig')
        : false;
    if (! is_resource($lock)) return;

    try {
        $contents = volissam_fs_get_contents($file);
        if ($contents === false) return;
        $marker = VOLISSAM_WPCONFIG_COOKIE_MARKER;
        $quoted = preg_quote($marker, '/');
        preg_match_all('/^# BEGIN ' . $quoted . '[ \t]*\r?$/m', $contents, $begins, PREG_OFFSET_CAPTURE);
        preg_match_all('/^# END ' . $quoted . '[ \t]*\r?$/m', $contents, $ends, PREG_OFFSET_CAPTURE);
        if (count($begins[0] ?? []) !== 1 || count($ends[0] ?? []) !== 1) return;

        $start = (int) $begins[0][0][1];
        $end_start = (int) $ends[0][0][1];
        if ($end_start <= $start) return;
        $end = $end_start + strlen((string) $ends[0][0][0]);
        if (substr($contents, $end, 2) === "\r\n") $end += 2;
        elseif (substr($contents, $end, 1) === "\n" || substr($contents, $end, 1) === "\r") $end += 1;
        $new = substr($contents, 0, $start) . substr($contents, $end);

        if (! function_exists('volissam_fs_marker_only_replacement_is_safe')
            || ! volissam_fs_marker_only_replacement_is_safe($contents, $new, VOLISSAM_WPCONFIG_COOKIE_MARKER)) {
            return;
        }

        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) return;
        $dir = dirname($file);
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) return;
        $tmp = trailingslashit($dir) . '.volixta-uninstall-wpconfig-' . wp_generate_password(12, false, false) . '.tmp';
        $mode = @fileperms($file) & 0777;
        if (! $mode) $mode = 0640;
        if (! volissam_fs_create_or_verify_exact($tmp, $new, $mode)) return;

        $tmp_contents = volissam_fs_get_contents($tmp);
        if ($tmp_contents === false || ! hash_equals(hash('sha256', $new), hash('sha256', $tmp_contents))) {
            volissam_fs_delete($tmp);
            return;
        }

        $orig_owner = @fileowner($file);
        $tmp_owner  = @fileowner($tmp);
        $orig_group = @filegroup($file);
        $tmp_group  = @filegroup($tmp);
        if (($orig_owner !== false && $tmp_owner !== false && $orig_owner !== $tmp_owner)
            || ($orig_group !== false && $tmp_group !== false && $orig_group !== $tmp_group)) {
            volissam_fs_delete($tmp);
            return;
        }

        $current = volissam_fs_get_contents($file);
        if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) {
            volissam_fs_delete($tmp);
            return;
        }
        if (! volissam_fs_atomic_replace_existing_no_delete($tmp, $file)) {
            volissam_fs_delete($tmp);
            return;
        }

        // Verification only. Never perform a second overwrite on mismatch.
        clearstatcache(true, $file);
        $final = volissam_fs_get_contents($file);
        if ($final === false || ! hash_equals(hash('sha256', $new), hash('sha256', $final))) return;
    } finally {
        volissam_fs_release_path_lock($lock);
    }
}

function volissam_uninstall_acme_document_root(): string
{
    $server_root = isset($_SERVER['DOCUMENT_ROOT']) ? sanitize_text_field((string) wp_unslash($_SERVER['DOCUMENT_ROOT'])) : '';
    if ($server_root !== '' && is_dir($server_root)) {
        $real = realpath($server_root);
        if (is_string($real) && $real !== '') return untrailingslashit($real);
    }
    $fallback = function_exists('get_home_path') ? get_home_path() : ABSPATH;
    $real = realpath($fallback);
    return untrailingslashit(is_string($real) && $real !== '' ? $real : $fallback);
}

function volissam_uninstall_acme_allowed_roots(): array
{
    $roots = [];
    $docroot = volissam_uninstall_acme_document_root();
    $parent = dirname($docroot);
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $roots[] = trailingslashit($parent) . '.volixta-ssl';
    }
    if (defined('WP_CONTENT_DIR')) {
        $roots[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-ssl';
    }
    return array_values(array_unique(array_map(
        static fn($path) => untrailingslashit(wp_normalize_path((string) $path)),
        $roots
    )));
}

function volissam_uninstall_acme_owner_contents(string $dir): string
{
    $normalized = untrailingslashit(wp_normalize_path((string) (realpath($dir) ?: $dir)));
    $secret = function_exists('wp_salt') ? wp_salt('auth') : (defined('AUTH_KEY') ? AUTH_KEY : 'volixta');
    return "Volixta SSL Storage\n" . hash_hmac('sha256', 'volixta-ssl-storage|' . $normalized, (string) $secret) . "\n";
}

/**
 * A pre-1.4.3 directory can be adopted only if its path is one of the two
 * fixed Volixta locations and every existing top-level entry is a name that
 * Volixta 1.4.x itself could have created.
 */
function volissam_uninstall_acme_legacy_shape_is_known(string $dir): bool
{
    $entries = @scandir($dir);
    if (! is_array($entries)) return false;
    $fixed = [
        '.', '..', '.htaccess', 'index.php', 'account-private.pem',
        'production', 'staging', 'dns-pending', '.volixta-owner',
    ];
    foreach ($entries as $entry) {
        if (in_array($entry, $fixed, true)) continue;
        if (preg_match('/^csr-[A-Za-z0-9._-]+\.cnf$/', (string) $entry)) continue;
        return false;
    }
    return true;
}

function volissam_uninstall_validate_acme_root(string $dir, bool $migrate_legacy = true): bool
{
    if ($dir === '' || is_link($dir) || ! is_dir($dir)) return false;
    $normalized = untrailingslashit(wp_normalize_path($dir));
    if (basename($normalized) !== '.volixta-ssl') return false;
    if (! in_array($normalized, volissam_uninstall_acme_allowed_roots(), true)) return false;

    $real = realpath($dir);
    if (! is_string($real) || basename(wp_normalize_path($real)) !== '.volixta-ssl') return false;

    $marker = trailingslashit($dir) . '.volixta-owner';
    $expected = volissam_uninstall_acme_owner_contents($dir);
    if (! is_file($marker)) {
        if (! $migrate_legacy || ! volissam_uninstall_acme_legacy_shape_is_known($dir) || is_link($marker)) return false;
        if (! volissam_fs_create_or_verify_exact($marker, $expected, 0600)) return false;
        volissam_fs_chmod($marker, 0600);
    }
    if (is_link($marker) || ! is_file($marker) || ! volissam_fs_is_readable($marker)) return false;
    $actual = volissam_fs_get_contents($marker);
    if (! is_string($actual)) return false;
    if (hash_equals(hash('sha256', $expected), hash('sha256', $actual))) return true;
    if ($migrate_legacy
        && preg_match('/^Volixta SSL Storage\n[a-f0-9]{64}\n$/', $actual)
        && volissam_uninstall_acme_legacy_shape_is_known($dir)
        && function_exists('volissam_fs_replace_exact_existing')
        && volissam_fs_replace_exact_existing($marker, $expected, 0600)) {
        return true;
    }
    return false;
}

function volissam_uninstall_acme_child_is_safe(string $root, string $path, bool $must_exist = false): bool
{
    if (! volissam_uninstall_validate_acme_root($root, false) || $path === '' || is_link($path)) return false;
    if ($must_exist && ! file_exists($path)) return false;

    $root_real = realpath($root);
    $parent_real = realpath(dirname($path));
    if (! is_string($root_real) || ! is_string($parent_real)) return false;
    $root_real = untrailingslashit(wp_normalize_path($root_real));
    $parent_real = untrailingslashit(wp_normalize_path($parent_real));
    if ($parent_real !== $root_real && strpos($parent_real, trailingslashit($root_real)) !== 0) return false;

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
        if (! is_string($real)) return false;
        $real = wp_normalize_path($real);
        if (strpos($real, trailingslashit($root_real)) !== 0) return false;
    }
    return true;
}

function volissam_uninstall_delete_file_verified(string $path): bool
{
    if ($path === '' || is_link($path)) return false;
    if (! is_file($path)) return true;
    wp_delete_file($path);
    clearstatcache(true, $path);
    return ! is_file($path);
}

function volissam_uninstall_cleanup_acme_storage(): void
{
    $dir = (string) get_option('volissam_acme_storage_dir', '');
    if (! volissam_uninstall_validate_acme_root($dir, true)) {
        // If the path option was lost/corrupted, recover only a directory that
        // already carries Volixta's valid ownership marker. Never adopt an
        // unmarked legacy-looking directory without the stored option proving
        // that Volixta previously selected it.
        $dir = '';
        foreach (volissam_uninstall_acme_allowed_roots() as $candidate) {
            if (volissam_uninstall_validate_acme_root($candidate, false)) {
                $dir = $candidate;
                break;
            }
        }
        if ($dir === '') return;
    }

    // A pending DNS-01 order can hold a private key/CSR even when certificate
    // issuance never completed. Remove only the two fixed pending files.
    $pending = trailingslashit($dir) . 'dns-pending';
    if (is_link($pending)) return; // fail closed on any unexpected indirection.
    if (is_dir($pending)) {
        foreach (['private-key.pem', 'request.csr.der'] as $name) {
            $path = trailingslashit($pending) . $name;
            if (is_file($path)) {
                if (! volissam_uninstall_acme_child_is_safe($dir, $path, true) || ! volissam_uninstall_delete_file_verified($path)) return;
            }
        }
        // Never recursively remove unknown files.
        if (! volissam_fs_delete($pending, false, 'd') && is_dir($pending)) return;
    }

    $account_key = trailingslashit($dir) . 'account-private.pem';
    if (is_file($account_key)) {
        if (! volissam_uninstall_acme_child_is_safe($dir, $account_key, true) || ! volissam_uninstall_delete_file_verified($account_key)) return;
    }

    // Never delete protection files that were changed by the user or server.
    $expected_protection = [
        '.htaccess' => "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n",
        'index.php' => "<?php\nhttp_response_code(404);\nexit;\n",
    ];
    foreach ($expected_protection as $name => $expected_contents) {
        $path = trailingslashit($dir) . $name;
        if (! is_file($path) || is_link($path)) continue;
        if (! volissam_uninstall_acme_child_is_safe($dir, $path, true)) return;
        $actual = volissam_fs_get_contents($path);
        if ($actual !== false && hash_equals(hash('sha256', $expected_contents), hash('sha256', $actual))) {
            if (! volissam_uninstall_delete_file_verified($path)) return;
        }
    }

    $known_cert_files = ['private-key.pem', 'certificate.pem', 'ca-bundle.pem', 'fullchain.pem', '.generation-pending'];
    foreach (['production', 'staging'] as $environment) {
        $subdir = trailingslashit($dir) . $environment;
        if (is_link($subdir)) return;
        if (! is_dir($subdir)) continue;
        if (! volissam_uninstall_acme_child_is_safe($dir, $subdir, true)) return;
        foreach ($known_cert_files as $name) {
            $path = trailingslashit($subdir) . $name;
            if (! is_file($path)) continue;
            if (! volissam_uninstall_acme_child_is_safe($dir, $path, true) || ! volissam_uninstall_delete_file_verified($path)) return;
        }
        if (! volissam_fs_delete($subdir, false, 'd') && is_dir($subdir)) return;
    }

    foreach ((array) glob(trailingslashit($dir) . 'csr-*.cnf', GLOB_NOSORT) as $path) {
        if (! is_file($path)) continue;
        if (! volissam_uninstall_acme_child_is_safe($dir, $path, true) || ! volissam_uninstall_delete_file_verified($path)) return;
    }

    // Remove the ownership marker last, and only when nothing unexpected is left.
    $remaining = @scandir($dir);
    if (! is_array($remaining)) return;
    $remaining = array_values(array_diff($remaining, ['.', '..', '.volixta-owner']));
    if (! empty($remaining)) return;

    $marker = trailingslashit($dir) . '.volixta-owner';
    if (is_file($marker)) {
        if (! volissam_uninstall_acme_child_is_safe($dir, $marker, true) || ! volissam_uninstall_delete_file_verified($marker)) return;
    }
    volissam_fs_delete($dir, false, 'd');
}

function volissam_uninstall_delete_dynamic_transients_for_blog(): void
{
    global $wpdb;
    if (! isset($wpdb->options)) return;

    // Remove only Volixta-owned transient rows, including per-user backup proof
    // and CSP rate-limit entries. The prefix is escaped before LIKE matching.
    $value_like   = $wpdb->esc_like('_transient_volissam_') . '%';
    $timeout_like = $wpdb->esc_like('_transient_timeout_volissam_') . '%';
    // Direct SQL is appropriate here because uninstall must remove dynamically named
    // transients that cannot be enumerated through a core transient API. The query
    // is fully prepared, and caching is irrelevant while deleting plugin data.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall-only cleanup of Volixta transient rows.
    $wpdb->query(
        $wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
            $value_like,
            $timeout_like
        )
    );
}

function volissam_uninstall_delete_all_options_for_blog(): void
{
    volissam_uninstall_cleanup_acme_storage();
    delete_option('volissam_php_redirect_enabled');
    delete_option('volissam_headers_options');
    delete_option('volissam_headers_active');
    delete_option('volissam_external_security_headers');
    delete_option('volissam_htaccess_safety_backup');
    delete_option('volissam_mcf_last_scan');   // Mixed Content Fixer last scan
    delete_option('volissam_mcf_runtime_enabled'); // Live Mixed Content Fixer
    delete_option('volissam_local_https_skipped'); // Local guided-setup HTTPS preference
    delete_option('volissam_setup_wizard_pending');
    delete_option('volissam_setup_wizard_seen');
    delete_option('volissam_setup_completed');
    delete_option('volissam_setup_completed_version');
    delete_option('volissam_plugin_version');
    delete_option('volissam_secure_cookies_enabled');
    delete_option('volissam_wpconfig_safety_backup');
    delete_option('volissam_csp_reporting_enabled'); // Removed CSP Monitoring state from 1.3.4.
    delete_option('volissam_csp_violation_reports'); // Removed CSP Monitoring state from 1.3.4.
    delete_option('volissam_mcf_deep_scan'); // Deep Mixed Content Scan state
    delete_option('volissam_mcf_deep_ignored'); // Ignored Deep Scan issues
    delete_option('volissam_mcf_deep_tick_lock');
    delete_option('volissam_hardening_options');
    delete_option('volissam_acme_settings');
    delete_option('volissam_hosting_settings');
    delete_option('volissam_acme_meta');
    delete_option('volissam_acme_meta_staging');
    delete_option('volissam_acme_account_kid');
    delete_option('volissam_acme_storage_dir');
    delete_option('volissam_acme_issue_lock');
    delete_option('volissam_wpconfig_backup_cleanup_132');
    delete_option('volissam_alert_settings');
    delete_option('volissam_alert_sent');
    delete_option('volissam_notification_baseline');
    delete_option('volissam_acme_dns_pending');
    // Transients used in admin UI
    delete_transient('volissam_flash_notice');
    delete_transient('volissam_last_error');
    delete_transient('volissam_mcf_live_check');
    volissam_uninstall_delete_dynamic_transients_for_blog();
}

// --- Cleanup .htaccess backups
function volissam_uninstall_cleanup_protected_ht_backups(bool $remove_safety = false): void
{
    $ht = volissam_uninstall_htaccess_path();
    if (! $ht) return;
    foreach (volissam_uninstall_backup_allowed_dirs() as $dir) {
        if (! is_dir($dir) || is_link($dir) || ! volissam_uninstall_validate_backup_dir($dir, true)) continue;
        $real_dir = realpath($dir);
        if (! $real_dir || basename($real_dir) !== '.volixta-backups') continue;

        // Automatic rollback backups are plugin working files and can be removed.
        foreach (@glob(trailingslashit($real_dir) . 'htaccess-auto-*.txt', GLOB_NOSORT) ?: [] as $file) {
            if (is_file($file) && ! is_link($file)) wp_delete_file($file);
        }
        // Remove only legacy wp-config.php backup copies from 1.3.0/1.3.1.
        // Current versions never create these files.
        foreach (['wpconfig-auto-*.txt', 'wpconfig-uninstall-*.txt'] as $pattern) {
            foreach (@glob(trailingslashit($real_dir) . $pattern, GLOB_NOSORT) ?: [] as $file) {
                if (is_file($file) && ! is_link($file)) wp_delete_file($file);
            }
        }

        // Remove Volixta-created safety backups only after a verified successful
        // .htaccess cleanup. If cleanup failed, preserve them as recovery points.
        $safety = @glob(trailingslashit($real_dir) . 'htaccess-safety-*.txt', GLOB_NOSORT) ?: [];
        if ($remove_safety) {
            foreach ($safety as $file) {
                if (is_file($file) && ! is_link($file)) wp_delete_file($file);
            }
            $safety = @glob(trailingslashit($real_dir) . 'htaccess-safety-*.txt', GLOB_NOSORT) ?: [];
        }
        if (empty($safety)) {
            $deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
            $index = "<?php\nhttp_response_code(404);\nexit;\n";
            $expected = ['.htaccess' => $deny, 'index.php' => $index];
            $can_remove_dir = true;

            foreach ($expected as $name => $expected_contents) {
                $path = trailingslashit($real_dir) . $name;
                if (! is_file($path)) continue;
                if (is_link($path)) {
                    $can_remove_dir = false;
                    continue;
                }
                $actual = volissam_fs_get_contents($path);
                if ($actual === false || ! hash_equals(hash('sha256', $expected_contents), hash('sha256', $actual))) {
                    // A user/server changed this protection file. Never delete it.
                    $can_remove_dir = false;
                    continue;
                }
                wp_delete_file($path);
            }

            if ($can_remove_dir) {
                $marker = trailingslashit($real_dir) . '.volixta-owner';
                if (is_file($marker) && ! is_link($marker)) {
                    $expected_marker = volissam_uninstall_backup_owner_contents($real_dir);
                    $actual_marker = volissam_fs_get_contents($marker);
                    if ($actual_marker === false || ! hash_equals(hash('sha256', $expected_marker), hash('sha256', $actual_marker))) {
                        $can_remove_dir = false;
                    } else {
                        wp_delete_file($marker);
                    }
                }
            }
            if ($can_remove_dir) {
                volissam_fs_delete($real_dir, false, 'd');
            }
        }
    }
}


if (function_exists('wp_clear_scheduled_hook')) {
    wp_clear_scheduled_hook('volissam_acme_daily_renewal');
    wp_clear_scheduled_hook('volissam_notification_daily_check');
}

// --- Exécution désinstallation globale (seulement sur site principal en multisite)
if (! is_multisite() || is_main_site()) {
    $volissam_needs_htaccess_edit = volissam_uninstall_marker_text_present(VOLISSAM_MARKER)
        || volissam_uninstall_marker_text_present(VOLISSAM_REDIRECT_MARKER);

    // Fail closed: if Volixta must edit an existing .htaccess during uninstall,
    // first preserve and verify the exact current file. If that is impossible,
    // leave .htaccess untouched rather than risk altering user/server rules.
    $volissam_uninstall_snapshot = $volissam_needs_htaccess_edit
        ? volissam_uninstall_create_htaccess_snapshot()
        : '';
    $volissam_can_edit_htaccess = ! $volissam_needs_htaccess_edit || $volissam_uninstall_snapshot !== '';

    if ($volissam_can_edit_htaccess) {
        volissam_uninstall_remove_block_fully(VOLISSAM_MARKER);
        volissam_uninstall_remove_block_fully(VOLISSAM_REDIRECT_MARKER);
    }

    $volissam_htaccess_clean = ! volissam_uninstall_marker_text_present(VOLISSAM_MARKER)
        && ! volissam_uninstall_marker_text_present(VOLISSAM_REDIRECT_MARKER);

    // The uninstall snapshot is temporary. Remove it only after verified cleanup;
    // otherwise preserve it as a recovery point.
    if ($volissam_htaccess_clean && $volissam_uninstall_snapshot !== '' && is_file($volissam_uninstall_snapshot) && ! is_link($volissam_uninstall_snapshot)) {
        wp_delete_file($volissam_uninstall_snapshot);
    }

    volissam_uninstall_remove_wpconfig_cookie_block();
    volissam_uninstall_cleanup_protected_ht_backups($volissam_htaccess_clean);
}

// --- Remove options (single / multisite)
if (is_multisite()) {
    $volissam_page = 1;
    do {
        $volissam_sites = get_sites([
            'fields' => 'ids',
            'number' => 200,
            'offset' => ($volissam_page - 1) * 200,
        ]);
        foreach ($volissam_sites as $blog_id) {
            switch_to_blog($blog_id);
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook('volissam_acme_daily_renewal');
                wp_clear_scheduled_hook('volissam_notification_daily_check');
            }
            volissam_uninstall_delete_all_options_for_blog();
            restore_current_blog();
        }
        $volissam_page++;
    } while (! empty($volissam_sites) && count($volissam_sites) === 200);

    // Cleanup site-wide options
    delete_site_option('volissam_php_redirect_enabled');
    delete_site_option('volissam_headers_options');
    delete_site_option('volissam_setup_wizard_pending');
    delete_site_option('volissam_setup_wizard_seen');
    delete_site_option('volissam_setup_completed');
    delete_site_option('volissam_setup_completed_version');
    delete_site_option('volissam_network_plugin_version');
    delete_site_option('volissam_headers_active');
    delete_site_option('volissam_external_security_headers');
    delete_site_option('volissam_mcf_last_scan');
    delete_site_option('volissam_mcf_runtime_enabled');
    delete_site_option('volissam_mcf_deep_tick_lock');
    delete_site_option('volissam_hardening_options');
    delete_site_option('volissam_secure_cookies_enabled');
    delete_site_option('volissam_wpconfig_safety_backup');
    delete_site_option('volissam_csp_reporting_enabled'); // Removed CSP Monitoring state from 1.3.4.
    delete_site_option('volissam_csp_violation_reports'); // Removed CSP Monitoring state from 1.3.4.
    delete_site_option('volissam_acme_settings');
    delete_site_option('volissam_acme_meta');
    delete_site_option('volissam_acme_meta_staging');
    delete_site_option('volissam_acme_account_kid');
    delete_site_option('volissam_acme_storage_dir');
    delete_site_option('volissam_acme_issue_lock');
    delete_site_option('volissam_alert_settings');
    delete_site_option('volissam_alert_sent');
    delete_site_option('volissam_notification_baseline');
    delete_site_option('volissam_acme_dns_pending');
} else {
    volissam_uninstall_delete_all_options_for_blog();
}
