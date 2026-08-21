<?php
// Exit if uninstall not called from WordPress.
if (! defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// Markers
defined('VOLISSAM_MARKER')          || define('VOLISSAM_MARKER', 'Volixta Security Headers');
defined('VOLISSAM_REDIRECT_MARKER') || define('VOLISSAM_REDIRECT_MARKER', 'Volixta HTTPS Redirect');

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


/** Return true only when an exact single Volixta marker block exists. */
function volissam_uninstall_has_marker(string $marker): bool
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file || ! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) {
        return false;
    }
    $contents = volissam_fs_get_contents($file);
    if ($contents === false || $marker === '' || preg_match('/[\r\n]/', $marker)) return false;
    $quoted = preg_quote($marker, '/');
    preg_match_all('/^# BEGIN ' . $quoted . '[ \t]*\r?$/m', $contents, $begins);
    preg_match_all('/^# END ' . $quoted . '[ \t]*\r?$/m', $contents, $ends);
    return count($begins[0] ?? []) === 1 && count($ends[0] ?? []) === 1;
}

/**
 * Create and verify an exact safety snapshot before uninstall edits .htaccess.
 * The snapshot is intentionally preserved after uninstall.
 */
function volissam_uninstall_create_htaccess_snapshot(): bool
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file || ! volissam_fs_exists($file) || is_link($file) || ! volissam_fs_is_file($file) || ! volissam_fs_is_readable($file)) {
        return false;
    }
    $contents = volissam_fs_get_contents($file);
    if ($contents === false) return false;

    $docroot = dirname($file);
    $parent = dirname($docroot);
    $candidates = [];
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $candidates[] = trailingslashit($parent) . '.volixta-backups';
    }
    if (defined('WP_CONTENT_DIR')) {
        $candidates[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';
    }

    foreach (array_unique($candidates) as $dir) {
        if (is_link($dir)) continue;
        if (! is_dir($dir) && ! wp_mkdir_p($dir)) continue;
        if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) continue;
        volissam_fs_chmod($dir, 0700);

        $real_dir = realpath($dir);
        $real_doc = realpath($docroot);
        $inside_public = is_string($real_dir) && is_string($real_doc)
            && ($real_dir === $real_doc || strpos(wp_normalize_path($real_dir), trailingslashit(wp_normalize_path($real_doc))) === 0);
        if ($inside_public) {
            $deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
            $index = "<?php\nhttp_response_code(404);\nexit;\n";
            if (! volissam_fs_put_contents(trailingslashit($dir) . '.htaccess', $deny, 0644)) continue;
            if (! volissam_fs_put_contents(trailingslashit($dir) . 'index.php', $index, 0644)) continue;
        }

        $backup = trailingslashit($dir) . 'htaccess-safety-uninstall-' . gmdate('Ymd-His') . '-' . wp_generate_password(6, false, false) . '.txt';
        if (! volissam_fs_put_contents($backup, $contents, 0600)) {
            if (is_file($backup)) wp_delete_file($backup);
            continue;
        }
        volissam_fs_chmod($backup, 0600);
        $copy = volissam_fs_get_contents($backup);
        if ($copy !== false && hash_equals(hash('sha256', $contents), hash('sha256', $copy))) {
            return true;
        }
        wp_delete_file($backup);
    }
    return false;
}

/**
 * Remove exactly one Volixta block during uninstall without normalizing or
 * rewriting any unrelated .htaccess bytes. Malformed/duplicate markers fail closed.
 */
function volissam_uninstall_remove_block_fully(string $marker): void
{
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

    // Re-check the source just before replacement so another process is never clobbered.
    $current = volissam_fs_get_contents($file);
    if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) return;

    $dir = dirname($file);
    $tmp = trailingslashit($dir) . '.volixta-uninstall-' . wp_generate_password(12, false, false) . '.tmp';
    $mode = @fileperms($file) & 0777;
    if (! $mode) $mode = 0644;
    if (! volissam_fs_put_contents($tmp, $new, $mode)) {
        volissam_fs_delete($tmp);
        return;
    }

    // Last concurrency check immediately before replacement.
    $current = volissam_fs_get_contents($file);
    if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) {
        volissam_fs_delete($tmp);
        return;
    }
    if (! volissam_fs_move($tmp, $file, true)) {
        volissam_fs_delete($tmp);
    }
}

function volissam_uninstall_cleanup_acme_storage(): void
{
    $dir = (string) get_option('volissam_acme_storage_dir', '');
    if ($dir === '' || basename(wp_normalize_path($dir)) !== '.volixta-ssl' || ! is_dir($dir)) {
        return;
    }

    $known_root_files = [
        'account-private.pem',
        '.htaccess',
        'index.php',
    ];
    foreach ($known_root_files as $name) {
        $path = trailingslashit($dir) . $name;
        if (is_file($path)) wp_delete_file($path);
    }

    $known_cert_files = ['private-key.pem', 'certificate.pem', 'ca-bundle.pem', 'fullchain.pem'];
    foreach (['production', 'staging'] as $environment) {
        $subdir = trailingslashit($dir) . $environment;
        foreach ($known_cert_files as $name) {
            $path = trailingslashit($subdir) . $name;
            if (is_file($path)) wp_delete_file($path);
        }
        if (volissam_fs_is_dir($subdir)) volissam_fs_delete($subdir, false, 'd');
    }

    // Remove only Volixta temporary CSR files that may remain after an interrupted operation.
    foreach ((array) glob(trailingslashit($dir) . 'csr-*.cnf', GLOB_NOSORT) as $path) {
        if (is_file($path)) wp_delete_file($path);
    }

    volissam_fs_delete($dir, false, 'd'); // succeeds only if no unrelated files are present.
}

function volissam_uninstall_delete_all_options_for_blog(): void
{
    volissam_uninstall_cleanup_acme_storage();
    delete_option('volissam_php_redirect_enabled');
    delete_option('volissam_headers_options');
    delete_option('volissam_headers_active');
    delete_option('volissam_htaccess_safety_backup');
    delete_option('volissam_mcf_last_scan');   // Mixed Content Fixer last scan
    delete_option('volissam_mcf_runtime_enabled'); // Live Mixed Content Fixer
    delete_option('volissam_local_https_skipped'); // Local guided-setup HTTPS preference
    delete_option('volissam_mcf_deep_scan'); // Deep Mixed Content Scan state
    delete_option('volissam_mcf_deep_ignored'); // Ignored Deep Scan issues
    delete_option('volissam_hardening_options');
    delete_option('volissam_acme_settings');
delete_option('volissam_hosting_settings');
    delete_option('volissam_acme_meta');
    delete_option('volissam_acme_meta_staging');
    delete_option('volissam_acme_account_kid');
    delete_option('volissam_acme_storage_dir');
    delete_option('volissam_acme_issue_lock');
    // Transients used in admin UI
    delete_transient('volissam_flash_notice');
    delete_transient('volissam_last_error');
}

// --- Cleanup .htaccess backups
function volissam_uninstall_cleanup_protected_ht_backups(): void
{
    $ht = volissam_uninstall_htaccess_path();
    if (! $ht) return;
    $docroot = dirname($ht);
    $parent = dirname($docroot);
    $dirs = [];
    if ($parent !== '' && $parent !== '/' && $parent !== $docroot) {
        $dirs[] = trailingslashit($parent) . '.volixta-backups';
    }
    if (defined('WP_CONTENT_DIR')) {
        $dirs[] = trailingslashit(WP_CONTENT_DIR) . '.volixta-backups';
    }

    foreach (array_unique($dirs) as $dir) {
        if (! is_dir($dir) || is_link($dir)) continue;
        $real_dir = realpath($dir);
        if (! $real_dir || basename($real_dir) !== '.volixta-backups') continue;

        // Automatic rollback backups are plugin working files and can be removed.
        foreach (@glob(trailingslashit($real_dir) . 'htaccess-auto-*.txt', GLOB_NOSORT) ?: [] as $file) {
            if (is_file($file) && ! is_link($file)) wp_delete_file($file);
        }

        // User-created htaccess-safety-* files are deliberately preserved so a
        // restore point remains available even if the plugin is removed.
        $safety = @glob(trailingslashit($real_dir) . 'htaccess-safety-*.txt', GLOB_NOSORT) ?: [];
        if (empty($safety)) {
            foreach (['.htaccess', 'index.php'] as $name) {
                $path = trailingslashit($real_dir) . $name;
                if (is_file($path) && ! is_link($path)) wp_delete_file($path);
            }
            volissam_fs_delete($real_dir, false, 'd');
        }
    }
}

function volissam_uninstall_cleanup_ht_backups(): void
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file) {
        return;
    }

    $pattern = $file . '.bak-*';
    $files   = @glob($pattern, GLOB_NOSORT) ?: [];

    foreach ($files as $bak) {
        // security: only delete expected pattern in same directory
        if (is_file($bak) && strpos($bak, basename($file) . '.bak-') !== false) {
            wp_delete_file($bak);
        }
    }
}

if (function_exists('wp_clear_scheduled_hook')) {
    wp_clear_scheduled_hook('volissam_acme_daily_renewal');
}

// --- Exécution désinstallation globale (seulement sur site principal en multisite)
if (! is_multisite() || is_main_site()) {
    $volissam_needs_htaccess_edit = volissam_uninstall_has_marker(VOLISSAM_MARKER)
        || volissam_uninstall_has_marker(VOLISSAM_REDIRECT_MARKER);

    // Fail closed: if Volixta must edit an existing .htaccess during uninstall,
    // first preserve and verify the exact current file. If that is impossible,
    // leave .htaccess untouched rather than risk altering user/server rules.
    $volissam_can_edit_htaccess = ! $volissam_needs_htaccess_edit
        || volissam_uninstall_create_htaccess_snapshot();

    if ($volissam_can_edit_htaccess) {
        volissam_uninstall_remove_block_fully(VOLISSAM_MARKER);
        volissam_uninstall_remove_block_fully(VOLISSAM_REDIRECT_MARKER);
    }

    volissam_uninstall_cleanup_ht_backups();
    volissam_uninstall_cleanup_protected_ht_backups();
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
            volissam_uninstall_delete_all_options_for_blog();
            restore_current_blog();
        }
        $volissam_page++;
    } while (! empty($volissam_sites) && count($volissam_sites) === 200);

    // Cleanup site-wide options
    delete_site_option('volissam_php_redirect_enabled');
    delete_site_option('volissam_headers_options');
    delete_site_option('volissam_headers_active');
    delete_site_option('volissam_mcf_last_scan');
    delete_site_option('volissam_mcf_runtime_enabled');
    delete_site_option('volissam_hardening_options');
    delete_site_option('volissam_acme_settings');
    delete_site_option('volissam_acme_meta');
    delete_site_option('volissam_acme_meta_staging');
    delete_site_option('volissam_acme_account_kid');
    delete_site_option('volissam_acme_storage_dir');
    delete_site_option('volissam_acme_issue_lock');
} else {
    volissam_uninstall_delete_all_options_for_blog();
}
