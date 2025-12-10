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

// --- Helpers
function volissam_uninstall_htaccess_path(): string
{
    $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
    return trailingslashit($home_path) . '.htaccess';
}

/**
 * Supprime complètement un bloc .htaccess (y compris # BEGIN / # END).
 */
function volissam_uninstall_remove_block_fully(string $marker): void
{
    $file = volissam_uninstall_htaccess_path();
    if (! $file || ! file_exists($file) || ! wp_is_writable($file)) {
        return;
    }

    $contents = file_get_contents($file);
    if ($contents === false) {
        return;
    }

    // Regex : supprime le bloc complet
    $pattern = sprintf(
        '/\n?# BEGIN %1$s.*?# END %1$s\n?/s',
        preg_quote($marker, '/')
    );
    $new = preg_replace($pattern, "\n", $contents);

    if ($new !== null && $new !== $contents) {
        file_put_contents($file, $new);
    }
}

function volissam_uninstall_delete_all_options_for_blog(): void
{
    delete_option('volissam_php_redirect_enabled');
    delete_option('volissam_headers_options');
    delete_option('volissam_mcf_last_scan');   // Mixed Content Fixer last scan
    delete_option('volissam_hardening_options');
    // Transients used in admin UI
    delete_transient('volissam_flash_notice');
    delete_transient('volissam_last_error');
}

// --- Cleanup .htaccess backups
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

// --- Exécution désinstallation globale (seulement sur site principal en multisite)
if (! is_multisite() || is_main_site()) {
    volissam_uninstall_cleanup_ht_backups();
    volissam_uninstall_remove_block_fully(VOLISSAM_MARKER);
    volissam_uninstall_remove_block_fully(VOLISSAM_REDIRECT_MARKER);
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
    delete_site_option('volissam_mcf_last_scan');
    delete_site_option('volissam_hardening_options');
} else {
    volissam_uninstall_delete_all_options_for_blog();
}
