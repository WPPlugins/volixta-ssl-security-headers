<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Volixta Hardening Options stored in WP:
 *
 * [
 *   'secure_cookies' => true|false,
 *   'no_indexing'    => true|false,
 *   'no_enum'        => true|false,
 * ]
 */

define('VOLISSAM_OPT_HARDEN', 'volissam_hardening_options');
define('VOLISSAM_MARKER_NO_INDEX', 'Volixta No Directory Indexing');

/**
 * Retrieve hardening configuration.
 */
function volissam_get_hardening_config(): array
{
    $defaults = [
        'secure_cookies' => false,
        'no_indexing'    => false,
        'no_enum'        => false,
    ];

    $stored = get_option(VOLISSAM_OPT_HARDEN, []);
    if (!is_array($stored)) {
        $stored = [];
    }

    return array_merge($defaults, $stored);
}

/**
 * Save hardening configuration.
 */
function volissam_save_hardening_config(array $cfg): void
{
    update_option(VOLISSAM_OPT_HARDEN, $cfg, false);
}

/* ============================================================
 * 1️⃣ SECURE COOKIES (wp-config.php injection)
 * ============================================================ */
function volissam_apply_secure_cookies(): void
{
    $cfg = volissam_get_hardening_config();
    if (empty($cfg['secure_cookies'])) {
        return;
    }

    $wpconfig = ABSPATH . 'wp-config.php';

    if (!file_exists($wpconfig) || !wp_is_writable($wpconfig)) {
        return;
    }

    $content = file_get_contents($wpconfig);
    if ($content === false) {
        return;
    }

    // Avoid duplicate injection
    if (strpos($content, 'COOKIE_SECURE') !== false) {
        return;
    }

    $block  = "\n// Begin Volixta Secure Cookies\n";
    $block .= "define('COOKIE_SECURE', true);\n";
    $block .= "define('COOKIE_HTTPONLY', true);\n";
    $block .= "// End Volixta Secure Cookies\n";

    file_put_contents($wpconfig, $content . $block);
}
add_action('init', 'volissam_apply_secure_cookies');


/* ============================================================
 * 2️⃣ DISABLE DIRECTORY INDEXING (.htaccess)
 * ============================================================ */
function volissam_apply_no_indexing(): void
{
    $cfg = volissam_get_hardening_config();
    if (empty($cfg['no_indexing'])) {
        return;
    }

    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }

    $lines = [
        '<IfModule mod_autoindex.c>',
        'Options -Indexes',
        '</IfModule>',
    ];

    volissam_write_block(VOLISSAM_MARKER_NO_INDEX, $lines);
}
add_action('init', 'volissam_apply_no_indexing', 20);


/* ============================================================
 * 3️⃣ BLOCK USER ENUMERATION (?author=1 + REST users)
 * ============================================================ */
function volissam_block_user_enumeration(): void
{
    $cfg = volissam_get_hardening_config();
    if (empty($cfg['no_enum'])) {
        return;
    }

    /**
     * Block ?author=1 style enumeration
     */
    add_action('init', function () {

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (!is_user_logged_in() && isset($_GET['author'])) {

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $author = sanitize_text_field(wp_unslash($_GET['author']));

            if (preg_match('/^\d+$/', $author)) {
                wp_safe_redirect(home_url('/'));
                exit;
            }
        }
    });

    /**
     * Block REST API user listing for visitors
     */
    add_filter('rest_endpoints', function ($endpoints) {
        if (!is_user_logged_in()) {
            unset($endpoints['/wp/v2/users']);
            unset($endpoints['/wp/v2/users/(?P<id>[\d]+)']);
        }
        return $endpoints;
    });
}
add_action('init', 'volissam_block_user_enumeration', 30);


/* ============================================================
 * ADMIN SAVE HANDLER
 * ============================================================ */
add_action('admin_init', function () {

    if (!current_user_can('manage_options')) {
        return;
    }

    if (
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        !isset($_POST['volissam_action'])
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        || sanitize_key($_POST['volissam_action']) !== 'save_hardening'
    ) {
        return;
    }

    check_admin_referer('volissam_action', 'volissam_nonce');

    $cfg = [
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        'secure_cookies' => !empty($_POST['volissam_secure_cookies']),
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        'no_indexing'    => !empty($_POST['volissam_no_indexing']),
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        'no_enum'        => !empty($_POST['volissam_no_enum']),
    ];

    volissam_save_hardening_config($cfg);

    volissam_set_flash('success', __('Hardening settings saved.', 'volixta-ssl-security-headers'));
    wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
    exit;
});
