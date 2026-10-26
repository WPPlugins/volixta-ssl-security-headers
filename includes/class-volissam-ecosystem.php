<?php
/**
 * Volixta Ecosystem discovery screen.
 *
 * Installation and activation deliberately delegate to the native WordPress
 * actions; this plugin never performs its own plugin ZIP download or install.
 */
if (! defined('ABSPATH')) {
    exit;
}

/**
 * Product definitions use fixed plugin directory slugs, not request input.
 * The admin pages are resolved only when WordPress has registered them.
 *
 * @return array<string,array<string,mixed>>
 */
function volissam_ecosystem_products(): array
{
    return [
        'volixta-analytics-lite' => [
            'name' => __('Volixta Analytics Lite', 'volixta-ssl-security-headers'),
            'description' => __('Privacy-focused, self-hosted visitor analytics and traffic insights.', 'volixta-ssl-security-headers'),
            'icon' => 'chart-area',
            'pages' => ['volixta-analytics-lite'],
        ],
        'volixta-support' => [
            'name' => __('Volixta Support', 'volixta-ssl-security-headers'),
            'description' => __('Manage support tickets, customer conversations and support plans.', 'volixta-ssl-security-headers'),
            'icon' => 'sos',
            'pages' => ['volixta-support', 'volixta-support-inbox'],
        ],
        'volixta-task-manager-lite' => [
            'name' => __('Volixta Task Manager Lite', 'volixta-ssl-security-headers'),
            'description' => __('Organize projects and tasks with Kanban boards, deadlines and reports.', 'volixta-ssl-security-headers'),
            'icon' => 'clipboard',
            'pages' => ['volixta-task-manager-lite', 'volixta-task-manager'],
        ],
        'volixta-database-manager' => [
            'name' => __('Volixta Database Manager', 'volixta-ssl-security-headers'),
            'description' => __('Explore, maintain and optimize your WordPress database.', 'volixta-ssl-security-headers'),
            'icon' => 'database',
            'pages' => ['volixta-database-manager'],
        ],
        'volixta-booking' => [
            'name' => __('Volixta Booking', 'volixta-ssl-security-headers'),
            'description' => __('Appointments, staff, services and booking management for WordPress.', 'volixta-ssl-security-headers'),
            'icon' => 'calendar-alt',
            'external_url' => 'https://volixta.com/',
        ],
    ];
}

/**
 * Find an admin page only when it has been registered by an active plugin.
 * This prevents sending users to a guessed or unavailable admin page slug.
 */
function volissam_ecosystem_active_page(array $candidates): string
{
    global $menu, $submenu;
    $registered = [];
    foreach ((array) $menu as $entry) {
        if (isset($entry[2]) && is_string($entry[2])) {
            $registered[] = $entry[2];
        }
    }
    foreach ((array) $submenu as $entries) {
        foreach ((array) $entries as $entry) {
            if (isset($entry[2]) && is_string($entry[2])) {
                $registered[] = $entry[2];
            }
        }
    }
    foreach ($candidates as $page) {
        if (in_array($page, $registered, true)) {
            return admin_url('admin.php?page=' . rawurlencode($page));
        }
    }
    return '';
}

/**
 * Get state and action URLs. WordPress core verifies the action-specific
 * nonces and the install_plugins/activate_plugins capabilities server-side.
 *
 * @param string $slug Fixed product slug from volissam_ecosystem_products().
 * @return array<string,mixed>
 */
function volissam_ecosystem_plugin_state(string $slug): array
{
    $products = volissam_ecosystem_products();
    if (! isset($products[$slug])) {
        return [];
    }
    $product = $products[$slug];
    $external = isset($product['external_url']);
    $details_url = $external ? (string) $product['external_url'] : 'https://wordpress.org/plugins/' . $slug . '/';
    $state = [
        'name' => $product['name'],
        'description' => $product['description'],
        'icon' => $product['icon'],
        'wordpress_org_url' => $details_url, // Also used by the existing wizard.
        'primary_url' => $details_url,
        'primary_label' => __('View details', 'volixta-ssl-security-headers'),
        'primary_external' => true,
        'status_label' => __('Available', 'volixta-ssl-security-headers'),
        'status_class' => 'is-available',
        'installed' => false,
        'active' => false,
        'is_external' => $external,
    ];
    if ($external) {
        $state['primary_label'] = __('Visit website', 'volixta-ssl-security-headers');
        $state['status_label'] = __('Premium', 'volixta-ssl-security-headers');
        return $state;
    }

    // Never calculate plugin state from user-provided query parameters.
    if (! function_exists('get_plugins') || ! function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    $plugin_file = '';
    foreach ((array) get_plugins() as $file => $info) {
        if (strpos((string) $file, $slug . '/') === 0) {
            $plugin_file = (string) $file;
            break;
        }
    }
    $state['installed'] = $plugin_file !== '';
    $state['plugin_file'] = $plugin_file;
    if ($plugin_file !== '') {
        $state['active'] = is_plugin_active($plugin_file)
            || (is_multisite() && function_exists('is_plugin_active_for_network') && is_plugin_active_for_network($plugin_file));
    }

    if ($state['active']) {
        $page_url = volissam_ecosystem_active_page((array) $product['pages']);
        $state['primary_url'] = $page_url !== '' ? $page_url : admin_url('plugins.php');
        $state['primary_label'] = $page_url !== ''
            ? __('Open plugin', 'volixta-ssl-security-headers')
            : __('Manage plugins', 'volixta-ssl-security-headers');
        $state['primary_external'] = false;
        $state['status_label'] = __('Active', 'volixta-ssl-security-headers');
        $state['status_class'] = 'is-active';
    } elseif ($state['installed']) {
        $state['status_label'] = __('Installed', 'volixta-ssl-security-headers');
        $state['status_class'] = 'is-installed';
        if (is_multisite()) {
            if (current_user_can('manage_network_plugins')) {
                $state['primary_url'] = network_admin_url('plugins.php');
                $state['primary_label'] = __('Manage network plugins', 'volixta-ssl-security-headers');
                $state['primary_external'] = false;
            }
        } elseif (current_user_can('activate_plugins')) {
            $url = add_query_arg(
                [
                    'action' => 'activate',
                    'plugin' => $plugin_file,
                    'plugin_status' => 'all',
                ],
                admin_url('plugins.php')
            );
            $state['primary_url'] = wp_nonce_url($url, 'activate-plugin_' . $plugin_file);
            $state['primary_label'] = __('Activate plugin', 'volixta-ssl-security-headers');
            $state['primary_external'] = false;
        }
    } elseif (current_user_can('install_plugins')) {
        $update_url = is_multisite() ? network_admin_url('update.php') : admin_url('update.php');
        $url = add_query_arg(
            ['action' => 'install-plugin', 'plugin' => $slug],
            $update_url
        );
        $state['primary_url'] = wp_nonce_url($url, 'install-plugin_' . $slug);
        $state['primary_label'] = __('Install plugin', 'volixta-ssl-security-headers');
        $state['primary_external'] = false;
    }
    return $state;
}

/** Show the ecosystem to administrators only; no installation occurs here. */
function volissam_render_ecosystem_page(): void
{
    if (! current_user_can('manage_options')) {
        wp_die(esc_html__('You are not allowed to access this page.', 'volixta-ssl-security-headers'), '', ['response' => 403]);
    }
    ?>
    <div class="wrap volissam-wrap volissam-ecosystem-page">
        <div class="volissam-shell">
            <header class="volissam-ecosystem-header">
                <div>
                    <span class="volissam-kicker"><?php esc_html_e('VOLIXTA ECOSYSTEM', 'volixta-ssl-security-headers'); ?></span>
                    <h1><?php esc_html_e('Volixta Ecosystem', 'volixta-ssl-security-headers'); ?></h1>
                    <p><?php esc_html_e('Discover compatible Volixta plugins and manage your WordPress workspace from one place.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <a class="button button-secondary" href="<?php echo esc_url(admin_url('admin.php?page=volixta-ssl-security-headers')); ?>">
                    <span class="dashicons dashicons-arrow-left-alt" aria-hidden="true"></span>
                    <?php esc_html_e('Back to SSL & Security', 'volixta-ssl-security-headers'); ?>
                </a>
            </header>
            <div class="volissam-ecosystem-intro">
                <strong><?php esc_html_e('Tools that work together', 'volixta-ssl-security-headers'); ?></strong>
                <p><?php esc_html_e('Each plugin is optional. Install free products from WordPress.org or open those already on your site.', 'volixta-ssl-security-headers'); ?></p>
            </div>
            <div class="volissam-ecosystem-grid">
                <?php foreach (array_keys(volissam_ecosystem_products()) as $slug):
                    $info = volissam_ecosystem_plugin_state($slug);
                    if (empty($info)) continue;
                    ?>
                    <article class="volissam-ecosystem-card">
                        <div class="volissam-ecosystem-card-top">
                            <span class="volissam-ecosystem-icon" aria-hidden="true"><span class="dashicons dashicons-<?php echo esc_attr((string) $info['icon']); ?>"></span></span>
                            <span class="volissam-ecosystem-status <?php echo esc_attr((string) $info['status_class']); ?>">
                                <span aria-hidden="true"></span><?php echo esc_html((string) $info['status_label']); ?>
                            </span>
                        </div>
                        <h2><?php echo esc_html((string) $info['name']); ?></h2>
                        <p><?php echo esc_html((string) $info['description']); ?></p>
                        <div class="volissam-ecosystem-actions">
                            <a class="button <?php echo !empty($info['active']) ? 'button-secondary' : 'button-primary'; ?>" href="<?php echo esc_url((string) $info['primary_url']); ?>"<?php echo !empty($info['primary_external']) ? ' target="_blank" rel="noopener noreferrer"' : ''; ?>>
                                <?php echo esc_html((string) $info['primary_label']); ?>
                            </a>
                            <?php if (empty($info['is_external'])): ?>
                                <a class="volissam-ecosystem-details" href="<?php echo esc_url((string) $info['wordpress_org_url']); ?>" target="_blank" rel="noopener noreferrer">
                                    <?php esc_html_e('Plugin details', 'volixta-ssl-security-headers'); ?> <span aria-hidden="true">↗</span>
                                </a>
                            <?php endif; ?>
                        </div>
                    </article>
                <?php endforeach; ?>
            </div>
            <p class="volissam-ecosystem-footnote"><?php esc_html_e('Installing and activating plugins requires the corresponding WordPress administrator permissions. These actions use WordPress secure installation and activation screens.', 'volixta-ssl-security-headers'); ?></p>
        </div>
    </div>
    <?php
}
