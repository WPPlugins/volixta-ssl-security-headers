<?php
if (! defined('ABSPATH')) exit;
/** @var array $state */
$volissam_notice = $state['notice'] ?? null;
$volissam_notice_action = is_array($state['noticeAction'] ?? null) ? $state['noticeAction'] : [];
$volissam_cfg    = $state['headersConfig'];
$volissam_external_headers = function_exists('volissam_external_security_headers') ? volissam_external_security_headers() : [];
$volissam_cookie_status = is_array($state['secureCookies'] ?? null) ? $state['secureCookies'] : [];
$volissam_ms_sub = (is_multisite() && !is_main_site());
$volissam_can_manage_server_security = function_exists('volissam_can_manage_server_security') ? volissam_can_manage_server_security() : current_user_can('manage_options');
$volissam_mcf_last = get_option(VOLISSAM_OPT_MCF_LAST, []);
$volissam_mcf_has_scan = is_array($volissam_mcf_last) && !empty($volissam_mcf_last['ts']);
$volissam_mcf_total = $volissam_mcf_has_scan ? (int)($volissam_mcf_last['total'] ?? 0) : null;
$volissam_mcf_runtime = (bool) get_option(VOLISSAM_OPT_MCF_RUNTIME, false);
$volissam_mcf_live = function_exists('volissam_mcf_get_cached_live_check') ? volissam_mcf_get_cached_live_check() : ['checked'=>false,'reachable'=>false,'fixer_detected'=>false,'remaining'=>0,'secure_context'=>false,'error'=>''];
$volissam_mcf_deep = function_exists('volissam_mcf_deep_get_state') ? volissam_mcf_deep_public_state(volissam_mcf_deep_get_state()) : ['status'=>'idle','progress'=>0,'message'=>'','stats'=>[],'issues'=>[]];

$volissam_headers_total = count($volissam_cfg);
$volissam_headers_enabled = 0;
foreach ($volissam_cfg as $volissam_header_row) {
    if (!empty($volissam_header_row['enabled'])) $volissam_headers_enabled++;
}
$volissam_headers_groups = [
    'core' => [
        'label' => __('Core protection', 'volixta-ssl-security-headers'),
        'description' => __('Essential browser protections against downgrade, framing and MIME-type attacks.', 'volixta-ssl-security-headers'),
        'headers' => ['X-Content-Type-Options', 'X-Frame-Options', 'Strict-Transport-Security'],
    ],
    'privacy' => [
        'label' => __('Privacy & permissions', 'volixta-ssl-security-headers'),
        'description' => __('Control referrer information and access to sensitive browser capabilities.', 'volixta-ssl-security-headers'),
        'headers' => ['Permissions-Policy', 'Referrer-Policy', 'X-Permitted-Cross-Domain-Policies'],
    ],
    'crossorigin' => [
        'label' => __('Cross-origin & compatibility', 'volixta-ssl-security-headers'),
        'description' => __('Tune isolation and external-resource behavior for embeds, media and integrations.', 'volixta-ssl-security-headers'),
        'headers' => ['Cross-Origin-Opener-Policy', 'Cross-Origin-Opener-Policy-Report-Only', 'Cross-Origin-Embedder-Policy', 'Cross-Origin-Embedder-Policy-Report-Only', 'Cross-Origin-Resource-Policy', 'Access-Control-Allow-Methods', 'Access-Control-Allow-Headers'],
    ],
];

$volissam_header_friendly = [
    'Content-Security-Policy' => [__('Content injection protection', 'volixta-ssl-security-headers'), __('Helps browsers block unsafe content and insecure resource upgrades.', 'volixta-ssl-security-headers')],
    'Content-Security-Policy-Report-Only' => [__('CSP Report-Only', 'volixta-ssl-security-headers'), __('Tests a stricter content policy without enforcing it on visitors.', 'volixta-ssl-security-headers')],
    'X-Content-Type-Options' => [__('MIME type protection', 'volixta-ssl-security-headers'), __('Stops browsers from guessing a file type different from the one declared.', 'volixta-ssl-security-headers')],
    'X-Frame-Options' => [__('Clickjacking protection', 'volixta-ssl-security-headers'), __('Prevents other websites from framing your pages unless explicitly allowed.', 'volixta-ssl-security-headers')],
    'Strict-Transport-Security' => [__('Strict HTTPS', 'volixta-ssl-security-headers'), __('Tells supported browsers to keep using HTTPS after a secure visit.', 'volixta-ssl-security-headers')],
    'Permissions-Policy' => [__('Browser permissions', 'volixta-ssl-security-headers'), __('Limits access to sensitive browser features such as camera, microphone and location.', 'volixta-ssl-security-headers')],
    'Referrer-Policy' => [__('Referrer privacy', 'volixta-ssl-security-headers'), __('Controls how much referral information is sent when visitors follow links.', 'volixta-ssl-security-headers')],
    'X-Permitted-Cross-Domain-Policies' => [__('Cross-domain policy protection', 'volixta-ssl-security-headers'), __('Restricts legacy cross-domain policy files used by older clients.', 'volixta-ssl-security-headers')],
    'Cross-Origin-Opener-Policy' => [__('Window isolation', 'volixta-ssl-security-headers'), __('Controls how your pages share browser contexts with other origins.', 'volixta-ssl-security-headers')],
    'Cross-Origin-Opener-Policy-Report-Only' => [__('Window isolation reporting', 'volixta-ssl-security-headers'), __('Tests stricter opener isolation without enforcing it immediately.', 'volixta-ssl-security-headers')],
    'Cross-Origin-Embedder-Policy' => [__('Embed isolation', 'volixta-ssl-security-headers'), __('Controls whether cross-origin resources may be embedded by your pages.', 'volixta-ssl-security-headers')],
    'Cross-Origin-Embedder-Policy-Report-Only' => [__('Embed isolation reporting', 'volixta-ssl-security-headers'), __('Tests embed isolation rules before enforcing them.', 'volixta-ssl-security-headers')],
    'Cross-Origin-Resource-Policy' => [__('Resource sharing policy', 'volixta-ssl-security-headers'), __('Defines which other origins may load resources from your website.', 'volixta-ssl-security-headers')],
    'Access-Control-Allow-Methods' => [__('Allowed request methods', 'volixta-ssl-security-headers'), __('Controls which HTTP methods are accepted for cross-origin requests.', 'volixta-ssl-security-headers')],
    'Access-Control-Allow-Headers' => [__('Allowed request headers', 'volixta-ssl-security-headers'), __('Controls which request headers may be used in cross-origin calls.', 'volixta-ssl-security-headers')],
    'X-Content-Security-Policy' => [__('Legacy content protection', 'volixta-ssl-security-headers'), __('Keeps compatibility with older clients that understand the legacy CSP header.', 'volixta-ssl-security-headers')],
];

foreach ($volissam_headers_groups as $volissam_group_key => $volissam_group) {
    $volissam_group_enabled = 0;
    $volissam_group_total = 0;
    foreach ($volissam_group['headers'] as $volissam_header_name) {
        if (!isset($volissam_cfg[$volissam_header_name])) continue;
        $volissam_group_total++;
        if (!empty($volissam_cfg[$volissam_header_name]['enabled'])) $volissam_group_enabled++;
    }
    $volissam_headers_groups[$volissam_group_key]['enabled'] = $volissam_group_enabled;
    $volissam_headers_groups[$volissam_group_key]['total'] = $volissam_group_total;
}
$volissam_standard_headers_enabled = array_sum(array_column($volissam_headers_groups, 'enabled'));
$volissam_standard_headers_total = array_sum(array_column($volissam_headers_groups, 'total'));

// Compact Setup Wizard state. The detailed 1.3.1 screens remain available as advanced controls.
$volissam_setup_meta = is_array($state['acmeMeta'] ?? null) ? $state['acmeMeta'] : [];
$volissam_setup_files_ready = (!$state['isLocal'] && function_exists('volissam_acme_existing_certificate_ready'))
    ? volissam_acme_existing_certificate_ready('production')
    : false;
$volissam_setup_hosting = (!$state['isLocal'] && function_exists('volissam_acme_detect_hosting_provider'))
    ? volissam_acme_detect_hosting_provider()
    : ['id' => 'unknown', 'name' => 'Unknown', 'panel' => '', 'api' => false, 'dashboard_url' => ''];
$volissam_setup_hosting_name = (string)($volissam_setup_hosting['name'] ?? 'Unknown');
$volissam_setup_hosting_panel = (string)($volissam_setup_hosting['panel'] ?? '');
$volissam_setup_hosting_api = !empty($volissam_setup_hosting['api']);
$volissam_setup_hosting_dashboard = (string)($volissam_setup_hosting['dashboard_url'] ?? '');
$volissam_setup_hosting_id = (string)($volissam_setup_hosting['id'] ?? 'unknown');
$volissam_setup_hosting_hint = '';
switch ($volissam_setup_hosting_id) {
    case 'hostinger': $volissam_setup_hosting_hint = __('hPanel → Websites → Manage → Security → SSL → Import SSL.', 'volixta-ssl-security-headers'); break;
    case 'siteground': $volissam_setup_hosting_hint = __('Site Tools → Security → SSL Manager.', 'volixta-ssl-security-headers'); break;
    case 'wpengine': $volissam_setup_hosting_hint = __('WP Engine User Portal → Sites → SSL.', 'volixta-ssl-security-headers'); break;
    case 'kinsta': $volissam_setup_hosting_hint = __('MyKinsta → WordPress Sites → Domains → SSL.', 'volixta-ssl-security-headers'); break;
    case 'flywheel': $volissam_setup_hosting_hint = __('Flywheel dashboard → site → Advanced / SSL.', 'volixta-ssl-security-headers'); break;
    case 'godaddy': case 'godaddy_managed': $volissam_setup_hosting_hint = __('GoDaddy Hosting → Manage → SSL / cPanel SSL/TLS.', 'volixta-ssl-security-headers'); break;
    case 'namecheap': case 'hostgator': case 'inmotion': case 'greengeeks': $volissam_setup_hosting_hint = __('Open cPanel → SSL/TLS and import the certificate for this domain.', 'volixta-ssl-security-headers'); break;
    case 'ovh': $volissam_setup_hosting_hint = __('OVHcloud Manager → Web Cloud → Hosting → SSL.', 'volixta-ssl-security-headers'); break;
    case 'ionos': $volissam_setup_hosting_hint = __('IONOS → Domains & SSL → SSL.', 'volixta-ssl-security-headers'); break;
    case 'infomaniak': $volissam_setup_hosting_hint = __('Infomaniak Manager → Web hosting → SSL certificates.', 'volixta-ssl-security-headers'); break;
    default: $volissam_setup_hosting_hint = __('Open your hosting control panel and look for SSL/TLS, Certificates or Import SSL.', 'volixta-ssl-security-headers');
}
$volissam_setup_install_status = (string)($volissam_setup_meta['install_status'] ?? '');
$volissam_setup_certificate_installed = !empty($state['sslValid']);
$volissam_setup_redirect_on = !empty($state['htRedirect']) || !empty($state['phpRedirectOn']);
$volissam_setup_headers_on = !empty($state['htHeaders']);
$volissam_local_https_configured = !empty($state['isLocal']) && !empty($state['httpsRequest']) && !empty($state['wpHttps']);
$volissam_local_https_skipped = !empty($state['isLocal']) && ! $volissam_local_https_configured && (bool) get_option(VOLISSAM_OPT_LOCAL_HTTPS_SKIPPED, false);
$volissam_htaccess_path = function_exists('volissam_htaccess_path') ? volissam_htaccess_path() : '';
$volissam_htaccess_exists = $volissam_htaccess_path !== '' && is_file($volissam_htaccess_path) && ! is_link($volissam_htaccess_path);
$volissam_htaccess_backup = function_exists('volissam_get_htaccess_safety_backup') ? volissam_get_htaccess_safety_backup() : [];
$volissam_htaccess_backup_ready = ! empty($volissam_htaccess_backup['path']);
$volissam_htaccess_backup_date = $volissam_htaccess_backup_ready && ! empty($volissam_htaccess_backup['created_at'])
    ? date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $volissam_htaccess_backup['created_at'])
    : '';
$volissam_htaccess_backup_hash = $volissam_htaccess_backup_ready && ! empty($volissam_htaccess_backup['sha256'])
    ? substr((string) $volissam_htaccess_backup['sha256'], 0, 12)
    : '';
$volissam_htaccess_backup_security = function_exists('volissam_htaccess_backup_security_status')
    ? volissam_htaccess_backup_security_status($volissam_htaccess_backup_ready ? dirname((string) $volissam_htaccess_backup['path']) : null)
    : ['inside_public' => false, 'htaccess_effective' => true, 'requires_cleanup' => false];
$volissam_setup_can_install = !$volissam_setup_certificate_installed
    && $volissam_setup_files_ready
    && $volissam_setup_hosting_api
    && substr($volissam_setup_install_status, -10) !== '-installed';
$volissam_setup_step = 1;
if ($volissam_setup_files_ready || $volissam_setup_certificate_installed) $volissam_setup_step = 2;
if ($volissam_setup_certificate_installed) $volissam_setup_step = 3;
if ($volissam_setup_certificate_installed && !empty($state['wpHttps'])) $volissam_setup_step = 4;
if ($volissam_setup_certificate_installed && !empty($state['wpHttps']) && $volissam_setup_redirect_on) $volissam_setup_step = 5;
if ($volissam_setup_certificate_installed && !empty($state['wpHttps']) && $volissam_setup_redirect_on && $volissam_setup_headers_on) $volissam_setup_step = 6;
$volissam_setup_score = 20
    + ($volissam_setup_certificate_installed ? 20 : 0)
    + (!empty($state['wpHttps']) ? 20 : 0)
    + ($volissam_setup_redirect_on ? 20 : 0)
    + ($volissam_setup_headers_on ? 20 : 0);
$volissam_setup_score = min(100, max(0, $volissam_setup_score));
$volissam_setup_score_rating = $volissam_setup_score >= 100
    ? __('Protected', 'volixta-ssl-security-headers')
    : __('Setup in progress', 'volixta-ssl-security-headers');

$volissam_alert_settings = is_array($state['alertSettings'] ?? null) ? $state['alertSettings'] : [];
$volissam_hsts_status = is_array($state['hstsStatus'] ?? null) ? $state['hstsStatus'] : [];
$volissam_hsts_preload_ready = !empty($volissam_hsts_status['preload_ready']);
$volissam_dns_pending = is_array($state['dnsPending'] ?? null) ? $state['dnsPending'] : [];
$volissam_dns_pending_records = is_array($volissam_dns_pending['records'] ?? null) ? $volissam_dns_pending['records'] : [];
$volissam_analytics_promo = function_exists('volissam_get_analytics_lite_promo_state')
    ? volissam_get_analytics_lite_promo_state()
    : ['installed' => true];
$volissam_show_analytics_promo = empty($volissam_analytics_promo['installed']);
?>
<div class="wrap volissam-wrap" data-volissam-state="<?php echo esc_attr(wp_json_encode($state)); ?>">
    <div class="volissam-shell">
        <header class="volissam-header">
            <div>
                <span class="volissam-kicker">VOLIXTA</span>
                <h1><?php echo esc_html__('SSL & Security', 'volixta-ssl-security-headers'); ?></h1>
                <p><?php echo esc_html($state['isLocal'] ? __('A simpler workspace for local HTTPS and browser protection testing.', 'volixta-ssl-security-headers') : __('A guided security workspace for HTTPS, certificates and browser protection — with advanced tools available when you need them.', 'volixta-ssl-security-headers')); ?></p>
            </div>
            <div class="volissam-header-status">
                <?php if ($state['isLocal']): ?>
                    <span class="volissam-pill <?php echo !empty($state['wpHttps']) ? 'is-on' : ''; ?>"><i></i><?php echo !empty($state['wpHttps']) ? esc_html__('Local HTTPS', 'volixta-ssl-security-headers') : esc_html__('Local HTTP', 'volixta-ssl-security-headers'); ?></span>
                    <span class="volissam-pill"><i></i><?php echo esc_html__('Public SSL not required', 'volixta-ssl-security-headers'); ?></span>
                <?php else: ?>
                    <span class="volissam-pill <?php echo !empty($state['sslValid']) ? 'is-on' : 'is-warn'; ?>"><i></i><?php echo !empty($state['sslValid']) ? esc_html__('SSL Active', 'volixta-ssl-security-headers') : esc_html__('SSL Not Detected', 'volixta-ssl-security-headers'); ?></span>
                    <span class="volissam-pill <?php echo !empty($state['wpHttps']) ? 'is-on' : ''; ?>"><i></i><?php echo !empty($state['wpHttps']) ? esc_html__('WordPress HTTPS', 'volixta-ssl-security-headers') : esc_html__('WordPress HTTP', 'volixta-ssl-security-headers'); ?></span>
                <?php endif; ?>
                <?php if ($volissam_show_analytics_promo): ?>
                    <a class="volissam-header-analytics-promo" href="<?php echo esc_url(admin_url('admin.php?page=volixta-ssl-security-headers-analytics-lite')); ?>">
                        <span class="volissam-header-analytics-promo-icon" aria-hidden="true">
                            <svg viewBox="0 0 24 24" focusable="false"><path d="M4 19h16v2H2V3h2v16Zm3-2V9h3v8H7Zm5 0V5h3v12h-3Zm5 0v-6h3v6h-3Z"/></svg>
                        </span>
                        <span class="volissam-header-analytics-promo-copy">
                            <strong><?php echo esc_html__('Analytics Lite', 'volixta-ssl-security-headers'); ?></strong>
                            <small><?php echo esc_html__('Discover privacy-friendly analytics', 'volixta-ssl-security-headers'); ?></small>
                        </span>
                        <span class="volissam-header-analytics-promo-arrow" aria-hidden="true">→</span>
                    </a>
                <?php endif; ?>
                <?php if ($volissam_can_manage_server_security): ?>
                    <a class="button button-primary volissam-header-setup-button" href="<?php echo esc_url(add_query_arg(['page' => Volissam_Setup_Wizard::page_slug(), 'step' => 'welcome'], admin_url('admin.php'))); ?>">
                        <span class="volissam-header-setup-icon" aria-hidden="true">✓</span><?php echo esc_html__('Guided setup', 'volixta-ssl-security-headers'); ?>
                    </a>
                <?php endif; ?>
            </div>
        </header>

        <?php if (is_multisite() && ! $volissam_can_manage_server_security): ?>
            <div class="notice notice-warning volissam-action-notice">
                <div class="volissam-action-notice-copy">
                    <p><?php echo esc_html__('This Multisite account can manage site-level settings, but server-wide SSL, .htaccess, wp-config.php and hosting operations require Network Administrator permission.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            </div>
        <?php endif; ?>

        <nav class="volissam-tabs" aria-label="<?php echo esc_attr__('SSL & Security navigation', 'volixta-ssl-security-headers'); ?>" role="tablist">
            <button type="button" class="is-active" data-volissam-tab="setup" role="tab" aria-selected="true">
                <span class="volissam-tab-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 4h7v7H4V4Zm9 0h7v4h-7V4ZM4 13h7v7H4v-7Zm9-3h7v10h-7V10Z"/></svg></span>
                <?php echo esc_html__('Overview', 'volixta-ssl-security-headers'); ?>
            </button>
            <button type="button" data-volissam-tab="ssl" role="tab" aria-selected="false">
                <span class="volissam-tab-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Zm3 3a2 2 0 0 0-1 3.7V18h2v-1.3A2 2 0 0 0 12 13Z"/></svg></span>
                <?php echo esc_html__('HTTPS & SSL', 'volixta-ssl-security-headers'); ?>
            </button>
            <button type="button" data-volissam-tab="security" role="tab" aria-selected="false">
                <span class="volissam-tab-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm0 4 4 1.5V11c0 3.2-1.8 6-4 7.3C9.8 17 8 14.2 8 11V7.5L12 6Z"/></svg></span>
                <?php echo esc_html__('Protection', 'volixta-ssl-security-headers'); ?>
            </button>
        </nav>


    <?php if (!empty($volissam_notice) && is_array($volissam_notice)): ?>
        <div class="notice notice-<?php echo esc_attr($volissam_notice[0]); ?> volissam-action-notice">
            <div class="volissam-action-notice-copy">
                <p><?php echo esc_html($volissam_notice[1]); ?></p>
                <?php if (!empty($volissam_notice_action['label']) && !empty($volissam_notice_action['main'])): ?>
                    <button type="button" class="button button-primary"
                        data-volissam-jump="<?php echo esc_attr((string)$volissam_notice_action['main']); ?>"
                        <?php if (!empty($volissam_notice_action['sub'])): ?>data-volissam-jump-sub="<?php echo esc_attr((string)$volissam_notice_action['sub']); ?>"<?php endif; ?>
                        <?php if (!empty($volissam_notice_action['target'])): ?>data-volissam-jump-target="<?php echo esc_attr((string)$volissam_notice_action['target']); ?>"<?php endif; ?>>
                        <span class="volissam-btn-svg" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 20h14v-2H5v2ZM19 9h-4V3H9v6H5l7 7 7-7Z"/></svg></span>
                        <?php echo esc_html((string)$volissam_notice_action['label']); ?>
                    </button>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>


    <section class="volissam-tab-screen is-active" data-volissam-view="setup" role="tabpanel">
        <?php if (!$state['isLocal'] && empty($state['isNginx']) && $volissam_htaccess_exists && !$volissam_htaccess_backup_ready): ?>
        <div class="volissam-setup-footer-tools volissam-setup-backup-priority">
            <span class="volissam-setup-backup-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm0 3.2 5 1.9V11c0 3.7-2.2 6.7-5 8-2.8-1.3-5-4.3-5-8V7.1l5-1.9Zm-1 4.1v4.1l-1.7-1.7-1.4 1.4 4.1 4.1 4.1-4.1-1.4-1.4-1.7 1.7V9.3h-2Z"/></svg></span>
            <div class="volissam-setup-backup-copy">
                <div class="volissam-setup-backup-title"><strong><?php echo esc_html__('Safety backup', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Recommended', 'volixta-ssl-security-headers'); ?></span></div>
                <p><?php echo esc_html__('Create a recovery copy before Volixta changes redirects or server headers.', 'volixta-ssl-security-headers'); ?></p>
            </div>
            <div class="volissam-setup-backup-actions">
                <?php if (empty($state['isNginx']) && $volissam_htaccess_exists): ?>
                    <form method="post" data-volissam-auto-backup-download="1">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="create_htaccess_safety_backup">
                        <button type="submit" class="button button-primary volissam-button-safety"><?php echo esc_html__('Create Safety Backup', 'volixta-ssl-security-headers'); ?></button>
                    </form>
                <?php endif; ?>
                <button type="button" class="button button-link volissam-setup-backup-manage" data-volissam-jump="ssl" data-volissam-jump-sub="files" data-volissam-jump-target="htaccess-recovery-files"><?php echo esc_html__('Backup & recovery', 'volixta-ssl-security-headers'); ?> →</button>
            </div>
        </div>
        <?php endif; ?>

        <div class="volissam-onboarding-hero volissam-setup-hero-clean">
            <div class="volissam-onboarding-hero-copy">
                <span class="volissam-screen-kicker"><?php echo esc_html($state['isLocal'] ? __('Local development setup', 'volixta-ssl-security-headers') : __('Security overview', 'volixta-ssl-security-headers')); ?></span>
                <h2><?php echo esc_html($state['isLocal'] ? __('Configure this local WordPress environment', 'volixta-ssl-security-headers') : __('Your website protection at a glance', 'volixta-ssl-security-headers')); ?></h2>
                <p><?php echo esc_html($state['isLocal']
                    ? __('Configure only the protections you need for this local environment.', 'volixta-ssl-security-headers')
                    : ($volissam_can_manage_server_security
                        ? __('Follow the simple status below, or use Guided setup for a step-by-step configuration. Technical controls stay in HTTPS & SSL and Protection.', 'volixta-ssl-security-headers')
                        : __('Review the site-level status below. Server-wide SSL and security changes are available to the Network Administrator from the main site.', 'volixta-ssl-security-headers'))); ?></p>
                <?php if ($volissam_can_manage_server_security): ?>
                    <div class="volissam-overview-actions">
                        <a class="button button-primary" href="<?php echo esc_url(add_query_arg(['page' => Volissam_Setup_Wizard::page_slug(), 'step' => 'welcome'], admin_url('admin.php'))); ?>"><?php echo esc_html__('Run Guided Setup', 'volixta-ssl-security-headers'); ?></a>
                        <span><?php echo esc_html__('Recommended for first-time configuration', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                <?php endif; ?>
            </div>
            <?php if (!$state['isLocal']): ?>
            <div class="volissam-setup-score-compact">
                <strong><span><?php echo esc_html((string)$volissam_setup_score); ?></span><small>/100</small></strong>
                <div><span><?php echo esc_html__('Security Score', 'volixta-ssl-security-headers'); ?></span><b><?php echo esc_html($volissam_setup_score_rating); ?></b></div>
            </div>
            <?php endif; ?>
        </div>

        <?php if ($state['isLocal']): ?>
            <section class="volissam-setup-simple-card">
                <div class="volissam-setup-step-row is-current">
                    <span class="volissam-setup-step-number">1</span>
                    <div><strong><?php echo esc_html__('Local HTTPS', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Public certificates and redirects are not required for a local hostname.', 'volixta-ssl-security-headers'); ?></p></div>
                    <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="setup"><?php echo esc_html__('Open Local HTTPS', 'volixta-ssl-security-headers'); ?></button>
                </div>
            </section>
        <?php else: ?>
        <?php
            $volissam_connection_complete = $volissam_setup_certificate_installed && !empty($state['wpHttps']) && $volissam_setup_redirect_on;
            $volissam_all_complete = $volissam_connection_complete && $volissam_setup_headers_on;
        ?>
        <section class="volissam-setup-simple-card" aria-label="<?php echo esc_attr__('Guided security setup', 'volixta-ssl-security-headers'); ?>">
            <div class="volissam-setup-step-row is-complete">
                <span class="volissam-setup-step-number">✓</span>
                <div>
                    <strong><?php echo esc_html__('1. Check website', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php echo esc_html__('Volixta checked the website environment and current security state.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <span class="volissam-setup-step-state is-good"><?php echo esc_html__('Complete', 'volixta-ssl-security-headers'); ?></span>
            </div>

            <div class="volissam-setup-step-row <?php echo esc_attr($volissam_connection_complete ? 'is-complete' : 'is-current'); ?>">
                <span class="volissam-setup-step-number"><?php echo $volissam_connection_complete ? '✓' : '2'; ?></span>
                <div class="volissam-setup-step-main">
                    <strong><?php echo esc_html__('2. Secure connection', 'volixta-ssl-security-headers'); ?></strong>
                    <?php if (!$volissam_setup_certificate_installed && !$volissam_setup_files_ready): ?>
                        <p><?php echo esc_html__('Create a trusted SSL certificate for this domain.', 'volixta-ssl-security-headers'); ?></p>
                    <?php elseif (!$volissam_setup_certificate_installed && $volissam_setup_files_ready): ?>
                        <p><?php echo esc_html__('Your certificate files are ready. Install them on the hosting server.', 'volixta-ssl-security-headers'); ?></p>
                    <?php elseif (empty($state['wpHttps'])): ?>
                        <p><?php echo esc_html__('The certificate is valid. Connect WordPress to HTTPS.', 'volixta-ssl-security-headers'); ?></p>
                    <?php elseif (!$volissam_setup_redirect_on): ?>
                        <p><?php echo esc_html__('HTTPS is active. Redirect every visitor to the secure HTTPS version.', 'volixta-ssl-security-headers'); ?></p>
                    <?php else: ?>
                        <p><?php echo esc_html__('Certificate, WordPress HTTPS and secure redirect are ready.', 'volixta-ssl-security-headers'); ?></p>
                    <?php endif; ?>
                    <div class="volissam-setup-mini-checks">
                        <span class="<?php echo $volissam_setup_certificate_installed ? 'is-good' : ''; ?>">✓ <?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></span>
                        <span class="<?php echo !empty($state['wpHttps']) ? 'is-good' : ''; ?>">✓ <?php echo esc_html__('WordPress HTTPS', 'volixta-ssl-security-headers'); ?></span>
                        <span class="<?php echo $volissam_setup_redirect_on ? 'is-good' : ''; ?>">✓ <?php echo esc_html__('Secure redirect', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                </div>
                <div class="volissam-setup-step-action">
                    <?php if (!$volissam_setup_certificate_installed && !$volissam_setup_files_ready): ?>
                        <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="letsencrypt"><?php echo esc_html__('Create Free Certificate', 'volixta-ssl-security-headers'); ?></button>
                    <?php elseif (!$volissam_setup_certificate_installed && $volissam_setup_files_ready): ?>
                        <?php if ($volissam_setup_can_install): ?>
                        <form method="post" data-volissam-action="install_acme_certificate"><?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="install_acme_certificate"><button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Install Certificate', 'volixta-ssl-security-headers'); ?></button></form>
                        <?php else: ?>
                        <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="letsencrypt"><?php echo esc_html__('Installation Guide', 'volixta-ssl-security-headers'); ?></button>
                        <?php endif; ?>
                    <?php elseif (empty($state['wpHttps'])): ?>
                        <form method="post" data-volissam-action="activate_wp_ssl"><?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="activate_wp_ssl"><button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Activate WordPress HTTPS', 'volixta-ssl-security-headers'); ?></button></form>
                    <?php elseif (!$volissam_setup_redirect_on): ?>
                        <form method="post" data-volissam-action="enable_https_redirect"><?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="enable_https_redirect"><button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Enable HTTPS Redirect', 'volixta-ssl-security-headers'); ?></button></form>
                    <?php else: ?>
                        <span class="volissam-setup-step-state is-good"><?php echo esc_html__('Complete', 'volixta-ssl-security-headers'); ?></span>
                    <?php endif; ?>
                </div>
            </div>

            <div class="volissam-setup-step-row <?php echo esc_attr($volissam_setup_headers_on ? 'is-complete' : ($volissam_connection_complete ? 'is-current' : 'is-later')); ?>">
                <span class="volissam-setup-step-number"><?php echo $volissam_setup_headers_on ? '✓' : '3'; ?></span>
                <div>
                    <strong><?php echo esc_html__('3. Protect website', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php echo esc_html($volissam_setup_headers_on ? __('Recommended browser protections are active.', 'volixta-ssl-security-headers') : __('Add the recommended browser security headers after the secure connection is ready.', 'volixta-ssl-security-headers')); ?></p>
                </div>
                <?php if ($volissam_setup_headers_on): ?>
                    <span class="volissam-setup-step-state is-good"><?php echo esc_html__('Complete', 'volixta-ssl-security-headers'); ?></span>
                <?php elseif ($volissam_connection_complete): ?>
                    <button type="button" class="button button-primary" data-volissam-jump="security"><?php echo esc_html__('Continue', 'volixta-ssl-security-headers'); ?></button>
                <?php else: ?>
                    <span class="volissam-setup-step-state"><?php echo esc_html__('Waiting for secure connection', 'volixta-ssl-security-headers'); ?></span>
                <?php endif; ?>
            </div>
        </section>

        <?php if ($volissam_htaccess_backup_ready): ?>
        <div class="volissam-setup-footer-tools volissam-setup-backup-ready">
            <span class="volissam-setup-backup-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm0 3.2 5 1.9V11c0 3.7-2.2 6.7-5 8-2.8-1.3-5-4.3-5-8V7.1l5-1.9Zm-1.1 10.3-2.6-2.6 1.4-1.4 1.2 1.2 3.4-3.4 1.4 1.4-4.8 4.8Z"/></svg></span>
            <div class="volissam-setup-backup-copy">
                <div class="volissam-setup-backup-title"><strong><?php echo esc_html__('Safety backup ready', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Protected', 'volixta-ssl-security-headers'); ?></span></div>
                <p><?php echo esc_html__('A recovery copy is available if you ever need to restore the previous server configuration.', 'volixta-ssl-security-headers'); ?></p>
            </div>
            <button type="button" class="button button-secondary" data-volissam-jump="ssl" data-volissam-jump-sub="files" data-volissam-jump-target="htaccess-recovery-files"><?php echo esc_html__('Backup & recovery', 'volixta-ssl-security-headers'); ?></button>
        </div>
        <?php endif; ?>
        <?php endif; ?>
    </section>

    <?php if (!$state['isLocal'] && !$volissam_ms_sub):
        $volissam_acme_settings = is_array($state['acmeSettings'] ?? null) ? $state['acmeSettings'] : [];
        $volissam_acme_production_meta = is_array($state['acmeMeta'] ?? null) ? $state['acmeMeta'] : [];
        $volissam_acme_staging_meta = is_array($state['acmeStagingMeta'] ?? null) ? $state['acmeStagingMeta'] : [];
        $volissam_acme_meta = !empty($volissam_acme_production_meta['last_success'])
            ? $volissam_acme_production_meta
            : $volissam_acme_staging_meta;
        $volissam_acme_alias = '';
        if (!empty($state['acmeHost'])) {
            $volissam_acme_alias = strpos($state['acmeHost'], 'www.') === 0 ? substr($state['acmeHost'], 4) : 'www.' . $state['acmeHost'];
        }
        $volissam_acme_has_token = !empty($volissam_acme_settings['cpanel_token_set']);
        $volissam_acme_cpanel = function_exists('volissam_acme_detect_cpanel') ? volissam_acme_detect_cpanel() : [];
        $volissam_cpanel_detected = !empty($volissam_acme_cpanel['detected']);
        $volissam_cpanel_local = !empty($volissam_acme_cpanel['local_cli']);
        $volissam_cpanel_url_value = (string) ($volissam_acme_settings['cpanel_url'] ?? '');
        if ($volissam_cpanel_url_value === '' && !empty($volissam_acme_cpanel['endpoint'])) {
            $volissam_cpanel_url_value = (string) $volissam_acme_cpanel['endpoint'];
        }
        $volissam_cpanel_user_value = (string) ($volissam_acme_settings['cpanel_username'] ?? '');
        if ($volissam_cpanel_user_value === '' && !empty($volissam_acme_cpanel['username'])) {
            $volissam_cpanel_user_value = (string) $volissam_acme_cpanel['username'];
        }
        $volissam_acme_accepted = !empty($volissam_acme_settings['terms_accepted_at']);
        $volissam_acme_request_environment = (($volissam_acme_settings['environment'] ?? 'production') === 'staging') ? 'staging' : 'production';
        $volissam_acme_request_meta = $volissam_acme_request_environment === 'staging' ? $volissam_acme_staging_meta : $volissam_acme_production_meta;
        $volissam_acme_rate_limited_until = (int) ($volissam_acme_request_meta['rate_limited_until'] ?? 0);
        $volissam_acme_rate_limited = $volissam_acme_rate_limited_until > time();
        $volissam_acme_rate_limit_date = $volissam_acme_rate_limited
            ? wp_date(get_option('date_format') . ' ' . get_option('time_format') . ' T', $volissam_acme_rate_limited_until, wp_timezone())
            : '';
        $volissam_acme_files_ready = function_exists('volissam_acme_existing_certificate_ready')
            ? volissam_acme_existing_certificate_ready('production')
            : false;
        $volissam_acme_offer_install = !empty($volissam_acme_production_meta['last_success'])
            && $volissam_acme_files_ready
            && substr((string)($volissam_acme_production_meta['install_status'] ?? ''), -10) !== '-installed';
        $volissam_acme_storage = function_exists('volissam_acme_storage_location')
            ? volissam_acme_storage_location()
            : ['path' => '', 'exists' => false];
        $volissam_acme_storage_path = (string) ($volissam_acme_storage['path'] ?? '');
        $volissam_acme_storage_security = function_exists('volissam_acme_storage_security_status')
            ? volissam_acme_storage_security_status($volissam_acme_storage_path !== '' ? $volissam_acme_storage_path : null)
            : ['inside_public' => false, 'htaccess_effective' => true, 'requires_cleanup' => false, 'higher_risk' => false];
        $volissam_acme_server_paths = volissam_acme_server_paths();
        $volissam_document_root = (string) ($volissam_acme_server_paths['document_root'] ?? '');
        $volissam_wordpress_root = (string) ($volissam_acme_server_paths['wordpress_root'] ?? '');
        $volissam_acme_storage_exists = !empty($volissam_acme_storage['exists']);
        $volissam_hosting = function_exists('volissam_acme_detect_hosting_provider')
            ? volissam_acme_detect_hosting_provider()
            : ['id' => 'unknown', 'name' => 'Unknown', 'panel' => '', 'detected' => false, 'dashboard_url' => ''];
        $volissam_hosting_id = (string) ($volissam_hosting['id'] ?? 'unknown');
        $volissam_is_hostinger = $volissam_hosting_id === 'hostinger';
        $volissam_hosting_settings = function_exists('volissam_hosting_get_public_settings') ? volissam_hosting_get_public_settings() : [];
        $volissam_hosting_profiles = function_exists('volissam_hosting_profiles') ? volissam_hosting_profiles() : [];
        $volissam_hosting_selected = (string)($volissam_hosting_settings['provider'] ?? 'auto');
        $volissam_hosting_auto_install = !empty($volissam_hosting_settings['auto_install']);
        $volissam_hosting_api = !empty($volissam_hosting['api']);
        $volissam_hosting_dashboard = (string)($volissam_hosting['dashboard_url'] ?? '');
        $volissam_credentials_panel = in_array($volissam_hosting_id, ['cpanel', 'plesk', 'directadmin'], true)
            ? $volissam_hosting_id
            : 'cpanel';
        $volissam_tls_probe = function_exists('volissam_probe_public_ssl')
            ? volissam_probe_public_ssl()
            : ['valid' => !empty($state['sslValid']), 'reachable' => false, 'error' => '', 'info' => null];
        if (!$volissam_hosting_api) {
            $volissam_acme_offer_install = false;
        }
    ?>
        <section class="volissam-tab-screen" data-volissam-view="ssl" role="tabpanel" hidden>
            <div class="volissam-screen-heading">
                <div>
                    <span class="volissam-screen-kicker"><?php echo esc_html__('Secure connection', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo esc_html__('SSL & HTTPS', 'volixta-ssl-security-headers'); ?></h2>
                    <p><?php echo esc_html__('Manage certificates, HTTPS, redirects, secure cookies and related files.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            </div>
            <nav class="volissam-subtabs volissam-subtabs-iconic" aria-label="<?php echo esc_attr__('SSL & HTTPS sections', 'volixta-ssl-security-headers'); ?>" role="tablist">
                <button type="button" class="is-active" data-volissam-subtab="setup" role="tab" aria-selected="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a7 7 0 0 0-4 12.74V20a2 2 0 0 0 2 2h4a2 2 0 0 0 2-2v-5.26A7 7 0 0 0 12 2Zm2 17h-4v-1h4v1Zm.57-6.09-.57.35V16h-4v-2.74l-.57-.35A5 5 0 1 1 14.57 12.91Z"/></svg><span><?php echo esc_html__('HTTPS Setup', 'volixta-ssl-security-headers'); ?></span></button>
                <button type="button" data-volissam-subtab="certificate" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17 3H7a2 2 0 0 0-2 2v14l7-3 7 3V5a2 2 0 0 0-2-2Zm0 13.96-5-2.14-5 2.14V5h10v11.96ZM9 7h6v2H9V7Zm0 4h6v2H9v-2Z"/></svg><span><?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></span></button>
                <button type="button" data-volissam-subtab="letsencrypt" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 3 6v6c0 5.25 3.84 9.74 9 10 5.16-.26 9-4.75 9-10V6l-9-4Zm0 17.98C8.18 19.7 5 16.33 5 12V7.3l7-3.11 7 3.11V12c0 4.33-3.18 7.7-7 7.98ZM11 7h2v4h3l-4 5-4-5h3V7Z"/></svg><span><?php echo esc_html__('Let’s Encrypt', 'volixta-ssl-security-headers'); ?></span></button>
                <button type="button" data-volissam-subtab="files" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2Zm10 14H4V6h5.17l2 2H20v10Z"/></svg><span><?php echo esc_html__('Files & Paths', 'volixta-ssl-security-headers'); ?></span></button>
                <button type="button" data-volissam-subtab="mixed" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10.59 13.41a2 2 0 0 0 2.82 0l3-3a2 2 0 1 0-2.82-2.82l-1 1-1.41-1.42 1-1a4 4 0 1 1 5.66 5.66l-3 3a4 4 0 0 1-5.66 0l-.59-.59 1.42-1.41.58.58Zm2.82-2.82-1.42 1.41-.58-.58a2 2 0 0 0-2.82 0l-3 3a2 2 0 1 0 2.82 2.82l1-1 1.41 1.42-1 1a4 4 0 1 1-5.66-5.66l3-3a4 4 0 0 1 5.66 0l.59.59Z"/></svg><span><?php echo esc_html__('Mixed Content', 'volixta-ssl-security-headers'); ?></span></button>
                <button type="button" data-volissam-subtab="cookies" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17 9h-1V7a4 4 0 0 0-8 0v2H7a2 2 0 0 0-2 2v9h14v-9a2 2 0 0 0-2-2Zm-7-2a2 2 0 0 1 4 0v2h-4V7Zm7 11H7v-7h10v7Zm-6-5h2v3h-2v-3Z"/></svg><span><?php echo esc_html__('Secure Cookies', 'volixta-ssl-security-headers'); ?></span></button>
            </nav>
        <div class="volissam-subtab-pane" data-volissam-subview="certificate" role="tabpanel" hidden>
        <section id="volissam-certificate" class="volissam-panel volissam-acme-panel">
            <div class="volissam-section-title">
                <div>
                    <span class="volissam-mini-kicker"><?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo !empty($volissam_tls_probe['valid']) ? esc_html__('SSL certificate', 'volixta-ssl-security-headers') : esc_html__('Certificate setup', 'volixta-ssl-security-headers'); ?></h2>
                    <p class="description"><?php echo !empty($volissam_tls_probe['valid']) ? esc_html__('Your active certificate and the few details you may need.', 'volixta-ssl-security-headers') : esc_html__('Follow the steps below to create, install and verify your SSL certificate.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <span class="volissam-state-badge <?php echo !empty($volissam_tls_probe['valid']) ? 'is-success' : 'is-warning'; ?>"><?php echo !empty($volissam_tls_probe['valid']) ? esc_html__('Valid SSL', 'volixta-ssl-security-headers') : esc_html__('Needs attention', 'volixta-ssl-security-headers'); ?></span>
            </div>

            <?php
            $volissam_cert_live = !empty($volissam_tls_probe['valid']);
            $volissam_cert_files = !empty($volissam_acme_files_ready);
            $volissam_cert_installable = !$volissam_cert_live && $volissam_cert_files && $volissam_hosting_api;
            $volissam_cert_info = is_array($volissam_tls_probe['info'] ?? null) ? $volissam_tls_probe['info'] : [];
            $volissam_cert_days = isset($volissam_cert_info['daysRemaining']) ? (int)$volissam_cert_info['daysRemaining'] : null;
            $volissam_cert_issuer = trim((string)($volissam_cert_info['issuer'] ?? ''));
            ?>

            <?php if ($volissam_cert_live): ?>
            <div class="volissam-certificate-compact">
                <div class="volissam-certificate-compact-status">
                    <span class="volissam-certificate-compact-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm-1 14.2-3.2-3.2 1.4-1.4 1.8 1.8 4.8-4.8 1.4 1.4-6.2 6.2Z"/></svg></span>
                    <div>
                        <strong><?php echo esc_html__('SSL is active', 'volixta-ssl-security-headers'); ?></strong>
                        <span><?php echo esc_html__('A valid SSL certificate is active. No action is required.', 'volixta-ssl-security-headers'); ?></span>
                    </div>
                </div>
                <div class="volissam-certificate-compact-meta">
                    <?php if ($volissam_cert_issuer !== ''): ?><div><span><?php echo esc_html__('Issuer', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($volissam_cert_issuer); ?></strong></div><?php endif; ?>
                    <?php if ($volissam_cert_days !== null): ?><div><span><?php echo esc_html__('Expires', 'volixta-ssl-security-headers'); ?></span><strong><?php
                    printf(
                        /* translators: %d: Number of days until the active SSL certificate expires. */
                        esc_html__('%d days', 'volixta-ssl-security-headers'),
                        esc_html((string) $volissam_cert_days)
                    );
                    ?></strong></div><?php endif; ?>
                    <div><span><?php echo esc_html__('Local files', 'volixta-ssl-security-headers'); ?></span><strong><?php echo $volissam_cert_files ? esc_html__('Ready', 'volixta-ssl-security-headers') : esc_html__('Not stored', 'volixta-ssl-security-headers'); ?></strong></div>
                </div>
                <div class="volissam-certificate-compact-action">
                    <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="setup"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg><?php echo esc_html__('Continue HTTPS Setup', 'volixta-ssl-security-headers'); ?></button>
                </div>
            </div>
            <?php else: ?>
            <div class="volissam-certificate-guide <?php echo esc_attr($volissam_cert_live ? 'is-live' : ($volissam_cert_files ? 'is-ready' : 'is-empty')); ?>">
                <div class="volissam-certificate-guide-icon" aria-hidden="true">
                    <?php if ($volissam_cert_live): ?>
                        <svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5l-8-3Zm-1 14.2-3.2-3.2 1.4-1.4 1.8 1.8 4.8-4.8 1.4 1.4-6.2 6.2Z"/></svg>
                    <?php elseif ($volissam_cert_files): ?>
                        <svg viewBox="0 0 24 24"><path d="M17 3H7a2 2 0 0 0-2 2v14l7-3 7 3V5a2 2 0 0 0-2-2Zm0 13.96-5-2.14-5 2.14V5h10v11.96ZM11 7h2v4h3l-4 5-4-5h3V7Z"/></svg>
                    <?php else: ?>
                        <svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 .01 20.01A10 10 0 0 0 12 2Zm1 15h-2v-2h2v2Zm0-4h-2V7h2v6Z"/></svg>
                    <?php endif; ?>
                </div>
                <div class="volissam-certificate-guide-copy">
                    <span class="volissam-certificate-eyebrow"><?php echo esc_html__('Certificate check', 'volixta-ssl-security-headers'); ?></span>
                    <?php if ($volissam_cert_live): ?>
                        <h3><?php echo esc_html__('Your SSL certificate is active', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Your hosting server is already serving a valid certificate for this domain. You do not need to create or install another certificate.', 'volixta-ssl-security-headers'); ?></p>
                    <?php elseif ($volissam_cert_files): ?>
                        <h3><?php echo esc_html__('Your certificate is ready to install', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Volixta already created the certificate files. The next step is to install them on your hosting account, then Volixta will verify the certificate automatically.', 'volixta-ssl-security-headers'); ?></p>
                    <?php else: ?>
                        <h3><?php echo esc_html__('No SSL certificate is active yet', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Start by creating a free Let’s Encrypt certificate, or use a certificate already provided by your hosting company.', 'volixta-ssl-security-headers'); ?></p>
                    <?php endif; ?>
                </div>
                <div class="volissam-certificate-guide-action">
                    <?php if ($volissam_cert_live): ?>
                        <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="setup"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg><?php echo esc_html__('Continue HTTPS Setup', 'volixta-ssl-security-headers'); ?></button>
                    <?php elseif ($volissam_cert_installable): ?>
                        <form method="post" class="volissam-actions" data-volissam-action="install_acme_certificate">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="install_acme_certificate" />
                            <button class="button button-primary volissam-confirm" type="submit" data-confirm="<?php echo esc_attr__('Install the already generated certificate now? No new Let’s Encrypt certificate will be requested.', 'volixta-ssl-security-headers'); ?>"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg><?php echo esc_html__('Install Certificate', 'volixta-ssl-security-headers'); ?></button>
                        </form>
                    <?php elseif ($volissam_cert_files): ?>
                        <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="files" data-volissam-jump-target="ssl-files-installation"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg><?php echo esc_html__('Manual Installation', 'volixta-ssl-security-headers'); ?> →</button>
                    <?php else: ?>
                        <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="letsencrypt"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 3 6v6c0 5.25 3.84 9.74 9 10 5.16-.26 9-4.75 9-10V6l-9-4Zm-1 5h2v4h3l-4 5-4-5h3V7Z"/></svg><?php echo esc_html__('Create Free Certificate', 'volixta-ssl-security-headers'); ?></button>
                    <?php endif; ?>
                </div>
            </div>

            <div class="volissam-certificate-steps" aria-label="<?php echo esc_attr__('Certificate setup steps', 'volixta-ssl-security-headers'); ?>">
                <article class="<?php echo ($volissam_cert_files || $volissam_cert_live) ? 'is-complete' : 'is-current'; ?>">
                    <span class="volissam-certificate-step-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17 3H7a2 2 0 0 0-2 2v14l7-3 7 3V5a2 2 0 0 0-2-2Zm0 13.96-5-2.14-5 2.14V5h10v11.96Z"/></svg></span>
                    <div><small><?php echo esc_html__('Step 1', 'volixta-ssl-security-headers'); ?></small><strong><?php echo esc_html__('Get a certificate', 'volixta-ssl-security-headers'); ?></strong><p><?php echo ($volissam_cert_files || $volissam_cert_live) ? esc_html__('Certificate available.', 'volixta-ssl-security-headers') : esc_html__('Create one with Let’s Encrypt or use your host’s SSL.', 'volixta-ssl-security-headers'); ?></p></div>
                    <span class="volissam-certificate-step-state"><?php echo ($volissam_cert_files || $volissam_cert_live) ? '✓' : '1'; ?></span>
                </article>
                <article class="<?php echo esc_attr($volissam_cert_live ? 'is-complete' : ($volissam_cert_files ? 'is-current' : '')); ?>">
                    <span class="volissam-certificate-step-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg></span>
                    <div><small><?php echo esc_html__('Step 2', 'volixta-ssl-security-headers'); ?></small><strong><?php echo esc_html__('Install it on hosting', 'volixta-ssl-security-headers'); ?></strong><p><?php echo $volissam_cert_live ? esc_html__('Certificate is already served on port 443.', 'volixta-ssl-security-headers') : ($volissam_cert_files ? esc_html__('Install the generated files using your hosting panel or automatic integration.', 'volixta-ssl-security-headers') : esc_html__('This step becomes available after a certificate exists.', 'volixta-ssl-security-headers')); ?></p></div>
                    <span class="volissam-certificate-step-state"><?php echo esc_html($volissam_cert_live ? '✓' : '2'); ?></span>
                </article>
                <article class="<?php echo esc_attr($volissam_cert_live ? 'is-complete' : ''); ?>">
                    <span class="volissam-certificate-step-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 .01 20.01A10 10 0 0 0 12 2Zm-1 14.2-3.2-3.2 1.4-1.4 1.8 1.8 4.8-4.8 1.4 1.4-6.2 6.2Z"/></svg></span>
                    <div><small><?php echo esc_html__('Step 3', 'volixta-ssl-security-headers'); ?></small><strong><?php echo esc_html__('Verify it is live', 'volixta-ssl-security-headers'); ?></strong><p><?php echo $volissam_cert_live ? esc_html__('Volixta confirmed a valid certificate on this domain.', 'volixta-ssl-security-headers') : esc_html__('Volixta checks port 443 automatically after installation.', 'volixta-ssl-security-headers'); ?></p></div>
                    <span class="volissam-certificate-step-state"><?php echo esc_html($volissam_cert_live ? '✓' : '3'); ?></span>
                </article>
            </div>

            <div class="volissam-certificate-summary">
                <div><span><?php echo esc_html__('Hosting', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html((string)($volissam_hosting['name'] ?? __('Unknown', 'volixta-ssl-security-headers'))); ?></strong><small><?php echo esc_html((string)($volissam_hosting['panel'] ?? '')); ?></small></div>
                <div><span><?php echo esc_html__('Public SSL', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo $volissam_cert_live ? 'is-good' : 'is-warn'; ?>"><?php echo $volissam_cert_live ? esc_html__('Active', 'volixta-ssl-security-headers') : esc_html__('Not detected', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Checked on port 443', 'volixta-ssl-security-headers'); ?></small></div>
                <div><span><?php echo esc_html__('Local files', 'volixta-ssl-security-headers'); ?></span><strong><?php echo $volissam_cert_files ? esc_html__('Ready', 'volixta-ssl-security-headers') : esc_html__('None', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Volixta certificate storage', 'volixta-ssl-security-headers'); ?></small></div>
                <?php if ($volissam_cert_live && $volissam_cert_days !== null): ?>
                    <div><span><?php echo esc_html__('Expires in', 'volixta-ssl-security-headers'); ?></span><strong><?php
                    printf(
                        /* translators: %d: Number of days until the active SSL certificate expires. */
                        esc_html__('%d days', 'volixta-ssl-security-headers'),
                        esc_html((string) $volissam_cert_days)
                    );
                    ?></strong><small><?php echo $volissam_cert_issuer !== '' ? esc_html($volissam_cert_issuer) : esc_html__('Certificate issuer', 'volixta-ssl-security-headers'); ?></small></div>
                <?php endif; ?>
            </div>

            <?php endif; ?>

            <?php if (!$volissam_cert_live && $volissam_cert_files && !$volissam_hosting_api): ?>
                <div class="volissam-certificate-next">
                    <span class="volissam-certificate-next-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 .01 20.01A10 10 0 0 0 12 2Zm1 15h-2v-2h2v2Zm0-4h-2V7h2v6Z"/></svg></span>
                    <div><strong><?php echo esc_html__('Next: install the certificate in your hosting panel', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Download the SSL files, open your hosting SSL area, and import certificate.pem, private-key.pem and ca-bundle.pem. Then return here; Volixta will verify it automatically.', 'volixta-ssl-security-headers'); ?></p></div>
                    <div class="volissam-certificate-next-actions">
                        <button class="button button-primary" type="submit" form="volissam-acme-download-storage-form"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 20h14v-2H5v2ZM19 9h-4V3H9v6H5l7 7 7-7Z"/></svg><?php echo esc_html__('Download SSL Files', 'volixta-ssl-security-headers'); ?></button>
                        <?php if ($volissam_hosting_dashboard !== ''): ?><a class="button button-secondary" href="<?php echo esc_url($volissam_hosting_dashboard); ?>" target="_blank" rel="noopener noreferrer"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M14 3h7v7h-2V6.41l-9.29 9.3-1.42-1.42L17.59 5H14V3ZM5 5h6v2H7v10h10v-4h2v6H5V5Z"/></svg><?php echo esc_html__('Open Hosting Panel', 'volixta-ssl-security-headers'); ?></a><?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>

            <details class="volissam-certificate-technical">
                <summary>
                    <span class="volissam-certificate-technical-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19.14 12.94a7.5 7.5 0 0 0 .05-.94 7.5 7.5 0 0 0-.05-.94l2.03-1.58-1.92-3.32-2.39.96a7.1 7.1 0 0 0-1.62-.94L14.88 3h-3.84l-.36 2.18a7.1 7.1 0 0 0-1.62.94l-2.39-.96-1.92 3.32 2.03 1.58a7.5 7.5 0 0 0-.05.94c0 .32.02.63.05.94l-2.03 1.58 1.92 3.32 2.39-.96c.5.39 1.04.7 1.62.94l.36 2.18h3.84l.36-2.18c.58-.24 1.12-.55 1.62-.94l2.39.96 1.92-3.32-2.03-1.58ZM13 15.5h-2A3.5 3.5 0 1 1 13 15.5Z"/></svg></span>
                    <span class="volissam-certificate-technical-copy">
                        <strong><?php echo esc_html__('Advanced tools', 'volixta-ssl-security-headers'); ?></strong>
                        <span><?php echo esc_html__('Automatic installation and certificate history.', 'volixta-ssl-security-headers'); ?></span>
                    </span>
                    <span class="volissam-certificate-technical-meta"><small><?php echo esc_html__('Optional', 'volixta-ssl-security-headers'); ?></small><i aria-hidden="true"></i></span>
                </summary>
                <div class="volissam-certificate-technical-body">
                    <?php
            $volissam_credentials_configured = false;
            if ($volissam_credentials_panel === 'cpanel') {
                $volissam_credentials_configured = $volissam_cpanel_url_value !== '' && $volissam_cpanel_user_value !== '' && $volissam_acme_has_token;
            } elseif ($volissam_credentials_panel === 'plesk') {
                $volissam_credentials_configured = !empty($volissam_hosting_settings['plesk_host']) && !empty($volissam_hosting_settings['plesk_username']) && !empty($volissam_hosting_settings['plesk_secret_set']);
            } elseif ($volissam_credentials_panel === 'directadmin') {
                $volissam_credentials_configured = !empty($volissam_hosting_settings['directadmin_host']) && !empty($volissam_hosting_settings['directadmin_username']) && !empty($volissam_hosting_settings['directadmin_secret_set']);
            }
            $volissam_panel_public_config = [
                'cpanel' => [
                    'endpoint' => $volissam_cpanel_url_value,
                    'username' => $volissam_cpanel_user_value,
                    'secretSet' => $volissam_acme_has_token,
                    'endpointName' => 'acme_cpanel_url',
                    'usernameName' => 'acme_cpanel_username',
                    'secretName' => 'acme_cpanel_token',
                    'clearName' => 'acme_cpanel_clear_token',
                    'endpointPlaceholder' => 'https://server.example.com:2083',
                    'endpointHelp' => __('Usually your cPanel hostname with port 2083.', 'volixta-ssl-security-headers'),
                    'usernameLabel' => __('Username', 'volixta-ssl-security-headers'),
                    'secretLabel' => __('API token', 'volixta-ssl-security-headers'),
                    'secretPlaceholder' => $volissam_acme_has_token ? __('Encrypted token already stored — leave blank to keep it', 'volixta-ssl-security-headers') : __('Paste your cPanel API token', 'volixta-ssl-security-headers'),
                    'savedText' => __('Encrypted token stored', 'volixta-ssl-security-headers'),
                    'clearText' => __('Remove stored token', 'volixta-ssl-security-headers'),
                ],
                'plesk' => [
                    'endpoint' => (string)($volissam_hosting_settings['plesk_host'] ?? ''),
                    'username' => (string)($volissam_hosting_settings['plesk_username'] ?? ''),
                    'secretSet' => !empty($volissam_hosting_settings['plesk_secret_set']),
                    'endpointName' => 'hosting_plesk_host',
                    'usernameName' => 'hosting_plesk_username',
                    'secretName' => 'hosting_plesk_secret',
                    'clearName' => 'hosting_plesk_clear_secret',
                    'endpointPlaceholder' => 'https://server.example.com:8443',
                    'endpointHelp' => __('Usually your Plesk hostname with port 8443.', 'volixta-ssl-security-headers'),
                    'usernameLabel' => __('Administrator / reseller username', 'volixta-ssl-security-headers'),
                    'secretLabel' => __('Password', 'volixta-ssl-security-headers'),
                    'secretPlaceholder' => !empty($volissam_hosting_settings['plesk_secret_set']) ? __('Encrypted password already stored — leave blank to keep it', 'volixta-ssl-security-headers') : __('Enter Plesk password', 'volixta-ssl-security-headers'),
                    'savedText' => __('Encrypted password stored', 'volixta-ssl-security-headers'),
                    'clearText' => __('Remove stored password', 'volixta-ssl-security-headers'),
                ],
                'directadmin' => [
                    'endpoint' => (string)($volissam_hosting_settings['directadmin_host'] ?? ''),
                    'username' => (string)($volissam_hosting_settings['directadmin_username'] ?? ''),
                    'secretSet' => !empty($volissam_hosting_settings['directadmin_secret_set']),
                    'endpointName' => 'hosting_directadmin_host',
                    'usernameName' => 'hosting_directadmin_username',
                    'secretName' => 'hosting_directadmin_secret',
                    'clearName' => 'hosting_directadmin_clear_secret',
                    'endpointPlaceholder' => 'https://server.example.com:2222',
                    'endpointHelp' => __('Usually your DirectAdmin hostname with port 2222.', 'volixta-ssl-security-headers'),
                    'usernameLabel' => __('Username', 'volixta-ssl-security-headers'),
                    'secretLabel' => __('Password / login key', 'volixta-ssl-security-headers'),
                    'secretPlaceholder' => !empty($volissam_hosting_settings['directadmin_secret_set']) ? __('Encrypted secret already stored — leave blank to keep it', 'volixta-ssl-security-headers') : __('Enter password or login key', 'volixta-ssl-security-headers'),
                    'savedText' => __('Encrypted secret stored', 'volixta-ssl-security-headers'),
                    'clearText' => __('Remove stored secret', 'volixta-ssl-security-headers'),
                ],
            ];
            $volissam_current_panel_config = $volissam_panel_public_config[$volissam_credentials_panel];
            ?>
            <details class="volissam-advanced-section volissam-advanced-credentials" data-volissam-scroll-target="automatic-installation" data-volissam-details-key="automatic-installation">
                <summary>
                    <span class="volissam-advanced-section-icon" aria-hidden="true">
                        <svg viewBox="0 0 24 24" focusable="false"><path d="M12 2a5 5 0 0 0-5 5v2H5.75A2.75 2.75 0 0 0 3 11.75v7.5A2.75 2.75 0 0 0 5.75 22h12.5A2.75 2.75 0 0 0 21 19.25v-7.5A2.75 2.75 0 0 0 18.25 9H17V7a5 5 0 0 0-5-5Zm-3 7V7a3 3 0 0 1 6 0v2H9Zm3 4a2 2 0 0 1 1 3.73V18a1 1 0 1 1-2 0v-1.27A2 2 0 0 1 12 13Z"/></svg>
                    </span>
                    <span class="volissam-advanced-section-copy">
                        <strong><?php echo esc_html__('Configure automatic installation', 'volixta-ssl-security-headers'); ?></strong>
                        <small><?php echo esc_html__('Let Volixta install certificates it issues or renews.', 'volixta-ssl-security-headers'); ?></small>
                    </span>
                    <span class="volissam-advanced-section-status <?php echo esc_attr($volissam_credentials_configured ? 'is-good' : 'is-neutral'); ?>">
                        <?php echo $volissam_credentials_configured ? esc_html__('Configured', 'volixta-ssl-security-headers') : esc_html__('Not configured', 'volixta-ssl-security-headers'); ?>
                    </span>
                    <i class="volissam-advanced-chevron" aria-hidden="true"></i>
                </summary>
                <div class="volissam-panel-credentials-body volissam-credentials-workspace">
                    <div class="volissam-auto-install-compact-note">
                        <strong><?php echo esc_html__('Automatic installation', 'volixta-ssl-security-headers'); ?></strong>
                        <?php if ($volissam_cert_live): ?>
                            <span><?php echo esc_html__('Your current SSL stays unchanged. These credentials are used only when Volixta issues or renews a certificate later.', 'volixta-ssl-security-headers'); ?></span>
                        <?php elseif ($volissam_cert_files): ?>
                            <span><?php echo esc_html__('A Volixta certificate already exists. Configure a supported panel connection to install it automatically and handle future renewals.', 'volixta-ssl-security-headers'); ?></span>
                        <?php else: ?>
                            <span><?php echo esc_html__('This connection does not create a certificate. After saving it, create a certificate in Let’s Encrypt and Volixta can install the new certificate automatically.', 'volixta-ssl-security-headers'); ?></span>
                        <?php endif; ?>
                    </div>
                    <div class="volissam-credential-security-line">
                        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a5 5 0 0 0-5 5v2H5.75A2.75 2.75 0 0 0 3 11.75v7.5A2.75 2.75 0 0 0 5.75 22h12.5A2.75 2.75 0 0 0 21 19.25v-7.5A2.75 2.75 0 0 0 18.25 9H17V7a5 5 0 0 0-5-5Zm-3 7V7a3 3 0 0 1 6 0v2H9Z"/></svg>
                        <span><?php echo esc_html__('Encrypted before storage. Saved secrets are never displayed back in plain text.', 'volixta-ssl-security-headers'); ?></span>
                    </div>

                    <form method="post" class="volissam-panel-credentials-form">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="save_panel_credentials" />
                        <input type="hidden" name="panel_type" value="<?php echo esc_attr($volissam_credentials_panel); ?>" data-volissam-panel-selector />
                        <div hidden data-volissam-panel-config="<?php echo esc_attr(wp_json_encode($volissam_panel_public_config)); ?>"></div>

                        <section class="volissam-credential-step">
                            <div class="volissam-credential-simple-head"><strong><?php echo esc_html__('Control panel', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Choose one.', 'volixta-ssl-security-headers'); ?></span></div>
                            <div class="volissam-panel-choice-grid" role="radiogroup" aria-label="<?php echo esc_attr__('Control panel', 'volixta-ssl-security-headers'); ?>">
                                <?php foreach (['cpanel' => 'cPanel', 'plesk' => 'Plesk', 'directadmin' => 'DirectAdmin'] as $volissam_panel_key => $volissam_panel_label): ?>
                                    <button type="button" class="volissam-panel-choice <?php echo $volissam_credentials_panel === $volissam_panel_key ? 'is-active' : ''; ?>" data-volissam-panel-choice="<?php echo esc_attr($volissam_panel_key); ?>" role="radio" aria-checked="<?php echo $volissam_credentials_panel === $volissam_panel_key ? 'true' : 'false'; ?>">
                                        <span class="volissam-panel-choice-icon" aria-hidden="true">
                                            <?php if ($volissam_panel_key === 'cpanel'): ?>
                                                <svg viewBox="0 0 24 24"><path d="M5 5h14a3 3 0 0 1 3 3v8a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3V8a3 3 0 0 1 3-3Zm1 4v6h2V9H6Zm5 0v6h2V9h-2Zm5 0v6h2V9h-2Z"/></svg>
                                            <?php elseif ($volissam_panel_key === 'plesk'): ?>
                                                <svg viewBox="0 0 24 24"><path d="M5 3h9a5 5 0 0 1 0 10H9v8H5V3Zm4 4v2h5a1 1 0 1 0 0-2H9Z"/></svg>
                                            <?php else: ?>
                                                <svg viewBox="0 0 24 24"><path d="M4 4h16a2 2 0 0 1 2 2v5H2V6a2 2 0 0 1 2-2Zm-2 9h9v7H4a2 2 0 0 1-2-2v-5Zm11 0h9v5a2 2 0 0 1-2 2h-7v-7ZM6 7h2v2H6V7Z"/></svg>
                                            <?php endif; ?>
                                        </span>
                                        <span><strong><?php echo esc_html($volissam_panel_label); ?></strong><small><?php echo esc_html($volissam_panel_key === 'cpanel' ? __('API token', 'volixta-ssl-security-headers') : ($volissam_panel_key === 'plesk' ? __('XML API', 'volixta-ssl-security-headers') : __('Login key or password', 'volixta-ssl-security-headers'))); ?></small></span>
                                        <span class="volissam-panel-choice-check" aria-hidden="true">✓</span>
                                    </button>
                                <?php endforeach; ?>
                            </div>
                        </section>

                        <section class="volissam-credential-step">
                            <div class="volissam-credential-simple-head"><strong><?php echo esc_html__('Connection details', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Enter the server address and account credentials.', 'volixta-ssl-security-headers'); ?></span></div>
                            <div class="volissam-credential-fields-card" data-volissam-panel-generic-fields>
                                <div class="volissam-credential-field-grid">
                                    <div class="volissam-field">
                                        <label for="volissam-quick-panel-endpoint"><strong><?php echo esc_html__('Server endpoint', 'volixta-ssl-security-headers'); ?></strong></label>
                                        <input id="volissam-quick-panel-endpoint" type="url" name="<?php echo esc_attr($volissam_current_panel_config['endpointName']); ?>" value="<?php echo esc_attr($volissam_current_panel_config['endpoint']); ?>" placeholder="<?php echo esc_attr($volissam_current_panel_config['endpointPlaceholder']); ?>" autocomplete="url" data-volissam-panel-endpoint />
                                        <p class="description" data-volissam-panel-endpoint-help><?php echo esc_html($volissam_current_panel_config['endpointHelp']); ?></p>
                                    </div>
                                    <div class="volissam-field">
                                        <label for="volissam-quick-panel-user"><strong data-volissam-panel-username-label><?php echo esc_html($volissam_current_panel_config['usernameLabel']); ?></strong></label>
                                        <input id="volissam-quick-panel-user" type="text" name="<?php echo esc_attr($volissam_current_panel_config['usernameName']); ?>" value="<?php echo esc_attr($volissam_current_panel_config['username']); ?>" autocomplete="username" data-volissam-panel-username />
                                    </div>
                                    <div class="volissam-field volissam-field-full">
                                        <label for="volissam-quick-panel-secret"><strong data-volissam-panel-secret-label><?php echo esc_html($volissam_current_panel_config['secretLabel']); ?></strong></label>
                                        <input id="volissam-quick-panel-secret" type="password" name="<?php echo esc_attr($volissam_current_panel_config['secretName']); ?>" value="" autocomplete="new-password" placeholder="<?php echo esc_attr($volissam_current_panel_config['secretPlaceholder']); ?>" data-volissam-panel-secret />
                                        <p class="volissam-secret-saved" data-volissam-panel-secret-saved <?php echo !empty($volissam_current_panel_config['secretSet']) ? '' : 'hidden'; ?>><span>✓</span><span data-volissam-panel-saved-text><?php echo esc_html($volissam_current_panel_config['savedText']); ?></span></p>
                                        <label class="volissam-check-row volissam-danger-check" data-volissam-panel-clear-wrap <?php echo !empty($volissam_current_panel_config['secretSet']) ? '' : 'hidden'; ?>><input type="checkbox" name="<?php echo esc_attr($volissam_current_panel_config['clearName']); ?>" value="1" data-volissam-panel-clear /><span data-volissam-panel-clear-text><?php echo esc_html($volissam_current_panel_config['clearText']); ?></span></label>
                                    </div>
                                </div>
                            </div>
                        </section>

                        <section class="volissam-credential-step volissam-credential-preference">
                            <label class="volissam-auto-install-choice">
                                <input type="checkbox" name="hosting_auto_install" value="1" <?php checked($volissam_hosting_auto_install); ?> />
                                <span class="volissam-auto-install-switch" aria-hidden="true"></span>
                                <span><strong><?php echo esc_html__('Automatically install newly issued certificates', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('This does not create a certificate. It runs after Volixta successfully issues or renews one.', 'volixta-ssl-security-headers'); ?></small></span>
                            </label>
                        </section>

                        <div class="volissam-credential-actions">
                            <span class="volissam-credential-action-note"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a5 5 0 0 0-5 5v2H5.75A2.75 2.75 0 0 0 3 11.75v7.5A2.75 2.75 0 0 0 5.75 22h12.5A2.75 2.75 0 0 0 21 19.25v-7.5A2.75 2.75 0 0 0 18.25 9H17V7a5 5 0 0 0-5-5Zm-3 7V7a3 3 0 0 1 6 0v2H9Z"/></svg><?php echo esc_html__('Encrypted storage', 'volixta-ssl-security-headers'); ?></span>
                            <button class="button button-primary" type="submit"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a5 5 0 0 0-5 5v2H5.75A2.75 2.75 0 0 0 3 11.75v7.5A2.75 2.75 0 0 0 5.75 22h12.5A2.75 2.75 0 0 0 21 19.25v-7.5A2.75 2.75 0 0 0 18.25 9H17V7a5 5 0 0 0-5-5Zm-3 7V7a3 3 0 0 1 6 0v2H9Z"/></svg><?php echo esc_html__('Save encrypted credentials', 'volixta-ssl-security-headers'); ?></button>
                        </div>
                    </form>
                </div>
            </details>

            <section class="volissam-advanced-section volissam-certificate-history" data-volissam-history>
                <button type="button" class="volissam-advanced-section-toggle" data-volissam-history-toggle aria-expanded="false">
                    <span class="volissam-advanced-section-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M13 3a9 9 0 1 0 8.49 6H19.4A7 7 0 1 1 13 5c1.93 0 3.68.78 4.95 2.05L15 10h7V3l-2.63 2.63A8.96 8.96 0 0 0 13 3Zm-1 4h2v6h-5v-2h3V7Z"/></svg></span>
                    <span class="volissam-advanced-section-copy"><strong><?php echo esc_html__('Certificate history', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Review the last certificate managed by Volixta and its storage details.', 'volixta-ssl-security-headers'); ?></small></span>
                    <span class="volissam-advanced-section-status is-neutral"><?php echo !empty($volissam_acme_meta['last_success']) ? esc_html__('Available', 'volixta-ssl-security-headers') : esc_html__('No history', 'volixta-ssl-security-headers'); ?></span>
                    <i class="volissam-advanced-chevron" aria-hidden="true"></i>
                </button>
                <div class="volissam-advanced-section-body volissam-history-body" data-volissam-history-body hidden>
            <?php if (!empty($volissam_acme_meta['last_success'])): ?>
                <table class="widefat striped volissam-status volissam-acme-status">
                    <tbody>
                        <tr>
                            <th><?php echo esc_html__('Last managed certificate', 'volixta-ssl-security-headers'); ?></th>
                            <td><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $volissam_acme_meta['last_success'])); ?></td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html__('Domains', 'volixta-ssl-security-headers'); ?></th>
                            <td><code><?php echo esc_html(implode(', ', (array) ($volissam_acme_meta['domains'] ?? []))); ?></code></td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html__('Expires', 'volixta-ssl-security-headers'); ?></th>
                            <td>
                                <?php if (!empty($volissam_acme_meta['valid_to'])): ?>
                                    <?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $volissam_acme_meta['valid_to'])); ?>
                                    <?php $volissam_managed_days = (int) floor(((int) $volissam_acme_meta['valid_to'] - time()) / DAY_IN_SECONDS); ?>
                                    <span class="volissam-muted">— <?php
                                    printf(
                                        /* translators: %d: Number of days remaining before the Volixta-managed certificate expires. */
                                        esc_html__('%d days remaining', 'volixta-ssl-security-headers'),
                                        (int) $volissam_managed_days
                                    );
                                    ?></span>
                                <?php else: ?>
                                    <em><?php echo esc_html__('Unknown', 'volixta-ssl-security-headers'); ?></em>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html__('Environment', 'volixta-ssl-security-headers'); ?></th>
                            <td><code><?php echo esc_html((string) ($volissam_acme_meta['environment'] ?? '')); ?></code></td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html__('Installation', 'volixta-ssl-security-headers'); ?></th>
                            <td>
                                <?php if (substr((string)($volissam_acme_meta['install_status'] ?? ''), -10) === '-installed' && strpos((string)($volissam_acme_meta['install_status'] ?? ''), 'repository-installed') === false): ?>
                                    ✅ <?php
                                    printf(
                                        /* translators: %s: Hosting provider or control-panel integration name used to install the certificate. */
                                        esc_html__('Installed through %s integration', 'volixta-ssl-security-headers'),
                                        esc_html((string) ($volissam_hosting['name'] ?? 'hosting'))
                                    );
                                    ?>
                                <?php elseif (strpos((string)($volissam_acme_meta['install_status'] ?? ''), 'plesk-repository-installed') !== false): ?>
                                    📦 <?php echo esc_html__('Certificate uploaded to the Plesk subscription repository. Volixta will only report SSL as active after the public TLS probe confirms that Plesk is serving it.', 'volixta-ssl-security-headers'); ?>
                                <?php elseif (($volissam_acme_meta['install_status'] ?? '') === 'staging-only'): ?>
                                    🧪 <?php echo esc_html__('Staging certificate generated for testing; not installed on the live site', 'volixta-ssl-security-headers'); ?>
                                <?php elseif (substr((string)($volissam_acme_meta['install_status'] ?? ''), -7) === '-failed'): ?>
                                    ⚠️ <?php echo esc_html__('Certificate issued and saved, but hosting installation failed; manual installation remains possible', 'volixta-ssl-security-headers'); ?>
                                <?php elseif (substr((string)($volissam_acme_meta['install_status'] ?? ''), -8) === '-pending'): ?>
                                    ⏳ <?php echo esc_html__('The hosting panel accepted the certificate, but the same certificate has not yet been verified on port 443', 'volixta-ssl-security-headers'); ?>
                                <?php else: ?>
                                    <?php if ($volissam_acme_files_ready && (($volissam_acme_meta['environment'] ?? '') === 'production')): ?>
                                        🔐 <?php echo esc_html__('Certificate generated and ready to install', 'volixta-ssl-security-headers'); ?>
                                    <?php else: ?>
                                        📁 <?php echo esc_html__('Certificate generated; manual server installation required', 'volixta-ssl-security-headers'); ?>
                                    <?php endif; ?>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html__('Storage', 'volixta-ssl-security-headers'); ?></th>
                            <td><code><?php echo esc_html((string) ($volissam_acme_meta['storage_dir'] ?? '')); ?></code></td>
                        </tr>
                    </tbody>
                </table>
                <?php if (!empty($volissam_acme_meta['last_error'])): ?>
                    <div class="notice notice-warning inline"><p><?php echo esc_html((string) $volissam_acme_meta['last_error']); ?></p></div>
                <?php elseif (!empty($volissam_acme_meta['install_note'])): ?>
                    <div class="notice notice-info inline"><p><?php echo esc_html((string) $volissam_acme_meta['install_note']); ?></p></div>
                <?php endif; ?>
            <?php elseif (!empty($volissam_acme_meta['last_error'])): ?>
                <div class="notice notice-warning inline"><p><?php echo esc_html((string) $volissam_acme_meta['last_error']); ?></p></div>
            <?php else: ?>
                <div class="volissam-history-empty">
                    <strong><?php echo esc_html__('No Volixta certificate history yet', 'volixta-ssl-security-headers'); ?></strong>
                    <p><?php echo esc_html__('Volixta has not issued or installed a certificate on this site yet. The active SSL certificate may have been provided by your hosting provider.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            <?php endif; ?>

                </div>
            </section>
                </div>
            </details>

        </section>

            <section class="volissam-panel volissam-notification-panel" data-volissam-scroll-target="certificate-notifications">
                <div class="volissam-section-title">
                    <div>
                        <span class="volissam-mini-kicker"><?php echo esc_html__('Notifications', 'volixta-ssl-security-headers'); ?></span>
                        <h2><?php echo esc_html__('Certificate & protection alerts', 'volixta-ssl-security-headers'); ?></h2>
                        <p class="description"><?php echo esc_html__('Receive email warnings for certificate expiry, automatic renewal failures and protection regressions.', 'volixta-ssl-security-headers'); ?></p>
                    </div>
                    <span class="volissam-state-badge <?php echo !empty($volissam_alert_settings['enabled']) ? 'is-success' : ''; ?>"><?php echo !empty($volissam_alert_settings['enabled']) ? esc_html__('Enabled', 'volixta-ssl-security-headers') : esc_html__('Disabled', 'volixta-ssl-security-headers'); ?></span>
                </div>
                <form method="post" class="volissam-saas-form volissam-notification-form">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="save_alert_settings" />
                    <label class="volissam-check-row volissam-notification-master"><input type="checkbox" name="alerts_enabled" value="1" <?php checked(!empty($volissam_alert_settings['enabled'])); ?>><span><strong><?php echo esc_html__('Email alerts', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Enable certificate and protection notifications for this site.', 'volixta-ssl-security-headers'); ?></small></span></label>
                    <div class="volissam-saas-form-row"><label><span><?php echo esc_html__('Notification email', 'volixta-ssl-security-headers'); ?></span><input type="email" name="alert_email" required value="<?php echo esc_attr((string)($volissam_alert_settings['email'] ?? get_option('admin_email'))); ?>"></label><label><span><?php echo esc_html__('Expiry warning', 'volixta-ssl-security-headers'); ?></span><select name="alert_expiry_days"><?php foreach ([7,14,21,30,45] as $volissam_expiry_day): ?><option value="<?php echo esc_attr((string)$volissam_expiry_day); ?>" <?php selected((int)($volissam_alert_settings['expiry_days'] ?? 30), $volissam_expiry_day); ?>><?php
                        echo esc_html(
                            sprintf(
                                /* translators: %d: Number of days before certificate expiry. */
                                __('%d days before', 'volixta-ssl-security-headers'),
                                $volissam_expiry_day
                            )
                        );
                    ?></option><?php endforeach; ?></select></label></div>
                    <div class="volissam-notification-types">
                        <label class="volissam-check-row"><input type="checkbox" name="alerts_renewal_failures" value="1" <?php checked(!empty($volissam_alert_settings['renewal_failures'])); ?>><span><strong><?php echo esc_html__('Renewal failure alerts', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Notify you when an automatic certificate renewal attempt fails.', 'volixta-ssl-security-headers'); ?></small></span></label>
                        <label class="volissam-check-row"><input type="checkbox" name="alerts_security_regressions" value="1" <?php checked(!empty($volissam_alert_settings['security_regressions'])); ?>><span><strong><?php echo esc_html__('Protection regression alerts', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Notify you when a protection that was previously healthy becomes unavailable.', 'volixta-ssl-security-headers'); ?></small></span></label>
                    </div>
                    <div class="volissam-notification-actions"><button class="button button-primary volissam-notification-save" type="submit"><?php echo esc_html__('Save notifications', 'volixta-ssl-security-headers'); ?></button></div>
                </form>
                <form method="post" class="volissam-inline-form volissam-alert-test-form">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="send_test_alert_email" />
                    <button class="button button-secondary" type="submit"><span class="dashicons dashicons-email" aria-hidden="true"></span><?php echo esc_html__('Send Test Email', 'volixta-ssl-security-headers'); ?></button>
                    <span class="volissam-muted"><?php echo esc_html__('Save the notification address first. A successful handoff confirms WordPress accepted the message; final delivery still depends on your mail provider.', 'volixta-ssl-security-headers'); ?></span>
                </form>
            </section>
        </div>

        <div class="volissam-subtab-pane" data-volissam-subview="files" role="tabpanel" hidden>
        <section class="volissam-panel volissam-files-guide">
            <div class="volissam-section-title">
                <div>
                    <span class="volissam-mini-kicker"><?php echo esc_html__('Certificate storage', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo esc_html__('Files & Paths', 'volixta-ssl-security-headers'); ?></h2>
                    <p class="description"><?php echo esc_html__('Find your SSL files, download them when needed, and locate public_html.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            </div>

            <?php if ($volissam_acme_files_ready): ?>
                <div class="volissam-files-ready-card" id="ssl-files-installation" data-volissam-scroll-target="ssl-files-installation">
                    <div class="volissam-files-ready-head">
                        <span class="volissam-files-ready-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41L9 16.17Z"/></svg></span>
                        <div>
                            <span class="volissam-mini-kicker"><?php echo esc_html__('Certificate ready', 'volixta-ssl-security-headers'); ?></span>
                            <h3><?php echo esc_html__('Your SSL files are ready to install', 'volixta-ssl-security-headers'); ?></h3>
                            <p><?php echo esc_html__('Download the files, install them in your hosting panel, then return to Volixta to verify the certificate.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                    </div>

                    <div class="volissam-install-flow">
                        <div><span>1</span><strong><?php echo esc_html__('Download', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Get the SSL ZIP from Volixta.', 'volixta-ssl-security-headers'); ?></small></div>
                        <div><span>2</span><strong><?php echo esc_html__('Install', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Open the SSL/TLS or Certificates area in your hosting control panel and import the certificate files.', 'volixta-ssl-security-headers'); ?></small></div>
                        <div><span>3</span><strong><?php echo esc_html__('Verify', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Return to Volixta after installation. The live certificate is checked on port 443.', 'volixta-ssl-security-headers'); ?></small></div>
                    </div>

                    <div class="volissam-files-ready-actions">
                        <?php if ($volissam_acme_storage_exists): ?>
                            <button class="button button-primary" type="submit" form="volissam-acme-download-storage-form"><span class="volissam-btn-svg" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 20h14v-2H5v2ZM19 9h-4V3H9v6H5l7 7 7-7Z"/></svg></span><?php echo esc_html__('Download SSL Files', 'volixta-ssl-security-headers'); ?></button>
                        <?php endif; ?>
                    </div>

                    <?php if ($volissam_acme_storage_exists && !empty($volissam_acme_storage_security['inside_public'])): ?>
                        <div class="volissam-warning">
                            <strong><?php echo esc_html__('Sensitive SSL files are stored inside the public web root.', 'volixta-ssl-security-headers'); ?></strong>
                            <p><?php echo esc_html(!empty($volissam_acme_storage_security['htaccess_effective'])
                                ? __('The folder has an Apache .htaccess deny rule, but storage outside the public web root is safer. After installing and optionally downloading the SSL ZIP, delete the local SSL storage. If you need Volixta-managed automatic renewal, use private storage instead of leaving the public-root fallback in place.', 'volixta-ssl-security-headers')
                                : __('This server does not provide effective .htaccess protection for this folder (for example Nginx). Download/install the SSL files, keep any copy you need somewhere private, then delete the local SSL storage from this server.', 'volixta-ssl-security-headers')); ?></p>
                            <p><strong><?php echo esc_html__('Important:', 'volixta-ssl-security-headers'); ?></strong> <?php echo esc_html__('Deleting local SSL storage does not remove a certificate already installed by your hosting provider, but it disables Volixta-managed automatic renewal until ACME state is created again.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                    <?php endif; ?>

                    <div class="volissam-files-import-map">
                        <span><strong><?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></strong><code>certificate.pem</code></span>
                        <span><strong><?php echo esc_html__('Private key', 'volixta-ssl-security-headers'); ?></strong><code>private-key.pem</code></span>
                        <span><strong><?php echo esc_html__('CA bundle', 'volixta-ssl-security-headers'); ?></strong><code>ca-bundle.pem</code></span>
                    </div>
                </div>

                <div class="volissam-files-reference-title">
                    <span class="volissam-mini-kicker"><?php echo esc_html__('Reference', 'volixta-ssl-security-headers'); ?></span>
                    <h3><?php echo esc_html__('File locations & server paths', 'volixta-ssl-security-headers'); ?></h3>
                </div>
            <?php endif; ?>

            <div class="volissam-files-reference-card">
                <div class="volissam-files-reference-head">
                    <span class="volissam-files-reference-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2Zm10 14H4V6h5.17l2 2H20v10Z"/></svg></span>
                    <div>
                        <h3><?php echo esc_html__('Storage & server paths', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Reference only. Volixta keeps the private SSL folder outside public_html whenever possible.', 'volixta-ssl-security-headers'); ?></p>
                    </div>
                </div>

                <div class="volissam-storage-reference-grid">
                    <div class="volissam-storage-reference-item">
                        <span><?php echo esc_html__('Private SSL storage', 'volixta-ssl-security-headers'); ?></span>
                        <code><?php echo esc_html($volissam_acme_storage_path !== '' ? $volissam_acme_storage_path : __('Will be created when needed', 'volixta-ssl-security-headers')); ?></code>
                        <?php if ($volissam_acme_storage_path !== ''): ?>
                            <small class="<?php echo esc_attr($volissam_acme_storage_exists ? 'is-good' : 'is-warning'); ?>">
                                <?php echo $volissam_acme_storage_exists ? esc_html__('Folder found', 'volixta-ssl-security-headers') : esc_html__('Folder currently missing', 'volixta-ssl-security-headers'); ?>
                            </small>
                        <?php endif; ?>
                    </div>
                    <div class="volissam-storage-reference-arrow" aria-hidden="true">→</div>
                    <div class="volissam-storage-reference-item">
                        <span><?php echo esc_html__('Document root / public_html', 'volixta-ssl-security-headers'); ?></span>
                        <code><?php echo esc_html($volissam_document_root); ?></code>
                        <small><?php echo esc_html__('Web-visible site files', 'volixta-ssl-security-headers'); ?></small>
                    </div>
                    <?php if ($volissam_wordpress_root !== '' && $volissam_wordpress_root !== $volissam_document_root): ?>
                        <div class="volissam-storage-reference-arrow" aria-hidden="true">→</div>
                        <div class="volissam-storage-reference-item">
                            <span><?php echo esc_html__('WordPress public root', 'volixta-ssl-security-headers'); ?></span>
                            <code><?php echo esc_html($volissam_wordpress_root); ?></code>
                            <small><?php echo esc_html__('WordPress installation path', 'volixta-ssl-security-headers'); ?></small>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <div class="volissam-recovery-files-card" id="htaccess-recovery-files" data-volissam-scroll-target="htaccess-recovery-files">
                <div class="volissam-recovery-files-head">
                    <span class="volissam-recovery-files-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 3h12l2 2v16H5V3Zm2 2v5h10V6.2L15.8 5H7Zm0 7v7h10v-7H7Zm2 2h6v3H9v-3Z"/></svg></span>
                    <div class="volissam-recovery-files-copy">
                        <span class="volissam-mini-kicker"><?php echo esc_html__('Recovery files', 'volixta-ssl-security-headers'); ?></span>
                        <h3><?php echo esc_html__('.htaccess safety backup', 'volixta-ssl-security-headers'); ?></h3>
                        <p><?php echo esc_html__('Keep a restore point before Volixta changes redirects or server security headers.', 'volixta-ssl-security-headers'); ?></p>
                    </div>
                    <div class="volissam-recovery-files-side">
                        <span class="volissam-recovery-state <?php echo esc_attr($volissam_htaccess_backup_ready ? 'is-ready' : ''); ?>">
                            <?php echo $volissam_htaccess_backup_ready ? esc_html__('Backup ready', 'volixta-ssl-security-headers') : esc_html__('No backup yet', 'volixta-ssl-security-headers'); ?>
                        </span>
                        <?php if ($volissam_can_manage_server_security && ($volissam_htaccess_backup_ready || (empty($state['isNginx']) && $volissam_htaccess_exists))): ?>
                            <div class="volissam-recovery-actions volissam-recovery-actions-top">
                                <?php if ($volissam_htaccess_backup_ready): ?>
                                    <form method="post">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="download_htaccess_safety_backup">
                                        <button type="submit" class="button button-secondary"><span class="volissam-btn-svg" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M11 3h2v10.2l3.6-3.6L18 11l-6 6-6-6 1.4-1.4 3.6 3.6V3ZM5 19h14v2H5v-2Z"/></svg></span><?php echo esc_html__('Download Backup', 'volixta-ssl-security-headers'); ?></button>
                                    </form>
                                    <form method="post">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="delete_htaccess_safety_backup">
                                        <button type="submit" class="button button-secondary volissam-confirm" data-confirm="<?php echo esc_attr__('Delete the Volixta .htaccess safety backup from this server? Download it first if you want to keep a private copy.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Delete Server Copy', 'volixta-ssl-security-headers'); ?></button>
                                    </form>
                                <?php endif; ?>
                                <?php if (empty($state['isNginx']) && $volissam_htaccess_exists): ?>
                                    <form method="post" data-volissam-auto-backup-download="1">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="create_htaccess_safety_backup">
                                        <button type="submit" class="button button-primary"><?php echo $volissam_htaccess_backup_ready ? esc_html__('Create Fresh Backup', 'volixta-ssl-security-headers') : esc_html__('Create Safety Backup', 'volixta-ssl-security-headers'); ?></button>
                                    </form>
                                <?php endif; ?>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>

                <?php if ($volissam_htaccess_backup_ready && !empty($volissam_htaccess_backup_security['inside_public'])): ?>
                    <div class="volissam-warning">
                        <strong><?php echo esc_html__('The .htaccess safety backup is stored inside the public web root.', 'volixta-ssl-security-headers'); ?></strong>
                        <p><?php echo esc_html(!empty($volissam_htaccess_backup_security['htaccess_effective'])
                            ? __('Apache access rules protect the backup folder, but keeping a downloaded private copy and deleting the server copy after the change is safer.', 'volixta-ssl-security-headers')
                            : __('This server does not provide effective .htaccess protection for the backup folder (for example Nginx). Download the recovery file if you need it, then delete the server copy.', 'volixta-ssl-security-headers')); ?></p>
                    </div>
                <?php endif; ?>

                <?php if (!empty($state['isNginx'])): ?>
                    <div class="volissam-recovery-note"><?php echo esc_html($volissam_htaccess_backup_ready ? __('Nginx does not use .htaccess. If this backup was created previously, download it if needed and remove the server copy, especially when it is stored under the public web root.', 'volixta-ssl-security-headers') : __('Nginx does not use .htaccess, so a new .htaccess recovery file is not required.', 'volixta-ssl-security-headers')); ?></div>
                <?php elseif (!$volissam_htaccess_exists): ?>
                    <div class="volissam-recovery-note"><?php echo esc_html__('No .htaccess file exists yet, so there is nothing to back up.', 'volixta-ssl-security-headers'); ?></div>
                <?php else: ?>
                    <?php if ($volissam_htaccess_backup_ready): ?>
                        <div class="volissam-recovery-meta">
                            <span><strong><?php echo esc_html__('Created', 'volixta-ssl-security-headers'); ?></strong><?php echo $volissam_htaccess_backup_date ? ' · ' . esc_html($volissam_htaccess_backup_date) : ''; ?></span>
                            <?php if ($volissam_htaccess_backup_hash): ?><span><strong><?php echo esc_html__('SHA-256', 'volixta-ssl-security-headers'); ?></strong> <code><?php echo esc_html($volissam_htaccess_backup_hash); ?>…</code></span><?php endif; ?>
                        </div>
                    <?php endif; ?>


                    <?php if ($volissam_htaccess_backup_ready): ?>
                    <details class="volissam-recovery-restore">
                        <summary><?php echo esc_html__('How to restore', 'volixta-ssl-security-headers'); ?></summary>
                        <div class="volissam-restore-steps">
                            <?php if ($state['isLocal']): ?>
                                <div><span>1</span><p><strong><?php echo esc_html__('Open your local WordPress folder', 'volixta-ssl-security-headers'); ?></strong><small><code><?php echo esc_html(dirname($volissam_htaccess_path)); ?></code></small></p></div>
                                <div><span>2</span><p><strong><?php echo esc_html__('Keep the current file if possible', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Rename the current .htaccess to .htaccess.broken before replacing it.', 'volixta-ssl-security-headers'); ?></small></p></div>
                                <div><span>3</span><p><strong><?php echo esc_html__('Copy the Volixta backup into this folder', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Use the backup file you downloaded from Volixta.', 'volixta-ssl-security-headers'); ?></small></p></div>
                                <div><span>4</span><p><strong><?php echo esc_html__('Rename it exactly to .htaccess', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Remove the backup filename and .txt extension. The final name must be exactly .htaccess.', 'volixta-ssl-security-headers'); ?></small></p></div>
                            <?php else: ?>
                                <div><span>1</span><p><strong><?php echo esc_html__('Open your hosting File Manager', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Go to the document root / public_html folder shown by your hosting panel.', 'volixta-ssl-security-headers'); ?></small></p></div>
                                <div><span>2</span><p><strong><?php echo esc_html__('Keep the broken file if possible', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Rename the current .htaccess to .htaccess.broken before replacing it.', 'volixta-ssl-security-headers'); ?></small></p></div>
                                <div><span>3</span><p><strong><?php echo esc_html__('Upload the Volixta backup', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Upload the downloaded backup file to the document root.', 'volixta-ssl-security-headers'); ?></small></p></div>
                                <div><span>4</span><p><strong><?php echo esc_html__('Rename it exactly to .htaccess', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Remove the backup filename and .txt extension. The final name must be exactly .htaccess.', 'volixta-ssl-security-headers'); ?></small></p></div>
                            <?php endif; ?>
                        </div>
                        <div class="volissam-restore-path"><strong><?php echo esc_html__('Restore location:', 'volixta-ssl-security-headers'); ?></strong> <code><?php echo esc_html($volissam_htaccess_path); ?></code></div>
                        <p class="volissam-safety-footnote"><?php echo esc_html__('Volixta also creates an automatic rollback backup before each .htaccess change.', 'volixta-ssl-security-headers'); ?></p>
                    </details>
                    <?php endif; ?>
                <?php endif; ?>
            </div>

            <?php if ($volissam_acme_storage_path !== ''): ?>
                <details class="volissam-danger-details">
                    <summary><?php echo $volissam_acme_files_ready ? esc_html__('Remove local SSL files', 'volixta-ssl-security-headers') : esc_html__('Reset local ACME data', 'volixta-ssl-security-headers'); ?></summary>
                    <?php if ($volissam_acme_files_ready): ?>
                        <div><p><?php echo esc_html__('Use this only when you intentionally want to remove Volixta’s local certificate files and ACME account data. It does not uninstall a certificate that is already active in your hosting control panel.', 'volixta-ssl-security-headers'); ?></p><button class="button button-secondary volissam-confirm" type="submit" form="volissam-acme-delete-storage-form" data-confirm="<?php echo esc_attr__('Permanently delete Volixta SSL certificate files, private keys, ACME account key, staging files, and the .volixta-ssl folder? This cannot be undone. Any certificate already installed by your hosting provider will not be removed from the hosting control panel.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Delete Local SSL Storage', 'volixta-ssl-security-headers'); ?></button></div>
                    <?php else: ?>
                        <div><p><?php echo esc_html__('Volixta has local ACME account or temporary data, but no complete certificate files are currently available. Reset this data only if you want to start the local ACME setup again.', 'volixta-ssl-security-headers'); ?></p><button class="button button-secondary volissam-confirm" type="submit" form="volissam-acme-delete-storage-form" data-confirm="<?php echo esc_attr__('Reset Volixta local ACME account and temporary data? This does not change any certificate already installed by your hosting provider.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Reset ACME Data', 'volixta-ssl-security-headers'); ?></button></div>
                    <?php endif; ?>
                </details>
            <?php endif; ?>

            <form id="volissam-acme-download-storage-form" method="post" style="display:none;">
                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                <input type="hidden" name="volissam_action" value="download_acme_storage" />
            </form>
            <form id="volissam-acme-delete-storage-form" method="post" style="display:none;">
                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                <input type="hidden" name="volissam_action" value="delete_acme_storage" />
            </form>

            <?php if (!empty($volissam_acme_production_meta['last_success']) && !empty($volissam_acme_staging_meta['last_success'])): ?>
                <p class="description volissam-staging-note"><?php
                printf(
                    /* translators: %s: Date and time of the most recent successful Let’s Encrypt staging test. */
                    esc_html__('Last staging test: %s. Staging state is kept separate and never replaces the production renewal state.', 'volixta-ssl-security-headers'),
                    esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $volissam_acme_staging_meta['last_success']))
                );
                ?></p>
            <?php endif; ?>
        </section>

        </div>

        <div class="volissam-subtab-pane" data-volissam-subview="letsencrypt" role="tabpanel" hidden>
        <section class="volissam-panel volissam-acme-panel volissam-acme-guided">
            <?php $volissam_has_managed_cert = !empty($volissam_acme_production_meta['last_success']); ?>
            <div class="volissam-section-title volissam-acme-hero">
                <div>
                    <span class="volissam-mini-kicker"><?php echo esc_html__('Certificate authority', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo esc_html__('Let’s Encrypt', 'volixta-ssl-security-headers'); ?></h2>
                    <p class="description"><?php echo esc_html__('Create or renew a free trusted SSL certificate.', 'volixta-ssl-security-headers'); ?></p>
                </div>
                <span class="volissam-acme-hero-badge"><?php echo esc_html__('Free SSL', 'volixta-ssl-security-headers'); ?></span>
            </div>

            <?php
            $volissam_acme_install_mode = (!empty($volissam_credentials_configured) && !empty($volissam_hosting_auto_install)) ? __('Automatic', 'volixta-ssl-security-headers') : __('Manual', 'volixta-ssl-security-headers');
            $volissam_acme_renewal_on = !empty($volissam_acme_settings['auto_renew']);
            ?>
            <div class="volissam-acme-overview" aria-label="<?php echo esc_attr__('Let’s Encrypt setup status', 'volixta-ssl-security-headers'); ?>">
                <div><span><?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo ($volissam_has_managed_cert || $volissam_cert_files) ? 'is-good' : ''; ?>"><?php echo ($volissam_has_managed_cert || $volissam_cert_files) ? esc_html__('Ready', 'volixta-ssl-security-headers') : esc_html__('Not created', 'volixta-ssl-security-headers'); ?></strong></div>
                <div><span><?php echo esc_html__('Installation', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($volissam_acme_install_mode); ?></strong></div>
                <div><span><?php echo esc_html__('Renewal', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo $volissam_acme_renewal_on ? 'is-good' : ''; ?>"><?php echo $volissam_acme_renewal_on ? esc_html__('Enabled', 'volixta-ssl-security-headers') : esc_html__('Off', 'volixta-ssl-security-headers'); ?></strong></div>
            </div>

            <?php if (!empty($volissam_dns_pending) && !empty($volissam_dns_pending_records)): ?>
            <section class="volissam-dns-challenge-card" data-volissam-dns-challenge>
                <div class="volissam-dns-challenge-head">
                    <div><span class="volissam-mini-kicker"><?php echo esc_html__('DNS-01 validation', 'volixta-ssl-security-headers'); ?></span><h3><?php echo esc_html__('Publish these DNS TXT records', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Add every record at your DNS provider. Keep the values exactly as shown, then wait for propagation and verify them here.', 'volixta-ssl-security-headers'); ?></p></div>
                    <span class="volissam-inline-status is-warn" data-dns-overall-status><?php echo esc_html__('Waiting for DNS', 'volixta-ssl-security-headers'); ?></span>
                </div>
                <div class="volissam-dns-records">
                    <?php foreach ($volissam_dns_pending_records as $volissam_dns_i => $volissam_dns_record): ?>
                    <article class="volissam-dns-record" data-dns-record="<?php echo esc_attr((string)$volissam_dns_i); ?>">
                        <div><span><?php echo esc_html__('Type', 'volixta-ssl-security-headers'); ?></span><code>TXT</code></div>
                        <div><span><?php echo esc_html__('Name / Host', 'volixta-ssl-security-headers'); ?></span><code data-copy-value><?php echo esc_html((string)($volissam_dns_record['name'] ?? '')); ?></code><button type="button" class="volissam-copy-button" data-copy-target="name"><?php echo esc_html__('Copy', 'volixta-ssl-security-headers'); ?></button></div>
                        <div><span><?php echo esc_html__('Value', 'volixta-ssl-security-headers'); ?></span><code data-copy-value><?php echo esc_html((string)($volissam_dns_record['value'] ?? '')); ?></code><button type="button" class="volissam-copy-button" data-copy-target="value"><?php echo esc_html__('Copy', 'volixta-ssl-security-headers'); ?></button></div>
                        <small data-dns-record-status><?php
                            echo esc_html(
                                sprintf(
                                    /* translators: %s: Domain name for the DNS challenge record. */
                                    __('For %s', 'volixta-ssl-security-headers'),
                                    (string) ($volissam_dns_record['domain'] ?? '')
                                )
                            );
                        ?></small>
                    </article>
                    <?php endforeach; ?>
                </div>
                <div class="volissam-dns-actions">
                    <button type="button" class="button button-secondary" data-volissam-check-dns><span class="dashicons dashicons-search" aria-hidden="true"></span><?php echo esc_html__('Check DNS propagation', 'volixta-ssl-security-headers'); ?></button>
                    <form method="post" class="volissam-inline-form"><?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="complete_dns_certificate"><button type="submit" class="button button-primary volissam-confirm" data-volissam-complete-dns disabled aria-disabled="true" data-confirm="<?php echo esc_attr__('DNS records are visible. Ask Let’s Encrypt to validate them and issue the certificate now?', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Verify DNS & Issue', 'volixta-ssl-security-headers'); ?></button></form>
                    <form method="post" class="volissam-inline-form"><?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="cancel_dns_certificate"><button type="submit" class="button button-link-delete volissam-confirm" data-confirm="<?php echo esc_attr__('Cancel this pending DNS-01 certificate request?', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Cancel request', 'volixta-ssl-security-headers'); ?></button></form>
                </div>
            </section>
            <?php endif; ?>

            <form method="post" class="volissam-acme-form volissam-acme-guided-form" data-volissam-action="acme_certificate">
                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>

                <section class="volissam-acme-card volissam-acme-card-request">
                    <div class="volissam-acme-card-heading">
                        <span class="volissam-acme-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Zm3 3a2 2 0 0 0-1 3.73V18h2v-1.27A2 2 0 0 0 12 13Z"/></svg></span>
                        <div><span class="volissam-acme-step-label"><?php echo esc_html__('Certificate', 'volixta-ssl-security-headers'); ?></span><h3><?php echo esc_html__('Domain & contact', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Choose the certificate domain and provide the Let’s Encrypt ACME contact email.', 'volixta-ssl-security-headers'); ?></p></div>
                    </div>
                    <div class="volissam-acme-grid volissam-acme-form-grid">
                        <div class="volissam-field">
                            <label for="volissam-acme-email"><strong><?php echo esc_html__('Let’s Encrypt contact email', 'volixta-ssl-security-headers'); ?></strong></label>
                            <input id="volissam-acme-email" type="email" name="acme_email" value="<?php echo esc_attr((string) ($volissam_acme_settings['email'] ?? '')); ?>" required autocomplete="email" />
                            <p class="description"><?php echo esc_html__('Sent to Let’s Encrypt as the ACME contact address. Let’s Encrypt no longer sends certificate expiry notices.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <div class="volissam-field">
                            <label><strong><?php echo esc_html__('Primary domain', 'volixta-ssl-security-headers'); ?></strong></label>
                            <div class="volissam-readonly-value"><span><?php echo esc_html((string) ($state['acmeHost'] ?? '')); ?></span><span class="volissam-inline-status is-good"><?php echo esc_html__('Detected', 'volixta-ssl-security-headers'); ?></span></div>
                            <p class="description"><?php echo esc_html__('Detected from the WordPress Home URL.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <div class="volissam-field volissam-field-full volissam-acme-inline-option">
                            <label class="volissam-check-row">
                                <input type="checkbox" name="acme_include_alias" value="1" <?php checked(!empty($volissam_acme_settings['include_alias'])); ?> />
                                <span><strong><?php
                                printf(
                                    /* translators: %s: Optional www domain alias to include in the SSL certificate. */
                                    esc_html__('Also secure %s', 'volixta-ssl-security-headers'),
                                    esc_html($volissam_acme_alias)
                                );
                                ?></strong><small><?php echo esc_html__('Enable this only when the www alias points to this same website.', 'volixta-ssl-security-headers'); ?></small></span>
                            </label>
                        </div>
                        <div class="volissam-field volissam-field-full volissam-validation-method">
                            <label for="volissam-acme-challenge-mode"><strong><?php echo esc_html__('Domain validation method', 'volixta-ssl-security-headers'); ?></strong></label>
                            <select id="volissam-acme-challenge-mode" name="acme_challenge_mode" data-volissam-challenge-mode>
                                <option value="http-01" <?php selected((string)($volissam_acme_settings['challenge_mode'] ?? 'http-01'),'http-01'); ?>><?php echo esc_html__('HTTP-01 — automatic for standard domains', 'volixta-ssl-security-headers'); ?></option>
                                <option value="dns-01" <?php selected((string)($volissam_acme_settings['challenge_mode'] ?? 'http-01'),'dns-01'); ?>><?php echo esc_html__('DNS-01 — manual TXT records + wildcard support', 'volixta-ssl-security-headers'); ?></option>
                            </select>
                            <p class="description" data-challenge-help-http><?php echo esc_html__('Volixta places a temporary challenge file on port 80 and Let’s Encrypt validates it automatically.', 'volixta-ssl-security-headers'); ?></p>
                            <p class="description" data-challenge-help-dns hidden><?php echo esc_html__('Volixta creates TXT values for you. Add them at your DNS provider, then return here to verify and issue the certificate.', 'volixta-ssl-security-headers'); ?></p>
                        </div>
                        <div class="volissam-field volissam-field-full volissam-acme-inline-option" data-volissam-dns-only hidden>
                            <label class="volissam-check-row">
                                <input type="checkbox" name="acme_include_wildcard" value="1" <?php checked(!empty($volissam_acme_settings['include_wildcard'])); ?> />
                                <span><strong><?php
                                    echo esc_html(
                                        sprintf(
                                            /* translators: %s: Root domain name used for the wildcard certificate. */
                                            __('Also secure *.%s', 'volixta-ssl-security-headers'),
                                            preg_replace('/^www\./i', '', (string) ($state['acmeHost'] ?? ''))
                                        )
                                    );
                                ?></strong><small><?php echo esc_html__('Wildcard certificates require DNS-01 validation. The root domain remains included as well.', 'volixta-ssl-security-headers'); ?></small></span>
                            </label>
                        </div>
                    </div>
                </section>

                <section class="volissam-acme-card volissam-acme-card-hosting">
                    <div class="volissam-acme-card-heading">
                        <span class="volissam-acme-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 5h16v6H4V5Zm2 2v2h2V7H6Zm-2 6h16v6H4v-6Zm2 2v2h2v-2H6Zm5-8h7v2h-7V7Zm0 8h7v2h-7v-2Z"/></svg></span>
                        <div><span class="volissam-acme-step-label"><?php echo esc_html__('Installation', 'volixta-ssl-security-headers'); ?></span><h3><?php echo esc_html__('After issuance', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Install the certificate manually, or optionally configure Volixta to install future certificates automatically through a supported hosting panel.', 'volixta-ssl-security-headers'); ?></p></div>
                    </div>
                    <?php
                    $volissam_auto_install_ready = !empty($volissam_credentials_configured) && !empty($volissam_hosting_auto_install);
                    ?>
                    <div class="volissam-hosting-summary-card volissam-installation-summary">
                        <div><span><?php echo esc_html__('Manual installation', 'volixta-ssl-security-headers'); ?></span><strong class="is-good"><?php echo esc_html__('Always available', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Download and import the SSL files yourself after issuance', 'volixta-ssl-security-headers'); ?></small></div>
                        <div><span><?php echo esc_html__('Automatic installation', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo $volissam_credentials_configured ? 'is-good' : ''; ?>"><?php echo $volissam_credentials_configured ? esc_html__('Optional · Configured', 'volixta-ssl-security-headers') : esc_html__('Optional · Not configured', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('cPanel, Plesk or DirectAdmin', 'volixta-ssl-security-headers'); ?></small></div>
                        <div><span><?php echo esc_html__('Private key', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html__('Kept private', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Stored by Volixta only when needed', 'volixta-ssl-security-headers'); ?></small></div>
                    </div>
                    <div class="volissam-installation-actions">
                        <?php if ($volissam_acme_files_ready): ?>
                            <button type="button" class="button button-primary" data-volissam-jump="ssl" data-volissam-jump-sub="files" data-volissam-jump-target="ssl-files-installation"><?php echo esc_html__('Manual installation', 'volixta-ssl-security-headers'); ?> →</button>
                        <?php else: ?>
                            <button type="button" class="button button-secondary" disabled aria-disabled="true" title="<?php echo esc_attr__('Available after a certificate has been issued.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Manual installation', 'volixta-ssl-security-headers'); ?> →</button>
                        <?php endif; ?>
                        <button type="button" class="button button-secondary volissam-configure-auto-install" data-volissam-jump="ssl" data-volissam-jump-sub="certificate" data-volissam-jump-target="automatic-installation" data-volissam-open-details="automatic-installation"><?php echo esc_html__('Configure automatic installation', 'volixta-ssl-security-headers'); ?> →</button>
                    </div>
                </section>

                <section class="volissam-acme-card volissam-acme-card-renewal">
                    <div class="volissam-acme-card-heading">
                        <span class="volissam-acme-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 4a8 8 0 1 1-7.45 5H2l3.5-4L9 9H6.62A6 6 0 1 0 12 6V4Z"/></svg></span>
                        <div><span class="volissam-acme-step-label"><?php echo esc_html__('Renewal', 'volixta-ssl-security-headers'); ?></span><h3><?php echo esc_html__('Keep it current', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Request a replacement certificate before the current one expires.', 'volixta-ssl-security-headers'); ?></p></div>
                    </div>
                    <div class="volissam-acme-renewal-row">
                        <label class="volissam-check-row"><input type="checkbox" name="acme_auto_renew" value="1" <?php checked(!empty($volissam_acme_settings['auto_renew'])); ?> /><span><strong><?php echo esc_html__('Automatic renewal', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Renew within 30 days of expiration for HTTP-01 when unattended validation and installation are available. DNS-01 manual mode requires a new DNS confirmation.', 'volixta-ssl-security-headers'); ?></small></span></label>
                        <div class="volissam-field volissam-environment-field"><label for="volissam-acme-environment"><strong><?php echo esc_html__('Environment', 'volixta-ssl-security-headers'); ?></strong></label><select id="volissam-acme-environment" name="acme_environment"><option value="production" <?php selected(($volissam_acme_settings['environment'] ?? 'production'), 'production'); ?>><?php echo esc_html__('Production', 'volixta-ssl-security-headers'); ?></option><option value="staging" <?php selected(($volissam_acme_settings['environment'] ?? 'production'), 'staging'); ?>><?php echo esc_html__('Staging / testing', 'volixta-ssl-security-headers'); ?></option></select></div>
                    </div>
                </section>

                <section class="volissam-acme-card volissam-acme-card-terms">
                    <div class="volissam-acme-card-heading">
                        <span class="volissam-acme-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M6 2h9l5 5v15H6V2Zm2 2v16h10V9h-5V4H8Zm7 1.41V7h1.59L15 5.41ZM10 12h6v2h-6v-2Zm0 4h6v2h-6v-2Z"/></svg></span>
                        <div><span class="volissam-acme-step-label"><?php echo esc_html__('Terms', 'volixta-ssl-security-headers'); ?></span><h3><?php echo esc_html__('Certificate authority agreement', 'volixta-ssl-security-headers'); ?></h3><p><?php echo esc_html__('Required only for the first certificate request.', 'volixta-ssl-security-headers'); ?></p></div>
                    </div>
                    <div class="volissam-acme-terms volissam-acme-terms-compact">
                        <?php if ($volissam_acme_accepted): ?>
                            <div class="volissam-terms-accepted"><span aria-hidden="true">✓</span><div><strong><?php echo esc_html__('Terms accepted', 'volixta-ssl-security-headers'); ?></strong><small><?php
                            printf(
                                /* translators: %s: Date on which the Let’s Encrypt terms were accepted. */
                                esc_html__('Accepted on %s.', 'volixta-ssl-security-headers'),
                                esc_html(date_i18n(get_option('date_format'), (int) $volissam_acme_settings['terms_accepted_at']))
                            );
                            ?></small></div></div>
                            <input type="hidden" name="acme_terms_agreed" value="1" />
                        <?php else: ?>
                            <label class="volissam-check-row"><input type="checkbox" name="acme_terms_agreed" value="1" /><span><strong><?php echo esc_html__('I agree to the Let’s Encrypt certificate authority terms.', 'volixta-ssl-security-headers'); ?></strong></span></label>
                        <?php endif; ?>
                        <a class="volissam-inline-link" href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('Review legal documents', 'volixta-ssl-security-headers'); ?> ↗</a>
                    </div>
                </section>

                <details class="volissam-acme-tech-details">
                    <summary><?php echo esc_html__('Technical ACME details', 'volixta-ssl-security-headers'); ?></summary>
                    <div class="volissam-acme-tech-grid"><div><strong><?php echo esc_html__('Challenge', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('HTTP-01 over port 80', 'volixta-ssl-security-headers'); ?></span></div><div><strong><?php echo esc_html__('Verification', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Certificate checked on port 443', 'volixta-ssl-security-headers'); ?></span></div><div><strong><?php echo esc_html__('Wildcard', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Not available in this HTTP-01 flow', 'volixta-ssl-security-headers'); ?></span></div></div>
                </details>

                <?php if ($volissam_acme_rate_limited): ?>
                    <div
                        class="volissam-acme-ready-box volissam-acme-rate-limit-box"
                        data-volissam-acme-rate-limit
                        data-retry-until="<?php echo esc_attr((string) $volissam_acme_rate_limited_until); ?>"
                        data-server-now="<?php echo esc_attr((string) time()); ?>"
                        data-countdown-prefix="<?php echo esc_attr__('Available again in', 'volixta-ssl-security-headers'); ?>"
                        data-ready-title="<?php echo esc_attr__('Certificate requests available again', 'volixta-ssl-security-headers'); ?>"
                        data-ready-message="<?php echo esc_attr__('The Let’s Encrypt retry time has passed. You can request a certificate again.', 'volixta-ssl-security-headers'); ?>"
                        data-request-label="<?php echo esc_attr($volissam_has_managed_cert ? __('Renew Certificate', 'volixta-ssl-security-headers') : __('Request Certificate', 'volixta-ssl-security-headers')); ?>"
                        data-request-confirm="<?php echo esc_attr(!empty($state['sslValid']) ? __('A valid SSL certificate is already active on this domain. Request another Let’s Encrypt certificate anyway? Rate limits apply.', 'volixta-ssl-security-headers') : __('Request a new certificate now? Let’s Encrypt rate limits apply.', 'volixta-ssl-security-headers')); ?>"
                    >
                        <div class="volissam-acme-ready-copy">
                            <span class="volissam-acme-ready-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2Zm1 11h-5v-2h3V6h2v7Zm-1 7a8 8 0 1 1 8-8 8 8 0 0 1-8 8Z"/></svg></span>
                            <div>
                                <strong data-volissam-rate-limit-title><?php echo esc_html__('Certificate requests temporarily paused', 'volixta-ssl-security-headers'); ?></strong>
                                <span data-volissam-rate-limit-message><?php
                                printf(
                                    /* translators: %s: Date and time when Let’s Encrypt allows another certificate request. */
                                    esc_html__('Let’s Encrypt has reached its certificate limit for this domain. Volixta has disabled new requests until %s so you do not accidentally repeat the request.', 'volixta-ssl-security-headers'),
                                    esc_html($volissam_acme_rate_limit_date)
                                );
                                ?></span>
                                <span class="volissam-rate-limit-countdown" data-volissam-rate-limit-countdown aria-live="polite"></span>
                                <a class="volissam-inline-link" href="https://letsencrypt.org/docs/rate-limits/" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('About Let’s Encrypt rate limits', 'volixta-ssl-security-headers'); ?> ↗</a>
                            </div>
                        </div>
                        <div class="volissam-acme-actions volissam-acme-actions-guided">
                            <button class="button button-secondary" type="submit" name="volissam_action" value="save_acme_settings"><?php echo esc_html__('Save settings', 'volixta-ssl-security-headers'); ?></button>
                            <?php if ($volissam_acme_offer_install): ?><button class="button button-secondary volissam-confirm" type="submit" name="volissam_action" value="install_acme_certificate" data-confirm="<?php echo esc_attr__('Install the already generated certificate on this server now? This does not request a new Let’s Encrypt certificate.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Install Certificate', 'volixta-ssl-security-headers'); ?></button><?php endif; ?>
                            <button class="button button-primary" type="button" disabled aria-disabled="true" data-volissam-rate-limit-request><?php echo esc_html__('Request paused', 'volixta-ssl-security-headers'); ?></button>
                        </div>
                    </div>
                <?php else: ?>
                    <div class="volissam-acme-ready-box">
                        <div class="volissam-acme-ready-copy"><span class="volissam-acme-ready-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m9 16.2-3.5-3.5L4 14.2l5 5 11-11-1.5-1.5L9 16.2Z"/></svg></span><div><strong><?php echo esc_html__('Before you continue', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Choose HTTP-01 for automatic web validation or DNS-01 for TXT validation and wildcard certificates.', 'volixta-ssl-security-headers'); ?></span></div></div>
                        <div class="volissam-acme-actions volissam-acme-actions-guided">
                            <button class="button button-secondary" type="submit" name="volissam_action" value="save_acme_settings"><?php echo esc_html__('Save settings', 'volixta-ssl-security-headers'); ?></button>
                            <?php if ($volissam_acme_offer_install): ?><button class="button button-secondary volissam-confirm" type="submit" name="volissam_action" value="install_acme_certificate" data-confirm="<?php echo esc_attr__('Install the already generated certificate on this server now? This does not request a new Let’s Encrypt certificate.', 'volixta-ssl-security-headers'); ?>"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2h1Zm2 0h6V7a3 3 0 0 0-6 0v3Z"/></svg><?php echo esc_html__('Install Certificate', 'volixta-ssl-security-headers'); ?></button><?php endif; ?>
                            <button class="button button-primary volissam-confirm" type="submit" name="volissam_action" value="issue_acme_certificate" data-confirm="<?php echo esc_attr(!empty($state['sslValid']) ? __('A valid SSL certificate is already active on this domain. Request another Let’s Encrypt certificate anyway? Rate limits apply.', 'volixta-ssl-security-headers') : __('Request a new certificate now? Let’s Encrypt rate limits apply.', 'volixta-ssl-security-headers')); ?>"><svg class="volissam-button-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 4 5v6c0 5.1 3.4 9.5 8 11 4.6-1.5 8-5.9 8-11V5l-8-3Zm0 2.2 6 2.25V11c0 3.95-2.48 7.52-6 8.82C8.48 18.52 6 14.95 6 11V6.45l6-2.25ZM11 7h2v5h-2V7Zm0 7h2v2h-2v-2Z"/></svg><span data-volissam-request-label><?php echo $volissam_has_managed_cert ? esc_html__('Renew Certificate', 'volixta-ssl-security-headers') : esc_html__('Request Certificate', 'volixta-ssl-security-headers'); ?></span></button>
                        </div>
                    </div>
                <?php endif; ?>

                <div class="volissam-acme-loading" data-volissam-acme-loading hidden role="status" aria-live="polite" aria-atomic="true">
                    <span class="volissam-acme-loading-spinner" aria-hidden="true"></span>
                    <div class="volissam-acme-loading-copy">
                        <strong data-volissam-acme-loading-title><?php echo esc_html__('Requesting certificate…', 'volixta-ssl-security-headers'); ?></strong>
                        <span><?php echo esc_html__('Keep this page open while Volixta completes the Let’s Encrypt request. This can take a little while.', 'volixta-ssl-security-headers'); ?></span>
                        <div class="volissam-acme-loading-steps" aria-hidden="true">
                            <span><?php echo esc_html__('Preparing challenge', 'volixta-ssl-security-headers'); ?></span><i></i>
                            <span><?php echo esc_html__('Contacting Let’s Encrypt', 'volixta-ssl-security-headers'); ?></span><i></i>
                            <span><?php echo esc_html__('Validating domain', 'volixta-ssl-security-headers'); ?></span><i></i>
                            <span><?php echo esc_html__('Issuing certificate', 'volixta-ssl-security-headers'); ?></span>
                        </div>
                    </div>
                </div>
            </form>
        </section>
        </div>

        </section>
    <?php endif; ?>

    <?php if ($state['isLocal']): ?>
        <?php $volissam_can_switch_local = ($state['httpsRequest'] && !$state['wpHttps']); ?>
        <section class="volissam-tab-screen" data-volissam-view="ssl" role="tabpanel" hidden>
            <div class="volissam-screen-heading">
                <div>
                    <span class="volissam-screen-kicker"><?php echo esc_html__('Local development', 'volixta-ssl-security-headers'); ?></span>
                    <h2><?php echo esc_html__('Local SSL Certificate', 'volixta-ssl-security-headers'); ?></h2>
                    <p><?php echo esc_html__('Configure trusted HTTPS for this local WordPress environment.', 'volixta-ssl-security-headers'); ?></p>
                </div>
            </div>
        <section id="volissam-certificate" class="volissam-panel">
            <h2><?php echo esc_html__('Local HTTPS (mkcert)', 'volixta-ssl-security-headers'); ?></h2>
            <?php
            $volissam_https_url = preg_replace('/^http:/', 'https:', home_url('/'));
            $volissam_local_host = wp_parse_url(home_url('/'), PHP_URL_HOST);
            $volissam_local_host = is_string($volissam_local_host) && '' !== $volissam_local_host ? $volissam_local_host : 'localhost';
            $volissam_mkcert_command = 'mkcert ' . $volissam_local_host . ' localhost 127.0.0.1 ::1';
            ?>
            <p><?php echo wp_kses_post(__('Trusted HTTPS is optional for local development. If you need it for testing, use <code>mkcert</code> or the SSL feature provided by your local development tool.', 'volixta-ssl-security-headers')); ?></p>
            <ol style="margin-left:1em">
                <li><?php echo wp_kses_post(__('Install <code>mkcert</code> and trust the local CA:<br><code>mkcert -install</code>', 'volixta-ssl-security-headers')); ?></li>
                <li><?php echo esc_html__('Generate a certificate for this local site:', 'volixta-ssl-security-headers'); ?><br><code><?php echo esc_html($volissam_mkcert_command); ?></code></li>
                <li><?php echo wp_kses_post(__('Configure your local web server to use the generated certificate and key, then restart the server.', 'volixta-ssl-security-headers')); ?></li>
            </ol>
            <table class="widefat striped" style="margin:12px 0">
                <tbody>
                    <tr>
                        <th><?php echo esc_html__('Current request', 'volixta-ssl-security-headers'); ?></th>
                        <td><?php echo esc_html($state['httpsRequest'] ? '✅ HTTPS' : '○ HTTP (local)'); ?></td>
                    </tr>
                    <tr>
                        <th><?php echo esc_html__('WordPress URLs', 'volixta-ssl-security-headers'); ?></th>
                        <td><?php echo esc_html($state['wpHttps'] ? '✅ https://' : '○ http:// (local)'); ?></td>
                    </tr>
                </tbody>
            </table>
            <?php if ($volissam_local_https_skipped): ?>
                <div class="notice notice-info inline"><p><?php echo esc_html__('HTTPS is currently marked as intentionally skipped for this local environment. Configure your local web server first, then re-enable the HTTPS step below.', 'volixta-ssl-security-headers'); ?></p></div>
                <form method="post" class="volissam-actions">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                    <input type="hidden" name="volissam_action" value="set_local_https_preference" />
                    <input type="hidden" name="local_https_choice" value="configure" />
                    <button class="button button-secondary" type="submit"><?php echo esc_html__('Use Local HTTPS', 'volixta-ssl-security-headers'); ?></button>
                </form>
            <?php endif; ?>
            <form method="post" class="volissam-actions" data-volissam-action="activate_wp_ssl">
                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                <input type="hidden" name="volissam_action" value="activate_wp_ssl" />
                <button class="button button-primary volissam-confirm" type="submit" <?php disabled(! $volissam_can_switch_local); ?>>
                    <?php echo esc_html__('Activate HTTPS for WordPress (local)', 'volixta-ssl-security-headers'); ?>
                </button>
            </form>
        </section>
        </section>
    <?php else: ?>

        <?php if (!$state['sslValid']): ?>
            <section class="volissam-tab-screen volissam-tab-screen-secondary" data-volissam-view="ssl" role="tabpanel" hidden>
                <div class="volissam-subtab-pane is-active" data-volissam-subview="setup" role="tabpanel">
                    <section id="volissam-https" class="volissam-panel volissam-setup-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('HTTPS setup', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Connect WordPress securely', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('HTTPS activation becomes available as soon as a valid certificate is detected on this domain.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <span class="volissam-state-badge is-warning"><?php echo esc_html__('Certificate required', 'volixta-ssl-security-headers'); ?></span>
                        </div>
                        <div class="volissam-setup-steps">
                            <div class="volissam-setup-step is-current">
                                <span class="volissam-step-index">1</span>
                                <div><strong><?php echo esc_html__('Install or detect a certificate', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('No valid public certificate is currently served on port 443. Open the Certificate or Let’s Encrypt sub-tab to continue.', 'volixta-ssl-security-headers'); ?></p></div>
                                <span class="volissam-step-state is-warning"><?php echo esc_html__('Required', 'volixta-ssl-security-headers'); ?></span>
                            </div>
                            <div class="volissam-setup-step is-disabled">
                                <span class="volissam-step-index">2</span>
                                <div><strong><?php echo esc_html__('Activate HTTPS in WordPress', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Switch the WordPress Address and Site Address to https:// after the certificate is available.', 'volixta-ssl-security-headers'); ?></p></div>
                            </div>
                            <div class="volissam-setup-step is-disabled">
                                <span class="volissam-step-index">3</span>
                                <div><strong><?php echo esc_html__('Enforce the HTTPS redirect', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('Send HTTP traffic permanently to HTTPS with a 301 redirect.', 'volixta-ssl-security-headers'); ?></p></div>
                            </div>
                        </div>
                    </section>
                </div>
            </section>
        <?php else: ?>
            <section class="volissam-tab-screen volissam-tab-screen-secondary" data-volissam-view="ssl" role="tabpanel" hidden>
                <div class="volissam-subtab-pane is-active" data-volissam-subview="setup" role="tabpanel">
                    <section id="volissam-https" class="volissam-panel volissam-setup-panel">
                        <?php $volissam_redirect_applied = ($state['htRedirect'] || $state['phpRedirectOn']); ?>
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('HTTPS setup', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Connect WordPress securely', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Your certificate is valid. Complete any remaining HTTPS steps.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <span class="volissam-state-badge is-success"><?php echo esc_html__('Valid SSL detected', 'volixta-ssl-security-headers'); ?></span>
                        </div>

                        <div class="volissam-setup-steps">
                            <div class="volissam-setup-step is-complete">
                                <span class="volissam-step-index">1</span>
                                <div><strong><?php echo esc_html__('Certificate detected', 'volixta-ssl-security-headers'); ?></strong><p><?php echo esc_html__('A valid public certificate is active.', 'volixta-ssl-security-headers'); ?></p></div>
                                <span class="volissam-step-state is-success"><?php echo esc_html__('Complete', 'volixta-ssl-security-headers'); ?></span>
                            </div>

                            <div class="volissam-setup-step <?php echo esc_attr($state['wpHttps'] ? 'is-complete' : 'is-current'); ?>">
                                <span class="volissam-step-index">2</span>
                                <div>
                                    <strong><?php echo esc_html__('WordPress HTTPS', 'volixta-ssl-security-headers'); ?></strong>
                                    <p><?php echo $state['wpHttps'] ? esc_html__('WordPress URLs already use https://.', 'volixta-ssl-security-headers') : esc_html__('Switch the WordPress Address and Site Address to https://.', 'volixta-ssl-security-headers'); ?></p>
                                </div>
                                <?php if ($state['wpHttps']): ?>
                                    <span class="volissam-step-state is-success"><?php echo esc_html__('Complete', 'volixta-ssl-security-headers'); ?></span>
                                <?php else: ?>
                                    <form method="post" class="volissam-actions" data-volissam-action="activate_wp_ssl">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="activate_wp_ssl" />
                                        <button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Activate HTTPS', 'volixta-ssl-security-headers'); ?></button>
                                    </form>
                                <?php endif; ?>
                            </div>

                            <div class="volissam-setup-step <?php echo esc_attr($volissam_redirect_applied ? 'is-complete' : 'is-current'); ?>">
                                <span class="volissam-step-index">3</span>
                                <div>
                                    <strong><?php echo esc_html__('HTTPS redirect', 'volixta-ssl-security-headers'); ?></strong>
                                    <p><?php echo $volissam_redirect_applied ? esc_html__('HTTP requests are permanently redirected to HTTPS.', 'volixta-ssl-security-headers') : esc_html__('Send all HTTP traffic to HTTPS with a permanent 301 redirect.', 'volixta-ssl-security-headers'); ?></p>
                                </div>
                                <?php if ($volissam_redirect_applied): ?>
                                    <div class="volissam-step-actions">
                                        <span class="volissam-step-state is-success"><?php echo esc_html__('Enabled', 'volixta-ssl-security-headers'); ?></span>
                                        <form method="post" class="volissam-actions" data-volissam-action="disable_https_redirect">
                                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                            <input type="hidden" name="volissam_action" value="disable_https_redirect" />
                                            <button class="button button-secondary volissam-confirm" type="submit"><?php echo esc_html__('Disable', 'volixta-ssl-security-headers'); ?></button>
                                        </form>
                                    </div>
                                <?php else: ?>
                                    <form method="post" class="volissam-actions" data-volissam-action="enable_https_redirect">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="enable_https_redirect" />
                                        <button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Enable 301 Redirect', 'volixta-ssl-security-headers'); ?></button>
                                    </form>
                                <?php endif; ?>
                            </div>
                        </div>

                        <details class="volissam-help-details">
                            <summary><?php echo esc_html__('How does the HTTPS redirect work?', 'volixta-ssl-security-headers'); ?></summary>
                            <div class="volissam-help-content">
                                <p><?php echo esc_html__('A 301 redirect permanently sends visitors and search engines from HTTP to HTTPS. This prevents duplicate HTTP/HTTPS versions and keeps secure URLs canonical.', 'volixta-ssl-security-headers'); ?></p>
                                <?php if (!empty($state['isApache'])): ?><p><?php echo esc_html__('Apache / LiteSpeed: Volixta writes the redirect rule to .htaccess.', 'volixta-ssl-security-headers'); ?></p><?php endif; ?>
                                <?php if (!empty($state['isNginx'])): ?><p><?php echo esc_html__('Nginx: .htaccess is unavailable, so Volixta uses the PHP fallback unless you add the equivalent redirect in the Nginx server block.', 'volixta-ssl-security-headers'); ?></p><?php endif; ?>
                            </div>
                        </details>
                    </section>
                </div>

                <div class="volissam-subtab-pane" data-volissam-subview="mixed" role="tabpanel" hidden>
                    <section class="volissam-panel volissam-mixed-guide">
                        <?php
                        // Opening the tab must never turn an old cache into a fresh-looking scan result.
                        // The explicit AJAX check below owns the current frontend-check UI state.
                        $volissam_frontend_secure = 'https' === strtolower((string) wp_parse_url(home_url('/'), PHP_URL_SCHEME));
                        $volissam_frontend_checked = false;
                        $volissam_frontend_reachable = false;
                        $volissam_frontend_remaining = 0;
                        $volissam_frontend_has_mixed = false;
                        $volissam_frontend_clean = false;
                        ?>
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Rendered-page check', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Mixed Content', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Check the rendered frontend first. Enable Live Fixer only when insecure resources are actually detected.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                        </div>

                        <div class="volissam-mixed-flow" data-volissam-mcf-flow aria-label="<?php echo esc_attr__('Mixed content workflow', 'volixta-ssl-security-headers'); ?>">
                            <div class="volissam-mixed-step <?php echo esc_attr(!$volissam_mcf_runtime ? 'is-active' : ''); ?>">
                                <span class="volissam-mixed-step-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m9.4 16.6-4-4L4 14l5.4 5.4L20 8.8l-1.4-1.4-9.2 9.2Z"/></svg></span>
                                <div>
                                    <small data-volissam-mcf-frontend-label><?php echo esc_html($volissam_frontend_clean ? __('Clean', 'volixta-ssl-security-headers') : ($volissam_frontend_has_mixed ? __('Detected', 'volixta-ssl-security-headers') : __('Check first', 'volixta-ssl-security-headers'))); ?></small>
                                    <strong><?php echo esc_html__('Frontend', 'volixta-ssl-security-headers'); ?></strong>
                                </div>
                            </div>
                            <span class="volissam-mixed-connector" aria-hidden="true">→</span>
                            <div class="volissam-mixed-step <?php echo esc_attr($volissam_mcf_runtime || $volissam_frontend_has_mixed ? 'is-active' : ''); ?>">
                                <span class="volissam-mixed-step-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 3.1 5 1.9v4c0 3.7-2.3 7.1-5 8.2-2.7-1.1-5-4.5-5-8.2V7l5-1.9Z"/></svg></span>
                                <div>
                                    <small data-volissam-mcf-fixer-label><?php echo esc_html($volissam_mcf_runtime ? __('Active', 'volixta-ssl-security-headers') : ($volissam_frontend_has_mixed ? __('Recommended', 'volixta-ssl-security-headers') : __('If needed', 'volixta-ssl-security-headers'))); ?></small>
                                    <strong><?php echo esc_html__('Live Fixer', 'volixta-ssl-security-headers'); ?></strong>
                                </div>
                            </div>
                            <span class="volissam-mixed-connector" aria-hidden="true">→</span>
                            <div class="volissam-mixed-step">
                                <span class="volissam-mixed-step-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 5h16v14H4V5Zm3 3v2h10V8H7Zm0 4v2h6v-2H7Z"/></svg></span>
                                <div><small><?php echo esc_html__('Optional', 'volixta-ssl-security-headers'); ?></small><strong><?php echo esc_html__('Database Cleanup', 'volixta-ssl-security-headers'); ?></strong></div>
                            </div>
                        </div>

                        <div data-volissam-mcf-frontend-state>
                        <?php if (!$volissam_mcf_runtime): ?>
                            <?php if (!$volissam_frontend_secure): ?>
                                <div class="volissam-mixed-state is-neutral">
                                    <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm1 15h-2v-2h2v2Zm0-4h-2V7h2v6Z"/></svg></span>
                                    <div class="volissam-mixed-state-main">
                                        <h3><?php echo esc_html__('HTTPS is not active yet', 'volixta-ssl-security-headers'); ?></h3>
                                        <p><?php echo esc_html__('Mixed content only applies to HTTPS pages. Volixta will check the rendered frontend after WordPress is using HTTPS.', 'volixta-ssl-security-headers'); ?></p>
                                    </div>
                                </div>
                            <?php elseif (!$volissam_frontend_checked): ?>
                                <div class="volissam-mixed-state is-neutral">
                                    <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg></span>
                                    <div class="volissam-mixed-state-main">
                                        <h3><?php echo esc_html__('Frontend not checked yet', 'volixta-ssl-security-headers'); ?></h3>
                                        <p><?php echo esc_html__('Volixta does not scan the frontend automatically. Run a check when you want to verify whether rendered HTTPS pages contain insecure resources.', 'volixta-ssl-security-headers'); ?></p>
                                        <div class="volissam-actions"><button class="button button-primary" type="button" data-volissam-mcf-frontend-check><?php echo esc_html__('Check Frontend', 'volixta-ssl-security-headers'); ?></button></div>
                                    </div>
                                </div>
                            <?php elseif ($volissam_frontend_has_mixed): ?>
                                <div class="volissam-mixed-state is-warning">
                                    <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm-1 13.2-3-3 1.4-1.4 1.6 1.6 4-4 1.4 1.4-5.4 5.4Z"/></svg></span>
                                    <div class="volissam-mixed-state-main">
                                        <h3><?php echo esc_html__('Mixed content detected on the frontend', 'volixta-ssl-security-headers'); ?></h3>
                                        <p><?php
                                        printf(
                                            esc_html(
                                                /* translators: %s: Number of insecure resource references found in the rendered homepage. */
                                                _n(
                                                    '%s insecure resource reference was found in the rendered homepage. Enable Live Fixer to protect rendered pages without changing the database.',
                                                    '%s insecure resource references were found in the rendered homepage. Enable Live Fixer to protect rendered pages without changing the database.',
                                                    $volissam_frontend_remaining,
                                                    'volixta-ssl-security-headers'
                                                )
                                            ),
                                            esc_html(number_format_i18n($volissam_frontend_remaining))
                                        );
                                        ?></p>
                                        <div class="volissam-actions">
                                            <form method="post" data-volissam-action="enable_live_mixed_fixer">
                                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                                <input type="hidden" name="volissam_action" value="enable_live_mixed_fixer" />
                                                <button class="button button-primary volissam-confirm volissam-icon-button" type="submit"><span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm-1 13.2-3-3 1.4-1.4 1.6 1.6 4-4 1.4 1.4-5.4 5.4Z"/></svg></span><span><?php echo esc_html__('Enable Live Fixer', 'volixta-ssl-security-headers'); ?></span></button>
                                            </form>
                                            <button class="button button-secondary" type="button" data-volissam-mcf-frontend-check><?php echo esc_html__('Check Frontend Again', 'volixta-ssl-security-headers'); ?></button>
                                        </div>
                                    </div>
                                </div>
                            <?php elseif ($volissam_frontend_clean): ?>
                                <div class="volissam-mixed-state is-success">
                                    <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m9.4 16.6-4-4L4 14l5.4 5.4L20 8.8l-1.4-1.4-9.2 9.2Z"/></svg></span>
                                    <div class="volissam-mixed-state-main">
                                        <h3><?php echo esc_html__('No mixed content detected', 'volixta-ssl-security-headers'); ?></h3>
                                        <p><?php echo esc_html__('The rendered homepage is currently loading without obvious HTTP resources. Live Fixer is not required.', 'volixta-ssl-security-headers'); ?></p>
                                        <div class="volissam-actions"><button class="button button-secondary" type="button" data-volissam-mcf-frontend-check><?php echo esc_html__('Check Frontend Again', 'volixta-ssl-security-headers'); ?></button></div>
                                    </div>
                                </div>
                            <?php else: ?>
                                <div class="volissam-mixed-state is-neutral">
                                    <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg></span>
                                    <div class="volissam-mixed-state-main">
                                        <h3><?php echo esc_html__('Frontend verification needs attention', 'volixta-ssl-security-headers'); ?></h3>
                                        <p><?php echo esc_html__('Volixta could not verify the rendered homepage from the server. This can happen when loopback requests are restricted by the hosting environment.', 'volixta-ssl-security-headers'); ?></p>
                                        <div class="volissam-actions"><button class="button button-secondary" type="button" data-volissam-mcf-frontend-check><?php echo esc_html__('Check Frontend Again', 'volixta-ssl-security-headers'); ?></button></div>
                                    </div>
                                </div>
                            <?php endif; ?>
                        <?php else: ?>
                            <?php $volissam_live_ok = !empty($volissam_mcf_live['reachable']) && !empty($volissam_mcf_live['fixer_detected']) && (int)($volissam_mcf_live['remaining'] ?? 0) === 0; ?>
                            <div class="volissam-mixed-state <?php echo esc_attr($volissam_live_ok ? 'is-success' : 'is-warning'); ?>">
                                <span class="volissam-mixed-state-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm-1.2 13.2-3-3 1.4-1.4 1.6 1.6 4-4 1.4 1.4-5.4 5.4Z"/></svg></span>
                                <div class="volissam-mixed-state-main">
                                    <h3><?php echo $volissam_live_ok ? esc_html__('Live fixer is protecting the frontend', 'volixta-ssl-security-headers') : esc_html__('Live fixer enabled — verification needs attention', 'volixta-ssl-security-headers'); ?></h3>
                                    <?php if ($volissam_live_ok): ?>
                                        <p><?php echo esc_html__('The Live Fixer is active and no obvious HTTP resources remain on the homepage.', 'volixta-ssl-security-headers'); ?></p>
                                    <?php elseif (!empty($volissam_mcf_live['error'])): ?>
                                        <p><?php echo esc_html__('Volixta could not verify the public homepage from the server. The fixer can still work for visitors; this is often caused by loopback or hosting restrictions.', 'volixta-ssl-security-headers'); ?></p>
                                    <?php elseif (empty($volissam_mcf_live['fixer_detected'])): ?>
                                        <p><?php echo esc_html__('The homepage responded, but the Volixta fixer marker was not detected. A cache layer or another output-buffer plugin may be serving the page before Volixta runs.', 'volixta-ssl-security-headers'); ?></p>
                                    <?php else: ?>
                                        <p><?php
                                        printf(
                                            esc_html(
                                                /* translators: %s: Number of insecure resource references still present in the rendered homepage. */
                                                _n(
                                                    '%s insecure resource reference still appears in the rendered homepage.',
                                                    '%s insecure resource references still appear in the rendered homepage.',
                                                    (int) $volissam_mcf_live['remaining'],
                                                    'volixta-ssl-security-headers'
                                                )
                                            ),
                                            esc_html(number_format_i18n((int) $volissam_mcf_live['remaining']))
                                        );
                                        ?></p>
                                    <?php endif; ?>
                                    <div class="volissam-actions">
                                        <form method="post" data-volissam-action="disable_live_mixed_fixer">
                                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                            <input type="hidden" name="volissam_action" value="disable_live_mixed_fixer" />
                                            <button class="button button-secondary volissam-confirm" type="submit"><?php echo esc_html__('Disable Live Fixer', 'volixta-ssl-security-headers'); ?></button>
                                        </form>
                                        <button class="button button-secondary" type="button" data-volissam-mcf-frontend-check><?php echo esc_html__('Verify Frontend Again', 'volixta-ssl-security-headers'); ?></button>
                                    </div>
                                </div>
                            </div>
                        <?php endif; ?>
                        </div>

                        <section class="volissam-deep-scan" data-volissam-deep-scan>
                            <div class="volissam-deep-head">
                                <div class="volissam-deep-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg></div>
                                <div>
                                    <span class="volissam-mini-kicker"><?php echo esc_html__('Deep diagnosis', 'volixta-ssl-security-headers'); ?></span>
                                    <h3><?php echo esc_html__('Deep Mixed Content Scan', 'volixta-ssl-security-headers'); ?></h3>
                                    <p><?php echo esc_html__('Scan the site for insecure resources and trace each issue back to its source.', 'volixta-ssl-security-headers'); ?></p>
                                </div>
                            </div>
                            <div class="volissam-deep-progress" data-deep-progress-wrap <?php echo ($volissam_mcf_deep['status'] ?? '') === 'idle' ? 'hidden' : ''; ?>>
                                <div class="volissam-deep-progress-top"><strong data-deep-message><?php echo esc_html((string)($volissam_mcf_deep['message'] ?? '')); ?></strong><span data-deep-percent><?php echo (int)($volissam_mcf_deep['progress'] ?? 0); ?>%</span></div>
                                <div class="volissam-deep-bar"><span data-deep-bar style="width:<?php echo (int)($volissam_mcf_deep['progress'] ?? 0); ?>%"></span></div>
                                <div class="volissam-deep-stages">
                                    <span><?php echo esc_html__('Pages', 'volixta-ssl-security-headers'); ?></span>
                                    <span><?php echo esc_html__('Resources', 'volixta-ssl-security-headers'); ?></span>
                                    <span><?php echo esc_html__('CSS & JS', 'volixta-ssl-security-headers'); ?></span>
                                    <span><?php echo esc_html__('WordPress', 'volixta-ssl-security-headers'); ?></span>
                                    <span><?php echo esc_html__('Results', 'volixta-ssl-security-headers'); ?></span>
                                </div>
                            </div>
                            <div class="volissam-deep-actions">
                                <button type="button" class="button button-primary volissam-icon-button" data-deep-start><span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg></span><span data-deep-start-label><?php echo esc_html(($volissam_mcf_deep['status'] ?? '') === 'complete' ? __('Run Deep Scan Again', 'volixta-ssl-security-headers') : __('Start Deep Scan', 'volixta-ssl-security-headers')); ?></span></button>
                                <button type="button" class="button button-secondary volissam-icon-button" data-deep-reset <?php echo ($volissam_mcf_deep['status'] ?? '') === 'idle' ? 'hidden' : ''; ?>><span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 4h10l1 2h3v2H3V6h3l1-2Zm1 6h2v8H8v-8Zm6 0h2v8h-2v-8ZM6 10h2v10h8V10h2v10a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V10Z"/></svg></span><span><?php echo esc_html__('Clear Results', 'volixta-ssl-security-headers'); ?></span></button>
                            </div>
                            <div class="volissam-deep-results" data-deep-results <?php echo ($volissam_mcf_deep['status'] ?? '') === 'complete' ? '' : 'hidden'; ?>></div>
                        </section>

                        <details class="volissam-help-details volissam-mcf-db-cleanup" data-volissam-db-cleanup>
                            <summary>
                                <span class="volissam-db-summary-icon" aria-hidden="true">
                                    <svg viewBox="0 0 24 24"><path d="M12 2 1.8 20h20.4L12 2Zm-1 6h2v6h-2V8Zm0 8h2v2h-2v-2Z"/></svg>
                                </span>
                                <span class="volissam-db-summary-copy">
                                    <strong><?php echo esc_html__('Permanent database cleanup', 'volixta-ssl-security-headers'); ?></strong>
                                    <small><?php echo esc_html__('Advanced · Changes stored WordPress URLs only after your confirmation.', 'volixta-ssl-security-headers'); ?></small>
                                </span>
                                <span class="volissam-db-summary-badge"><?php echo esc_html__('Caution', 'volixta-ssl-security-headers'); ?></span>
                            </summary>

                            <div class="volissam-help-content">
                                <div class="volissam-db-cleanup-warning">
                                    <span class="volissam-db-cleanup-warning-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 1.8 20h20.4L12 2Zm0 5.2 5.9 10.3H6.1L12 7.2Zm-1 3.1v4.2h2v-4.2h-2Zm0 5.6v2h2v-2h-2Z"/></svg></span>
                                    <div>
                                        <span class="volissam-mini-kicker"><?php echo esc_html__('Permanent action', 'volixta-ssl-security-headers'); ?></span>
                                        <h4><?php echo esc_html__('Create a database backup before cleanup', 'volixta-ssl-security-headers'); ?></h4>
                                        <p><?php echo esc_html__('Scanning is read-only. Cleanup permanently changes matching internal HTTP URLs stored by WordPress.', 'volixta-ssl-security-headers'); ?></p>
                                    </div>
                                </div>

                                <div class="volissam-db-cleanup-flow" aria-label="<?php echo esc_attr__('Database cleanup steps', 'volixta-ssl-security-headers'); ?>">
                                    <div><span>1</span><strong><?php echo esc_html__('Back up', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Create a recent database restore point.', 'volixta-ssl-security-headers'); ?></small></div>
                                    <div><span>2</span><strong><?php echo esc_html__('Scan', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Read-only check for internal HTTP URLs.', 'volixta-ssl-security-headers'); ?></small></div>
                                    <div><span>3</span><strong><?php echo esc_html__('Clean', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Review the counts, confirm your backup, then replace.', 'volixta-ssl-security-headers'); ?></small></div>
                                </div>

                                <div class="volissam-db-cleanup-status" aria-live="polite">
                                    <span class="volissam-db-cleanup-status-icon" aria-hidden="true">
                                        <svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg>
                                    </span>
                                    <div>
                                        <strong data-db-status-title>
                                            <?php
                                            echo esc_html(
                                                ! $volissam_mcf_has_scan
                                                    ? __('Ready to scan', 'volixta-ssl-security-headers')
                                                    : ($volissam_mcf_total === 0
                                                        ? __('Database clean', 'volixta-ssl-security-headers')
                                                        : sprintf(
                                                            /* translators: %d: number of matching database entries */
                                                            _n('%d entry needs review', '%d entries need review', $volissam_mcf_total, 'volixta-ssl-security-headers'),
                                                            $volissam_mcf_total
                                                        ))
                                            );
                                            ?>
                                        </strong>
                                        <span data-db-status-copy>
                                            <?php
                                            echo esc_html(
                                                ! $volissam_mcf_has_scan
                                                    ? __('Run a read-only scan. Nothing is changed.', 'volixta-ssl-security-headers')
                                                    : ($volissam_mcf_total === 0
                                                        ? __('No relevant internal HTTP URLs were found.', 'volixta-ssl-security-headers')
                                                        : __('Review the matching database entries below before permanent cleanup.', 'volixta-ssl-security-headers'))
                                            );
                                            ?>
                                        </span>
                                    </div>
                                </div>

                                <div class="volissam-mixed-counts volissam-db-result-counts" data-db-counts <?php echo (! $volissam_mcf_has_scan || $volissam_mcf_total === 0) ? 'hidden' : ''; ?>>
                                    <span><strong data-db-count="posts"><?php echo esc_html(number_format_i18n((int) ($volissam_mcf_last['posts'] ?? 0))); ?></strong><?php echo esc_html__('Posts', 'volixta-ssl-security-headers'); ?></span>
                                    <span><strong data-db-count="postmeta"><?php echo esc_html(number_format_i18n((int) ($volissam_mcf_last['postmeta'] ?? 0))); ?></strong><?php echo esc_html__('Post Meta', 'volixta-ssl-security-headers'); ?></span>
                                    <span><strong data-db-count="options"><?php echo esc_html(number_format_i18n((int) ($volissam_mcf_last['options'] ?? 0))); ?></strong><?php echo esc_html__('Options', 'volixta-ssl-security-headers'); ?></span>
                                </div>

                                <div class="volissam-db-cleanup-feedback" data-db-feedback role="status" aria-live="polite"></div>

                                <div class="volissam-db-cleanup-actions">
                                    <form method="post" class="volissam-actions volissam-db-scan-form" data-volissam-action="scan_mixed">
                                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                        <input type="hidden" name="volissam_action" value="scan_mixed" />
                                        <button class="button button-secondary volissam-icon-button" type="submit" data-db-scan>
                                            <span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg></span>
                                            <span data-db-scan-label><?php echo esc_html($volissam_mcf_has_scan ? __('Scan Again', 'volixta-ssl-security-headers') : __('Scan Stored HTTP URLs', 'volixta-ssl-security-headers')); ?></span>
                                        </button>
                                    </form>

                                    <div class="volissam-db-cleanup-danger" data-db-cleanup-panel <?php echo ($volissam_mcf_has_scan && $volissam_mcf_total > 0) ? '' : 'hidden'; ?>>
                                        <div class="volissam-db-cleanup-danger-head">
                                            <span class="volissam-db-cleanup-danger-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19L12 3Zm-1 5h2v6h-2V8Zm0 8h2v2h-2v-2Z"/></svg></span>
                                            <div>
                                                <strong><?php echo esc_html__('Permanent cleanup', 'volixta-ssl-security-headers'); ?></strong>
                                                <span><?php echo esc_html__('Only continue after creating a recent database backup.', 'volixta-ssl-security-headers'); ?></span>
                                            </div>
                                        </div>

                                        <form method="post" class="volissam-actions volissam-db-cleanup-confirm volissam-db-cleanup-form" data-volissam-action="fix_mixed">
                                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                            <input type="hidden" name="volissam_action" value="fix_mixed" />
                                            <input type="hidden" name="volissam_db_scan_ts" data-db-scan-ts value="<?php echo esc_attr((string)($volissam_mcf_last['ts'] ?? 0)); ?>" />
                                            <input type="hidden" name="volissam_db_expected_total" data-db-expected-total value="<?php echo esc_attr((string)($volissam_mcf_last['total'] ?? 0)); ?>" />

                                            <label class="volissam-db-backup-check">
                                                <input type="checkbox" name="volissam_db_backup_confirmed" value="1" data-db-backup-confirm />
                                                <span>
                                                    <strong><?php echo esc_html__('I have a recent database backup', 'volixta-ssl-security-headers'); ?></strong>
                                                    <small><?php echo esc_html__('I can restore it if this permanent cleanup changes something unexpectedly.', 'volixta-ssl-security-headers'); ?></small>
                                                </span>
                                            </label>

                                            <button class="button volissam-danger-button volissam-icon-button" type="submit" data-db-cleanup disabled aria-disabled="true">
                                                <span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 1.8 20h20.4L12 2Zm-1 6h2v6h-2V8Zm0 8h2v2h-2v-2Z"/></svg></span>
                                                <span><?php echo esc_html__('Permanently Replace Found URLs', 'volixta-ssl-security-headers'); ?></span>
                                            </button>
                                        </form>
                                    </div>
                                </div>
                            </div>
                        </details>

                        <details class="volissam-help-details">
                            <summary><?php echo esc_html__('How is this different from the database cleanup?', 'volixta-ssl-security-headers'); ?></summary>
                            <div class="volissam-help-content">
                                <p><?php echo esc_html__('Live Fixer is non-destructive. Database Cleanup permanently changes stored URLs.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                        </details>
                    </section>
                </div>

                <div class="volissam-subtab-pane" data-volissam-subview="cookies" role="tabpanel" hidden>
                    <section class="volissam-panel volissam-browser-security-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Session protection', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Secure Cookies', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Protect WordPress authentication cookies and PHP session cookies on HTTPS.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                        </div>

                        <div class="volissam-wpconfig-download" data-volissam-wpconfig-safety>
                            <div>
                                <strong><?php echo esc_html__('wp-config.php Safety Backup', 'volixta-ssl-security-headers'); ?></strong>
                                <span><?php echo esc_html__('Download your current wp-config.php before applying persistent Secure Cookie settings.', 'volixta-ssl-security-headers'); ?></span>
                                <small><?php echo esc_html__('Downloaded directly to your computer. Nothing is stored on the server.', 'volixta-ssl-security-headers'); ?></small>
                            </div>
                            <form method="post">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="download_wpconfig_backup" />
                                <button type="submit" class="button button-secondary" data-volissam-download-wpconfig><?php echo esc_html__('Download Backup', 'volixta-ssl-security-headers'); ?></button>
                            </form>
                        </div>

                        <form method="post" class="volissam-browser-security-form" data-volissam-action="save_browser_security" data-volissam-cookie-enabled="<?php echo !empty($volissam_cookie_status['enabled']) ? '1' : '0'; ?>" data-volissam-wpconfig-backup-recent="<?php echo volissam_wpconfig_backup_downloaded_recently() ? '1' : '0'; ?>" data-volissam-wpconfig-managed="<?php echo !empty($volissam_cookie_status['wpconfig_managed']) ? '1' : '0'; ?>" data-volissam-wpconfig-persistent-possible="<?php $volissam_wpconfig_path_ui = volissam_wpconfig_path(); echo ($volissam_wpconfig_path_ui !== '' && !is_link($volissam_wpconfig_path_ui) && volissam_fs_is_file($volissam_wpconfig_path_ui) && volissam_fs_is_readable($volissam_wpconfig_path_ui) && volissam_fs_is_writable($volissam_wpconfig_path_ui) && volissam_fs_is_dir(dirname($volissam_wpconfig_path_ui)) && volissam_fs_is_writable(dirname($volissam_wpconfig_path_ui))) ? '1' : '0'; ?>">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="save_browser_security" />
                            <label class="volissam-browser-security-card volissam-browser-security-card-single">
                                <span class="volissam-browser-security-card-head">
                                    <span><strong><?php echo esc_html__('Secure Cookie Protection', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('WordPress auth cookies + PHP session cookies', 'volixta-ssl-security-headers'); ?></small><em class="volissam-cookie-master-status <?php echo !empty($volissam_cookie_status['enabled']) ? 'is-enabled' : 'is-disabled'; ?>"><?php echo !empty($volissam_cookie_status['enabled']) ? esc_html__('Enabled', 'volixta-ssl-security-headers') : esc_html__('Disabled', 'volixta-ssl-security-headers'); ?></em></span>
                                    <span class="volissam-switch"><input type="checkbox" name="secure_cookies" value="1" <?php checked(!empty($volissam_cookie_status['enabled'])); ?> /><i aria-hidden="true"></i></span>
                                </span>
                                <span class="volissam-browser-security-status-list">
                                    <span><b><?php echo esc_html__('WordPress Secure', 'volixta-ssl-security-headers'); ?></b><em class="<?php echo !empty($volissam_cookie_status['wp_auth_secure']) ? 'is-good' : ''; ?>"><?php echo !empty($volissam_cookie_status['wp_auth_forced']) ? esc_html__('Volixta enforced', 'volixta-ssl-security-headers') : (!empty($volissam_cookie_status['wp_auth_secure']) ? esc_html__('Core protected', 'volixta-ssl-security-headers') : esc_html__('Inactive', 'volixta-ssl-security-headers')); ?></em></span>
                                    <span><b><?php echo esc_html__('WordPress HttpOnly', 'volixta-ssl-security-headers'); ?></b><em class="is-good"><?php echo esc_html__('Core protected', 'volixta-ssl-security-headers'); ?></em></span>
                                    <span><b><?php echo esc_html__('PHP Secure / HttpOnly', 'volixta-ssl-security-headers'); ?></b><em class="<?php echo !empty($volissam_cookie_status['enabled']) && !empty($volissam_cookie_status['php_secure']) && !empty($volissam_cookie_status['php_httponly']) ? 'is-good' : ''; ?>"><?php
                                        if (empty($volissam_cookie_status['enabled'])) {
                                            echo esc_html__('Not fully enabled', 'volixta-ssl-security-headers');
                                        } else {
                                            echo (!empty($volissam_cookie_status['php_secure']) && !empty($volissam_cookie_status['php_httponly']))
                                                ? esc_html__('Enabled', 'volixta-ssl-security-headers')
                                                : esc_html__('Not fully enabled', 'volixta-ssl-security-headers');
                                        }
                                    ?></em></span>
                                    <span><b><?php echo esc_html__('PHP SameSite', 'volixta-ssl-security-headers'); ?></b><em class="<?php echo !empty($volissam_cookie_status['enabled']) && in_array(strtolower((string)($volissam_cookie_status['php_samesite'] ?? '')), ['lax', 'strict'], true) ? 'is-good' : ''; ?>"><?php
                                        $volissam_php_samesite = (string)($volissam_cookie_status['php_samesite'] ?? __('Not set', 'volixta-ssl-security-headers'));
                                        if (empty($volissam_cookie_status['enabled'])) {
                                            echo esc_html__('Not set', 'volixta-ssl-security-headers');
                                        } else {
                                            echo esc_html($volissam_php_samesite);
                                        }
                                    ?></em></span>
                                    <span><b><?php echo esc_html__('Persistence', 'volixta-ssl-security-headers'); ?></b><em class="<?php echo !empty($volissam_cookie_status['wpconfig_managed']) ? 'is-good' : ''; ?>"><?php echo !empty($volissam_cookie_status['wpconfig_managed']) ? esc_html__('wp-config.php managed block', 'volixta-ssl-security-headers') : (!empty($volissam_cookie_status['runtime_fallback']) ? esc_html__('Runtime fallback', 'volixta-ssl-security-headers') : esc_html__('Not configured', 'volixta-ssl-security-headers')); ?></em></span>
                                </span>
                            </label>
                            <div class="volissam-browser-security-actions"><button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Save Secure Cookies', 'volixta-ssl-security-headers'); ?></button></div>
                        </form>
                    </section>
                </div>
            </section>
        <?php endif; ?>
            <section class="volissam-tab-screen" data-volissam-view="security" role="tabpanel" hidden>
                <div class="volissam-screen-heading">
                    <div>
                        <span class="volissam-screen-kicker"><?php echo esc_html($state['isLocal'] ? __('Local development', 'volixta-ssl-security-headers') : __('Browser hardening', 'volixta-ssl-security-headers')); ?></span>
                        <h2><?php echo esc_html__('Security Headers', 'volixta-ssl-security-headers'); ?></h2>
                        <p><?php echo esc_html($state['isLocal'] ? __('Security Headers are disabled on local development sites. Configure them after deployment to a public or staging hostname.', 'volixta-ssl-security-headers') : __('Start with Recommended. Use Advanced only for custom policies.', 'volixta-ssl-security-headers')); ?></p>
                    </div>
                </div>

                <?php if ($state['isLocal']): ?>
                    <section class="volissam-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Production-only protection', 'volixta-ssl-security-headers'); ?></span>
                                <h3><?php echo esc_html__('Security Headers are unavailable on localhost', 'volixta-ssl-security-headers'); ?></h3>
                                <p class="description"><?php echo esc_html__('Volixta does not install or simulate Security Headers in local development mode. This avoids creating a local configuration that can differ from the real server, CDN or proxy used after deployment.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <span class="volissam-state-badge"><?php echo esc_html__('Local only', 'volixta-ssl-security-headers'); ?></span>
                        </div>
                        <div class="volissam-warning"><?php echo esc_html__('Use this section on a staging or production hostname with a valid public HTTPS certificate. HSTS is also unavailable in local mode.', 'volixta-ssl-security-headers'); ?></div>
                        <?php if ($state['htHeaders']): ?>
                            <div class="notice notice-warning inline"><p><?php echo esc_html__('Security Headers are still marked active from an earlier configuration. You can remove that legacy local activation below; new local activation is blocked.', 'volixta-ssl-security-headers'); ?></p></div>
                            <form method="post" class="volissam-actions" data-volissam-action="remove_headers_hsts">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="remove_headers_hsts" />
                                <button class="button button-secondary volissam-confirm" type="submit" data-confirm="<?php echo esc_attr__('Remove Volixta’s previously active local Security Headers?', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Remove local Security Headers', 'volixta-ssl-security-headers'); ?></button>
                            </form>
                        <?php endif; ?>
                    </section>
                <?php else: ?>
                <section class="volissam-security-hero <?php echo esc_attr($state['htHeaders'] ? 'is-protected' : ($state['isLocal'] ? 'is-local' : 'needs-action')); ?>">
                    <div class="volissam-security-hero-icon" aria-hidden="true">
                        <svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 3.1 5 1.9v4c0 3.7-2.3 7.1-5 8.2-2.7-1.1-5-4.5-5-8.2V7l5-1.9Z"/></svg>
                    </div>
                    <div class="volissam-security-hero-copy">
                        <span class="volissam-mini-kicker"><?php echo esc_html($state['isLocal'] ? __('Optional local testing', 'volixta-ssl-security-headers') : __('Browser protection', 'volixta-ssl-security-headers')); ?></span>
                        <h3><?php echo esc_html($state['isLocal'] ? __('Security headers are not required locally', 'volixta-ssl-security-headers') : __('Recommended security profile', 'volixta-ssl-security-headers')); ?></h3>
                        <p><?php echo esc_html($state['isLocal'] ? __('You can still apply them to test how your site behaves with production-style browser protections.', 'volixta-ssl-security-headers') : ($state['htHeaders'] ? __('The recommended protections are currently applied to your server.', 'volixta-ssl-security-headers') : __('Review the recommended profile below, then apply it to your server in one click.', 'volixta-ssl-security-headers'))); ?></p>
                    </div>
                    <div class="volissam-security-hero-actions">
                        <?php if ($state['htHeaders']): ?>
                            <span class="volissam-security-applied"><i></i><?php echo esc_html__('Protection active', 'volixta-ssl-security-headers'); ?></span>
                        <?php else: ?>
                            <form method="post" class="volissam-actions" data-volissam-action="apply_headers_hsts">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="apply_headers_hsts" />
                                <button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html($state['isLocal'] ? __('Apply for Local Testing', 'volixta-ssl-security-headers') : __('Apply Recommended Profile', 'volixta-ssl-security-headers')); ?></button>
                            </form>
                            <small><?php echo esc_html($state['isLocal'] ? __('Optional in this environment', 'volixta-ssl-security-headers') : __('Writes the selected rules to the server', 'volixta-ssl-security-headers')); ?></small>
                        <?php endif; ?>
                    </div>
                </section>

                <?php if (! empty($volissam_external_headers)): ?>
                    <div class="volissam-warning">
                        <?php
                        echo esc_html(
                            sprintf(
                                /* translators: %s: Comma-separated HTTP header names already managed outside Volixta. */
                                __('Managed externally: %s. Volixta leaves these header names unchanged to avoid overriding policies already supplied by your server, CDN, or another plugin.', 'volixta-ssl-security-headers'),
                                implode(', ', array_keys($volissam_external_headers))
                            )
                        );
                        ?>
                    </div>
                <?php endif; ?>

                <div class="volissam-security-stats" aria-label="<?php echo esc_attr__('Security header status', 'volixta-ssl-security-headers'); ?>">
                    <div class="volissam-security-stat <?php echo esc_attr($state['htHeaders'] ? 'is-good-card' : ($state['isLocal'] ? '' : 'is-attention-card')); ?>">
                        <span class="volissam-security-stat-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 3.1 5 1.9v4c0 3.7-2.3 7.1-5 8.2-2.7-1.1-5-4.5-5-8.2V7l5-1.9Z"/></svg></span>
                        <div class="volissam-security-stat-copy"><span><?php echo esc_html__('Server status', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo $state['htHeaders'] ? 'is-good' : ($state['isLocal'] ? '' : 'is-attention'); ?>"><?php echo $state['htHeaders'] ? esc_html__('Applied', 'volixta-ssl-security-headers') : ($state['isLocal'] ? esc_html__('Not required', 'volixta-ssl-security-headers') : esc_html__('Not applied', 'volixta-ssl-security-headers')); ?></strong></div>
                    </div>
                    <div class="volissam-security-stat">
                        <span class="volissam-security-stat-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m9.2 16.2-4.1-4.1-1.4 1.4 5.5 5.5L20.3 7.9l-1.4-1.4-9.7 9.7Z"/></svg></span>
                        <div class="volissam-security-stat-copy"><span><?php echo esc_html__('Enabled headers', 'volixta-ssl-security-headers'); ?></span><strong><?php echo esc_html($volissam_headers_enabled . ' / ' . $volissam_headers_total); ?></strong></div>
                    </div>
                    <div class="volissam-security-stat <?php echo !empty($state['wpHttps']) ? 'is-good-card' : ($state['isLocal'] ? '' : 'is-attention-card'); ?>">
                        <span class="volissam-security-stat-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M17 8h-1V6a4 4 0 0 0-8 0v2H7a2 2 0 0 0-2 2v10h14V10a2 2 0 0 0-2-2Zm-7-2a2 2 0 1 1 4 0v2h-4V6Zm2 9.8A1.8 1.8 0 1 1 12 12a1.8 1.8 0 0 1 0 3.8Z"/></svg></span>
                        <div class="volissam-security-stat-copy"><span><?php echo esc_html__('HTTPS / HSTS', 'volixta-ssl-security-headers'); ?></span><strong class="<?php echo !empty($state['wpHttps']) ? 'is-good' : ($state['isLocal'] ? '' : 'is-attention'); ?>"><?php echo !empty($state['wpHttps']) ? esc_html__('Ready', 'volixta-ssl-security-headers') : ($state['isLocal'] ? esc_html__('Not required locally', 'volixta-ssl-security-headers') : esc_html__('HTTPS required', 'volixta-ssl-security-headers')); ?></strong></div>
                    </div>
                </div>

                <nav class="volissam-security-category-tabs volissam-security-category-cards" role="tablist" aria-label="<?php echo esc_attr__('Security sections', 'volixta-ssl-security-headers'); ?>">
                    <button type="button" class="is-active" data-volissam-security-category="headers" role="tab" aria-selected="true">
                        <span class="volissam-security-category-icon" aria-hidden="true">
                            <svg viewBox="0 0 24 24"><path d="M4 6h16v2H4V6Zm0 5h10v2H4v-2Zm0 5h16v2H4v-2Zm12-6 4 3-4 3v-2h-2v-2h2v-2Z"/></svg>
                        </span>
                        <span class="volissam-security-category-copy">
                            <strong><?php echo esc_html__('Headers', 'volixta-ssl-security-headers'); ?></strong>
                            <small><?php echo esc_html__('Browser protection headers', 'volixta-ssl-security-headers'); ?></small>
                        </span>
                        <span class="volissam-security-category-meta"><?php
                            echo esc_html(
                                sprintf(
                                    /* translators: 1: Number of enabled security headers. 2: Total number of security headers. */
                                    __('%1$d of %2$d enabled', 'volixta-ssl-security-headers'),
                                    $volissam_standard_headers_enabled,
                                    $volissam_standard_headers_total
                                )
                            );
                        ?></span>
                    </button>
                    <button type="button" data-volissam-security-category="csp" role="tab" aria-selected="false">
                        <span class="volissam-security-category-icon" aria-hidden="true">
                            <svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 3.1 5 1.9v4c0 3.7-2.3 7.1-5 8.2-2.7-1.1-5-4.5-5-8.2V7l5-1.9Zm-1 3.4h2v5h-2v-5Zm0 6.5h2v2h-2v-2Z"/></svg>
                        </span>
                        <span class="volissam-security-category-copy">
                            <strong><?php echo esc_html__('Content Security Policy', 'volixta-ssl-security-headers'); ?></strong>
                            <small><?php echo esc_html__('Control trusted content sources', 'volixta-ssl-security-headers'); ?></small>
                        </span>
                        <span class="volissam-security-category-meta"><?php echo esc_html__('Configure policies', 'volixta-ssl-security-headers'); ?></span>
                    </button>
                    <?php if (!$state['isLocal']): ?>
                    <button type="button" data-volissam-security-category="hsts" role="tab" aria-selected="false">
                        <span class="volissam-security-category-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5 3.3 9.5 8 11 4.7-1.5 8-6 8-11V5l-8-3Zm0 3.2 5 1.9V11c0 3.6-2.1 6.8-5 8-2.9-1.2-5-4.4-5-8V7.1l5-1.9Zm-1 3.3h2V13h3l-4 4-4-4h3V8.5Z"/></svg></span>
                        <span class="volissam-security-category-copy"><strong><?php echo esc_html__('HSTS', 'volixta-ssl-security-headers'); ?></strong><small><?php echo esc_html__('Preload readiness & public verification', 'volixta-ssl-security-headers'); ?></small></span>
                        <span class="volissam-security-category-meta" data-hsts-category-meta><?php echo $volissam_hsts_preload_ready ? esc_html__('Ready', 'volixta-ssl-security-headers') : esc_html__('Review', 'volixta-ssl-security-headers'); ?></span>
                    </button>
                    <?php endif; ?>

                </nav>

                <div class="volissam-security-category-view" data-volissam-security-category-view="headers" role="tabpanel">
                <nav class="volissam-security-tabs" role="tablist" aria-label="<?php echo esc_attr__('Security headers sections', 'volixta-ssl-security-headers'); ?>">
                    <button type="button" class="is-active" data-volissam-security-tab="recommended" role="tab" aria-selected="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9.2 16.2-4.1-4.1-1.4 1.4 5.5 5.5L20.3 7.9l-1.4-1.4-9.7 9.7Z"/></svg><span><?php echo esc_html__('Recommended', 'volixta-ssl-security-headers'); ?></span></button>
                    <button type="button" data-volissam-security-tab="advanced" role="tab" aria-selected="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h10v2H4V7Zm0 8h6v2H4v-2Zm12-9h4v4h-4V6Zm-4 8h8v2h-8v-2Z"/></svg><span><?php echo esc_html__('Advanced', 'volixta-ssl-security-headers'); ?></span></button>
                </nav>

                <div data-volissam-security-view="recommended" class="volissam-security-view" role="tabpanel">
                    <div class="volissam-security-group-grid">
                        <?php foreach ($volissam_headers_groups as $volissam_group_key => $volissam_group): ?>
                            <article class="volissam-security-group-card">
                                <div class="volissam-security-group-icon" aria-hidden="true">
                                    <?php if ($volissam_group_key === 'core'): ?>
                                        <svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm0 4 4 1.5V11c0 2.8-1.6 5.5-4 6.7-2.4-1.2-4-3.9-4-6.7V7.5L12 6Z"/></svg>
                                    <?php elseif ($volissam_group_key === 'privacy'): ?>
                                        <svg viewBox="0 0 24 24"><path d="M12 3a6 6 0 0 0-6 6v2H4v10h16V11h-2V9a6 6 0 0 0-6-6Zm-3 8V9a3 3 0 1 1 6 0v2H9Zm3 3a2 2 0 0 1 1 3.7V19h-2v-1.3A2 2 0 0 1 12 14Z"/></svg>
                                    <?php else: ?>
                                        <svg viewBox="0 0 24 24"><path d="M7 7h10V4l5 5-5 5v-3H9v4H7V7Zm10 10H7v3l-5-5 5-5v3h8V9h2v8Z"/></svg>
                                    <?php endif; ?>
                                </div>
                                <div class="volissam-security-group-copy">
                                    <div class="volissam-security-group-title">
                                        <h3><?php echo esc_html($volissam_group['label']); ?></h3>
                                        <span><?php echo esc_html($volissam_group['enabled'] . '/' . $volissam_group['total']); ?></span>
                                    </div>
                                    <p><?php echo esc_html($volissam_group['description']); ?></p>
                                    <span class="volissam-security-group-progress" aria-hidden="true"><i style="width:<?php echo esc_attr($volissam_group['total'] > 0 ? (string) round(($volissam_group['enabled'] / $volissam_group['total']) * 100) : '0'); ?>%"></i></span>
                                    <div class="volissam-security-friendly-list">
                                        <?php foreach ($volissam_group['headers'] as $volissam_header_name): if (!isset($volissam_cfg[$volissam_header_name])) continue;
                                            $volissam_friendly = $volissam_header_friendly[$volissam_header_name] ?? [$volissam_header_name, ''];
                                            $volissam_is_enabled = !empty($volissam_cfg[$volissam_header_name]['enabled']);
                                        ?>
                                            <div class="volissam-security-friendly-item <?php echo esc_attr($volissam_is_enabled ? 'is-on' : 'is-off'); ?>">
                                                <span class="volissam-security-friendly-check" aria-hidden="true"><?php echo esc_html($volissam_is_enabled ? '✓' : '–'); ?></span>
                                                <div><strong><?php echo esc_html($volissam_friendly[0]); ?></strong><small><?php echo esc_html($volissam_friendly[1]); ?></small><code><?php echo esc_html($volissam_header_name); ?></code></div>
                                            </div>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            </article>
                        <?php endforeach; ?>
                    </div>

                    <section class="volissam-panel volissam-compat-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Compatibility', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('External embeds and integrations', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('The recommended profile keeps common external services compatible.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <button type="button" class="button button-secondary" data-volissam-security-open="advanced"><?php echo esc_html__('Review advanced values', 'volixta-ssl-security-headers'); ?></button>
                        </div>
                        <div class="volissam-compat-list">
                            <div><strong><?php echo esc_html__('Framing', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('SAMEORIGIN protects the site from third-party iframe embedding.', 'volixta-ssl-security-headers'); ?></span></div>
                            <div><strong><?php echo esc_html__('External media', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('Cross-origin resource access remains compatible with common media and avatar providers.', 'volixta-ssl-security-headers'); ?></span></div>
                            <div><strong><?php echo esc_html__('Isolation', 'volixta-ssl-security-headers'); ?></strong><span><?php echo esc_html__('COOP / COEP use compatibility-friendly defaults unless you intentionally tighten them.', 'volixta-ssl-security-headers'); ?></span></div>
                        </div>
                    </section>

                    <?php if ($state['htHeaders']): ?>
                        <section class="volissam-panel volissam-remove-protection">
                            <div class="volissam-remove-protection-copy">
                                <span class="volissam-remove-protection-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 4h10l1 2h3v2H3V6h3l1-2Zm1 6h2v7H8v-7Zm6 0h2v7h-2v-7Zm-3 0h2v7h-2v-7ZM6 9h12l-1 11H7L6 9Z"/></svg></span>
                                <div>
                                    <span class="volissam-mini-kicker"><?php echo esc_html__('Removal', 'volixta-ssl-security-headers'); ?></span>
                                    <h2><?php echo esc_html__('Remove applied headers', 'volixta-ssl-security-headers'); ?></h2>
                                    <p class="description"><?php echo esc_html__('Stops Volixta’s active server header rules. Your saved header values are kept.', 'volixta-ssl-security-headers'); ?></p>
                                </div>
                            </div>
                            <form method="post" class="volissam-actions" data-volissam-action="remove_headers_hsts">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="remove_headers_hsts" />
                                <button class="button volissam-remove-button volissam-confirm volissam-icon-button" type="submit" data-confirm="<?php echo esc_attr__('Remove Volixta’s currently applied security headers from the server?', 'volixta-ssl-security-headers'); ?>">
                                    <span class="volissam-button-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7 4h10l1 2h3v2H3V6h3l1-2Zm1 6h2v7H8v-7Zm6 0h2v7h-2v-7Zm-3 0h2v7h-2v-7Z"/></svg></span>
                                    <span><?php echo esc_html__('Remove headers', 'volixta-ssl-security-headers'); ?></span>
                                </button>
                            </form>
                        </section>
                    <?php endif; ?>
                </div>

                <div data-volissam-security-view="advanced" class="volissam-security-view" role="tabpanel" hidden>
                    <section class="volissam-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Advanced controls', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Individual header policies', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Edit individual values, then apply the saved configuration.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                        </div>
                        <div class="volissam-warning"><?php echo wp_kses_post(__('<strong>Advanced:</strong> Incorrect values can block embeds, assets, APIs or browser features. Keep the recommended defaults unless you know why a policy must change.', 'volixta-ssl-security-headers')); ?></div>

                        <form method="post" class="volissam-headers-form" data-volissam-action="save_custom_headers">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="save_custom_headers" />
                            <div class="volissam-header-editor">
                                <?php foreach ($volissam_cfg as $volissam_name => $volissam_row):
                                    if (in_array($volissam_name, ['Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'X-Content-Security-Policy'], true)) continue;
                                    $volissam_key = volissam_field_key($volissam_name);
                                    $volissam_enabled = !empty($volissam_row['enabled']);
                                    $volissam_value = (string)($volissam_row['value'] ?? '');
                                ?>
                                    <div class="volissam-header-editor-row">
                                        <label class="volissam-header-toggle" for="volissam-enable-<?php echo esc_attr($volissam_key); ?>">
                                            <input id="volissam-enable-<?php echo esc_attr($volissam_key); ?>" type="checkbox" name="enable_<?php echo esc_attr($volissam_key); ?>" <?php checked($volissam_enabled); ?> />
                                            <span aria-hidden="true"></span>
                                        </label>
                                        <div class="volissam-header-editor-copy">
                                            <?php $volissam_friendly = $volissam_header_friendly[$volissam_name] ?? [$volissam_name, '']; ?>
                                            <div class="volissam-header-editor-label"><strong><?php echo esc_html($volissam_friendly[0]); ?></strong><code><?php echo esc_html($volissam_name); ?></code></div>
                                            <?php if ($volissam_friendly[1] !== ''): ?><small class="volissam-header-editor-help"><?php echo esc_html($volissam_friendly[1]); ?></small><?php endif; ?>
                                            <input class="volissam-header-value" type="text" name="value_<?php echo esc_attr($volissam_key); ?>" value="<?php echo esc_attr($volissam_value); ?>" aria-label="<?php
                                            echo esc_attr(
                                                sprintf(
                                                    /* translators: %s: HTTP security header name. */
                                                    __('Value for %s', 'volixta-ssl-security-headers'),
                                                    $volissam_name
                                                )
                                            );
                                            ?>" />
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                            <div class="volissam-advanced-actions">
                                <button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Save header configuration', 'volixta-ssl-security-headers'); ?></button>
                                <span class="volissam-unsaved-state" data-volissam-unsaved-state role="status" aria-live="polite"><?php echo esc_html__('No unsaved changes', 'volixta-ssl-security-headers'); ?></span>
                                <?php if ($state['htHeaders']): ?><span class="volissam-note"><?php echo esc_html__('Protection is active, so saved values are synchronized with the managed server block immediately.', 'volixta-ssl-security-headers'); ?></span><?php endif; ?>
                            </div>
                        </form>

                        <?php if ($state['htHeaders']): ?>
                            <form method="post" class="volissam-actions volissam-reapply-form" data-volissam-action="apply_headers_hsts" data-volissam-allow-reapply="1">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="apply_headers_hsts" />
                                <button class="button button-secondary volissam-confirm" type="submit"><?php echo esc_html__('Re-apply saved headers', 'volixta-ssl-security-headers'); ?></button>
                            </form>
                        <?php endif; ?>
                    </section>

                    <section class="volissam-panel volissam-reset-panel">
                        <div class="volissam-section-title">
                            <div><span class="volissam-mini-kicker"><?php echo esc_html__('Recovery', 'volixta-ssl-security-headers'); ?></span><h2><?php echo esc_html__('Restore recommended defaults', 'volixta-ssl-security-headers'); ?></h2><p class="description"><?php echo esc_html__('Reset all stored header values to Volixta’s recommended profile. If Volixta protection is active, the managed server block is synchronized immediately.', 'volixta-ssl-security-headers'); ?></p></div>
                            <form method="post" class="volissam-actions" data-volissam-action="reset_headers_defaults">
                                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                                <input type="hidden" name="volissam_action" value="reset_headers_defaults" />
                                <button class="button button-secondary volissam-confirm" type="submit" data-confirm="<?php echo esc_attr__('Reset all custom headers to the recommended defaults?', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Reset to defaults', 'volixta-ssl-security-headers'); ?></button>
                            </form>
                        </div>
                    </section>
                </div>
                </div>

                <div class="volissam-security-category-view" data-volissam-security-category-view="csp" role="tabpanel" hidden>
                    <section class="volissam-panel">
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('Content protection', 'volixta-ssl-security-headers'); ?></span>
                                <h2><?php echo esc_html__('Content Security Policy', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Configure CSP enforcement and test stricter policies in Report-Only mode before they affect visitors.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                        </div>

                        <form method="post" class="volissam-headers-form" data-volissam-action="save_csp_headers">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="save_csp_headers" />
                            <div class="volissam-header-editor">
                                <?php foreach (['Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'X-Content-Security-Policy'] as $volissam_name):
                                    if (!isset($volissam_cfg[$volissam_name])) continue;
                                    $volissam_row = $volissam_cfg[$volissam_name];
                                    $volissam_key = volissam_field_key($volissam_name);
                                    $volissam_enabled = !empty($volissam_row['enabled']);
                                    $volissam_value = (string)($volissam_row['value'] ?? '');
                                ?>
                                    <div class="volissam-header-editor-row">
                                        <label class="volissam-header-toggle" for="volissam-csp-enable-<?php echo esc_attr($volissam_key); ?>">
                                            <input id="volissam-csp-enable-<?php echo esc_attr($volissam_key); ?>" type="checkbox" name="enable_<?php echo esc_attr($volissam_key); ?>" <?php checked($volissam_enabled); ?> />
                                            <span aria-hidden="true"></span>
                                        </label>
                                        <div class="volissam-header-editor-copy">
                                            <?php $volissam_friendly = $volissam_header_friendly[$volissam_name] ?? [$volissam_name, '']; ?>
                                            <div class="volissam-header-editor-label"><strong><?php echo esc_html($volissam_friendly[0]); ?></strong><code><?php echo esc_html($volissam_name); ?></code></div>
                                            <?php if ($volissam_friendly[1] !== ''): ?><small class="volissam-header-editor-help"><?php echo esc_html($volissam_friendly[1]); ?></small><?php endif; ?>
                                            <input class="volissam-header-value" type="text" name="value_<?php echo esc_attr($volissam_key); ?>" value="<?php echo esc_attr($volissam_value); ?>" aria-label="<?php
                                                echo esc_attr(
                                                    sprintf(
                                                        /* translators: %s: HTTP Content Security Policy header name. */
                                                        __('Value for %s', 'volixta-ssl-security-headers'),
                                                        $volissam_name
                                                    )
                                                );
                                            ?>" />
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                            <div class="volissam-advanced-actions">
                                <button class="button button-primary volissam-confirm" type="submit"><?php echo esc_html__('Save CSP configuration', 'volixta-ssl-security-headers'); ?></button>
                                <span class="volissam-unsaved-state" data-volissam-unsaved-state role="status" aria-live="polite"><?php echo esc_html__('No unsaved changes', 'volixta-ssl-security-headers'); ?></span>
                                <?php if ($state['htHeaders']): ?><span class="volissam-note"><?php echo esc_html__('Re-apply the headers after changing enforced CSP values.', 'volixta-ssl-security-headers'); ?></span><?php endif; ?>
                            </div>
                        </form>
                    </section>

                </div>

                <?php if (!$state['isLocal']): ?>
                <div class="volissam-security-category-view" data-volissam-security-category-view="hsts" role="tabpanel" hidden>
                    <?php
                    $volissam_hsts_config = is_array($volissam_hsts_status['local'] ?? null) ? $volissam_hsts_status['local'] : [];
                    $volissam_hsts_public = is_array($volissam_hsts_status['public'] ?? null) ? $volissam_hsts_status['public'] : [];
                    $volissam_hsts_config_ready = (int)($volissam_hsts_config['max_age'] ?? 0) >= 31536000 && !empty($volissam_hsts_config['include_subdomains']) && !empty($volissam_hsts_config['preload']);
                    ?>
                    <section class="volissam-panel" data-volissam-hsts-panel>
                        <div class="volissam-section-title">
                            <div>
                                <span class="volissam-mini-kicker"><?php echo esc_html__('HSTS preload assistant', 'volixta-ssl-security-headers'); ?></span>
                                <h2 data-hsts-title><?php echo $volissam_hsts_preload_ready ? esc_html__('Public response is preload-ready', 'volixta-ssl-security-headers') : esc_html__('Preload requirements', 'volixta-ssl-security-headers'); ?></h2>
                                <p class="description"><?php echo esc_html__('Verify the HSTS policy that visitors actually receive before considering the domain ready for browser preload submission.', 'volixta-ssl-security-headers'); ?></p>
                            </div>
                            <span class="volissam-state-badge <?php echo $volissam_hsts_preload_ready ? 'is-success' : 'is-warning'; ?>" data-hsts-badge><?php echo $volissam_hsts_preload_ready ? esc_html__('Preload-ready', 'volixta-ssl-security-headers') : esc_html__('Review requirements', 'volixta-ssl-security-headers'); ?></span>
                        </div>
                        <div class="volissam-requirement-list" data-hsts-requirements>
                            <?php $volissam_hsts_requirements = [
                                ['ssl', !empty($volissam_hsts_status['ssl_valid']), __('Valid HTTPS certificate', 'volixta-ssl-security-headers')],
                                ['redirect', !empty($volissam_hsts_status['redirect']), __('HTTP redirects to HTTPS', 'volixta-ssl-security-headers')],
                                ['verified', !empty($volissam_hsts_status['public_verified']), __('Public HSTS header verified', 'volixta-ssl-security-headers')],
                                ['maxage', ((int)($volissam_hsts_public['max_age'] ?? 0) >= 31536000), __('Public HSTS max-age is at least one year', 'volixta-ssl-security-headers')],
                                ['subdomains', !empty($volissam_hsts_public['include_subdomains']), __('Public includeSubDomains is enabled', 'volixta-ssl-security-headers')],
                                ['preload', !empty($volissam_hsts_public['preload']), __('Public preload directive is enabled', 'volixta-ssl-security-headers')],
                            ]; foreach ($volissam_hsts_requirements as $volissam_hsts_requirement): ?>
                                <div data-hsts-requirement="<?php echo esc_attr($volissam_hsts_requirement[0]); ?>" class="<?php echo $volissam_hsts_requirement[1] ? 'is-good' : ''; ?>"><span><?php echo $volissam_hsts_requirement[1] ? '✓' : '○'; ?></span><?php echo esc_html($volissam_hsts_requirement[2]); ?></div>
                            <?php endforeach; ?>
                        </div>
                        <form method="post" class="volissam-inline-form" data-hsts-profile-form <?php echo ($volissam_hsts_preload_ready || $volissam_hsts_config_ready) ? 'hidden' : ''; ?>>
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?><input type="hidden" name="volissam_action" value="enable_hsts_preload_profile" />
                            <button class="button button-secondary volissam-confirm" type="submit" data-confirm="<?php echo esc_attr__('Use a one-year HSTS policy with includeSubDomains and preload? Only continue if every current and future subdomain can use HTTPS. This does not submit the domain to the browser preload list.', 'volixta-ssl-security-headers'); ?>"><?php echo esc_html__('Use one-year HSTS profile', 'volixta-ssl-security-headers'); ?></button>
                        </form>
                        <p class="volissam-muted" data-hsts-note <?php echo (!$volissam_hsts_preload_ready && !$volissam_hsts_config_ready) ? 'hidden' : ''; ?>><?php echo $volissam_hsts_preload_ready
                            ? esc_html__('Volixta verified the required HSTS directives on the public HTTPS response. This does not submit the domain to the browser preload list.', 'volixta-ssl-security-headers')
                            : esc_html__('The local HSTS configuration is ready, but preload readiness is confirmed only when the same policy is observed on the public HTTPS response. Reopen this HSTS section after server/CDN caches update.', 'volixta-ssl-security-headers'); ?></p>
                    </section>
                </div>
                <?php endif; ?>

                <?php endif; ?>

            </section>

    <?php endif; ?>

    </div>
</div>
