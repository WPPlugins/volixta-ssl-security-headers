<?php
if (! defined('ABSPATH')) exit;
/** @var array $state */
$volissam_notice = $state['notice'] ?? null;
$volissam_cfg    = $state['headersConfig'];
$volissam_ms_sub = (is_multisite() && !is_main_site());
?>
<div class="wrap volissam-wrap" data-volissam-state="<?php echo esc_attr(wp_json_encode($state)); ?>">
    <h1>🔒 Volixta SSL & Security Headers</h1>

    <?php if (!empty($volissam_notice) && is_array($volissam_notice)): ?>
        <div class="notice notice-<?php echo esc_attr($volissam_notice[0]); ?>">
            <p><?php echo esc_html($volissam_notice[1]); ?></p>
        </div>
    <?php endif; ?>

    <section class="volissam-panel">
        <h2><?php echo esc_html__('Status', 'volixta-ssl-security-headers'); ?></h2>
        <table class="widefat striped volissam-status">
            <tbody>
                <tr>
                    <th><?php echo esc_html__('Host', 'volixta-ssl-security-headers'); ?></th>
                    <td><code><?php echo esc_html($state['host']); ?></code></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Environment', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['isLocal'] ? esc_html__('Localhost / single-label / *.local', 'volixta-ssl-security-headers') : esc_html__('Public domain', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Web server', 'volixta-ssl-security-headers'); ?></th>
                    <td>
                        <code><?php echo esc_html($state['server']); ?></code>
                        <?php if (!empty($state['isApache'])): ?>
                            <span style="margin-left:6px">— <?php echo esc_html__('Apache detected', 'volixta-ssl-security-headers'); ?></span>
                        <?php elseif (!empty($state['isNginx'])): ?>
                            <span style="margin-left:6px">— <?php echo esc_html__('Nginx detected', 'volixta-ssl-security-headers'); ?></span>
                        <?php endif; ?>
                    </td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Request is HTTPS', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['httpsRequest'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Valid public SSL', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['sslValid'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <?php if (!$state['httpsRequest'] && $state['sslValid']): ?>
                    <tr>
                        <th><?php echo esc_html__('SSL detected on server', 'volixta-ssl-security-headers'); ?></th>
                        <td>🌐 <?php echo esc_html__('Yes, valid certificate found even if site is HTTP', 'volixta-ssl-security-headers'); ?></td>
                    </tr>
                <?php endif; ?>

                <?php if (!$state['isLocal'] && !empty($state['sslInfo'])):
                    $volissam_notice = $state['sslInfo'];
                    $volissam_exp  = !empty($volissam_notice['validTo']) ? date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int)$volissam_notice['validTo']) : '';
                    $volissam_days = isset($volissam_notice['daysRemaining']) ? (int)$volissam_notice['daysRemaining'] : null;
                    $volissam_soon = is_int($volissam_days) && $volissam_days >= 0 && $volissam_days <= 30;
                ?>
                    <tr>
                        <th><?php echo esc_html__('SSL issuer', 'volixta-ssl-security-headers'); ?></th>
                        <td><?php echo $volissam_notice['issuer'] ? esc_html($volissam_notice['issuer']) : '<em>' . esc_html__('Unknown', 'volixta-ssl-security-headers') . '</em>'; ?></td>
                    </tr>
                    <tr>
                        <th><?php echo esc_html__('SSL expires', 'volixta-ssl-security-headers'); ?></th>
                        <td>
                            <?php if ($volissam_exp): ?>
                                <span><?php echo esc_html($volissam_exp); ?></span>
                                <?php if (is_int($volissam_days) && $volissam_days >= 0): ?>
                                    <span style="margin-left:8px;<?php echo $volissam_soon ? 'color:#b71c1c;font-weight:600' : 'opacity:.8'; ?>">
                                        <?php
                                        if ($volissam_soon) {
                                            printf(
                                                /* translators: %d: Number of days until the SSL certificate expires (certificate expires soon) */
                                                esc_html__('%d days remaining (renew soon)', 'volixta-ssl-security-headers'),
                                                esc_html(absint($volissam_days))
                                            );
                                        } else {
                                            printf(
                                                /* translators: %d: Number of days until the SSL certificate expires */
                                                esc_html__('%d days remaining', 'volixta-ssl-security-headers'),
                                                esc_html(absint($volissam_days))
                                            );
                                        }
                                        ?>
                                    </span>
                                <?php endif; ?>
                            <?php else: ?>
                                <em><?php echo esc_html__('Unavailable', 'volixta-ssl-security-headers'); ?></em>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endif; ?>
                <tr>
                    <th><?php echo esc_html__('WP URLs already HTTPS', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['wpHttps'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('mod_rewrite / .htaccess', 'volixta-ssl-security-headers'); ?></th>
                    <td>
                        <?php
                        if ($state['mrAvail']) {
                            echo '✅ ' . esc_html__('Likely available (Apache/LiteSpeed)', 'volixta-ssl-security-headers');
                        } else {
                            echo '❌ ' . esc_html__('Not available (non-Apache like)', 'volixta-ssl-security-headers');
                        }
                        ?>
                    </td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('.htaccess writable/creatable', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['htWritable'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Headers block present', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['htHeaders'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('Redirect block present', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['htRedirect'] ? '✅ ' . esc_html__('Yes', 'volixta-ssl-security-headers') : '❌ ' . esc_html__('No', 'volixta-ssl-security-headers'); ?></td>
                </tr>
                <tr>
                    <th><?php echo esc_html__('PHP redirect fallback', 'volixta-ssl-security-headers'); ?></th>
                    <td><?php echo $state['phpRedirectOn'] ? '✅ ' . esc_html__('Enabled', 'volixta-ssl-security-headers') : '⭕ ' . esc_html__('Off', 'volixta-ssl-security-headers'); ?></td>
                </tr>
            </tbody>
        </table>
    </section>

    <?php if ($volissam_ms_sub): ?>
        <div class="notice notice-info">
            <p><?php echo esc_html__('Multisite: .htaccess is shared across the network. Only the main site can modify it.', 'volixta-ssl-security-headers'); ?></p>
        </div>
    <?php endif; ?>

    <?php if (!empty($state['isNginx'])): ?>
        <div class="notice notice-info">
            <p>
                <?php echo esc_html__('Nginx detected: .htaccess features are disabled. Use PHP fallback for HTTPS redirect and PHP runtime headers, or add rules in your Nginx server block.', 'volixta-ssl-security-headers'); ?>
            </p>
        </div>
    <?php endif; ?>

    <?php if ($state['isLocal']): ?>
        <?php $volissam_can_switch_local = ($state['httpsRequest'] && !$state['wpHttps']); ?>
        <section class="volissam-panel">
            <h2><?php echo esc_html__('Local HTTPS (mkcert)', 'volixta-ssl-security-headers'); ?></h2>
            <?php $volissam_https_url = preg_replace('/^http:/', 'https:', home_url('/')); ?>
            <p><?php echo wp_kses_post(__('To get a trusted local certificate (no browser warnings), use <code>mkcert</code> or enable a local SSL certificate in your local tool.', 'volixta-ssl-security-headers')); ?></p>
            <ol style="margin-left:1em">
                <li><?php echo wp_kses_post(__('Install <code>mkcert</code> and trust the local CA:<br><code>mkcert -install</code>', 'volixta-ssl-security-headers')); ?></li>
                <li><?php echo wp_kses_post(__('Generate a cert for localhost:<br><code>mkcert localhost 127.0.0.1 ::1</code>', 'volixta-ssl-security-headers')); ?></li>
                <li><?php echo wp_kses_post(__('Configure your local web server to use the generated files, then restart.', 'volixta-ssl-security-headers')); ?></li>
            </ol>
            <table class="widefat striped" style="margin:12px 0">
                <tbody>
                    <tr>
                        <th><?php echo esc_html__('Current request', 'volixta-ssl-security-headers'); ?></th>
                        <td><?php echo $state['httpsRequest'] ? '✅ HTTPS' : '❌ HTTP'; ?></td>
                    </tr>
                    <tr>
                        <th><?php echo esc_html__('WordPress URLs', 'volixta-ssl-security-headers'); ?></th>
                        <td><?php echo $state['wpHttps'] ? '✅ https://' : '❌ http://'; ?></td>
                    </tr>
                </tbody>
            </table>
            <form method="post" class="volissam-actions" data-volissam-action="activate_wp_ssl">
                <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                <input type="hidden" name="volissam_action" value="activate_wp_ssl" />
                <button class="button button-primary volissam-confirm" type="submit" <?php echo $volissam_can_switch_local ? '' : 'disabled'; ?>>
                    <?php echo esc_html__('Activate HTTPS for WordPress (local)', 'volixta-ssl-security-headers'); ?>
                </button>
            </form>
        </section>
    <?php else: ?>

        <?php if (!$state['sslValid']): ?>
            <section class="volissam-panel">
                <h2><?php echo esc_html__('SSL', 'volixta-ssl-security-headers'); ?></h2>
                <p><?php echo esc_html__('❌ No valid public SSL certificate detected. Install a certificate (e.g., Let’s Encrypt).', 'volixta-ssl-security-headers'); ?></p>
            </section>
        <?php else: ?>

            <section class="volissam-panel">
                <h2><?php echo esc_html__('SSL Actions (valid SSL detected)', 'volixta-ssl-security-headers'); ?></h2>

                <div class="volissam-row">
                    <form method="post" class="volissam-actions" data-volissam-action="activate_wp_ssl">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="activate_wp_ssl" />
                        <button class="button volissam-confirm" type="submit"
                            <?php echo ($state['wpHttps'] || ! $state['sslValid']) ? 'disabled' : ''; ?>>
                            🔐 <?php echo esc_html__('Activate SSL (set WordPress URLs to https)', 'volixta-ssl-security-headers'); ?>
                        </button>
                        <?php if (! $state['sslValid']): ?>
                            <p class="description" style="margin:4px 0 0 0; color:#a00;">
                                ⚠️ <?php echo esc_html__('This action requires a valid public SSL certificate.', 'volixta-ssl-security-headers'); ?>
                            </p>
                        <?php endif; ?>
                    </form>
                </div>

                <div class="volissam-row">
                    <?php $volissam_redirect_applied = ($state['htRedirect'] || $state['phpRedirectOn']); ?>
                    <form method="post" class="volissam-actions" data-volissam-action="enable_https_redirect">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="enable_https_redirect" />
                        <button class="button volissam-confirm" type="submit"
                            <?php echo ($volissam_redirect_applied || ! $state['sslValid']) ? 'disabled' : ''; ?>>
                            🚀 <?php echo esc_html__('Enable HTTPS Redirect (301)', 'volixta-ssl-security-headers'); ?>
                        </button>
                        <?php if (! $state['sslValid']): ?>
                            <p class="description" style="margin:4px 0 0 0; color:#a00;">
                                ⚠️ <?php echo esc_html__('You must install a valid SSL before enabling HTTPS redirect.', 'volixta-ssl-security-headers'); ?>
                            </p>
                        <?php endif; ?>
                    </form>
                    <?php if ($volissam_redirect_applied): ?>
                        <form method="post" class="volissam-actions" data-volissam-action="disable_https_redirect">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="disable_https_redirect" />
                            <button class="button button-secondary volissam-confirm" type="submit">
                                ❌ <?php echo esc_html__('Disable HTTPS Redirect', 'volixta-ssl-security-headers'); ?>
                            </button>
                        </form>
                    <?php endif; ?>
                </div>

                <!-- Info Box -->
                <div class="volissam-info-box" style="margin-top:15px; padding:12px 16px; border:1px solid #ccd0d4; border-radius:6px; background:#f8f9fa;">
                    <h3 style="margin:0 0 8px; font-size:15px;">ℹ️ <?php echo esc_html__('What does the 301 redirect do?', 'volixta-ssl-security-headers'); ?></h3>
                    <p style="margin:0 0 6px;">
                        <?php echo esc_html__('A 301 redirect permanently forces all visitors and search engines to use the HTTPS version of your site, improving both security and SEO.', 'volixta-ssl-security-headers'); ?>
                    </p>

                    <?php if (!empty($state['isApache'])): ?>
                        <p style="margin:0 0 6px;">
                            ✅ <?php echo esc_html__('On Apache or LiteSpeed servers, the rule is written directly into .htaccess for fast and reliable redirection.', 'volixta-ssl-security-headers'); ?>
                        </p>
                    <?php endif; ?>

                    <?php if (!empty($state['isNginx'])): ?>
                        <p style="margin:0 0 6px;">
                            ⚠️ <?php echo esc_html__('On Nginx servers, .htaccess is not available. The plugin uses a PHP fallback redirect, which works but is slightly slower.', 'volixta-ssl-security-headers'); ?>
                        </p>
                        <p style="margin:0;">
                            👉 <?php echo esc_html__('For best performance, copy the suggested Nginx rule snippet from the plugin page and add it to your server configuration.', 'volixta-ssl-security-headers'); ?>
                        </p>
                    <?php endif; ?>
                </div>
            </section>


            <section class="volissam-panel">
                <h2><?php echo esc_html__('Mixed Content Fixer', 'volixta-ssl-security-headers'); ?></h2>
                <p class="description"><?php echo esc_html__('Scan for and replace internal http:// URLs with https://.', 'volixta-ssl-security-headers'); ?></p>
                <div class="volissam-row">
                    <form method="post" class="volissam-actions" data-volissam-action="scan_mixed">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="scan_mixed" />
                        <!-- Mixed content -->
                        <button class="button volissam-confirm" type="submit">
                            🔎 <?php echo esc_html__('Scan Mixed Content', 'volixta-ssl-security-headers'); ?>
                        </button>
                    </form>
                    <form method="post" class="volissam-actions" data-volissam-action="fix_mixed">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="fix_mixed" />
                        <button class="button button-secondary volissam-confirm" type="submit">
                            🛠️ <?php echo esc_html__('Fix Mixed Content (DB replace)', 'volixta-ssl-security-headers'); ?>
                        </button>
                    </form>
                </div>
            </section>

            <section class="volissam-panel">
                <h2><?php echo esc_html__('🔰 Security Hardening', 'volixta-ssl-security-headers'); ?></h2>

                <?php $volissam_hard  = volissam_get_hardening_config(); ?>

                <form method="post">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                    <input type="hidden" name="volissam_action" value="save_hardening" />

                    <table class="widefat striped">
                        <tbody>
                            <tr>
                                <th>
                                    <label for="volissam_secure_cookies">
                                        <?php echo esc_html__('Secure & HttpOnly cookies', 'volixta-ssl-security-headers'); ?>
                                    </label>
                                </th>
                                <td>
                                    <input type="checkbox"
                                        name="volissam_secure_cookies"
                                        id="volissam_secure_cookies"
                                        <?php checked($volissam_hard ['secure_cookies']); ?>>
                                    <p class="description">
                                        <?php echo esc_html__('Adds COOKIE_SECURE and COOKIE_HTTPONLY to wp-config.php for better session protection.', 'volixta-ssl-security-headers'); ?>
                                    </p>
                                </td>
                            </tr>

                            <tr>
                                <th>
                                    <label for="volissam_no_indexing">
                                        <?php echo esc_html__('Disable directory indexing', 'volixta-ssl-security-headers'); ?>
                                    </label>
                                </th>
                                <td>
                                    <input type="checkbox"
                                        name="volissam_no_indexing"
                                        id="volissam_no_indexing"
                                        <?php checked($volissam_hard ['no_indexing']); ?>>
                                    <p class="description">
                                        <?php echo esc_html__('Writes “Options -Indexes” into .htaccess to prevent directory browsing.', 'volixta-ssl-security-headers'); ?>
                                    </p>
                                </td>
                            </tr>

                            <tr>
                                <th>
                                    <label for="volissam_no_enum">
                                        <?php echo esc_html__('Block user enumeration', 'volixta-ssl-security-headers'); ?>
                                    </label>
                                </th>
                                <td>
                                    <input type="checkbox"
                                        name="volissam_no_enum"
                                        id="volissam_no_enum"
                                        <?php checked($volissam_hard ['no_enum']); ?>>
                                    <p class="description">
                                        <?php echo esc_html__('Blocks ?author=ID scans and hides /wp-json/wp/v2/users from visitors.', 'volixta-ssl-security-headers'); ?>
                                    </p>
                                </td>
                            </tr>
                        </tbody>
                    </table>

                    <button class="button button-primary" type="submit">
                        💾 <?php echo esc_html__('Save Hardening Settings', 'volixta-ssl-security-headers'); ?>
                    </button>
                </form>
            </section>



            <section class="volissam-panel">
                <h2><?php echo esc_html__('Security Headers', 'volixta-ssl-security-headers'); ?></h2>
                <p class="description">
                    <?php echo esc_html__('Apply or remove recommended security headers (HSTS, X-Frame-Options, etc.)', 'volixta-ssl-security-headers'); ?>
                </p>

                <div class="volissam-row">
                    <form method="post" class="volissam-actions" data-volissam-action="apply_headers_hsts">
                        <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                        <input type="hidden" name="volissam_action" value="apply_headers_hsts" />
                        <!-- Security headers -->
                        <button class="button button-primary volissam-confirm" type="submit" <?php echo $state['htHeaders'] ? 'disabled' : ''; ?>>
                            🛡️ <?php echo esc_html__('Apply Security Headers', 'volixta-ssl-security-headers'); ?>
                        </button>
                    </form>
                    <?php if ($state['htHeaders']): ?>
                        <form method="post" class="volissam-actions" data-volissam-action="remove_headers_hsts">
                            <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                            <input type="hidden" name="volissam_action" value="remove_headers_hsts" />
                            <button class="button button-secondary volissam-confirm" type="submit">
                                🗑️ <?php echo esc_html__('Remove Security Headers', 'volixta-ssl-security-headers'); ?>
                            </button>
                        </form>
                    <?php endif; ?>
                </div>

                <p>
                    📺 <?php echo esc_html__(
                            'Most external embeds (YouTube, emojis, Gravatar) work by default. Some headers may still block iframe usage or third-party media.',
                            'volixta-ssl-security-headers'
                        ); ?>
                </p>
                <ul style="margin-left:20px; list-style:disc;">
                    <li><?php echo esc_html__(
                            'X-Frame-Options = SAMEORIGIN prevents your site from being embedded in iframes on other domains. Disable it if you need to allow iframe integrations.',
                            'volixta-ssl-security-headers'
                        ); ?></li>
                    <li><?php echo esc_html__(
                            'Cross-Origin-Resource-Policy = cross-origin allows external media (like Gravatar, fonts, videos). Set it to same-origin if you want to block resources from other domains.',
                            'volixta-ssl-security-headers'
                        ); ?></li>
                    <li><?php echo esc_html__(
                            'Cross-Origin-Embedder-Policy = require-corp isolates your site. Use unsafe-none; report-to=\'default\' to allow external content like YouTube or emojis.',
                            'volixta-ssl-security-headers'
                        ); ?></li>
                </ul>
                <p style="margin-top:8px;">
                    👉 <?php echo esc_html__(
                            'Adjust these headers in the "Custom headers" table below, then click "Apply Security Headers" to re-apply them.',
                            'volixta-ssl-security-headers'
                        ); ?>
                </p>
                <p style="margin-top:4px; font-style:italic; color:#666;">
                    <?php echo esc_html__(
                        'Tip: If you rarely use external embeds, you can keep strict headers by default and only relax them when needed.',
                        'volixta-ssl-security-headers'
                    ); ?>
                </p>
            </section>

            <section class="volissam-panel">
                <h2><?php echo esc_html__('Custom headers (advanced)', 'volixta-ssl-security-headers'); ?></h2>
                <div class="volissam-warning">
                    <?php echo wp_kses_post(__('<strong>Warning:</strong> Incorrect values can break your site.', 'volixta-ssl-security-headers')); ?>
                </div>

                <!-- Save headers form -->
                <form method="post" class="volissam-headers-form" data-volissam-action="save_custom_headers">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                    <input type="hidden" name="volissam_action" value="save_custom_headers" />

                    <table class="widefat fixed striped">
                        <thead>
                            <tr>
                                <th><?php echo esc_html__('Header', 'volixta-ssl-security-headers'); ?></th>
                                <th><?php echo esc_html__('Enabled', 'volixta-ssl-security-headers'); ?></th>
                                <th><?php echo esc_html__('Value', 'volixta-ssl-security-headers'); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($volissam_cfg as $volissam_name => $volissam_row):
                                $volissam_key     = volissam_field_key($volissam_name);
                                $volissam_enabled = !empty($volissam_row['enabled']);
                                $volissam_value   = (string)($volissam_row['value'] ?? '');
                            ?>
                                <tr>
                                    <td><code><?php echo esc_html($volissam_name); ?></code></td>
                                    <td><input type="checkbox" name="enable_<?php echo esc_attr($volissam_key); ?>" <?php checked($volissam_enabled); ?> /></td>
                                    <td><input type="text" name="value_<?php echo esc_attr($volissam_key); ?>" value="<?php echo esc_attr($volissam_value); ?>" /></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <!-- Custom headers -->
                    <button class="button button-primary volissam-confirm" type="submit">
                        💾 <?php echo esc_html__('Save custom headers', 'volixta-ssl-security-headers'); ?>
                    </button>
                </form>

            </section>

            <!-- Reset headers form -->
            <section class="volissam-panel">
                <h2><?php echo esc_html__('Reset custom headers', 'volixta-ssl-security-headers'); ?></h2>
                <p class="description">
                    <?php echo esc_html__(
                        'Reset all custom header values to the recommended safe defaults. This only updates the stored settings; .htaccess is not changed until you click "Apply Security Headers".',
                        'volixta-ssl-security-headers'
                    ); ?>
                </p>

                <form method="post" class="volissam-actions" data-volissam-action="reset_headers_defaults">
                    <?php wp_nonce_field('volissam_action', 'volissam_nonce'); ?>
                    <input type="hidden" name="volissam_action" value="reset_headers_defaults" />
                    <!-- Reset headers -->
                    <button
                        class="button button-secondary volissam-confirm"
                        type="submit"
                        onclick="return confirm('<?php echo esc_js(__('Reset all custom headers to the default recommended values?', 'volixta-ssl-security-headers')); ?>');">
                        ♻️ <?php echo esc_html__('Reset to defaults', 'volixta-ssl-security-headers'); ?>
                    </button>
                </form>
            </section>



        <?php endif; ?>
    <?php endif; ?>
</div>