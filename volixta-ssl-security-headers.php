<?php

/**
 * Plugin Name: Volixta SSL & Security Headers
 * Description: Activate SSL/HTTPS, apply modern Security Headers (incl. HSTS), fix mixed content, file-permissions audit, — simple & safe.
 * Version: 1.1.2
 * Author: HELLO SITE LLC
 * Author URI: https://www.agence-hello-site.com/
 * Text Domain: volixta-ssl-security-headers
 * Domain Path: /languages
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Requires at least: 5.8
 * Tested up to: 6.9
 * Requires PHP: 7.4
 */

if (! defined('ABSPATH')) exit;

define('VOLISSAM_VERSION', '1.1.2');
define('VOLISSAM_MARKER', 'Volixta Security Headers');
define('VOLISSAM_REDIRECT_MARKER', 'Volixta HTTPS Redirect');
define('VOLISSAM_OPT_PHP_REDIRECT', 'volissam_php_redirect_enabled');
define('VOLISSAM_OPT_HEADERS', 'volissam_headers_options'); // stores custom header config (enabled/value)
define('VOLISSAM_OPT_MCF_LAST', 'volissam_mcf_last_scan'); // stocke le dernier résultat du scan
define('VOLISSAM_BAK_KEEP', 2); // garder les 3 plus récents

require_once plugin_dir_path(__FILE__) . 'includes/helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/fs-helpers.php';
require_once plugin_dir_path(__FILE__) . 'includes/security-hardening.php';



// Load Mixed Content Fixer only in admin area.
if (is_admin()) {
    $volissam_mcf_file = plugin_dir_path(__FILE__) . 'includes/mixed-content-fixer.php';

    if (file_exists($volissam_mcf_file)) {
        require_once $volissam_mcf_file; // Safe inclusion with plugin prefix.
    }
}


/**
 * Try to fetch SSL certificate details for the current host.
 * Returns null if not HTTPS, local, or if the cert can't be parsed.
 */
function volissam_get_ssl_info(): ?array
{
    if (!volissam_request_is_https()) return null;
    if (volissam_is_localhost())      return null;

    $host = volissam_current_host();
    if ($host === '') return null;

    $ctx = @stream_context_create(['ssl' => [
        'capture_peer_cert' => true,
        'SNI_enabled'       => true,
        'peer_name'         => $host,
        'verify_peer'       => false, // we only inspect; not verifying here
        'verify_peer_name'  => false,
    ]]);

    $conn = @stream_socket_client("ssl://{$host}:443", $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $ctx);
    if (!$conn) return null;

    $params = stream_context_get_params($conn);
    if (empty($params['options']['ssl']['peer_certificate'])) return null;

    $parsed = @openssl_x509_parse($params['options']['ssl']['peer_certificate']);
    if (!$parsed || !is_array($parsed)) return null;

    $now  = time();
    $from = (int)($parsed['validFrom_time_t'] ?? 0);
    $to   = (int)($parsed['validTo_time_t']   ?? 0);

    $issuerArr  = $parsed['issuer']  ?? [];
    $subjectArr = $parsed['subject'] ?? [];

    $issuer  = is_array($issuerArr)  ? implode(', ', array_map('strval', $issuerArr))  : (string)$issuerArr;
    $subject = is_array($subjectArr) ? implode(', ', array_map('strval', $subjectArr)) : (string)$subjectArr;

    $match = volissam_hostname_matches_cert($host, $parsed);

    return [
        'validFrom'       => $from,
        'validTo'         => $to,
        'daysRemaining'   => ($to > $now) ? (int) floor(($to - $now) / 86400) : -1,
        'isCurrentlyValid' => ($now >= $from && $now <= $to),
        'hostnameMatch'   => $match,
        'issuer'          => $issuer,
        'subject'         => $subject,
    ];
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
    // Teste vraiment l’URL publique, sans auth.
    $url  = home_url('/wp-json/wp/v2/users?per_page=1&_fields=id');
    $args = [
        'timeout'     => 5,
        'redirection' => 2,
        'headers'     => ['Accept' => 'application/json'],
        // 'sslverify' => false, // inutile sauf environnements très exotiques
    ];
    $res = wp_remote_get($url, $args);

    if (!is_wp_error($res)) {
        $code = (int) wp_remote_retrieve_response_code($res);

        // 401/403/404 => non listable publiquement
        if (in_array($code, [401, 403, 404], true)) {
            return false;
        }

        if ($code === 200) {
            $body = wp_remote_retrieve_body($res);
            $json = json_decode($body, true);

            // Si c'est un tableau d'objets utilisateurs => public
            if (is_array($json) && isset($json[0]) && is_array($json[0]) && array_key_exists('id', $json[0])) {
                return true;
            }

            // Certaines réponses 200 peuvent être des erreurs JSON stylées : on reste prudent
            if (is_array($json) && isset($json['code'])) {
                return false;
            }

            // Cas ambigu mais 200: on considère public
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
add_action('send_headers', function () {
    $is_nginx = volissam_server_is_nginx();
    $has_ht_block = !empty(volissam_extract_block(VOLISSAM_MARKER));

    if (!$is_nginx && $has_ht_block) return;

    $cfg = volissam_get_headers_config();
    $https = volissam_request_is_https();

    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;

        $val = (string) ($row['value'] ?? '');
        if ($val === '') continue;

        // 🚫 Skip HSTS if no HTTPS
        if ($name === 'Strict-Transport-Security' && !$https) continue;

        // 🚫 Skip CSP upgrade if site not fully on HTTPS
        if ($name === 'Content-Security-Policy' && !$https) continue;

        header($name . ': ' . $val, true);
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

function volissam_backup_htaccess(): ?string
{
    $file = volissam_htaccess_path();
    if (!volissam_fs_exists($file)) return null;

    $backup = $file . '.bak-' . gmdate('Ymd-His');

    if (! volissam_fs_copy($file, $backup)) {
        return null;
    }

    // Nettoyage des vieux backups (.bak-*)
    $keep = (int) (defined('VOLISSAM_BAK_KEEP') ? VOLISSAM_BAK_KEEP : 1);
    $dir  = dirname($file);
    $base = basename($file) . '.bak-';

    $fs = volissam_fs();
    $backups = [];

    if ($fs) {
        // Liste via WP_Filesystem
        $list = $fs->dirlist($dir, false, true);
        if (is_array($list)) {
            foreach ($list as $name => $entry) {
                if ($entry['type'] === 'f' && strpos($name, $base) === 0) {
                    $backups[] = $dir . '/' . $name;
                }
            }
        }
    } else {
        // Fallback natif
        $backups = glob($file . '.bak-*') ?: [];
    }

    if (!empty($backups)) {
        // Trie DESC (le plus récent d’abord)
        rsort($backups, SORT_STRING);
        $to_delete = array_slice($backups, $keep);
        foreach ($to_delete as $old) {
            // sécurité: ne supprime que les fichiers commençant par le même pattern
            if (strpos(basename($old), $base) === 0) {
                volissam_fs_delete($old);
            }
        }
    }

    return $backup;
}

function volissam_write_block(string $marker, array $lines): bool
{
    if (!volissam_can_write_htaccess_here()) {
        volissam_set_last_error('Multisite: only main site may write .htaccess.');
        return false;
    }

    $file = volissam_htaccess_path();
    if (! function_exists('insert_with_markers')) require_once ABSPATH . 'wp-admin/includes/misc.php';

    // Créer le fichier si absent
    if (! volissam_fs_exists($file)) {
        $dir = dirname($file);
        if (! is_dir($dir) || ! volissam_fs_is_writable($dir)) {
            volissam_set_last_error(".htaccess path not writable: " . $file);
            return false;
        }
        if (! volissam_fs_put_contents($file, "")) {
            volissam_set_last_error("Cannot create .htaccess at: " . $file);
            return false;
        }
    }

    // Vérifier si on peut écrire
    if (! volissam_fs_is_writable($file)) {
        volissam_set_last_error(".htaccess not writable: " . $file);
        return false;
    }

    // Sauvegarde puis insertion
    volissam_backup_htaccess();
    insert_with_markers($file, $marker, $lines);

    // Vérification simple
    $written = volissam_extract_block($marker);
    $ok = !empty($written);

    if (!$ok) {
        $srv = function_exists('volissam_server_software') ? volissam_server_software() : volissam_server_value('SERVER_SOFTWARE');
        if ($srv === '') $srv = 'unknown';
        volissam_set_last_error(sprintf('Failed to verify write to .htaccess (%s). Server: %s.', $file, $srv));
    }
    return $ok;
}




function volissam_remove_block(string $marker): bool
{
    if (!volissam_can_write_htaccess_here()) {
        volissam_set_last_error('Multisite: only main site may modify .htaccess.');
        return false;
    }
    $file = volissam_htaccess_path();
    if (! function_exists('insert_with_markers')) require_once ABSPATH . 'wp-admin/includes/misc.php';

    if (! volissam_fs_exists($file)) return true;
    if (! volissam_fs_is_writable($file)) {
        volissam_set_last_error(".htaccess not writable for removal: " . $file);
        return false;
    }

    volissam_backup_htaccess();
    insert_with_markers($file, $marker, []);

    $left = volissam_extract_block($marker);
    if (! empty($left)) {
        volissam_set_last_error("Failed to remove marker [$marker] from .htaccess.");
        return false;
    }
    return true;
}


function volissam_extract_block(string $marker): array
{
    $file = volissam_htaccess_path();
    if (! function_exists('extract_from_markers')) require_once ABSPATH . 'wp-admin/includes/misc.php';
    if (! volissam_fs_exists($file) || ! is_readable($file)) return [];
    return extract_from_markers($file, $marker);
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
        'Strict-Transport-Security'                 => ['enabled' => true,  'value' => 'max-age=63072000; includeSubDomains'],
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
        // Allow complex directives (CSP), but still sanitize
        $value   = isset($input["value_$key"]) ? wp_kses_post(trim((string)$input["value_$key"])) : $def['value'];
        $out[$name] = ['enabled' => $enabled, 'value' => $value];
    }
    return $out;
}
function volissam_build_headers_from_config(array $cfg): array
{
    $lines = ['<IfModule mod_headers.c>'];
    $https = volissam_request_is_https();

    foreach ($cfg as $name => $row) {
        if (empty($row['enabled'])) continue;

        // Defense in depth: skip HSTS if not on HTTPS
        if ($name === 'Strict-Transport-Security' && ! $https) {
            continue;
        }

        $val     = (string) $row['value'];
        $lines[] = 'Header set ' . $name . ' "' . addcslashes($val, '"') . '"';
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
        if ($val === '') continue;
        $lines[] = 'add_header ' . $name . ' "' . addcslashes($val, '"') . "\" always;";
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
    return [
        '<IfModule mod_rewrite.c>',
        'RewriteEngine On',
        'RewriteCond %{HTTPS} !=on [NC]',
        'RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/',
        'RewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]',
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

        $host = volissam_current_host();

        // nouveau :
        $uri  = volissam_server_value('REQUEST_URI');
        if ($uri === '') $uri = '/';

        if ($host) {
            wp_safe_redirect('https://' . $host . $uri, 301);
            exit;
        }
    }, 0);
    return;
}

/** -----------------------------
 * Admin assets (CSS/JS)
 * ----------------------------- */
add_action('admin_enqueue_scripts', function () {
    $screen = get_current_screen();
    if (!$screen) {
        return;
    }

    // Load assets on all plugin pages (top-level + submenus)
    if (strpos($screen->id, 'volixta-ssl-security-headers') === false) {
        return;
    }

    // CSS
    wp_register_style('volissam-admin', plugins_url('assets/css/admin.css', __FILE__), [], VOLISSAM_VERSION);
    wp_enqueue_style('volissam-admin');

    // JS
    wp_register_script(
        'volissam-admin',
        plugins_url('assets/js/admin.js', __FILE__),
        ['wp-i18n'],
        VOLISSAM_VERSION,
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
        'htaccessHeaders'  => !empty(volissam_extract_block(VOLISSAM_MARKER)),
        'htaccessRedirect' => !empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER)),
        'canHtaccess'      => volissam_can_htaccess_redirect()[0],
        'phpAvail'         => volissam_php_fallback_available()[0],
        'mcf'              => $mcf_last,
        'isNginx'          => volissam_server_is_nginx(),
        'isApache'         => volissam_server_is_apache(),
        'serverSig'        => volissam_server_signature(),
        'nonce'            => wp_create_nonce('volissam_action'),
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
        __('Pro Version', 'volixta-ssl-security-headers'),
        __('⚡ Pro Version', 'volixta-ssl-security-headers'),
        'manage_options',
        'volixta-ssl-security-headers-pro',
        'volissam_render_pro_page'
    );

    // sous-menu : Auteur
    add_submenu_page(
        'volixta-ssl-security-headers',
        __('About the Author', 'volixta-ssl-security-headers'),
        __('👤 Author', 'volixta-ssl-security-headers'),
        'manage_options',
        'volixta-ssl-security-headers-author',
        'volissam_render_author_page'
    );
});

// Pro Page
function volissam_render_pro_page()
{ ?>
    <div class="wrap volissam-wrap">

        <section class="volissam-panel">
            <h1>
                ⚡ Volixta Security Suite
                <small><?php echo esc_html__('(Pro version of Volixta SSL & Security Headers)', 'volixta-ssl-security-headers'); ?></small>
            </h1>
            <p>
                <?php echo esc_html__('The Pro version is an optional upgrade offering additional tools for developers and advanced site owners. It is not required for this plugin to work.', 'volixta-ssl-security-headers'); ?>
            </p>
        </section>

        <section class="volissam-panel">
            <h2><?php echo esc_html__('Available in Pro', 'volixta-ssl-security-headers'); ?></h2>
            <ul>
                <li>🔒 <?php echo esc_html__('Advanced security hardening options', 'volixta-ssl-security-headers'); ?></li>
                <li>📂 <?php echo esc_html__('File permissions audit & automated fixes', 'volixta-ssl-security-headers'); ?></li>
                <li>📊 <?php echo esc_html__('Extra security reports & diagnostics', 'volixta-ssl-security-headers'); ?></li>
                <li>⏱️ <?php echo esc_html__('Priority support & updates', 'volixta-ssl-security-headers'); ?></li>
            </ul>
        </section>

        <section class="volissam-panel">
            <p>
                <?php echo esc_html__(
                    'Looking for advanced tools, more hardening features, and developer options?',
                    'volixta-ssl-security-headers'
                ); ?>
            </p>
            <p>
                👉 <a href="https://volixta.com/volixta-security-suite/" target="_blank" rel="noopener noreferrer">
                    <?php echo esc_html__(
                        'Learn more about Volixta Security Suite (optional Pro upgrade)',
                        'volixta-ssl-security-headers'
                    ); ?>
                </a>
            </p>

        </section>

        <section class="volissam-panel">
            <div class="volissam-banner">
                <img src="<?php echo esc_url(plugins_url('assets/img/background-logo.png', __FILE__)); ?>"
                    alt="<?php echo esc_attr__('Volixta Banner', 'volixta-ssl-security-headers'); ?>"
                    style="max-width:100%; height:auto; border-radius:6px;" />
            </div>
        </section>

    </div>
<?php }


// Author Page
function volissam_render_author_page()
{ ?>
    <div class="wrap volissam-wrap">

        <section class="volissam-panel">
            <h1>👤 <?php echo esc_html__('About the Author', 'volixta-ssl-security-headers'); ?></h1>
            <p>
                <?php
                echo esc_html__(
                    'Developed and maintained by',
                    'volixta-ssl-security-headers'
                );
                ?>
                HELLO SITE LLC —
                <?php
                echo esc_html__(
                    'a software company focused on building secure, reliable, and user-friendly WordPress tools.',
                    'volixta-ssl-security-headers'
                );
                ?>
            </p>
        </section>

        <section class="volissam-panel">
            <h2><?php echo esc_html__('Our other plugins', 'volixta-ssl-security-headers'); ?></h2>
            <ul>
                <li>📅 <a href="https://volixta.com" target="_blank" rel="noopener noreferrer">
                        Volixta Booking Plugin</a> —
                    <?php echo esc_html__('an advanced appointment & booking solution for WordPress.', 'volixta-ssl-security-headers'); ?>
                </li>
            </ul>
        </section>

        <section class="volissam-panel">
            <h2><?php echo esc_html__('Connect with us', 'volixta-ssl-security-headers'); ?></h2>
            <ul>
                <li>🌐 <a href="https://volixta.com/" target="_blank" rel="noopener noreferrer">
                        <?php echo esc_html__('Official Website', 'volixta-ssl-security-headers'); ?></a></li>
            </ul>
        </section>

    </div>
<?php }



add_action('admin_init', function () {
    if (! current_user_can('manage_options')) return;

    // Save custom headers (does not apply to .htaccess yet)
    if (isset($_POST['volissam_action']) && $_POST['volissam_action'] === 'save_custom_headers') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        $cfg = volissam_sanitize_headers_config(wp_unslash($_POST));

        update_option(VOLISSAM_OPT_HEADERS, $cfg, false);
        wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'headers_saved', menu_page_url('volixta-ssl-security-headers', false))));
        exit;
    }


    // Reset headers to defaults
    if (isset($_POST['volissam_action']) && $_POST['volissam_action'] === 'reset_headers_defaults') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        // Always reset to a clean copy of defaults
        delete_option(VOLISSAM_OPT_HEADERS);
        update_option(VOLISSAM_OPT_HEADERS, volissam_default_headers_config(), false);

        wp_safe_redirect(add_query_arg('msg', 'headers_reset', menu_page_url('volixta-ssl-security-headers', false)));
        exit;
    }


    // --- Scan Mixed Content (read-only)
    if (isset($_POST['volissam_action']) && $_POST['volissam_action'] === 'scan_mixed') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (function_exists('wp_raise_memory_limit')) wp_raise_memory_limit('admin');
        volissam_maybe_extend_time(300);

        $res = volissam_mcf_scan();

        // ✅ mémorise le dernier scan
        update_option(VOLISSAM_OPT_MCF_LAST, [
            'posts'    => (int) $res['posts'],
            'postmeta' => (int) $res['postmeta'],
            'options'  => (int) $res['options'],
            'total'    => (int) $res['total'],
            'ts'       => time(),
        ], false);

        volissam_set_flash('success', sprintf(
            /* translators: 1: number of posts, 2: number of post meta entries, 3: number of options, 4: total items */
            esc_html__('Scan complete. Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
            (int)$res['posts'],
            (int)$res['postmeta'],
            (int)$res['options'],
            (int)$res['total']
        ));
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }

    // --- Fix Mixed Content
    if (isset($_POST['volissam_action']) && $_POST['volissam_action'] === 'fix_mixed') {
        check_admin_referer('volissam_action', 'volissam_nonce');

        if (volissam_is_localhost() || ! volissam_has_valid_ssl()) {
            volissam_set_flash('error', esc_html__('Fix denied: requires a valid public SSL and is not allowed in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        // 🔒 Empêche un fix si le dernier scan n’a rien trouvé
        $last = get_option(VOLISSAM_OPT_MCF_LAST, ['total' => 0]);
        if (empty($last['total'])) {
            volissam_set_flash('warning', esc_html__('No mixed content found in the last scan. Run a scan before fixing.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        if (function_exists('wp_raise_memory_limit')) wp_raise_memory_limit('admin');
        volissam_maybe_extend_time(300);

        $res = volissam_mcf_fix();

        // ♻️ Remet l’état à zéro après correction
        update_option(VOLISSAM_OPT_MCF_LAST, [
            'posts' => 0,
            'postmeta' => 0,
            'options' => 0,
            'total' => 0,
            'ts' => time(),
        ], false);

        volissam_set_flash('success', sprintf(
            /* translators: 1: number of posts fixed, 2: number of post meta fixed, 3: number of options fixed, 4: total items fixed */
            esc_html__('Mixed content fixed. Updated — Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
            (int)$res['posts'],
            (int)$res['postmeta'],
            (int)$res['options'],
            (int)$res['total']
        ));
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    // The rest of actions
    if (empty($_POST['volissam_action'])) return;
    check_admin_referer('volissam_action', 'volissam_nonce');
    $action = sanitize_text_field(wp_unslash($_POST['volissam_action']));

    if ($action === 'activate_wp_ssl') {
        $allowed = volissam_has_valid_ssl() || volissam_is_localhost();
        if ($allowed) {
            $home    = get_option('home');
            $siteurl = get_option('siteurl');
            $h2 = preg_replace('#^http://#i', 'https://', $home);
            $s2 = preg_replace('#^http://#i', 'https://', $siteurl);
            if ($h2 !== $home) update_option('home', $h2);
            if ($s2 !== $siteurl) update_option('siteurl', $s2);
            wp_safe_redirect(esc_url_raw(add_query_arg('msg', 'wp_ssl_ok', menu_page_url('volixta-ssl-security-headers', false))));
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
        if (!volissam_can_write_htaccess_here()) {
            volissam_set_flash('error', __('Multisite: only the main site can modify .htaccess.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }
        if (volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Not allowed in local mode.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }
        if (! volissam_has_valid_ssl() && ! volissam_is_localhost()) {
            volissam_set_flash('error', __('❌ Denied: no valid public SSL.', 'volixta-ssl-security-headers'));
            wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
            exit;
        }

        // 1) Récupère la config d’en-têtes
        $cfg = volissam_get_headers_config();

        // 3) Construction puis écriture dans .htaccess
        $lines = volissam_build_headers_from_config($cfg);
        $ok    = volissam_write_block(VOLISSAM_MARKER, $lines);

        if ($ok) {
            volissam_set_flash('success', __('✅ Security Headers applied (backup created).', 'volixta-ssl-security-headers'));
        } else {
            $err = volissam_pop_last_error();
            volissam_set_flash('error', __('❌ Failed writing headers (permissions?).', 'volixta-ssl-security-headers') . ($err ? ' — ' . $err : ''));
        }
        wp_safe_redirect(menu_page_url('volixta-ssl-security-headers', false));
        exit;
    }


    if ($action === 'remove_headers_hsts') {
        $ok = volissam_remove_block(VOLISSAM_MARKER);
        if ($ok) {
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
        'htHeaders'      => ! empty(volissam_extract_block(VOLISSAM_MARKER)),
        'htRedirect'     => ! empty(volissam_extract_block(VOLISSAM_REDIRECT_MARKER)),
        'headersConfig'  => volissam_get_headers_config(),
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
        'headers_reset'        => ['success', __('✅ All headers have been reset to safe default values. 
They are stored in the plugin settings but will only take effect after you click', 'volixta-ssl-security-headers')],

        // Mixed content (utilise les entiers déjà lus et castés)
        'scan_ok' => [
            'success',
            sprintf(
                /* translators: 1: Number of posts scanned, 2: Number of post meta entries scanned, 3: Number of options scanned, 4: Total number of items scanned */
                esc_html__('Scan complete. Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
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
                esc_html__('Mixed content fixed. Updated — Posts: %1$s, Post Meta: %2$s, Options: %3$s. Total: %4$s.', 'volixta-ssl-security-headers'),
                (int) $fix_posts,
                (int) $fix_meta,
                (int) $fix_opts,
                (int) $fix_total
            ),
        ],
        'fix_denied' => ['error', esc_html__('Fix denied: requires a valid public SSL and is not allowed in local mode.', 'volixta-ssl-security-headers')],
    ];

    $state['mcf'] = get_option(VOLISSAM_OPT_MCF_LAST, ['posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0, 'ts' => 0]);
    $state['restUsersPublic'] = volissam_rest_users_publicly_listable();

    // 1) Priorité au flash (actions récentes via POST + redirect)
    $flash = volissam_get_flash();
    if ($flash && isset($flash['type'], $flash['text'])) {
        $type = in_array($flash['type'], ['success', 'error', 'warning', 'info'], true) ? $flash['type'] : 'info';
        $state['notice'] = [$type, $flash['text']];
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


/** -----------------------------
 * Deactivation: reset everything
 * ----------------------------- */
function volissam_deactivate_plugin()
{
    volissam_remove_block(VOLISSAM_REDIRECT_MARKER);
    volissam_remove_block(VOLISSAM_MARKER);
    delete_option(VOLISSAM_OPT_PHP_REDIRECT);
    // keep custom config in DB to not lose user edits; if you want to wipe it too, uncomment:
    // delete_option( VOLISSAM_OPT_HEADERS );
}
register_deactivation_hook(__FILE__, 'volissam_deactivate_plugin');
