<?php
if (!defined('ABSPATH')) exit;

const VOLISSAM_OPT_MCF_DEEP = 'volissam_mcf_deep_scan';
const VOLISSAM_OPT_MCF_DEEP_IGNORED = 'volissam_mcf_deep_ignored';

function volissam_mcf_deep_default_state(): array {
    return [
        'status' => 'idle',
        'phase' => 'idle',
        'progress' => 0,
        'message' => __('Ready to scan.', 'volixta-ssl-security-headers'),
        'started_at' => 0,
        'updated_at' => 0,
        'pages' => [],
        'page_index' => 0,
        'resources' => [],
        'resource_index' => 0,
        'cssjs' => [],
        'cssjs_index' => 0,
        'db_offset' => 0,
        'meta_offset' => 0,
        'issues' => [],
        'truncated' => false,
        'truncation_reasons' => [],
        'stats' => [
            'pages_checked' => 0,
            'resources_checked' => 0,
            'cssjs_checked' => 0,
            'posts_checked' => 0,
            'postmeta_checked' => 0,
            'widgets_checked' => 0,
            'issues' => 0,
        ],
    ];
}


function volissam_mcf_deep_acquire_lock(): bool {
    $key = 'volissam_mcf_deep_tick_lock';
    $now = time();
    $token = wp_generate_password(24, false, false);
    $lock = ['token' => $token, 'ts' => $now];

    if (add_option($key, $lock, '', false)) {
        $GLOBALS['volissam_mcf_deep_lock_token'] = $token;
        return true;
    }

    $existing = get_option($key, false);
    // Version 1.3.4 stored a plain timestamp; accept it only for stale-lock recovery.
    $existing_ts = is_array($existing) ? (int)($existing['ts'] ?? 0) : (int)$existing;
    if ($existing_ts > 0 && ($now - $existing_ts) <= 30) return false;

    if ($existing === false
        || !function_exists('volissam_delete_option_if_value')
        || !volissam_delete_option_if_value($key, $existing)
        || !add_option($key, $lock, '', false)) {
        return false;
    }

    $GLOBALS['volissam_mcf_deep_lock_token'] = $token;
    return true;
}

function volissam_mcf_deep_release_lock(): void {
    $key = 'volissam_mcf_deep_tick_lock';
    $token = isset($GLOBALS['volissam_mcf_deep_lock_token']) ? (string)$GLOBALS['volissam_mcf_deep_lock_token'] : '';
    if ($token === '') return;

    $existing = get_option($key, false);
    if (is_array($existing)
        && isset($existing['token'])
        && hash_equals((string)$existing['token'], $token)
        && function_exists('volissam_delete_option_if_value')) {
        volissam_delete_option_if_value($key, $existing);
    }
    unset($GLOBALS['volissam_mcf_deep_lock_token']);
}

function volissam_mcf_deep_get_state(): array {
    $state = get_option(VOLISSAM_OPT_MCF_DEEP, []);
    return is_array($state) ? array_replace_recursive(volissam_mcf_deep_default_state(), $state) : volissam_mcf_deep_default_state();
}

function volissam_mcf_deep_save_state(array $state): void {
    $state['updated_at'] = time();
    // Keep scan state bounded and explicitly report partial coverage.
    if (count($state['issues'] ?? []) > 250) {
        $state['truncated'] = true;
        $state['truncation_reasons']['issues'] = true;
        $state['issues'] = array_slice($state['issues'], 0, 250);
    }
    if (count($state['resources'] ?? []) > 1000) {
        $state['truncated'] = true;
        $state['truncation_reasons']['resources'] = true;
        $state['resources'] = array_slice($state['resources'], 0, 1000);
    }
    if (count($state['cssjs'] ?? []) > 250) {
        $state['truncated'] = true;
        $state['truncation_reasons']['cssjs'] = true;
        $state['cssjs'] = array_slice($state['cssjs'], 0, 250);
    }
    update_option(VOLISSAM_OPT_MCF_DEEP, $state, false);
}

function volissam_mcf_deep_is_public_http_url(string $url): bool {
    $parts = wp_parse_url($url);
    if (!$parts || empty($parts['scheme']) || empty($parts['host'])) return false;
    $scheme = strtolower((string)$parts['scheme']);
    if (!in_array($scheme, ['http', 'https'], true)) return false;
    $host = strtolower(rtrim((string)$parts['host'], '.'));
    if ($host === 'localhost' || substr($host, -6) === '.local') return false;
    if (! empty($parts['user']) || ! empty($parts['pass'])) return false;
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return function_exists('volissam_ip_is_public_routable') && volissam_ip_is_public_routable($host);
    }
    if (! preg_match('/^[a-z0-9.-]+$/i', $host)) return false;
    return function_exists('volissam_resolve_public_ips') && ! empty(volissam_resolve_public_ips($host));
}

function volissam_mcf_deep_resolve_relative_url(string $url, string $base): string {
    $base_parts = wp_parse_url($base);
    if (!$base_parts || empty($base_parts['host'])) return '';

    $scheme = strtolower((string)($base_parts['scheme'] ?? 'https'));
    if (!in_array($scheme, ['http', 'https'], true)) $scheme = 'https';
    $host = (string)$base_parts['host'];
    $port = !empty($base_parts['port']) ? ':' . (int)$base_parts['port'] : '';

    $fragment = '';
    $query = '';
    $path = $url;
    if (($hash_pos = strpos($path, '#')) !== false) {
        $fragment = substr($path, $hash_pos);
        $path = substr($path, 0, $hash_pos);
    }
    if (($query_pos = strpos($path, '?')) !== false) {
        $query = substr($path, $query_pos);
        $path = substr($path, 0, $query_pos);
    }

    if (strpos($path, '/') === 0) {
        $combined = $path;
    } else {
        $base_path = (string)($base_parts['path'] ?? '/');
        $base_dir = preg_replace('#/[^/]*$#', '/', $base_path);
        if (!is_string($base_dir) || $base_dir === '') $base_dir = '/';
        $combined = $base_dir . $path;
    }

    $segments = [];
    foreach (explode('/', $combined) as $segment) {
        if ($segment === '' || $segment === '.') continue;
        if ($segment === '..') {
            array_pop($segments);
            continue;
        }
        $segments[] = $segment;
    }
    $normalized_path = '/' . implode('/', $segments);
    return esc_url_raw($scheme . '://' . $host . $port . $normalized_path . $query . $fragment);
}

function volissam_mcf_deep_normalize_url(string $url, string $base = ''): string {
    $url = html_entity_decode(trim($url), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $url = trim($url, "\"'()<> " );
    if ($url === '' || strpos($url, 'data:') === 0 || strpos($url, 'blob:') === 0 || strpos($url, 'javascript:') === 0 || strpos($url, 'mailto:') === 0) return '';

    // A value such as http://../fonts/file.woff is not a valid remote URL.
    // Treat it as the relative path the stylesheet most likely intended.
    if (preg_match('#^https?://((?:\.\.?/)+.+)$#i', $url, $m)) {
        return $base ? volissam_mcf_deep_resolve_relative_url((string)$m[1], $base) : '';
    }

    if (strpos($url, '//') === 0) {
        $scheme = wp_parse_url($base ?: home_url('/'), PHP_URL_SCHEME) ?: 'https';
        $url = $scheme . ':' . $url;
    } elseif ($base && !preg_match('#^[a-z][a-z0-9+.-]*:#i', $url)) {
        // Correctly resolve /path, ./path and ../path against the page/CSS/JS URL.
        return volissam_mcf_deep_resolve_relative_url($url, $base);
    }
    return esc_url_raw($url);
}

function volissam_mcf_deep_is_safe_nonresource_url(string $url): bool {
    $url = strtolower(trim(html_entity_decode($url, ENT_QUOTES | ENT_HTML5, 'UTF-8')));
    $url = rtrim($url, '/');

    // XFN profile URI is metadata, not a browser-loaded mixed-content resource.
    if ($url === 'http://gmpg.org/xfn/11') return true;

    return false;
}

function volissam_mcf_deep_extract_urls(string $content, string $base, string $context = 'html'): array {
    $out = [];
    $add = static function (string $raw) use (&$out, $base): void {
        $raw = str_replace('\\/', '/', $raw);
        if (volissam_mcf_deep_is_safe_nonresource_url($raw)) return;
        $u = volissam_mcf_deep_normalize_url($raw, $base);
        if ($u && !volissam_mcf_deep_is_safe_nonresource_url($u)) $out[$u] = true;
    };

    if ($context === 'asset') {
        // CSS/JS source: url(...) references and explicit absolute HTTP(S) strings can be runtime resources.
        if (preg_match_all('/url\(\s*["\']?([^\)"\']+)["\']?\s*\)/i', $content, $m)) {
            foreach ($m[1] as $raw) $add((string)$raw);
        }
        if (preg_match_all('/https?:\\?\/\\?\/[^\s"\'< >\)]+/ix', $content, $m)) {
            foreach ($m[0] as $raw) $add((string)$raw);
        }
        return array_keys($out);
    }

    // HTML: only collect attributes that can cause the browser/page scripts to fetch a resource.
    // Deliberately do NOT scan generic href="...": normal anchors, canonical links and rel=profile
    // are navigation/metadata and are not mixed content.
    if (preg_match_all('/\b(?:src|poster|data-src|data-lazy-src)\s*=\s*["\']([^"\']+)["\']/i', $content, $m)) {
        foreach ($m[1] as $raw) $add((string)$raw);
    }

    if (preg_match_all('/\bsrcset\s*=\s*["\']([^"\']+)["\']/i', $content, $m)) {
        foreach ($m[1] as $rawset) {
            foreach (explode(',', (string)$rawset) as $candidate) {
                $candidate = trim(preg_replace('/\s+\d+(?:\.\d+)?[wx]\s*$/i', '', trim($candidate)));
                if ($candidate !== '') $add($candidate);
            }
        }
    }

    // Stylesheets, preload/modulepreload resources, icons and manifests are fetched via <link href>.
    if (preg_match_all('/<link\b[^>]*>/i', $content, $links)) {
        foreach ($links[0] as $tag) {
            if (!preg_match('/\brel\s*=\s*["\']([^"\']+)["\']/i', $tag, $rm)) continue;
            $rels = preg_split('/\s+/', strtolower(trim((string)$rm[1]))) ?: [];
            if (!array_intersect($rels, ['stylesheet', 'preload', 'modulepreload', 'icon', 'manifest'])) continue;
            if (preg_match('/\bhref\s*=\s*["\']([^"\']+)["\']/i', $tag, $hm)) $add((string)$hm[1]);
        }
    }

    // <object data> can fetch active/passive content.
    if (preg_match_all('/<object\b[^>]*\bdata\s*=\s*["\']([^"\']+)["\'][^>]*>/i', $content, $m)) {
        foreach ($m[1] as $raw) $add((string)$raw);
    }

    // Inline CSS declarations can fetch resources through url(...).
    if (preg_match_all('/url\(\s*["\']?([^\)"\']+)["\']?\s*\)/i', $content, $m)) {
        foreach ($m[1] as $raw) $add((string)$raw);
    }

    return array_keys($out);
}

function volissam_mcf_deep_add_issue(array &$state, array $issue): void {
    $url = (string)($issue['url'] ?? '');
    $source = (string)($issue['source'] ?? '');
    if ($url === '' || volissam_mcf_deep_is_safe_nonresource_url($url)) return;
    $ignored = get_option(VOLISSAM_OPT_MCF_DEEP_IGNORED, []);
    if (is_array($ignored) && in_array($url, $ignored, true)) return;
    $key = md5(($issue['type'] ?? '') . '|' . $url . '|' . $source . '|' . ($issue['meta_key'] ?? '') . '|' . ($issue['widget_id'] ?? ''));
    foreach ($state['issues'] as $existing) {
        if (($existing['key'] ?? '') === $key) return;
    }
    $issue['key'] = $key;
    $state['issues'][] = $issue;
    $state['stats']['issues'] = count($state['issues']);
}

function volissam_mcf_deep_collect_pages(bool &$truncated = false): array {
    $pages = [home_url('/')];
    $types = get_post_types(['public' => true], 'names');
    unset($types['attachment']);
    if ($types) {
        $ids = get_posts([
            'post_type' => array_values($types),
            'post_status' => 'publish',
            'posts_per_page' => 61,
            'orderby' => 'modified',
            'order' => 'DESC',
            'fields' => 'ids',
            'no_found_rows' => true,
        ]);
        if (count($ids) > 60) {
            $truncated = true;
            $ids = array_slice($ids, 0, 60);
        }
        foreach ($ids as $id) {
            $url = get_permalink($id);
            if ($url) $pages[] = $url;
        }
    }
    return array_values(array_unique(array_filter($pages)));
}

function volissam_mcf_deep_fetch(string $url, int $timeout = 8) {
    if (!volissam_mcf_deep_is_public_http_url($url)) return new WP_Error('unsafe_url', __('Skipped a non-public or local URL.', 'volixta-ssl-security-headers'));
    return wp_safe_remote_get($url, [
        'timeout' => $timeout,
        'redirection' => 3,
        'limit_response_size' => 1024 * 1024,
        'headers' => ['User-Agent' => 'Volixta-Mixed-Content-Scanner/' . (defined('VOLISSAM_VERSION') ? VOLISSAM_VERSION : '1')],
        'sslverify' => true,
    ]);
}

function volissam_mcf_deep_https_candidate(string $url): string {
    return preg_replace('#^http://#i', 'https://', $url, 1);
}

function volissam_mcf_deep_https_available(string $url): bool {
    $https = volissam_mcf_deep_https_candidate($url);
    if ($https === $url || !volissam_mcf_deep_is_public_http_url($https)) return false;
    $cache_key = 'volissam_mcf_https_' . md5($https);
    $cached = get_transient($cache_key);
    if ($cached === '1') return true;
    if ($cached === '0') return false;

    $res = wp_safe_remote_head($https, [
        'timeout' => 4,
        'redirection' => 2,
        'sslverify' => true,
        'reject_unsafe_urls' => true,
        'limit_response_size' => 1,
    ]);
    if (is_wp_error($res)) return false;
    $code = (int)wp_remote_retrieve_response_code($res);
    if ($code >= 200 && $code < 400) { set_transient($cache_key, '1', 10 * MINUTE_IN_SECONDS); return true; }
    if (in_array($code, [403, 405], true)) {
        $res = volissam_mcf_deep_fetch($https, 6);
        if (!is_wp_error($res)) {
            $code = (int)wp_remote_retrieve_response_code($res);
            $ok = $code >= 200 && $code < 400;
            set_transient($cache_key, $ok ? '1' : '0', 10 * MINUTE_IN_SECONDS);
            return $ok;
        }
    }
    set_transient($cache_key, '0', 5 * MINUTE_IN_SECONDS);
    return false;
}

function volissam_mcf_deep_start(): array {
    $state = volissam_mcf_deep_default_state();
    $state['status'] = 'running';
    $state['phase'] = 'pages';
    $state['progress'] = 2;
    $state['message'] = __('Preparing public pages…', 'volixta-ssl-security-headers');
    $state['started_at'] = time();
    $pages_truncated = false;
    $state['pages'] = volissam_mcf_deep_collect_pages($pages_truncated);
    if ($pages_truncated) {
        $state['truncated'] = true;
        $state['truncation_reasons']['pages'] = true;
    }
    volissam_mcf_deep_save_state($state);
    return $state;
}

function volissam_mcf_deep_tick(): array {
    global $wpdb;
    $state = volissam_mcf_deep_get_state();
    if (($state['status'] ?? '') !== 'running') return $state;

    if ($state['phase'] === 'pages') {
        $batch = 3;
        $total = max(1, count($state['pages']));
        $done = 0;
        while ($done < $batch && $state['page_index'] < $total) {
            $url = $state['pages'][$state['page_index']++];
            $res = volissam_mcf_deep_fetch($url);
            if (!is_wp_error($res) && (int)wp_remote_retrieve_response_code($res) < 400) {
                $body = (string)wp_remote_retrieve_body($res);
                foreach (volissam_mcf_deep_extract_urls($body, $url) as $resource) {
                    if (strpos($resource, 'http://') === 0 || preg_match('/\.(css|js)(?:\?|$)/i', $resource)) {
                        $state['resources'][$resource] = ['url' => $resource, 'source' => $url];
                    }
                }
                $state['stats']['pages_checked']++;
            }
            $done++;
        }
        $state['progress'] = 5 + (int)round(25 * min(1, $state['page_index'] / $total));
        $state['message'] = sprintf(
            /* translators: 1: Number of public pages scanned so far. 2: Total number of public pages to scan. */
            __('Scanning public pages… %1$d of %2$d', 'volixta-ssl-security-headers'),
            min($state['page_index'], $total),
            $total
        );
        if ($state['page_index'] >= $total) {
            $state['resources'] = array_values($state['resources']);
            $state['phase'] = 'resources';
            $state['resource_index'] = 0;
            $state['message'] = __('Checking page resources…', 'volixta-ssl-security-headers');
        }
    } elseif ($state['phase'] === 'resources') {
        $batch = 8;
        $total = max(1, count($state['resources']));
        $done = 0;
        while ($done < $batch && $state['resource_index'] < count($state['resources'])) {
            $row = $state['resources'][$state['resource_index']++];
            $url = (string)$row['url'];
            $state['stats']['resources_checked']++;
            if (strpos($url, 'http://') === 0) {
                $available = volissam_mcf_deep_https_available($url);
                volissam_mcf_deep_add_issue($state, [
                    'type' => $available ? 'upgradeable' : 'blocked',
                    'url' => $url,
                    'https_url' => volissam_mcf_deep_https_candidate($url),
                    'https_available' => $available,
                    'source_type' => 'page',
                    'source' => (string)$row['source'],
                ]);
            }
            if (preg_match('/\.(css|js)(?:\?|$)/i', $url)) {
                $state['cssjs'][$url] = ['url' => $url, 'source' => (string)$row['source']];
            }
            $done++;
        }
        $state['progress'] = 30 + (int)round(20 * min(1, $state['resource_index'] / $total));
        $state['message'] = sprintf(
            /* translators: 1: Number of resources checked so far. 2: Total number of resources to check. */
            __('Checking resources… %1$d of %2$d', 'volixta-ssl-security-headers'),
            min($state['resource_index'], $total),
            count($state['resources'])
        );
        if ($state['resource_index'] >= count($state['resources'])) {
            $state['cssjs'] = array_values($state['cssjs']);
            $state['phase'] = 'cssjs';
            $state['cssjs_index'] = 0;
            $state['message'] = __('Inspecting stylesheets and scripts…', 'volixta-ssl-security-headers');
        }
    } elseif ($state['phase'] === 'cssjs') {
        $batch = 4;
        $total = max(1, count($state['cssjs']));
        $done = 0;
        while ($done < $batch && $state['cssjs_index'] < count($state['cssjs'])) {
            $row = $state['cssjs'][$state['cssjs_index']++];
            $url = (string)$row['url'];
            $res = volissam_mcf_deep_fetch($url, 6);
            if (!is_wp_error($res) && (int)wp_remote_retrieve_response_code($res) < 400) {
                $body = (string)wp_remote_retrieve_body($res);
                foreach (volissam_mcf_deep_extract_urls($body, $url, 'asset') as $embedded) {
                    if (strpos($embedded, 'http://') === 0) {
                        $available = volissam_mcf_deep_https_available($embedded);
                        volissam_mcf_deep_add_issue($state, [
                            'type' => $available ? 'upgradeable' : 'blocked',
                            'url' => $embedded,
                            'https_url' => volissam_mcf_deep_https_candidate($embedded),
                            'https_available' => $available,
                            'source_type' => preg_match('/\.css(?:\?|$)/i', $url) ? 'css' : 'javascript',
                            'source' => $url,
                        ]);
                    }
                }
                $state['stats']['cssjs_checked']++;
            }
            $done++;
        }
        $state['progress'] = 50 + (int)round(15 * min(1, $state['cssjs_index'] / $total));
        $state['message'] = sprintf(
            /* translators: 1: Number of CSS/JavaScript resources inspected so far. 2: Total number of CSS/JavaScript resources to inspect. */
            __('Inspecting CSS and JavaScript… %1$d of %2$d', 'volixta-ssl-security-headers'),
            min($state['cssjs_index'], $total),
            count($state['cssjs'])
        );
        if ($state['cssjs_index'] >= count($state['cssjs'])) {
            $state['phase'] = 'posts';
            $state['db_offset'] = 0;
            $state['message'] = __('Checking published WordPress content…', 'volixta-ssl-security-headers');
        }
    } elseif ($state['phase'] === 'posts') {
        $types = get_post_types(['public' => true], 'names');
        unset($types['attachment']);
        $types = array_values($types);
        if (!$types) $types = ['post', 'page'];
        $placeholders = implode(',', array_fill(0, count($types), '%s'));
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $sql = "SELECT ID, post_title, post_content FROM {$wpdb->posts} WHERE post_status='publish' AND post_type IN ($placeholders) AND ID > %d ORDER BY ID ASC LIMIT 40";
        $params = array_merge($types, [(int)$state['db_offset']]);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Intentional paged content scan; caching these transient scan batches would risk stale scan results.
        $rows = $wpdb->get_results($wpdb->prepare($sql, ...$params));
        if (!$rows) {
            $state['phase'] = 'postmeta';
            $state['meta_offset'] = 0;
        } else {
            foreach ($rows as $row) {
                $state['db_offset'] = (int)$row->ID;
                $state['stats']['posts_checked']++;
                foreach (volissam_mcf_deep_extract_urls((string)$row->post_content, get_permalink($row->ID)) as $url) {
                    if (strpos($url, 'http://') !== 0) continue;
                    $available = volissam_mcf_deep_https_available($url);
                    volissam_mcf_deep_add_issue($state, [
                        'type' => $available ? 'upgradeable' : 'blocked',
                        'url' => $url,
                        'https_url' => volissam_mcf_deep_https_candidate($url),
                        'https_available' => $available,
                        'source_type' => 'post',
                        'post_id' => (int)$row->ID,
                        'source' => sprintf('%s (#%d)', get_the_title($row->ID) ?: __('Untitled', 'volixta-ssl-security-headers'), $row->ID),
                        'edit_url' => get_edit_post_link($row->ID, 'raw'),
                    ]);
                }
            }
        }
        $state['progress'] = min(76, $state['progress'] + 4);
        $state['message'] = sprintf(
            /* translators: %d: Number of published posts reviewed by the mixed-content scan. */
            __('Checking published content… %d posts reviewed', 'volixta-ssl-security-headers'),
            (int) $state['stats']['posts_checked']
        );
    } elseif ($state['phase'] === 'postmeta') {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional paged metadata scan; results are one-use scan data and must reflect current database state.
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT pm.meta_id, pm.post_id, pm.meta_key, pm.meta_value FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID=pm.post_id WHERE pm.meta_id > %d AND p.post_status='publish' AND pm.meta_value LIKE %s ORDER BY pm.meta_id ASC LIMIT 100",
            (int)$state['meta_offset'], '%http://%'
        ));
        if (!$rows) {
            $state['phase'] = 'widgets';
        } else {
            foreach ($rows as $row) {
                $state['meta_offset'] = (int)$row->meta_id;
                $state['stats']['postmeta_checked']++;
                $safe_serialized = true;
                $value = function_exists('volissam_mcf_safe_maybe_unserialize')
                    ? volissam_mcf_safe_maybe_unserialize($row->meta_value, $safe_serialized)
                    : (string) $row->meta_value;
                // Unsafe object-bearing serialized data is scanned as raw text only;
                // it is never instantiated and the destructive fixer will skip it.
                $flat = ! $safe_serialized || is_scalar($value) ? (string)$value : wp_json_encode($value);
                foreach (volissam_mcf_deep_extract_urls((string)$flat, get_permalink($row->post_id)) as $url) {
                    if (strpos($url, 'http://') !== 0) continue;
                    $available = volissam_mcf_deep_https_available($url);
                    volissam_mcf_deep_add_issue($state, [
                        'type' => $available ? 'upgradeable' : 'blocked',
                        'url' => $url,
                        'https_url' => volissam_mcf_deep_https_candidate($url),
                        'https_available' => $available,
                        'source_type' => 'postmeta',
                        'unsafe_serialized' => ! $safe_serialized,
                        'post_id' => (int)$row->post_id,
                        // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- This is an output array key, not a database query predicate.
                        'meta_key' => (string)$row->meta_key,
                        'source' => sprintf('%s (#%d)', get_the_title($row->post_id) ?: __('Untitled', 'volixta-ssl-security-headers'), $row->post_id),
                        'edit_url' => get_edit_post_link($row->post_id, 'raw'),
                    ]);
                }
            }
        }
        $state['progress'] = min(88, max(78, $state['progress'] + 3));
        $state['message'] = sprintf(
            /* translators: %d: Number of post meta rows reviewed by the mixed-content scan. */
            __('Checking metadata… %d rows reviewed', 'volixta-ssl-security-headers'),
            (int) $state['stats']['postmeta_checked']
        );
    } elseif ($state['phase'] === 'widgets') {
        $sidebars = get_option('sidebars_widgets', []);
        if (! is_array($sidebars)) {
            $sidebars = [];
        } else {
            unset($sidebars['array_version']);
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- This is the WordPress core sidebars_widgets filter, not a plugin-defined hook.
            $sidebars = apply_filters('sidebars_widgets', $sidebars);
            if (! is_array($sidebars)) $sidebars = [];
        }
        $seen = 0;
        foreach ($sidebars as $widgets) {
            if (!is_array($widgets)) continue;
            foreach ($widgets as $widget_id) {
                $seen++;
                $type = preg_replace('/-\d+$/', '', $widget_id);
                $id = (int)preg_replace('/^.*-(\d+)$/', '$1', $widget_id);
                $opts = get_option('widget_' . $type, []);
                if (!is_array($opts) || empty($opts[$id])) continue;
                $flat = wp_json_encode($opts[$id]);
                foreach (volissam_mcf_deep_extract_urls((string)$flat, home_url('/')) as $url) {
                    if (strpos($url, 'http://') !== 0) continue;
                    $available = volissam_mcf_deep_https_available($url);
                    volissam_mcf_deep_add_issue($state, [
                        'type' => $available ? 'upgradeable' : 'blocked',
                        'url' => $url,
                        'https_url' => volissam_mcf_deep_https_candidate($url),
                        'https_available' => $available,
                        'source_type' => 'widget',
                        'widget_id' => (string)$widget_id,
                        'widget_type' => (string)$type,
                        'widget_number' => (int)$id,
                        'source' => $widget_id,
                    ]);
                }
            }
        }
        $state['stats']['widgets_checked'] = $seen;
        $state['phase'] = 'done';
        $state['status'] = 'complete';
        $state['progress'] = 100;
        $state['message'] = count($state['issues'])
            ? sprintf(
                /* translators: %d: Number of mixed-content issues found by the deep scan. */
                _n('%d mixed-content issue found.', '%d mixed-content issues found.', count($state['issues']), 'volixta-ssl-security-headers'),
                count($state['issues'])
            )
            : __('No mixed-content issues found in the scanned public content.', 'volixta-ssl-security-headers');
        if (! empty($state['truncated'])) {
            $state['message'] .= ' ' . __('Scan limits were reached, so these results cover only part of the site.', 'volixta-ssl-security-headers');
        }
    }

    volissam_mcf_deep_save_state($state);
    return $state;
}


function volissam_mcf_deep_media_candidate(string $url): bool {
    $path = (string)(wp_parse_url($url, PHP_URL_PATH) ?: '');
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    return in_array($ext, ['jpg','jpeg','png','gif','webp','avif','mp4','m4v','mov','webm','mp3','m4a','ogg','wav','pdf'], true);
}

function volissam_mcf_deep_persistent_source(array $issue): bool {
    return in_array((string)($issue['source_type'] ?? ''), ['post','postmeta','widget','css','javascript'], true);
}

function volissam_mcf_deep_fix_kind(array $issue): array {
    $url = (string)($issue['url'] ?? '');
    $source_type = (string)($issue['source_type'] ?? '');
    $source = (string)($issue['source'] ?? '');
    // A raw serialized postmeta value that contains an object is intentionally
    // scan-only. Calling get_post_meta() for an automatic fix would make
    // WordPress unserialize that object again.
    if ($source_type === 'postmeta' && ! empty($issue['unsafe_serialized'])) {
        return ['kind'=>'','label'=>'','replacement'=>'','fixable'=>false];
    }
    $file_fixable = in_array($source_type, ['css', 'javascript'], true) && volissam_mcf_deep_local_source_path($source) !== '';
    $persistent = volissam_mcf_deep_persistent_source($issue);

    if (preg_match('#^https?://(?:\.\.?/)+#i', $url)) {
        $replacement = preg_replace('#^https?://#i', '', $url);
        return [
            'kind' => 'repair_relative',
            'label' => __('Repair URL', 'volixta-ssl-security-headers'),
            'replacement' => (string)$replacement,
            'fixable' => $file_fixable,
        ];
    }

    if (!empty($issue['https_available']) && !empty($issue['https_url'])) {
        return [
            'kind' => 'upgrade_https',
            'label' => __('Upgrade to HTTPS', 'volixta-ssl-security-headers'),
            'replacement' => (string)$issue['https_url'],
            'fixable' => $persistent,
        ];
    }

    if ($persistent && volissam_mcf_deep_media_candidate($url)) {
        return [
            'kind' => 'localize_media',
            'label' => __('Import Secure Copy', 'volixta-ssl-security-headers'),
            'replacement' => '',
            'fixable' => true,
        ];
    }

    return ['kind'=>'','label'=>'','replacement'=>'','fixable'=>false];
}

function volissam_mcf_deep_local_source_path(string $source): string {
    if ($source === '') return '';
    $clean_source = preg_replace('/[?#].*$/', '', $source);
    $content_url = rtrim(content_url('/'), '/');
    if (strpos($clean_source, $content_url . '/') !== 0) return '';
    $relative = ltrim(substr($clean_source, strlen($content_url)), '/');
    if ($relative === '' || strpos($relative, '..') !== false) return '';
    $candidate = trailingslashit(WP_CONTENT_DIR) . $relative;
    $real = realpath($candidate);
    $content_real = realpath(WP_CONTENT_DIR);
    if (!$real || !$content_real || !is_file($real)) return '';
    $prefix = trailingslashit(wp_normalize_path($content_real));
    $normalized = wp_normalize_path($real);
    if (strpos($normalized, $prefix) !== 0) return '';
    if (!preg_match('/\.(css|js)$/i', $normalized)) return '';

    // Must-use plugins are network-critical code with no normal plugin-editor
    // workflow. Report their mixed-content assets, but never rewrite them
    // automatically from this scanner.
    if (defined('WPMU_PLUGIN_DIR')) {
        $mu_real = realpath(WPMU_PLUGIN_DIR);
        if (is_string($mu_real) && $mu_real !== '') {
            $mu_prefix = trailingslashit(wp_normalize_path($mu_real));
            if ($normalized === untrailingslashit(wp_normalize_path($mu_real)) || strpos($normalized, $mu_prefix) === 0) return '';
        }
    }

    return $real;
}

function volissam_mcf_deep_replace_recursive($value, string $needle, string $replacement, int &$count, int $depth = 0, ?int &$nodes = null) {
    if ($nodes === null) $nodes = 0;
    $nodes++;
    if ($depth > 32 || $nodes > 10000) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new RuntimeException(__('This stored value is too deeply nested to modify safely. Fix it manually.', 'volixta-ssl-security-headers'));
    }

    if (is_string($value)) {
        $value = str_replace($needle, $replacement, $value, $c);
        $count += $c;
        return $value;
    }
    if (is_array($value)) {
        foreach ($value as $k => $v) {
            $value[$k] = volissam_mcf_deep_replace_recursive($v, $needle, $replacement, $count, $depth + 1, $nodes);
        }
        return $value;
    }
    // Do not mutate arbitrary objects pulled from plugin metadata/widget options.
    // Apart from magic-method side effects, object graphs can also be cyclic.
    if (is_object($value)) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new RuntimeException(__('This stored value contains an object and cannot be modified automatically. Fix it manually.', 'volixta-ssl-security-headers'));
    }
    return $value;
}

function volissam_mcf_deep_import_media(string $url, int $post_id = 0, ?int &$attachment_id_out = null): string {
    if (!volissam_mcf_deep_is_public_http_url($url) || !volissam_mcf_deep_media_candidate($url)) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(__('This resource type cannot be imported automatically.', 'volixta-ssl-security-headers'));
    }
    if (!function_exists('wp_tempnam')) require_once ABSPATH . 'wp-admin/includes/file.php';
    require_once ABSPATH . 'wp-admin/includes/media.php';
    require_once ABSPATH . 'wp-admin/includes/image.php';

    $path = (string)(wp_parse_url($url, PHP_URL_PATH) ?: '');
    $name = sanitize_file_name(wp_basename($path));
    if ($name === '') $name = 'volixta-import-' . time();
    $tmp = wp_tempnam($name);
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if (!$tmp) throw new RuntimeException(__('Volixta could not create a temporary download file.', 'volixta-ssl-security-headers'));

    $response = wp_safe_remote_get($url, [
        'timeout' => 15,
        'redirection' => 2,
        'sslverify' => true,
        'stream' => true,
        'filename' => $tmp,
        'limit_response_size' => 10 * 1024 * 1024,
        'headers' => ['User-Agent' => 'Volixta-Mixed-Content-Importer/' . (defined('VOLISSAM_VERSION') ? VOLISSAM_VERSION : '1')],
    ]);
    if (is_wp_error($response)) {
        volissam_fs_delete($tmp);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(__('The remote resource could not be downloaded safely.', 'volixta-ssl-security-headers'));
    }
    $code = (int)wp_remote_retrieve_response_code($response);
    $size = volissam_fs_is_file($tmp) ? volissam_fs_size($tmp) : 0;
    if ($code < 200 || $code >= 300 || $size < 1 || $size > 10 * 1024 * 1024) {
        volissam_fs_delete($tmp);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(__('The remote resource response was invalid or exceeded the 10 MB safety limit.', 'volixta-ssl-security-headers'));
    }

    $allowed = [
        'jpg|jpeg|jpe' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif', 'webp' => 'image/webp', 'avif' => 'image/avif',
        'mp4|m4v' => 'video/mp4', 'mov|qt' => 'video/quicktime', 'webm' => 'video/webm',
        'mp3|m4a|m4b' => 'audio/mpeg', 'ogg|oga' => 'audio/ogg', 'wav' => 'audio/wav', 'pdf' => 'application/pdf',
    ];
    $check = wp_check_filetype_and_ext($tmp, $name, $allowed);
    if (empty($check['type']) || empty($check['ext'])) {
        volissam_fs_delete($tmp);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(__('The downloaded resource did not match an allowed media type.', 'volixta-ssl-security-headers'));
    }
    if (strpos((string)$check['type'], 'image/') === 0 && function_exists('getimagesize')) {
        $dimensions = @getimagesize($tmp);
        if (is_array($dimensions)) {
            $width = (int)($dimensions[0] ?? 0);
            $height = (int)($dimensions[1] ?? 0);
            if ($width > 12000 || $height > 12000 || ($width > 0 && $height > 0 && ($width * $height) > 60000000)) {
                volissam_fs_delete($tmp);
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
                throw new RuntimeException(__('The downloaded image dimensions exceed the safe import limit.', 'volixta-ssl-security-headers'));
            }
        }
    }

    $safe_name = sanitize_file_name(preg_replace('/\.[^.]+$/', '', $name) . '.' . $check['ext']);
    $file = ['name' => $safe_name, 'tmp_name' => $tmp];
    $attachment_id = media_handle_sideload($file, $post_id);
    if (is_wp_error($attachment_id)) {
        volissam_fs_delete($tmp);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        throw new RuntimeException(__('WordPress rejected the downloaded resource. Fix it manually.', 'volixta-ssl-security-headers'));
    }
    $attachment_id_out = (int)$attachment_id;
    $new_url = wp_get_attachment_url((int)$attachment_id);
    if (!$new_url) {
        wp_delete_attachment((int)$attachment_id, true);
        $attachment_id_out = null;
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new RuntimeException(__('The imported media URL could not be created.', 'volixta-ssl-security-headers'));
    }
    return set_url_scheme($new_url, 'https');
}

function volissam_mcf_deep_apply_replacement(array $issue, string $needle, string $replacement): int {
    $type = (string)($issue['source_type'] ?? '');
    if (in_array($type, ['css','javascript'], true)) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS) throw new RuntimeException(__('WordPress file modifications are disabled on this site.', 'volixta-ssl-security-headers'));
        $path = volissam_mcf_deep_local_source_path((string)($issue['source'] ?? ''));
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($path === '' || ! volissam_fs_is_readable($path) || ! volissam_fs_is_writable($path)) throw new RuntimeException(__('The source file is not writable by WordPress.', 'volixta-ssl-security-headers'));
        $original = volissam_fs_get_contents($path);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($original === false) throw new RuntimeException(__('Volixta could not read the source file.', 'volixta-ssl-security-headers'));
        $updated = str_replace($needle, $replacement, $original, $count);
        if ($count < 1) {
            // Older Deep Scan versions could normalize a valid ../path as http://../path.
            // If the intended relative value is already present, this is a stale false-positive,
            // not a failed repair. Return 0 so the saved issue can be cleared safely.
            if (preg_match('#^https?://(?:\.\.?/)+#i', $needle) && $replacement !== '' && strpos($original, $replacement) !== false) {
                return 0;
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(__('The URL was not found in the source file anymore. Run the scan again.', 'volixta-ssl-security-headers'));
        }
        $lock = function_exists('volissam_fs_acquire_path_lock')
            ? volissam_fs_acquire_path_lock($path, 'volixta-mixed-content')
            : false;
        if (! is_resource($lock)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new RuntimeException(__('Volixta could not lock the source file safely. No changes were made.', 'volixta-ssl-security-headers'));
        }
        $tmp = $path . '.volixta-' . wp_generate_password(8, false, false) . '.tmp';
        try {
            // Re-read after acquiring the lock. Another deployment/editor may have
            // changed the file between the scan and this explicit repair action.
            $locked_original = volissam_fs_get_contents($path);
            if ($locked_original === false || ! hash_equals(hash('sha256', $original), hash('sha256', $locked_original))) {
                throw new RuntimeException(__('The source file changed while Volixta was preparing the repair. Run the scan again; no changes were made.', 'volixta-ssl-security-headers'));
            }

            $mode = @fileperms($path) & 0777;
            if (! $mode) $mode = 0644;
            if (! volissam_fs_create_or_verify_exact($tmp, $updated, $mode)) {
                throw new RuntimeException(__('Volixta could not create the temporary repaired file.', 'volixta-ssl-security-headers'));
            }
            $tmp_contents = volissam_fs_get_contents($tmp);
            if ($tmp_contents === false || ! hash_equals(hash('sha256', $updated), hash('sha256', $tmp_contents))) {
                throw new RuntimeException(__('The temporary repaired file could not be verified. The original file was preserved.', 'volixta-ssl-security-headers'));
            }

            // Final source hash check immediately before atomic replacement.
            $current = volissam_fs_get_contents($path);
            if ($current === false || ! hash_equals(hash('sha256', $original), hash('sha256', $current))) {
                throw new RuntimeException(__('The source file changed before the final write. Volixta preserved the newer file.', 'volixta-ssl-security-headers'));
            }
            if (! function_exists('volissam_fs_atomic_replace_existing_no_delete')
                || ! volissam_fs_atomic_replace_existing_no_delete($tmp, $path)) {
                throw new RuntimeException(__('Volixta could not atomically replace the repaired source file. The original file was preserved.', 'volixta-ssl-security-headers'));
            }
            clearstatcache(true, $path);
            $final = volissam_fs_get_contents($path);
            if ($final === false || ! hash_equals(hash('sha256', $updated), hash('sha256', $final))) {
                throw new RuntimeException(__('Post-write verification failed. Review the source file before continuing.', 'volixta-ssl-security-headers'));
            }
            return $count;
        } finally {
            if (volissam_fs_exists($tmp)) volissam_fs_delete($tmp);
            if (function_exists('volissam_fs_release_path_lock')) volissam_fs_release_path_lock($lock);
        }
    }
    if ($type === 'post') {
        $post_id = (int)($issue['post_id'] ?? 0);
        $post = $post_id ? get_post($post_id) : null;
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (!$post) throw new RuntimeException(__('The source post no longer exists.', 'volixta-ssl-security-headers'));
        $updated = str_replace($needle, $replacement, (string)$post->post_content, $count);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($count < 1) throw new RuntimeException(__('The URL was not found in the post anymore.', 'volixta-ssl-security-headers'));
        $result = wp_update_post(['ID'=>$post_id, 'post_content'=>$updated], true);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (is_wp_error($result)) throw new RuntimeException(sanitize_text_field($result->get_error_message()));
        return $count;
    }
    if ($type === 'postmeta') {
        $post_id = (int)($issue['post_id'] ?? 0);
        $meta_key = (string)($issue['meta_key'] ?? '');
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (!$post_id || $meta_key === '') throw new RuntimeException(__('Missing post metadata source information. Run the scan again.', 'volixta-ssl-security-headers'));
        $value = get_post_meta($post_id, $meta_key, true);
        $count = 0;
        $updated = volissam_mcf_deep_replace_recursive($value, $needle, $replacement, $count);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($count < 1) throw new RuntimeException(__('The URL was not found in the metadata anymore.', 'volixta-ssl-security-headers'));
        update_post_meta($post_id, $meta_key, $updated);
        return $count;
    }
    if ($type === 'widget') {
        $widget_type = sanitize_key((string)($issue['widget_type'] ?? ''));
        $number = (int)($issue['widget_number'] ?? 0);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($widget_type === '' || $number < 1) throw new RuntimeException(__('Missing widget source information. Run the scan again.', 'volixta-ssl-security-headers'));
        $option_name = 'widget_' . $widget_type;
        $opts = get_option($option_name, []);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if (!is_array($opts) || !isset($opts[$number])) throw new RuntimeException(__('The widget no longer exists.', 'volixta-ssl-security-headers'));
        $count = 0;
        $opts[$number] = volissam_mcf_deep_replace_recursive($opts[$number], $needle, $replacement, $count);
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
        if ($count < 1) throw new RuntimeException(__('The URL was not found in the widget anymore.', 'volixta-ssl-security-headers'));
        update_option($option_name, $opts, false);
        return $count;
    }
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    throw new RuntimeException(__('Volixta cannot safely edit this source automatically.', 'volixta-ssl-security-headers'));
}

function volissam_mcf_deep_assert_fix_capability(array $issue, array $fix): void {
    $source_type = (string)($issue['source_type'] ?? '');
    $post_id = (int)($issue['post_id'] ?? 0);

    if (!current_user_can('manage_options')) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new RuntimeException(__('Permission denied.', 'volixta-ssl-security-headers'));
    }

    if (in_array($source_type, ['post', 'postmeta'], true)) {
        if ($post_id < 1 || !current_user_can('edit_post', $post_id)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new RuntimeException(__('You are not allowed to modify this WordPress content.', 'volixta-ssl-security-headers'));
        }
    } elseif ($source_type === 'widget') {
        if (!current_user_can('edit_theme_options')) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new RuntimeException(__('You are not allowed to modify widget settings.', 'volixta-ssl-security-headers'));
        }
    } elseif (in_array($source_type, ['css', 'javascript'], true)) {
        if (!function_exists('volissam_can_manage_server_security') || !volissam_can_manage_server_security()) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new RuntimeException(__('Network Administrator permission is required to modify shared CSS or JavaScript files.', 'volixta-ssl-security-headers'));
        }

        $path = volissam_mcf_deep_local_source_path((string)($issue['source'] ?? ''));
        if ($path === '') {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
            throw new RuntimeException(__('This shared file is scan-only and cannot be modified automatically.', 'volixta-ssl-security-headers'));
        }

        $normalized = wp_normalize_path($path);
        if (defined('WP_PLUGIN_DIR')) {
            $plugin_real = realpath(WP_PLUGIN_DIR);
            if (is_string($plugin_real) && $plugin_real !== '') {
                $plugin_prefix = trailingslashit(wp_normalize_path($plugin_real));
                if (strpos($normalized, $plugin_prefix) === 0 && !current_user_can('edit_plugins')) {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
                    throw new RuntimeException(__('You are not allowed to modify plugin files.', 'volixta-ssl-security-headers'));
                }
            }
        }
        if (defined('WP_CONTENT_DIR')) {
            $themes = realpath(trailingslashit(WP_CONTENT_DIR) . 'themes');
            if (is_string($themes) && $themes !== '') {
                $theme_prefix = trailingslashit(wp_normalize_path($themes));
                if (strpos($normalized, $theme_prefix) === 0 && !current_user_can('edit_themes')) {
                    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
                    throw new RuntimeException(__('You are not allowed to modify theme files.', 'volixta-ssl-security-headers'));
                }
            }
        }
    }

    if (($fix['kind'] ?? '') === 'localize_media' && !current_user_can('upload_files')) {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; sanitized or escaped at the final output boundary.
        throw new RuntimeException(__('You are not allowed to upload media files.', 'volixta-ssl-security-headers'));
    }
}

function volissam_mcf_deep_find_issue(string $issue_key, array &$state, ?int &$index = null): ?array {
    foreach (($state['issues'] ?? []) as $i => $candidate) {
        if (hash_equals((string)($candidate['key'] ?? ''), $issue_key)) {
            $index = $i;
            return $candidate;
        }
    }
    return null;
}

function volissam_mcf_deep_fix_issue(string $issue_key): array {
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if (!current_user_can('manage_options')) throw new RuntimeException(__('Permission denied.', 'volixta-ssl-security-headers'));
    $state = volissam_mcf_deep_get_state();
    $index = null;
    $issue = volissam_mcf_deep_find_issue($issue_key, $state, $index);
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if ($issue === null || $index === null) throw new RuntimeException(__('The selected issue is no longer available. Run the scan again.', 'volixta-ssl-security-headers'));

    $fix = volissam_mcf_deep_fix_kind($issue);
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if (empty($fix['fixable'])) throw new RuntimeException(__('Volixta cannot safely auto-fix this issue. Open the source and review it manually.', 'volixta-ssl-security-headers'));
    volissam_mcf_deep_assert_fix_capability($issue, $fix);

    $needle = (string)($issue['url'] ?? '');
    $replacement = (string)($fix['replacement'] ?? '');
    $imported_attachment_id = null;
    try {
        if (($fix['kind'] ?? '') === 'localize_media') {
            $replacement = volissam_mcf_deep_import_media($needle, (int)($issue['post_id'] ?? 0), $imported_attachment_id);
        }
        if ($needle === '' || $replacement === '') throw new RuntimeException(__('No safe replacement could be created.', 'volixta-ssl-security-headers'));
        $count = volissam_mcf_deep_apply_replacement($issue, $needle, $replacement);
    } catch (Throwable $e) {
        if (is_int($imported_attachment_id) && $imported_attachment_id > 0) {
            wp_delete_attachment($imported_attachment_id, true);
        }
        throw $e;
    }

    array_splice($state['issues'], $index, 1);
    $state['stats']['issues'] = count($state['issues']);
    $state['message'] = __('Fix applied. Run the Deep Scan again to verify the public frontend.', 'volixta-ssl-security-headers');
    volissam_mcf_deep_save_state($state);
    return [
        'state' => volissam_mcf_deep_public_state($state),
        'message' => $count > 0
            ? sprintf(
                /* translators: 1: Number of URL occurrences updated. 2: Replacement URL. */
                __('Updated %1$d occurrence(s). Replacement: %2$s', 'volixta-ssl-security-headers'),
                $count,
                $replacement
            )
            : __('No file change was necessary. This was a stale relative-URL scan result; run the Deep Scan again to refresh the report.', 'volixta-ssl-security-headers'),
    ];
}

function volissam_mcf_deep_ignore_issue(string $issue_key): array {
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if (!current_user_can('manage_options')) throw new RuntimeException(__('Permission denied.', 'volixta-ssl-security-headers'));
    $state = volissam_mcf_deep_get_state();
    $index = null;
    $issue = volissam_mcf_deep_find_issue($issue_key, $state, $index);
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
    if ($issue === null || $index === null) throw new RuntimeException(__('The selected issue is no longer available.', 'volixta-ssl-security-headers'));
    $url = (string)($issue['url'] ?? '');
    $ignored = get_option(VOLISSAM_OPT_MCF_DEEP_IGNORED, []);
    if (!is_array($ignored)) $ignored = [];
    if ($url !== '' && !in_array($url, $ignored, true)) $ignored[] = $url;
    update_option(VOLISSAM_OPT_MCF_DEEP_IGNORED, array_values(array_unique($ignored)), false);
    array_splice($state['issues'], $index, 1);
    $state['stats']['issues'] = count($state['issues']);
    volissam_mcf_deep_save_state($state);
    return ['state'=>volissam_mcf_deep_public_state($state), 'message'=>__('Issue ignored for future Deep Scans.', 'volixta-ssl-security-headers')];
}

function volissam_mcf_deep_public_state(array $state): array {
    $issues = array_slice(array_map(function($issue) {
        return [
            'type' => sanitize_key((string)($issue['type'] ?? '')),
            'url' => esc_url_raw((string)($issue['url'] ?? '')),
            'https_url' => esc_url_raw((string)($issue['https_url'] ?? '')),
            'https_available' => !empty($issue['https_available']),
            'source_type' => sanitize_key((string)($issue['source_type'] ?? '')),
            'source' => sanitize_text_field((string)($issue['source'] ?? '')),
            'edit_url' => !empty($issue['edit_url']) ? esc_url_raw((string)$issue['edit_url']) : '',
            'post_id' => (int)($issue['post_id'] ?? 0),
            // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- This is an API response field name, not a database query predicate.
            'meta_key' => sanitize_text_field((string)($issue['meta_key'] ?? '')),
            'widget_id' => sanitize_text_field((string)($issue['widget_id'] ?? '')),
            'widget_type' => sanitize_key((string)($issue['widget_type'] ?? '')),
            'widget_number' => (int)($issue['widget_number'] ?? 0),
            'key' => sanitize_text_field((string)($issue['key'] ?? '')),
            'fix' => (function() use ($issue) {
                $fix = volissam_mcf_deep_fix_kind($issue);
                return [
                    'fixable' => !empty($fix['fixable']),
                    'kind' => sanitize_key((string)($fix['kind'] ?? '')),
                    'label' => sanitize_text_field((string)($fix['label'] ?? '')),
                    'replacement' => sanitize_text_field((string)($fix['replacement'] ?? '')),
                ];
            })(),
        ];
    }, $state['issues'] ?? []), 0, 100);
    return [
        'status' => (string)($state['status'] ?? 'idle'),
        'phase' => (string)($state['phase'] ?? 'idle'),
        'progress' => (int)($state['progress'] ?? 0),
        'message' => (string)($state['message'] ?? ''),
        'stats' => $state['stats'] ?? [],
        'issues' => $issues,
        'updated_at' => (int)($state['updated_at'] ?? 0),
        'truncated' => ! empty($state['truncated']),
        'truncation_reasons' => array_keys(array_filter((array)($state['truncation_reasons'] ?? []))),
    ];
}

add_action('wp_ajax_volissam_mcf_deep_start', function() {
    if (!current_user_can('manage_options')) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    if (!volissam_mcf_deep_acquire_lock()) {
        wp_send_json_error(['message' => __('Another Deep Scan operation is already running. Please retry in a moment.', 'volixta-ssl-security-headers')], 409);
    }
    try {
        $state = volissam_mcf_deep_public_state(volissam_mcf_deep_start());
    } finally {
        volissam_mcf_deep_release_lock();
    }
    wp_send_json_success($state);
});

add_action('wp_ajax_volissam_mcf_deep_tick', function() {
    if (!current_user_can('manage_options')) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    if (!volissam_mcf_deep_acquire_lock()) {
        wp_send_json_error(['message' => __('Another Deep Scan batch is already running. Please retry in a moment.', 'volixta-ssl-security-headers')], 409);
    }
    try {
        $state = volissam_mcf_deep_public_state(volissam_mcf_deep_tick());
    } finally {
        volissam_mcf_deep_release_lock();
    }
    wp_send_json_success($state);
});


add_action('wp_ajax_volissam_mcf_deep_fix_issue', function() {
    if (!current_user_can('manage_options')) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    $key = isset($_POST['issue_key']) ? sanitize_text_field(wp_unslash($_POST['issue_key'])) : '';
    if ($key === '') wp_send_json_error(['message' => __('Missing issue identifier.', 'volixta-ssl-security-headers')], 400);
    if (!volissam_mcf_deep_acquire_lock()) {
        wp_send_json_error(['message' => __('Another Deep Scan operation is already running. Please retry in a moment.', 'volixta-ssl-security-headers')], 409);
    }
    try {
        $result = volissam_mcf_deep_fix_issue($key);
    } catch (Throwable $e) {
        volissam_mcf_deep_release_lock();
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 400);
    }
    volissam_mcf_deep_release_lock();
    wp_send_json_success($result);
});

add_action('wp_ajax_volissam_mcf_deep_ignore_issue', function() {
    if (!current_user_can('manage_options')) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    $key = isset($_POST['issue_key']) ? sanitize_text_field(wp_unslash($_POST['issue_key'])) : '';
    if ($key === '') wp_send_json_error(['message' => __('Missing issue identifier.', 'volixta-ssl-security-headers')], 400);
    if (!volissam_mcf_deep_acquire_lock()) {
        wp_send_json_error(['message' => __('Another Deep Scan operation is already running. Please retry in a moment.', 'volixta-ssl-security-headers')], 409);
    }
    try {
        $result = volissam_mcf_deep_ignore_issue($key);
    } catch (Throwable $e) {
        volissam_mcf_deep_release_lock();
        wp_send_json_error(['message' => sanitize_text_field($e->getMessage())], 400);
    }
    volissam_mcf_deep_release_lock();
    wp_send_json_success($result);
});

add_action('wp_ajax_volissam_mcf_deep_reset', function() {
    if (!current_user_can('manage_options')) wp_send_json_error(['message' => __('Permission denied.', 'volixta-ssl-security-headers')], 403);
    check_ajax_referer('volissam_action', 'nonce');
    if (!volissam_mcf_deep_acquire_lock()) {
        wp_send_json_error(['message' => __('Another Deep Scan operation is already running. Please retry in a moment.', 'volixta-ssl-security-headers')], 409);
    }
    try {
        delete_option(VOLISSAM_OPT_MCF_DEEP);
        $state = volissam_mcf_deep_public_state(volissam_mcf_deep_default_state());
    } finally {
        volissam_mcf_deep_release_lock();
    }
    wp_send_json_success($state);
});
