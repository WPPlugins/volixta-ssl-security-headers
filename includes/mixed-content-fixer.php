<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) {
    exit;
}

/**
 * Build http/https pairs (with www/non-www and port).
 * Returns an array of pairs: [['http'=>'http://ex.com','https'=>'https://ex.com'], ...]
 */
function volissam_mcf_base_scheme_candidates(): array
{
    $home = (string) get_option('home');
    $host = wp_parse_url($home, PHP_URL_HOST);
    $port = wp_parse_url($home, PHP_URL_PORT);

    if (! is_string($host) || $host === '') {
        if (function_exists('volissam_current_host')) {
            $host = volissam_current_host();
        } else {
            $host = isset($_SERVER['HTTP_HOST'])
                ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST']))
                : '';
            $host = strtolower(preg_replace('#:\d+$#', '', trim($host)));
        }
    }

    $cands = [];
    if ($host !== '') {
        $cands[] = $host;
        if (stripos($host, 'www.') === 0) {
            $cands[] = substr($host, 4);
        } else {
            $cands[] = 'www.' . $host;
        }
    }
    $cands = array_values(array_unique(array_filter($cands)));

    $out = [];
    foreach ($cands as $h) {
        $hp    = $h . ($port ? ':' . (int) $port : '');
        $out[] = ['http' => 'http://' . $hp, 'https' => 'https://' . $hp];
    }
    return $out ?: [['http' => 'http://', 'https' => 'https://']]; // safe fallback
}

/**
 * Recursive, serialization-safe http->https replacement.
 */
function volissam_mcf_recursive_replace($data, string $http, string $https)
{
    if (is_string($data)) {
        return str_replace($http, $https, $data);
    }
    if (is_array($data)) {
        foreach ($data as $k => $v) {
            $data[$k] = volissam_mcf_recursive_replace($v, $http, $https);
        }
        return $data;
    }
    if (is_object($data)) {
        foreach (get_object_vars($data) as $prop => $v) {
            $data->$prop = volissam_mcf_recursive_replace($v, $http, $https);
        }
        return $data;
    }
    return $data;
}

/**
 * Build "(col LIKE %s OR col LIKE %s ...)" clause + params.
 *
 * @return array { sql: string, params: array }
 */
function volissam_mcf_like_or_clause(string $column, array $http_pairs, callable $esc_like): array
{
    $likes  = [];
    $params = [];
    foreach ($http_pairs as $pair) {
        $likes[]  = "$column LIKE %s";
        $params[] = '%' . $esc_like($pair['http']) . '%';
    }
    $sql = '(' . implode(' OR ', $likes) . ')';
    return ['sql' => $sql, 'params' => $params];
}

/**
 * Build nested REPLACE expression: REPLACE(REPLACE(col, %s, %s), %s, %s) ...
 *
 * @return array { sql: string, params: array }
 */
function volissam_mcf_replace_expr(string $column, array $pairs): array
{
    $expr   = $column;
    $params = [];
    foreach ($pairs as $pair) {
        $expr     = "REPLACE($expr, %s, %s)";
        $params[] = $pair['http'];
        $params[] = $pair['https'];
    }
    return ['sql' => $expr, 'params' => $params];
}

/**
 * Scan DB (posts, postmeta, options) for http://host…
 *
 * @return array { posts, postmeta, options, total }
 */
function volissam_mcf_scan(): array
{
    global $wpdb;

    if (function_exists('wp_raise_memory_limit')) {
        wp_raise_memory_limit('admin');
    }
    if (function_exists('set_time_limit')) {
        @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
    }

    $pairs = volissam_mcf_base_scheme_candidates();

    // -------- POSTS --------
    $clause = volissam_mcf_like_or_clause('post_content', $pairs, [$wpdb, 'esc_like']);
    $cache_key_posts = 'volissam_mcf_scan_posts_' . md5(maybe_serialize($clause['params']));
    $posts = wp_cache_get($cache_key_posts, 'volissam_mcf');
    if ($posts === false) {
        /* phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching */
        $posts = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->posts} WHERE {$clause['sql']}",
                ...$clause['params']
            )
        );
        /* phpcs:enable */
        wp_cache_set($cache_key_posts, $posts, 'volissam_mcf', 60);
    }

    // -------- POSTMETA --------
    $clause = volissam_mcf_like_or_clause('meta_value', $pairs, [$wpdb, 'esc_like']);
    $cache_key_meta = 'volissam_mcf_scan_postmeta_' . md5(maybe_serialize($clause['params']));
    $postmeta = wp_cache_get($cache_key_meta, 'volissam_mcf');
    if ($postmeta === false) {
        /* phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching */
        $postmeta = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->postmeta} WHERE {$clause['sql']}",
                ...$clause['params']
            )
        );
        /* phpcs:enable */
        wp_cache_set($cache_key_meta, $postmeta, 'volissam_mcf', 60);
    }

    // -------- OPTIONS (exclure transients) --------
    $clause = volissam_mcf_like_or_clause('option_value', $pairs, [$wpdb, 'esc_like']);
    $ex1 = $wpdb->esc_like('_transient_%');
    $ex2 = $wpdb->esc_like('_site_transient_%');

    $cache_key_opts = 'volissam_mcf_scan_options_' . md5(maybe_serialize([$ex1, $ex2, $clause['params']]));
    $options = wp_cache_get($cache_key_opts, 'volissam_mcf');
    if ($options === false) {
        /* phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching */
        $options = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->options}
             WHERE option_name NOT IN ('home','siteurl')
               AND option_name NOT LIKE %s
               AND option_name NOT LIKE %s
               AND {$clause['sql']}",
                $ex1,
                $ex2,
                ...$clause['params']
            )
        );
        /* phpcs:enable */
        wp_cache_set($cache_key_opts, $options, 'volissam_mcf', 60);
    }


    $total = $posts + $postmeta + $options;
    return compact('posts', 'postmeta', 'options', 'total');
}


/**
 * Fix mixed content (http://host -> https://host) in posts, postmeta, options.
 *
 * @return array { posts, postmeta, options, total }
 */
function volissam_mcf_fix(): array
{
    global $wpdb;

    if (function_exists('wp_raise_memory_limit')) {
        wp_raise_memory_limit('admin');
    }
    if (function_exists('set_time_limit')) {
        @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
    }
    if (function_exists('wp_defer_term_counting')) {
        wp_defer_term_counting(true);
    }
    if (function_exists('wp_defer_comment_counting')) {
        wp_defer_comment_counting(true);
    }

    $pairs         = volissam_mcf_base_scheme_candidates();
    $updated_posts = 0;
    $updated_meta  = 0;
    $updated_opts  = 0;

    // POSTS: single UPDATE with nested REPLACE + WHERE LIKE(OR)
    if ($pairs) {
        $rep    = volissam_mcf_replace_expr('post_content', $pairs);
        $clause = volissam_mcf_like_or_clause('post_content', $pairs, [$wpdb, 'esc_like']);

        // $rep['sql'] and $clause['sql'] are safe fragments composed of placeholders only.
        /* phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare */
        $updated_posts = (int) $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->prepare(
                "UPDATE {$wpdb->posts}
         SET post_content = {$rep['sql']}
         WHERE {$clause['sql']}",
                ...array_merge($rep['params'], $clause['params'])
            )
        );
        /* phpcs:enable */
    }

    // POSTMETA: batch, serialization-safe
    $last_id = 0;
    do {
        $clause = volissam_mcf_like_or_clause('meta_value', $pairs, [$wpdb, 'esc_like']);

        /* phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber */
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT meta_id, meta_value
             FROM {$wpdb->postmeta}
             WHERE meta_id > %d AND {$clause['sql']}
             ORDER BY meta_id ASC
             LIMIT 2000",
                $last_id,
                ...$clause['params']
            )
        );
        /* phpcs:enable */

        if (! $rows) {
            break;
        }

        foreach ($rows as $row) {
            $last_id = (int) $row->meta_id;

            $orig = maybe_unserialize($row->meta_value);
            $repl = $orig;

            foreach ($pairs as $p) {
                $repl = volissam_mcf_recursive_replace($repl, $p['http'], $p['https']);
            }

            if ($repl !== $orig) {
                // Uses the Metadata API (no direct DB call; handles serialization & cache)
                update_metadata_by_mid('post', (int) $row->meta_id, $repl);
                $updated_meta++;
            }
        }
    } while (true);

    // OPTIONS: batch, serialization-safe (exclude transients)
    $ex1     = $wpdb->esc_like('_transient_%');
    $ex2     = $wpdb->esc_like('_site_transient_%');
    $last_id = 0;

    do {
        $clause = volissam_mcf_like_or_clause('option_value', $pairs, [$wpdb, 'esc_like']);

        /* phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber */
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT option_id, option_name, option_value, autoload
         FROM {$wpdb->options}
         WHERE option_id > %d
           AND option_name NOT IN ('home','siteurl')
           AND option_name NOT LIKE %s
           AND option_name NOT LIKE %s
           AND {$clause['sql']}
         ORDER BY option_id ASC
         LIMIT 1000",
                $last_id,
                $ex1,
                $ex2,
                ...$clause['params']
            )
        );
        /* phpcs:enable */


        if (! $rows) {
            break;
        }

        foreach ($rows as $row) {
            $last_id = (int) $row->option_id;

            $name = (string) $row->option_name;
            $orig = maybe_unserialize($row->option_value);
            $repl = $orig;

            foreach ($pairs as $p) {
                $repl = volissam_mcf_recursive_replace($repl, $p['http'], $p['https']);
            }

            if ($repl !== $orig) {
                $autoload_yes = ($row->autoload === 'yes');
                update_option($name, $repl, $autoload_yes);
                $updated_opts++;
            }
        }
    } while (true);

    if (function_exists('wp_defer_term_counting')) {
        wp_defer_term_counting(false);
    }
    if (function_exists('wp_defer_comment_counting')) {
        wp_defer_comment_counting(false);
    }

    $total = $updated_posts + $updated_meta + $updated_opts;

    return [
        'posts'    => $updated_posts,
        'postmeta' => $updated_meta,
        'options'  => $updated_opts,
        'total'    => $total,
    ];
}
