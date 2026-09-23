<?php
// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber


/**
 * Build http/https pairs (with www/non-www and port).
 * Returns an array of pairs: [['http'=>'http://ex.com','https'=>'https://ex.com'], ...]
 */
function volissam_mcf_base_scheme_candidates(): array {
	$home = (string) home_url( '/' );
	$host = wp_parse_url( $home, PHP_URL_HOST );
	$port = wp_parse_url( $home, PHP_URL_PORT );

	// Fail closed. Database replacement must never fall back to the request Host
	// header or to a generic "http:// -> https://" replacement.
	if ( ! is_string( $host ) || $host === '' ) {
		return [];
	}
	$host = strtolower( rtrim( trim( $host ), '.' ) );
	if ( ! preg_match( '/^[a-z0-9.-]+$/i', $host ) ) {
		return [];
	}

	$cands = [ $host ];
	if ( stripos( $host, 'www.' ) === 0 ) {
		$cands[] = substr( $host, 4 );
	} else {
		$cands[] = 'www.' . $host;
	}
	$cands = array_values( array_unique( array_filter( $cands ) ) );

	$out = [];
	foreach ( $cands as $h ) {
		$hp = $h . ( $port ? ':' . (int) $port : '' );
		$out[] = [ 'http' => 'http://' . $hp, 'https' => 'https://' . $hp ];
	}
	return $out;
}

/**
 * Return true when a string contains one of the canonical internal HTTP URLs.
 * Hostname boundaries are validated so example.com.evil is never treated as example.com.
 * JSON-escaped URLs (http:\/\/example.com) are supported as well.
 */
function volissam_mcf_string_has_internal_http( string $value, ?array $pairs = null ): bool {
	$pairs = $pairs ?? volissam_mcf_base_scheme_candidates();
	if ( ! $pairs || $value === '' ) {
		return false;
	}

	foreach ( $pairs as $pair ) {
		$plain   = preg_quote( (string) $pair['http'], '~' );
		$escaped = preg_quote( str_replace( '/', '\\/', (string) $pair['http'] ), '~' );
		if ( preg_match( '~' . $plain . '(?![A-Za-z0-9.-])~i', $value ) === 1 ) {
			return true;
		}
		if ( preg_match( '~' . $escaped . '(?![A-Za-z0-9.-])~i', $value ) === 1 ) {
			return true;
		}
	}
	return false;
}

/**
 * Safely upgrade only canonical internal HTTP URLs to HTTPS.
 * This deliberately refuses lookalike hostnames such as example.com.evil.
 */
function volissam_mcf_replace_internal_http_string( string $value, ?array $pairs = null ): string {
	$pairs = $pairs ?? volissam_mcf_base_scheme_candidates();
	if ( ! $pairs || $value === '' ) {
		return $value;
	}

	foreach ( $pairs as $pair ) {
		$http  = (string) $pair['http'];
		$https = (string) $pair['https'];

		$value = (string) preg_replace(
			'~' . preg_quote( $http, '~' ) . '(?![A-Za-z0-9.-])~i',
			$https,
			$value
		);

		$escaped_http  = str_replace( '/', '\\/', $http );
		$escaped_https = str_replace( '/', '\\/', $https );
		$value = (string) preg_replace(
			'~' . preg_quote( $escaped_http, '~' ) . '(?![A-Za-z0-9.-])~i',
			$escaped_https,
			$value
		);
	}

	return $value;
}

/**
 * Recursive, serialization-safe internal http->https replacement.
 */
function volissam_mcf_recursive_replace_internal( $data, ?array $pairs = null ) {
    $pairs = $pairs ?? volissam_mcf_base_scheme_candidates();
    $nodes = 0;
    $aborted = false;

    $walk = static function ( $item, int $depth ) use ( &$walk, &$nodes, &$aborted, $pairs ) {
        $nodes++;
        if ( $depth > 32 || $nodes > 10000 ) {
            $aborted = true;
            return $item;
        }
        if ( is_string( $item ) ) {
            return volissam_mcf_replace_internal_http_string( $item, $pairs );
        }
        if ( is_array( $item ) ) {
            foreach ( $item as $key => $value ) {
                $item[ $key ] = $walk( $value, $depth + 1 );
                if ( $aborted ) break;
            }
            return $item;
        }
        // Database repair never needs to mutate PHP objects. Serialized objects
        // are rejected by the safe decoder; an unexpected runtime object is left
        // untouched as an additional fail-closed guard.
        if ( is_object( $item ) ) {
            $aborted = true;
        }
        return $item;
    };

    $result = $walk( $data, 0 );
    return $aborted ? $data : $result;
}



/**
 * WordPress' maybe_unserialize() can instantiate classes embedded in serialized
 * database values. Mixed-content maintenance never needs PHP objects, so decode
 * only arrays/scalars and reject any object graph.
 *
 * @param mixed $raw
 * @param bool  $safe Set to false when the serialized value is malformed or contains objects.
 * @return mixed
 */
function volissam_mcf_safe_maybe_unserialize( $raw, bool &$safe = true ) {
    $safe = true;
    if ( ! is_string( $raw ) || ! is_serialized( $raw ) ) {
        return $raw;
    }

    $trimmed = trim( $raw );
    // Serialized references can create recursive/cyclic arrays. The fixer never
    // needs reference identity, so reject them rather than risk unbounded
    // recursion while walking an attacker-crafted database value. A false
    // positive inside an unusual serialized string is intentionally fail-closed:
    // that row is left unchanged and can still be reviewed as raw text.
    if ( preg_match( '/(?:^|[;{}])(?:R|r):\d+;/', $trimmed ) ) {
        $safe = false;
        return $raw;
    }

    // PHP 7.4+ (the plugin minimum) supports allowed_classes.
    $value = @unserialize( $trimmed, [ 'allowed_classes' => false, 'max_depth' => 64 ] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- required for legacy serialized WordPress values with classes explicitly disabled and bounded depth.
    if ( false === $value && 'b:0;' !== $trimmed ) {
        $safe = false;
        return $raw;
    }

    $nodes = 0;
    $contains_unsafe = static function ( $item, int $depth = 0 ) use ( &$contains_unsafe, &$nodes ) {
        $nodes++;
        if ( $depth > 32 || $nodes > 10000 ) return true;
        if ( is_object( $item ) ) return true;
        if ( ! is_array( $item ) ) return false;
        foreach ( $item as $child ) {
            if ( $contains_unsafe( $child, $depth + 1 ) ) return true;
        }
        return false;
    };
    if ( $contains_unsafe( $value ) ) {
        $safe = false;
        return $raw;
    }

    return $value;
}

/**
 * Build "(col LIKE %s OR col LIKE %s ...)" clause + params.
 * SQL LIKE is only a candidate pre-filter; PHP performs the hostname-boundary check.
 *
 * @return array { sql: string, params: array }
 */
function volissam_mcf_like_or_clause( string $column, array $http_pairs, callable $esc_like ): array {
	$likes  = [];
	$params = [];
	foreach ( $http_pairs as $pair ) {
		$plain = (string) $pair['http'];
		$json  = str_replace( '/', '\\/', $plain );
		foreach ( array_unique( [ $plain, $json ] ) as $needle ) {
			$likes[]  = "$column LIKE %s";
			$params[] = '%' . $esc_like( $needle ) . '%';
		}
	}
	$sql = '(' . implode( ' OR ', $likes ) . ')';
	return [ 'sql' => $sql, 'params' => $params ];
}

/**
 * Count candidate rows whose value actually contains a canonical internal HTTP URL.
 */
function volissam_mcf_count_rows_with_match( string $source, array $pairs, int $batch = 500 ): int {
	global $wpdb;

	$count   = 0;
	$last_id = 0;
	$batch   = max( 50, min( 1000, $batch ) );

	do {
		switch ( $source ) {
			case 'posts':
				$like = volissam_mcf_like_or_clause( 'p.post_content', $pairs, [ $wpdb, 'esc_like' ] );
				$params = array_merge( [ $last_id ], $like['params'], [ $batch ] );
				// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-only paged maintenance scan across arbitrary content; no equivalent core API can perform these LIKE searches efficiently, and caching would make scan results stale.
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT p.ID AS row_id, p.post_content AS row_value
						FROM {$wpdb->posts} p
						WHERE p.ID > %d
						  AND p.post_type <> 'revision'
						  AND p.post_status NOT IN ('trash','auto-draft')
						  AND {$like['sql']}
						ORDER BY p.ID ASC
						LIMIT %d",
						...$params
					)
				);
				break;

			case 'postmeta':
				$like = volissam_mcf_like_or_clause( 'pm.meta_value', $pairs, [ $wpdb, 'esc_like' ] );
				$params = array_merge( [ $last_id ], $like['params'], [ $batch ] );
				// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-only paged maintenance scan across arbitrary metadata; values are prepared and one-use scan batches should not be cached.
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT pm.meta_id AS row_id, pm.meta_value AS row_value
						FROM {$wpdb->postmeta} pm
						INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id
						WHERE pm.meta_id > %d
						  AND p.post_type <> 'revision'
						  AND p.post_status NOT IN ('trash','auto-draft')
						  AND {$like['sql']}
						ORDER BY pm.meta_id ASC
						LIMIT %d",
						...$params
					)
				);
				break;

			case 'options':
				$like = volissam_mcf_like_or_clause( 'o.option_value', $pairs, [ $wpdb, 'esc_like' ] );
				$ex1 = $wpdb->esc_like( '_transient_' ) . '%';
				$ex2 = $wpdb->esc_like( '_site_transient_' ) . '%';
				$params = array_merge( [ $last_id, $ex1, $ex2 ], $like['params'], [ $batch ] );
				// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-only paged maintenance scan across arbitrary content; no equivalent core API can perform these LIKE searches efficiently, and caching would make scan results stale.
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT o.option_id AS row_id, o.option_value AS row_value
						FROM {$wpdb->options} o
						WHERE o.option_id > %d
						  AND o.option_name NOT IN ('home','siteurl')
						  AND o.option_name NOT LIKE %s
						  AND o.option_name NOT LIKE %s
						  AND {$like['sql']}
						ORDER BY o.option_id ASC
						LIMIT %d",
						...$params
					)
				);
				break;

			default:
				return 0;
		}

		if ( ! $rows ) {
			break;
		}

		foreach ( $rows as $row ) {
			$last_id = (int) $row->row_id;
			if ( volissam_mcf_string_has_internal_http( (string) $row->row_value, $pairs ) ) {
				$count++;
			}
		}
	} while ( count( $rows ) === $batch );

	return $count;
}

/**
 * Scan DB for canonical internal http:// URLs.
 * Counts database entries containing at least one match, not individual URL occurrences.
 *
 * @return array { posts, postmeta, options, total }
 */
function volissam_mcf_scan(): array {
	if ( function_exists( 'wp_raise_memory_limit' ) ) {
		wp_raise_memory_limit( 'admin' );
	}
	volissam_maybe_extend_time( 180 );

	$pairs = volissam_mcf_base_scheme_candidates();
	if ( ! $pairs ) {
		return [ 'posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0 ];
	}

	$posts    = volissam_mcf_count_rows_with_match( 'posts', $pairs, 400 );
	$postmeta = volissam_mcf_count_rows_with_match( 'postmeta', $pairs, 600 );
	$options  = volissam_mcf_count_rows_with_match( 'options', $pairs, 500 );

	return [
		'posts'    => (int) $posts,
		'postmeta' => (int) $postmeta,
		'options'  => (int) $options,
		'total'    => (int) ( $posts + $postmeta + $options ),
	];
}

/**
 * Permanently replace canonical internal HTTP URLs with HTTPS.
 * All writes are performed entry-by-entry after hostname-boundary validation.
 *
 * @return array { posts, postmeta, options, total }
 */
function volissam_mcf_fix(): array {
	global $wpdb;

	if ( function_exists( 'wp_raise_memory_limit' ) ) {
		wp_raise_memory_limit( 'admin' );
	}
	volissam_maybe_extend_time( 180 );

	$pairs = volissam_mcf_base_scheme_candidates();
	if ( ! $pairs ) {
		return [ 'posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0 ];
	}

	if ( function_exists( 'wp_defer_term_counting' ) ) {
		wp_defer_term_counting( true );
	}
	if ( function_exists( 'wp_defer_comment_counting' ) ) {
		wp_defer_comment_counting( true );
	}

	$updated_posts = 0;
	$updated_meta  = 0;
	$updated_opts  = 0;

	try {
		// POSTS: candidate query first, then boundary-safe replacement in PHP.
		$post_like = volissam_mcf_like_or_clause( 'post_content', $pairs, [ $wpdb, 'esc_like' ] );
		$last_id = 0;
		do {
			// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional maintenance batch read immediately followed by WordPress API writes; caching would risk stale replacements.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT ID, post_content FROM {$wpdb->posts}
					 WHERE ID > %d
					   AND post_type <> 'revision'
					   AND post_status NOT IN ('trash','auto-draft')
					   AND {$post_like['sql']}
					 ORDER BY ID ASC
					 LIMIT 400",
					$last_id,
					...$post_like['params']
				)
			);
			if ( ! $rows ) {
				break;
			}
			foreach ( $rows as $row ) {
				$last_id = (int) $row->ID;
				if ( ! current_user_can( 'edit_post', (int) $row->ID ) ) {
					continue;
				}
				$orig = (string) $row->post_content;
				$repl = volissam_mcf_replace_internal_http_string( $orig, $pairs );
				if ( $repl !== $orig ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Direct core-table update is required to preserve post_content exactly during the bulk repair; post cache is explicitly cleaned immediately after.
					$changed = $wpdb->update(
						$wpdb->posts,
						[ 'post_content' => $repl ],
						[ 'ID' => (int) $row->ID ],
						[ '%s' ],
						[ '%d' ]
					);
					if ( $changed !== false && $changed > 0 ) {
						clean_post_cache( (int) $row->ID );
						$updated_posts++;
					}
				}
			}
		} while ( count( $rows ) === 400 );

		// POSTMETA: preserve serialization and nested values.
		$meta_like = volissam_mcf_like_or_clause( 'pm.meta_value', $pairs, [ $wpdb, 'esc_like' ] );
		$last_id = 0;
		do {
			// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional maintenance batch read immediately followed by WordPress API writes; caching would risk stale replacements.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.meta_id, pm.post_id, pm.meta_value
					 FROM {$wpdb->postmeta} pm
					 INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id
					 WHERE pm.meta_id > %d
					   AND p.post_type <> 'revision'
					   AND p.post_status NOT IN ('trash','auto-draft')
					   AND {$meta_like['sql']}
					 ORDER BY pm.meta_id ASC
					 LIMIT 600",
					$last_id,
					...$meta_like['params']
				)
			);
			if ( ! $rows ) {
				break;
			}
			foreach ( $rows as $row ) {
				$last_id = (int) $row->meta_id;
				if ( ! current_user_can( 'edit_post', (int) $row->post_id ) ) {
					continue;
				}
				$safe_serialized = true;
				$orig = volissam_mcf_safe_maybe_unserialize( $row->meta_value, $safe_serialized );
				if ( ! $safe_serialized ) continue;
				$repl = volissam_mcf_recursive_replace_internal( $orig, $pairs );
				if ( $repl !== $orig && update_metadata_by_mid( 'post', (int) $row->meta_id, $repl ) ) {
					$updated_meta++;
				}
			}
		} while ( count( $rows ) === 600 );

		// OPTIONS: skip core URL settings and transient caches.
		$ex1 = $wpdb->esc_like( '_transient_' ) . '%';
		$ex2 = $wpdb->esc_like( '_site_transient_' ) . '%';
		$opt_like = volissam_mcf_like_or_clause( 'option_value', $pairs, [ $wpdb, 'esc_like' ] );
		$last_id = 0;
		do {
			// phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional maintenance batch read immediately followed by WordPress API writes; caching would risk stale replacements.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT option_id, option_name, option_value, autoload
					 FROM {$wpdb->options}
					 WHERE option_id > %d
					   AND option_name NOT IN ('home','siteurl')
					   AND option_name NOT LIKE %s
					   AND option_name NOT LIKE %s
					   AND {$opt_like['sql']}
					 ORDER BY option_id ASC
					 LIMIT 500",
					$last_id,
					$ex1,
					$ex2,
					...$opt_like['params']
				)
			);
			if ( ! $rows ) {
				break;
			}
			foreach ( $rows as $row ) {
				$last_id = (int) $row->option_id;
				$safe_serialized = true;
				$orig = volissam_mcf_safe_maybe_unserialize( $row->option_value, $safe_serialized );
				if ( ! $safe_serialized ) continue;
				$repl = volissam_mcf_recursive_replace_internal( $orig, $pairs );
				if ( $repl !== $orig ) {
					$autoload = in_array( (string) $row->autoload, [ 'yes', 'on', 'auto-on', 'auto' ], true );
					if ( update_option( (string) $row->option_name, $repl, $autoload ) ) {
						$updated_opts++;
					}
				}
			}
		} while ( count( $rows ) === 500 );
	} finally {
		if ( function_exists( 'wp_defer_term_counting' ) ) {
			wp_defer_term_counting( false );
		}
		if ( function_exists( 'wp_defer_comment_counting' ) ) {
			wp_defer_comment_counting( false );
		}
	}

	return [
		'posts'    => $updated_posts,
		'postmeta' => $updated_meta,
		'options'  => $updated_opts,
		'total'    => $updated_posts + $updated_meta + $updated_opts,
	];
}

/**
 * Old scan counters used object-cache entries; current scans are fresh.
 * Keep this helper as a compatibility no-op for existing callers.
 */
function volissam_mcf_clear_scan_cache(): void {
	// Intentionally empty.
}

// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
/**
 * Runtime mixed-content fixer inspired by the output-buffer approach used by
 * Really Simple SSL. This is intentionally non-destructive: it changes the
 * rendered HTML response only and never writes to the database.
 */
function volissam_mcf_runtime_enabled(): bool {
	return ! is_admin()
		&& ! wp_doing_ajax()
		&& volissam_request_is_https()
		&& (bool) get_option( VOLISSAM_OPT_MCF_RUNTIME, false );
}

function volissam_mcf_runtime_replace( string $buffer ): string {
	if ( $buffer === '' || strncmp( ltrim( $buffer ), '<?xml', 5 ) === 0 ) {
		return $buffer;
	}

    // The output fixer is an HTML transformation, never a generic response
    // rewriter. Do not touch downloads or non-HTML responses generated on a
    // normal frontend route by WordPress, a theme, or another plugin.
    $content_type = '';
    foreach ( headers_list() as $response_header ) {
        $header_line = (string) $response_header;
        if ( stripos( $header_line, 'Content-Disposition:' ) === 0
            && stripos( $header_line, 'attachment' ) !== false ) {
            return $buffer;
        }
        if ( stripos( $header_line, 'Content-Type:' ) === 0 ) {
            $content_type = strtolower( trim( substr( $header_line, strlen( 'Content-Type:' ) ) ) );
        }
    }
    if ( $content_type !== ''
        && strpos( $content_type, 'text/html' ) !== 0
        && strpos( $content_type, 'application/xhtml+xml' ) !== 0 ) {
        return $buffer;
    }
    if ( $content_type === '' ) {
        $probe = strtolower( ltrim( substr( $buffer, 0, 4096 ) ) );
        $looks_html = strpos( $probe, '<!doctype html' ) !== false
            || strpos( $probe, '<html' ) !== false
            || strpos( $probe, '<head' ) !== false
            || strpos( $probe, '<body' ) !== false;
        if ( ! $looks_html ) {
            return $buffer;
        }
    }

	$pairs = volissam_mcf_base_scheme_candidates();
	foreach ( $pairs as $pair ) {
		$buffer = str_replace(
			[ $pair['http'], str_replace( '/', '\\/', $pair['http'] ) ],
			[ $pair['https'], str_replace( '/', '\\/', $pair['https'] ) ],
			$buffer
		);
	}

	// Resource-bearing attributes and CSS references may point to third-party
	// HTTP assets. Browsers block these on HTTPS pages, so upgrade the scheme in
	// the rendered response without persisting any database changes.
	$patterns = [
		'/\b(src|poster|data-src|data-lazy-src)=(\"|\')http:\/\//i',
		'/\b(href)=(\"|\')http:\/\/(?=[^\"\']+\.(?:css|js)(?:[?#\"\']|$))/i',
		'/\b(content)=(\"|\')http:\/\//i',
		'/\b(action)=(\"|\')http:\/\//i',
		'/url\((\s*[\"\']?)http:\/\//i',
	];
	$replacements = [
		'$1=$2https://',
		'$1=$2https://',
		'$1=$2https://',
		'$1=$2https://',
		'url($1https://',
	];
	$buffer = preg_replace( $patterns, $replacements, $buffer ) ?? $buffer;

	// srcset can contain multiple URLs in one attribute.
	$buffer = preg_replace_callback(
		'/\bsrcset=(\"|\')(.*?)\1/is',
		static function ( array $m ): string {
			return 'srcset=' . $m[1] . str_replace( 'http://', 'https://', $m[2] ) . $m[1];
		},
		$buffer
	) ?? $buffer;

	// Marker allows Volixta to verify that the output fixer really ran.
	if ( stripos( $buffer, '<body' ) !== false && stripos( $buffer, 'data-volixta-mcf=' ) === false ) {
		$buffer = preg_replace( '/<body\b/i', '<body data-volixta-mcf="1"', $buffer, 1 ) ?? $buffer;
	}

	return $buffer;
}

function volissam_mcf_runtime_start(): void {
	if ( ! volissam_mcf_runtime_enabled() ) {
		return;
	}
	if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return;
	}
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return;
	}
	ob_start( 'volissam_mcf_runtime_replace' );
}
add_action( 'template_redirect', 'volissam_mcf_runtime_start', 0 );

/**
 * Return the most recent rendered-frontend check without making a network request.
 * The HTTPS context is derived locally so the admin UI can explain when mixed
 * content is not applicable, while the actual frontend fetch remains user-initiated.
 */
function volissam_mcf_get_cached_live_check(): array {
	$default = [
		'checked'        => false,
		'reachable'      => false,
		'fixer_detected' => false,
		'remaining'      => 0,
		'secure_context' => 'https' === strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_SCHEME ) ),
		'error'          => '',
	];
	$cached = get_transient( 'volissam_mcf_live_check' );
	return is_array( $cached ) ? array_merge( $default, $cached ) : $default;
}

/**
 * Fetch the public HTTPS homepage and count obvious HTTP resources in the
 * rendered HTML. When Live Fixer is enabled, also confirm its marker is present.
 * This network check is only called from an explicit administrator action.
 */
function volissam_mcf_live_check( bool $force = false ): array {
	$default = [
		'checked'        => false,
		'reachable'      => false,
		'fixer_detected' => false,
		'remaining'      => 0,
		'secure_context' => false,
		'error'          => '',
	];
	if ( ! $force ) {
		$cached = volissam_mcf_get_cached_live_check();
		if ( ! empty( $cached['checked'] ) ) {
			return $cached;
		}
	}

	$url = home_url( '/' );
	$default['secure_context'] = 'https' === strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );

	// Mixed content only exists in an HTTPS document. Do not classify normal
	// HTTP resources as insecure while the WordPress Home URL is still HTTP.
	if ( ! $default['secure_context'] ) {
		$default['checked'] = true;
		return $default;
	}

	$response = wp_safe_remote_get( $url, [ 'timeout' => 8, 'redirection' => 2, 'sslverify' => true, 'limit_response_size' => 2 * 1024 * 1024, 'headers' => [ 'Cache-Control' => 'no-cache' ] ] );
	if ( is_wp_error( $response ) ) {
		$out = $default;
		$out['checked'] = true;
		$out['error'] = $response->get_error_message();
		set_transient( 'volissam_mcf_live_check', $out, 5 * MINUTE_IN_SECONDS );
		return $out;
	}
	$code = (int) wp_remote_retrieve_response_code( $response );
	$body = (string) wp_remote_retrieve_body( $response );
	$out = $default;
	$out['checked'] = true;
	$out['reachable'] = $code >= 200 && $code < 400;
	$out['fixer_detected'] = strpos( $body, 'data-volixta-mcf="1"' ) !== false || strpos( $body, "data-volixta-mcf='1'" ) !== false;

	$patterns = [
		'/\b(?:src|poster|data-src|data-lazy-src)=[\"\']http:\/\//i',
		'/\bhref=[\"\']http:\/\/[^\"\']+\.(?:css|js)(?:[?#\"\']|$)/i',
		'/url\(\s*[\"\']?http:\/\//i',
		'/\bsrcset=[\"\'][^\"\']*http:\/\//i',
	];
	$count = 0;
	foreach ( $patterns as $pattern ) {
		$count += preg_match_all( $pattern, $body, $m );
	}
	$out['remaining'] = $count;
	set_transient( 'volissam_mcf_live_check', $out, 5 * MINUTE_IN_SECONDS );
	return $out;
}
