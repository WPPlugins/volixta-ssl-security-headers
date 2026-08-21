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

	if ( is_string( $data ) ) {
		return volissam_mcf_replace_internal_http_string( $data, $pairs );
	}
	if ( is_array( $data ) ) {
		foreach ( $data as $k => $v ) {
			$data[ $k ] = volissam_mcf_recursive_replace_internal( $v, $pairs );
		}
		return $data;
	}
	if ( is_object( $data ) ) {
		foreach ( get_object_vars( $data ) as $prop => $v ) {
			$data->$prop = volissam_mcf_recursive_replace_internal( $v, $pairs );
		}
		return $data;
	}
	return $data;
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

	if ( function_exists( 'wp_defer_term_counting' ) ) {
		wp_defer_term_counting( true );
	}
	if ( function_exists( 'wp_defer_comment_counting' ) ) {
		wp_defer_comment_counting( true );
	}

	$pairs = volissam_mcf_base_scheme_candidates();
	if ( ! $pairs ) {
		return [ 'posts' => 0, 'postmeta' => 0, 'options' => 0, 'total' => 0 ];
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
					"SELECT pm.meta_id, pm.meta_value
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
				$orig = maybe_unserialize( $row->meta_value );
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
				$orig = maybe_unserialize( $row->option_value );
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
