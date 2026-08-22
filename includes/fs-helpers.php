<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) exit;

/**
 * Return a WordPress filesystem instance for local plugin-managed files.
 *
 * Volixta works with server-local files (.htaccess, ACME material and backups),
 * so the Direct transport is the safe fallback when the global filesystem has
 * not already been initialized by WordPress.
 */
function volissam_fs(): ?WP_Filesystem_Base
{
    if (! function_exists('WP_Filesystem')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }

    if (isset($GLOBALS['wp_filesystem']) && $GLOBALS['wp_filesystem'] instanceof WP_Filesystem_Base) {
        return $GLOBALS['wp_filesystem'];
    }

    if (WP_Filesystem() && isset($GLOBALS['wp_filesystem']) && $GLOBALS['wp_filesystem'] instanceof WP_Filesystem_Base) {
        return $GLOBALS['wp_filesystem'];
    }

    if (! class_exists('WP_Filesystem_Direct')) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
    }

    if (class_exists('WP_Filesystem_Direct')) {
        return new WP_Filesystem_Direct(null);
    }

    return null;
}

function volissam_fs_exists(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->exists($path) : file_exists($path);
}

function volissam_fs_is_file(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->is_file($path) : is_file($path);
}

function volissam_fs_is_dir(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->is_dir($path) : is_dir($path);
}

function volissam_fs_is_readable(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->is_readable($path) : is_readable($path);
}

function volissam_fs_is_writable(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->is_writable($path) : wp_is_writable($path);
}

function volissam_fs_get_contents(string $path)
{
    $fs = volissam_fs();
    return $fs ? $fs->get_contents($path) : false;
}

function volissam_fs_put_contents(string $path, string $contents, int $mode = 0644): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->put_contents($path, $contents, $mode) : false;
}

function volissam_fs_chmod(string $path, int $mode, bool $recursive = false): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->chmod($path, $mode, $recursive) : false;
}

function volissam_fs_copy(string $src, string $dst, bool $overwrite = true, int $mode = 0644): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->copy($src, $dst, $overwrite, $mode) : false;
}

function volissam_fs_move(string $src, string $dst, bool $overwrite = true): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->move($src, $dst, $overwrite) : false;
}

function volissam_fs_delete(string $path, bool $recursive = false, $type = false): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->delete($path, $recursive, $type) : false;
}

function volissam_fs_size(string $path): int
{
    $fs = volissam_fs();
    if (! $fs) return 0;
    $size = $fs->size($path);
    return is_numeric($size) ? (int) $size : 0;
}

/**
 * Acquire a Volixta-only advisory lock for a sensitive file path.
 * This serializes concurrent Volixta mutations; source SHA-256 checks must still
 * be used to detect edits performed by external processes.
 *
 * @return resource|false
 */
function volissam_fs_acquire_path_lock(string $path, string $prefix = 'volixta-file')
{
    $lock_dir = function_exists('get_temp_dir') ? get_temp_dir() : sys_get_temp_dir();
    $lock_dir = trailingslashit((string) $lock_dir);
    if ($lock_dir === '' || ! is_dir($lock_dir) || ! volissam_fs_is_writable($lock_dir)) return false;

    $safe_prefix = preg_replace('/[^a-z0-9_-]/i', '-', $prefix);
    $key = substr(hash('sha256', wp_normalize_path($path)), 0, 24);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flock requires a local handle.
    $handle = @fopen($lock_dir . $safe_prefix . '-' . $key . '.lock', 'c+b');
    if (! is_resource($handle)) return false;
    if (! @flock($handle, LOCK_EX)) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
        return false;
    }
    return $handle;
}

function volissam_fs_release_path_lock($handle): void
{
    if (is_resource($handle)) {
        @flock($handle, LOCK_UN);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the native flock handle opened above.
        @fclose($handle);
    }
}

if (! function_exists('volissam_field_key')) {
    function volissam_field_key($name)
    {
        return strtolower(str_replace([' ', '-', '_'], '', $name));
    }
}

/**
 * Create a plugin protection file only when it does not exist, or verify that an
 * existing file already contains exactly the expected bytes. Never overwrite an
 * existing file with different content.
 */
function volissam_fs_create_or_verify_exact(string $path, string $contents, int $mode = 0644): bool
{
    if (is_link($path)) return false;

    if (volissam_fs_exists($path)) {
        if (! volissam_fs_is_file($path) || ! volissam_fs_is_readable($path)) return false;
        $current = volissam_fs_get_contents($path);
        if ($current === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $current))) {
            return false;
        }
        return true;
    }

    $dir = dirname($path);
    if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) return false;

    // Use exclusive-create mode instead of a normal overwrite-capable write.
    // If another process creates the path after the check above, fopen('x')
    // fails rather than truncating or replacing that newer file.
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- exclusive creation is required for no-overwrite semantics.
    $handle = @fopen($path, 'x+b');
    if ($handle === false) {
        // A concurrent creator may have won the race. Accept only an exact file;
        // never overwrite it to make it match.
        if (is_link($path) || ! volissam_fs_is_file($path) || ! volissam_fs_is_readable($path)) return false;
        $current = volissam_fs_get_contents($path);
        return $current !== false && hash_equals(hash('sha256', $contents), hash('sha256', $current));
    }

    $ok = true;
    $length = strlen($contents);
    $offset = 0;
    while ($offset < $length) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see exclusive fopen rationale above.
        $written = @fwrite($handle, substr($contents, $offset));
        if ($written === false || $written === 0) {
            $ok = false;
            break;
        }
        $offset += $written;
    }
    if ($length === 0) $ok = true;
    @fflush($handle);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the exclusive native handle used to guarantee no-overwrite creation.
    @fclose($handle);
    volissam_fs_chmod($path, $mode);

    if (! $ok) {
        // Do not unlink on failure: the path may have been changed/replaced after
        // closing the handle. Failing closed is safer than deleting newer data.
        return false;
    }

    $written_contents = volissam_fs_get_contents($path);
    if ($written_contents === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $written_contents))) {
        // Never "fix" a mismatch with a second write.
        return false;
    }
    return true;
}
