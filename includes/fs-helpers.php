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
    // Sensitive Volixta files are protected with local realpath/inode/flock and
    // same-directory atomic rename checks. Those guarantees are only meaningful
    // with the Direct transport; never inherit an FTP/SSH filesystem instance
    // initialized by another plugin or request.
    if (! class_exists('WP_Filesystem_Base')) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
    }
    if (! class_exists('WP_Filesystem_Direct')) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
    }

    return class_exists('WP_Filesystem_Direct') ? new WP_Filesystem_Direct(null) : null;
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


function volissam_fs_move(string $src, string $dst, bool $overwrite = true): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->move($src, $dst, $overwrite) : false;
}

/**
 * Atomically replace an existing local file without ever deleting or truncating
 * the destination first. This is intentionally stricter than
 * WP_Filesystem_Direct::move( ..., true ), which may delete the destination
 * before attempting the rename.
 *
 * The source and destination must be regular, non-symlink files in the same
 * directory. A native same-directory rename is atomic on platforms that support
 * replacement of an existing file. On platforms where that operation is not
 * supported, rename() fails and the existing destination remains untouched.
 * There is deliberately no copy/delete fallback for sensitive files such as
 * wp-config.php.
 */
function volissam_fs_atomic_replace_existing_no_delete(string $src, string $dst): bool
{
    if ($src === '' || $dst === '' || $src === $dst) return false;
    if (is_link($src) || is_link($dst)) return false;
    if (! is_file($src) || ! is_file($dst)) return false;

    $src_dir = realpath(dirname($src));
    $dst_dir = realpath(dirname($dst));
    if (! is_string($src_dir) || ! is_string($dst_dir) || $src_dir !== $dst_dir) return false;

    // Native rename is the only replacement operation used here. Do not add a
    // delete, copy-to-destination, fopen('w'), or WP_Filesystem overwrite
    // fallback: failing closed is what protects the existing destination.
    // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- native same-directory rename is required for atomic no-delete replacement semantics.
    return @rename($src, $dst);
}

/**
 * Replace an existing small managed file with exact contents using an
 * exclusive same-directory temporary file and an atomic no-delete rename.
 * The destination must already be a regular non-symlink file.
 */
function volissam_fs_replace_exact_existing(string $path, string $contents, int $mode = 0644): bool
{
    if ($path === '' || is_link($path) || ! is_file($path)) return false;
    $dir = dirname($path);
    if (! volissam_fs_is_dir($dir) || ! volissam_fs_is_writable($dir)) return false;

    $tmp = trailingslashit($dir) . '.volixta-replace-' . wp_generate_password(18, false, false) . '.tmp';
    if (file_exists($tmp) || is_link($tmp)) return false;
    if (! volissam_fs_create_or_verify_exact($tmp, $contents, $mode)) return false;

    if (! volissam_fs_atomic_replace_existing_no_delete($tmp, $path)) {
        if (file_exists($tmp) && ! is_link($tmp)) volissam_fs_delete($tmp);
        return false;
    }
    volissam_fs_chmod($path, $mode);
    $actual = volissam_fs_get_contents($path);
    return is_string($actual) && hash_equals(hash('sha256', $contents), hash('sha256', $actual));
}

/**
 * Verify that a managed marker block is the only byte-level difference between
 * two sensitive configuration snapshots. The block may be added, removed, or
 * replaced, but every byte outside it must remain identical. Malformed or
 * duplicate markers fail closed.
 */

function volissam_fs_marker_only_replacement_is_safe(string $before, string $after, string $marker): bool
{
    if ($marker === '' || preg_match('/[\r\n]/', $marker)) return false;

    $strip = static function (string $contents) use ($marker) {
        $quoted = preg_quote($marker, '/');
        preg_match_all('/^# BEGIN ' . $quoted . '[ \t]*\r?$/m', $contents, $begins, PREG_OFFSET_CAPTURE);
        preg_match_all('/^# END ' . $quoted . '[ \t]*\r?$/m', $contents, $ends, PREG_OFFSET_CAPTURE);

        $begin_count = count($begins[0] ?? []);
        $end_count   = count($ends[0] ?? []);
        if ($begin_count !== $end_count || $begin_count > 1) return false;
        if ($begin_count === 0) return $contents;

        $start     = (int) $begins[0][0][1];
        $end_start = (int) $ends[0][0][1];
        if ($end_start <= $start) return false;

        $end = $end_start + strlen((string) $ends[0][0][0]);
        if (substr($contents, $end, 2) === "\r\n") $end += 2;
        elseif (substr($contents, $end, 1) === "\n" || substr($contents, $end, 1) === "\r") $end += 1;

        return substr($contents, 0, $start) . substr($contents, $end);
    };

    $before_unmanaged = $strip($before);
    $after_unmanaged  = $strip($after);
    if (! is_string($before_unmanaged) || ! is_string($after_unmanaged)) return false;

    return hash_equals(hash('sha256', $before_unmanaged), hash('sha256', $after_unmanaged));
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
    if (function_exists('fsync')) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fsync -- durability barrier for a sensitive temporary replacement file.
        @fsync($handle);
    }

    $opened_stat = @fstat($handle);

    // Prefer descriptor-level chmod where the PHP build provides it. Some PHP
    // builds omit fchmod(), so the portable fallback verifies that the pathname
    // still resolves to the exact inode opened with exclusive-create before and
    // after chmod(). Keeping the handle open narrows the path-replacement window.
    $permissions_ok = false;
    if (function_exists('fchmod')) {
        $permissions_ok = @fchmod($handle, $mode);
    } else {
        clearstatcache(true, $path);
        $before_chmod = (! is_link($path) && is_file($path)) ? @lstat($path) : false;
        $same_open_file = is_array($opened_stat) && is_array($before_chmod);
        foreach (['dev', 'ino'] as $field) {
            if ($same_open_file && isset($opened_stat[$field], $before_chmod[$field])
                && (string) $opened_stat[$field] !== (string) $before_chmod[$field]) {
                $same_open_file = false;
            }
        }
        if ($same_open_file) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- native chmod is used while the exclusive-created handle remains open, with inode checks on both sides.
            $permissions_ok = @chmod($path, $mode);
            clearstatcache(true, $path);
            $after_chmod = (! is_link($path) && is_file($path)) ? @lstat($path) : false;
            if (! is_array($after_chmod)) {
                $permissions_ok = false;
            } else {
                foreach (['dev', 'ino'] as $field) {
                    if (isset($opened_stat[$field], $after_chmod[$field])
                        && (string) $opened_stat[$field] !== (string) $after_chmod[$field]) {
                        $permissions_ok = false;
                    }
                }
            }
        }
    }
    if (! $permissions_ok) $ok = false;

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the exclusive native handle used to guarantee no-overwrite creation.
    @fclose($handle);

    if (! $ok) {
        // Do not unlink on failure: the path may have been changed/replaced after
        // closing the handle. Failing closed is safer than deleting newer data.
        return false;
    }

    clearstatcache(true, $path);
    if (is_link($path) || ! is_file($path)) return false;
    $path_stat = @lstat($path);
    if (is_array($opened_stat) && is_array($path_stat)) {
        foreach (['dev', 'ino'] as $field) {
            if (isset($opened_stat[$field], $path_stat[$field])
                && (string) $opened_stat[$field] !== (string) $path_stat[$field]) {
                return false;
            }
        }
    }

    $written_contents = volissam_fs_get_contents($path);
    if ($written_contents === false || ! hash_equals(hash('sha256', $contents), hash('sha256', $written_contents))) {
        // Never "fix" a mismatch with a second write.
        return false;
    }
    return true;
}
