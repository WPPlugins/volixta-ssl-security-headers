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

if (! function_exists('volissam_field_key')) {
    function volissam_field_key($name)
    {
        return strtolower(str_replace([' ', '-', '_'], '', $name));
    }
}
