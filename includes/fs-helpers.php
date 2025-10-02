<?php
// Exit if accessed directly.
if (! defined('ABSPATH')) exit;

/**
 * WP_Filesystem bootstrap + petits wrappers
 */
function volissam_fs(): ?WP_Filesystem_Base
{
    if (! function_exists('WP_Filesystem')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    $creds_ok = WP_Filesystem();
    if ($creds_ok && isset($GLOBALS['wp_filesystem']) && $GLOBALS['wp_filesystem'] instanceof WP_Filesystem_Base) {
        return $GLOBALS['wp_filesystem'];
    }
    return null;
}

function volissam_fs_exists(string $path): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->exists($path) : file_exists($path);
}

function volissam_fs_is_writable(string $path): bool
{
    $fs = volissam_fs();
    if ($fs) {
        return (bool) $fs->is_writable($path);
    }
    return wp_is_writable($path); // ✅ au lieu de is_writable()
}

function volissam_fs_put_contents(string $path, string $contents): bool
{
    $fs = volissam_fs();
    $chmod = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;

    if ($fs) {
        return (bool) $fs->put_contents($path, $contents, $chmod);
    }

    $result = file_put_contents($path, $contents);
    return $result !== false;
}


function volissam_fs_copy(string $src, string $dst): bool
{
    $fs = volissam_fs();
    return $fs ? (bool) $fs->copy($src, $dst, true, FS_CHMOD_FILE) : (bool) @copy($src, $dst);
}

function volissam_fs_delete(string $path): bool
{
    $fs = volissam_fs();
    if ($fs) {
        return (bool) $fs->delete($path, false, 'f');
    }
    return (bool) wp_delete_file($path); // ✅ au lieu de unlink()
}

if (! function_exists('volissam_field_key')) {
    function volissam_field_key($name)
    {
        return strtolower(str_replace([' ', '-', '_'], '', $name));
    }
}