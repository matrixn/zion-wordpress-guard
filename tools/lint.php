<?php
declare(strict_types=1);
$paths = [__DIR__ . '/../zion-email-guard.php', __DIR__ . '/../uninstall.php'];
foreach (['src', 'tests', 'templates', 'tools'] as $directory) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__ . '/../' . $directory));
    foreach ($files as $file) {
        if ($file->isFile() && $file->getExtension() === 'php') {
            $paths[] = $file->getPathname();
        }
    }
}
foreach ($paths as $path) {
    passthru(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($path), $code);
    if ($code !== 0) { exit($code); }
}
