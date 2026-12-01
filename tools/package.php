<?php
declare(strict_types=1);

$root = dirname(__DIR__);
$target = $root . '/build';
if (!is_dir($target) && !mkdir($target, 0755, true)) { throw new RuntimeException('Cannot create build directory.'); }
$archive = new ZipArchive();
$path = $target . '/zion-email-guard-0.7.1.zip';
if ($archive->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) { throw new RuntimeException('Cannot open archive.'); }
$files = ['zion-email-guard.php', 'uninstall.php', 'README.md', 'readme.txt', 'CHANGELOG.md', 'LICENSE'];
foreach (['src', 'assets', 'templates', 'languages', 'docs'] as $directory) {
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $directory));
    foreach ($iterator as $file) {
        if ($file->isFile()) { $files[] = str_replace('\\', '/', substr($file->getPathname(), strlen($root) + 1)); }
    }
}
sort($files);
foreach ($files as $file) {
    if (!$archive->addFile($root . '/' . $file, 'zion-email-guard/' . $file)) { throw new RuntimeException('Cannot add release file.'); }
}
if (!$archive->close()) { throw new RuntimeException('Cannot finalize archive.'); }
echo $path . PHP_EOL;
