<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);
pico_demo_logout();

header('Location: ../index.php');
exit;
