<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);

try {
    if (!pico_demo_is_oauth_enabled($config)) {
        throw new RuntimeException('当前未启用 OAuth 登录。', 403);
    }

    $state = (string) ($_GET['state'] ?? '');
    if ($state === '' || !pico_demo_oauth_state_valid($state)) {
        throw new RuntimeException('无效的请求（state 不匹配）。', 400);
    }

    unset($_SESSION['oauth_state']);

    if (isset($_GET['error'])) {
        $desc = (string) ($_GET['error_description'] ?? $_GET['error']);
        throw new RuntimeException('授权失败：' . $desc, 400);
    }

    $code = trim((string) ($_GET['code'] ?? ''));
    if ($code === '') {
        throw new RuntimeException('缺少授权码。', 400);
    }

    $tokenData = pico_demo_oauth_exchange_code($config, $code);
    $userInfo = pico_demo_oauth_fetch_userinfo($config, (string) $tokenData['access_token']);
    $mappedUser = pico_demo_map_oauth_user($config, $userInfo);

    pico_demo_set_oauth_session($userInfo, (string) $tokenData['access_token']);
    pico_demo_login($mappedUser);

    header('Location: ../index.php');
    exit;
} catch (Throwable $e) {
    $status = $e->getCode();
    if (!is_int($status) || $status < 400 || $status > 599) {
        $status = 500;
    }

    http_response_code($status);
}
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OAuth 回调失败</title>
    <style>
        body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f4f6fb; font-family: Arial, "Microsoft YaHei", sans-serif; }
        .card { width: 100%; max-width: 560px; background: #fff; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,0,0,.08); padding: 32px; }
        h1 { margin: 0 0 12px; font-size: 28px; }
        p { color: #667085; line-height: 1.8; }
        .error { margin-top: 16px; padding: 14px 16px; border-radius: 12px; background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
        a { display: inline-flex; margin-top: 20px; text-decoration: none; background: #5c46ef; color: #fff; padding: 10px 16px; border-radius: 10px; }
    </style>
</head>
<body>
<div class="card">
    <h1>OAuth 登录失败</h1>
    <p>回调阶段没有完成，请检查 OAuth 配置、回调地址、state 参数以及用户信息映射字段。</p>
    <div class="error"><?php echo pico_demo_escape($e->getMessage()); ?></div>
    <a href="../index.php">返回主聊天页</a>
</div>
</body>
</html>
