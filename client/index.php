<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);

$oauthEnabled = pico_demo_is_oauth_enabled($config);
$currentUser = pico_demo_current_user();
$authUrl = $oauthEnabled ? pico_demo_oauth_authorize_url($config) : '';
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OAuth 登录入口</title>
    <style>
        body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f4f6fb; font-family: Arial, "Microsoft YaHei", sans-serif; }
        .card { width: 100%; max-width: 520px; background: #fff; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,0,0,.08); padding: 32px; }
        h1 { margin: 0 0 10px; font-size: 28px; }
        .desc { color: #667085; line-height: 1.8; margin-bottom: 24px; }
        .btn { display: inline-flex; align-items: center; justify-content: center; height: 44px; padding: 0 20px; border-radius: 10px; text-decoration: none; }
        .btn-primary { background: #5c46ef; color: #fff; }
        .btn-secondary { background: #eef2ff; color: #4338ca; }
        .box { background: #f8fafc; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; line-height: 1.9; margin-bottom: 20px; }
        .actions { display: flex; gap: 12px; flex-wrap: wrap; }
        .meta { margin-top: 20px; color: #667085; font-size: 13px; line-height: 1.8; }
    </style>
</head>
<body>
<div class="card">
    <h1>OAuth 登录入口</h1>
    <div class="desc">这是 Pico Web Chat 的独立 OAuth 登录入口。登录成功后会回到主聊天页，并自动建立当前用户的独立历史会话存储。</div>

    <?php if (!$oauthEnabled): ?>
        <div class="box">
            当前尚未启用 OAuth。请先在 <code>examples/pico-webchat/config.php</code> 中配置 <code>oauth.enabled</code>、<code>oauth.server</code>、<code>oauth.clientId</code>、<code>oauth.clientSecret</code>。
        </div>
        <div class="actions">
            <a class="btn btn-secondary" href="../index.php">返回主聊天页</a>
        </div>
    <?php elseif ($currentUser !== null): ?>
        <div class="box">
            <div><strong>已登录：</strong><?php echo pico_demo_escape((string)($currentUser['displayName'] ?? $currentUser['username'] ?? '-')); ?></div>
            <div><strong>用户名：</strong><?php echo pico_demo_escape((string)($currentUser['username'] ?? '-')); ?></div>
            <div><strong>登录方式：</strong><?php echo pico_demo_escape((string)($currentUser['authType'] ?? '-')); ?></div>
        </div>
        <div class="actions">
            <a class="btn btn-primary" href="../index.php">进入聊天页</a>
            <a class="btn btn-secondary" href="./logout.php">退出登录</a>
        </div>
    <?php else: ?>
        <div class="actions">
            <a class="btn btn-primary" href="<?php echo pico_demo_escape($authUrl); ?>">使用 OAuth 平台登录</a>
            <a class="btn btn-secondary" href="../index.php">返回主聊天页</a>
        </div>
    <?php endif; ?>

    <div class="meta">
        <div><strong>OAuth Enabled：</strong><?php echo $oauthEnabled ? 'Yes' : 'No'; ?></div>
        <div><strong>OAuth Server：</strong><?php echo pico_demo_escape((string)($config['oauth']['server'] ?? '')); ?></div>
        <div><strong>Client ID：</strong><?php echo pico_demo_escape((string)($config['oauth']['clientId'] ?? '')); ?></div>
        <div><strong>Redirect URI：</strong><?php echo pico_demo_escape(pico_demo_oauth_redirect_uri($config)); ?></div>
    </div>
</div>
</body>
</html>
