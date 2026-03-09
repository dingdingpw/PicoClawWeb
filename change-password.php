<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);

$currentUser = pico_demo_current_user();
$successMessage = '';
$errorMessage = '';

if ($currentUser !== null && (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST')) {
    try {
        pico_demo_verify_csrf();

        if (!pico_demo_can_change_password($currentUser)) {
            throw new RuntimeException('当前登录方式不是账号密码登录，不能在这里修改密码。', 403);
        }

        $currentPassword = (string) ($_POST['current_password'] ?? '');
        $newPassword = (string) ($_POST['new_password'] ?? '');
        $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

        if ($currentPassword === '' || $newPassword === '' || $confirmPassword === '') {
            throw new RuntimeException('请完整填写当前密码、新密码和确认密码。', 422);
        }

        if (!hash_equals($newPassword, $confirmPassword)) {
            throw new RuntimeException('两次输入的新密码不一致。', 422);
        }

        pico_demo_change_password($config, (string) ($currentUser['username'] ?? ''), $currentPassword, $newPassword);
        $successMessage = '密码修改成功。下次登录将优先使用新的密码哈希。';
    } catch (Throwable $e) {
        $errorMessage = $e->getMessage();
    }
}

$canChangePassword = pico_demo_can_change_password($currentUser);
?><!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>修改密码 - <?= pico_demo_escape((string) $config['title']) ?></title>
  <link rel="stylesheet" href="./style.css">
</head>
<body>
  <div class="page-shell">
    <div class="simple-card">
      <h1>修改密码</h1>
      <?php if ($currentUser === null): ?>
        <div class="notice">
          你还没有登录，暂时不能修改密码。请先回到聊天首页登录，再进入这个页面。
        </div>

        <div class="inline-actions">
          <a href="./index.php" class="button-link primary">去登录</a>
        </div>
      <?php else: ?>
        <p>当前账号：<strong><?= pico_demo_escape((string) ($currentUser['displayName'] ?? $currentUser['username'] ?? '-')) ?></strong>（<?= pico_demo_escape((string) ($currentUser['username'] ?? '-')) ?>）</p>

        <?php if ($successMessage !== ''): ?>
          <div class="form-success"><?= pico_demo_escape($successMessage) ?></div>
        <?php endif; ?>

        <?php if ($errorMessage !== ''): ?>
          <div class="form-error"><?= pico_demo_escape($errorMessage) ?></div>
        <?php endif; ?>

        <?php if ($canChangePassword): ?>
          <form method="post" class="login-form">
            <input type="hidden" name="csrf_token" value="<?= pico_demo_escape(pico_demo_csrf_token()) ?>">

            <label>
              <span>当前密码</span>
              <input name="current_password" type="password" autocomplete="current-password" placeholder="请输入当前密码" required>
            </label>

            <label>
              <span>新密码</span>
              <input name="new_password" type="password" autocomplete="new-password" placeholder="至少 6 位" required>
            </label>

            <label>
              <span>确认新密码</span>
              <input name="confirm_password" type="password" autocomplete="new-password" placeholder="请再次输入新密码" required>
            </label>


            <div class="inline-actions">
              <button type="submit" class="primary">保存新密码</button>
              <a href="./index.php" class="button-link ghost">返回聊天页</a>
            </div>
          </form>
        <?php else: ?>
          <div class="notice">
            当前账号是 <code><?= pico_demo_escape((string) ($currentUser['authType'] ?? '-')) ?></code> 登录，不支持在本站直接改密码。
            如果你用的是 OAuth，请到对应的 OAuth 平台修改密码。
          </div>

          <div class="inline-actions">
            <a href="./index.php" class="button-link primary">返回聊天页</a>
            <a href="./client/logout.php" class="button-link ghost">退出当前账号</a>
          </div>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>