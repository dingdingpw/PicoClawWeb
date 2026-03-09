<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);

$currentUser = pico_demo_current_user();
$oauthEnabled = pico_demo_is_oauth_enabled($config);
$passwordLoginEnabled = pico_demo_password_login_enabled($config);
$sessions = [];
$activeSession = null;

if ($currentUser !== null) {
    $storageKey = pico_demo_current_user_storage_key($currentUser);
    $activeSession = pico_demo_ensure_default_session($config, $storageKey);
    $sessions = pico_demo_list_sessions($config, $storageKey);
}

$clientConfig = [
    'mode' => 'php-proxy',
    'title' => (string) $config['title'],
    'subtitle' => (string) $config['subtitle'],
    'assistantName' => (string) $config['assistantName'],
    'userName' => (string) $config['userName'],
    'apiEndpoint' => './api.php',
    'csrfToken' => pico_demo_csrf_token(),
    'currentUser' => $currentUser,
    'initialState' => [
        'sessions' => $sessions,
        'activeSession' => $activeSession,
    ],
    'features' => [
        'historyPersistence' => true,
        'login' => $passwordLoginEnabled,
        'oauthLogin' => $oauthEnabled,
        'sessionIsolation' => true,
        'proxyAuth' => true,
        'contentModeration' => (bool) (($config['moderation']['enabled'] ?? false)),
    ],
];

$oauthAuthorizeUrl = $oauthEnabled ? pico_demo_oauth_authorize_url($config) : '';
?><!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= htmlspecialchars($clientConfig['title'], ENT_QUOTES, 'UTF-8') ?></title>
  <link rel="stylesheet" href="./style.css">
</head>
<body>
  <div id="auth-shell" class="auth-shell<?= $currentUser === null ? '' : ' hidden' ?>">
    <div class="auth-card">
      <div>
        <div class="auth-brand">
          <h1 data-page-title><?= htmlspecialchars($clientConfig['title'], ENT_QUOTES, 'UTF-8') ?></h1>
          <p data-page-subtitle><?= htmlspecialchars($clientConfig['subtitle'], ENT_QUOTES, 'UTF-8') ?></p>
        </div>

        <div class="auth-copy">
          <p>PHP 服务端代替浏览器连接 Pico 网关，所以浏览器不会直接暴露 Pico token。</p>
          <ul>
            <li>支持账号密码登录 / OAuth 登录二选一或同时启用</li>
            <li>支持会话隔离</li>
            <li>支持历史消息持久化</li>
            <li>支持服务端代理鉴权</li>
            <li>支持 AJAX 无刷新发送 / 切换会话 / 登录退出</li>
          </ul>
        </div>
      </div>

      <div>
        <?php if ($passwordLoginEnabled): ?>
          <form id="login-form" class="login-form">
            <label>
              <span>用户名</span>
              <input id="login-username" name="username" type="text" autocomplete="username" placeholder="请输入用户名" required>
            </label>

            <label>
              <span>密码</span>
              <input id="login-password" name="password" type="password" autocomplete="current-password" placeholder="请输入密码" required>
            </label>

            <div id="login-error" class="form-error hidden"></div>
            <button type="submit" class="primary wide">账号密码登录</button>
          </form>
        <?php else: ?>
          <div class="notice compact">
            当前已关闭账号密码登录。请启用 <code>oauth.enabled</code> 后使用 OAuth 登录。
          </div>
        <?php endif; ?>

        <?php if ($oauthEnabled): ?>
          <div class="oauth-entry">
            <a class="oauth-button" href="<?= pico_demo_escape($oauthAuthorizeUrl) ?>">使用 OAuth 平台登录</a>
          </div>
        <?php endif; ?>

        <div class="notice compact">
          <?php if ($passwordLoginEnabled): ?>
            默认账号配置在 <code>examples/pico-webchat/config.php</code> 的 <code>users</code> 中,更改密码后config默认账号密码失效。
          <?php else: ?>
            当前建议通过 <code>examples/pico-webchat/client/</code> 下的 OAuth 入口发起登录，并在 <code>config.php</code> 的 <code>oauth</code> 段配置服务端地址、Client ID、Client Secret。
          <?php endif; ?>
        </div>
      </div>
    </div>
  </div>

  <div id="chat-shell" class="chat-shell<?= $currentUser !== null ? '' : ' hidden' ?>">
    <header class="topbar">
      <div class="topbar-main">
        <button id="sidebar-toggle" type="button" class="icon-button mobile-only" aria-label="打开会话面板">☰</button>
        <h1 data-page-title><?= htmlspecialchars($clientConfig['title'], ENT_QUOTES, 'UTF-8') ?></h1>
        <p data-page-subtitle><?= htmlspecialchars($clientConfig['subtitle'], ENT_QUOTES, 'UTF-8') ?></p>
      </div>
      <div class="status-group">
        <div id="status-pill" class="status-pill <?= $currentUser !== null ? 'open' : 'closed' ?>"><?= $currentUser !== null ? '已登录，AJAX 无刷新模式' : '请先登录' ?></div>
        <div class="session-label">当前 Pico 会话：<span id="session-id"></span></div>
      </div>
    </header>

    <div id="sidebar-backdrop" class="sidebar-backdrop"></div>

    <div class="layout">
      <aside id="sidebar" class="sidebar">
        <div class="sidebar-mobile-header mobile-only">
          <strong>会话菜单</strong>
          <button id="sidebar-close-btn" type="button" class="icon-button" aria-label="关闭会话面板">×</button>
        </div>

        <div class="sidebar-brand">
          <h2>Work with Pico</h2>
          <p>聊天页</p>
        </div>

        <div class="user-card">
          <strong>当前账号</strong>
          <div id="current-user-name"><?= htmlspecialchars((string) ($currentUser['displayName'] ?? $currentUser['username'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></div>
          <div class="user-meta">用户名：<span id="current-user-username"><?= htmlspecialchars((string) ($currentUser['username'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></span></div>
          <div class="user-meta">登录方式：<span id="current-user-auth-type"><?= htmlspecialchars((string) ($currentUser['authType'] ?? '-'), ENT_QUOTES, 'UTF-8') ?></span></div>
        </div>

        <div class="sidebar-actions">
          <button id="new-session-btn" type="button" class="primary">＋ 新对话</button>
          <a id="change-password-link" href="./change-password.php" class="ghost button-link hidden">修改密码</a>
          <button id="logout-btn" type="button" class="ghost">退出登录</button>
        </div>

        <div class="session-panel">
          <div class="session-panel-header">
            <h3>对话历史</h3>
            <span id="session-count"><?= count($sessions) ?></span>
          </div>
          <div id="session-list" class="session-list"></div>
        </div>
      </aside>

      <main class="main-panel">
        <div id="messages" class="messages"></div>

        <div id="typing" class="typing hidden">
          <span>正在输入...</span>
          <span class="dots"><span></span><span></span><span></span></span>
        </div>

        <form id="composer" class="composer">
          <textarea id="message-input" placeholder="输入消息"></textarea>

          <div class="composer-actions">
            <div class="button-group">
              <span class="hint">支持 Markdown / 代码块；消息先发到 PHP，再由 PHP 代理转发到 Pico。</span>
            </div>

            <div class="button-group">
              <button id="send-btn" type="submit" class="primary">发送</button>
            </div>
          </div>
        </form>
      </main>
    </div>
  </div>

  <script>
    window.PICO_WEBCHAT_CONFIG = <?= json_encode($clientConfig, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) ?>;
  </script>
  <script src="./app.js"></script>
</body>
</html>