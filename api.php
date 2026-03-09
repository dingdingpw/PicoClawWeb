<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$config = pico_demo_load_config();
pico_demo_start_session($config);

$action = (string) ($_GET['action'] ?? '');

try {
    switch ($action) {
        case 'login':
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('login 只允许 POST。', 405);
            }

            if (!pico_demo_password_login_enabled($config)) {
                throw new RuntimeException('当前未启用账号密码登录，请使用 OAuth 登录。', 403);
            }

            $data = pico_demo_request_data();
            $username = trim((string) ($data['username'] ?? ''));
            $password = (string) ($data['password'] ?? '');

            if ($username === '' || $password === '') {
                throw new RuntimeException('用户名和密码不能为空。', 422);
            }

            $user = pico_demo_find_login_user($config, $username);
            if ($user === null || !pico_demo_verify_password($config, $user, $password)) {
                throw new RuntimeException('用户名或密码错误。', 401);
            }

            pico_demo_login($user);
            $storageKey = pico_demo_current_user_storage_key(pico_demo_require_login());
            $defaultSession = pico_demo_ensure_default_session($config, $storageKey);

            pico_demo_json_response([
                'ok' => true,
                'user' => pico_demo_current_user(),
                'session' => $defaultSession,
                'sessions' => pico_demo_list_sessions($config, $storageKey),
                'csrfToken' => pico_demo_csrf_token(),
            ]);

        case 'logout':
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('logout 只允许 POST。', 405);
            }

            pico_demo_verify_csrf();
            pico_demo_logout();
            pico_demo_json_response([
                'ok' => true,
                'csrfToken' => pico_demo_csrf_token(),
            ]);

        case 'session_create':
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('session_create 只允许 POST。', 405);
            }

            $currentUser = pico_demo_require_login();
            $storageKey = pico_demo_current_user_storage_key($currentUser);
            pico_demo_verify_csrf();
            $data = pico_demo_request_data();
            $title = trim((string) ($data['title'] ?? '')) ?: null;
            $session = pico_demo_create_session_for_user($config, $storageKey, $title);

            pico_demo_json_response([
                'ok' => true,
                'session' => $session,
                'sessions' => pico_demo_list_sessions($config, $storageKey),
            ]);

        case 'session':
            $currentUser = pico_demo_require_login();
            $storageKey = pico_demo_current_user_storage_key($currentUser);
            $sessionId = trim((string) ($_GET['session_id'] ?? ''));
            if ($sessionId === '') {
                throw new RuntimeException('缺少 session_id。', 422);
            }

            $session = pico_demo_load_session($config, $storageKey, $sessionId);
            if ($session === null) {
                throw new RuntimeException('会话不存在。', 404);
            }

            pico_demo_json_response([
                'ok' => true,
                'session' => $session,
                'sessions' => pico_demo_list_sessions($config, $storageKey),
            ]);

        case 'session_delete':
            $currentUser = pico_demo_require_login();
            $storageKey = pico_demo_current_user_storage_key($currentUser);
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('session_delete 只允许 POST。', 405);
            }

            pico_demo_verify_csrf();
            $data = pico_demo_request_data();
            $sessionId = trim((string) ($data['session_id'] ?? ''));
            if ($sessionId === '') {
                throw new RuntimeException('缺少 session_id。', 422);
            }

            $result = pico_demo_delete_session($config, $storageKey, $sessionId);

            pico_demo_json_response([
                'ok' => true,
                'session' => $result['activeSession'],
                'sessions' => $result['sessions'],
            ]);

        case 'message_delete':
            $currentUser = pico_demo_require_login();
            $storageKey = pico_demo_current_user_storage_key($currentUser);
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('message_delete 只允许 POST。', 405);
            }

            pico_demo_verify_csrf();
            $data = pico_demo_request_data();
            $sessionId = trim((string) ($data['session_id'] ?? ''));
            $messageId = trim((string) ($data['message_id'] ?? ''));

            if ($sessionId === '' || $messageId === '') {
                throw new RuntimeException('session_id 和 message_id 不能为空。', 422);
            }

            $updatedSession = pico_demo_delete_message($config, $storageKey, $sessionId, $messageId);

            pico_demo_json_response([
                'ok' => true,
                'session' => $updatedSession,
                'sessions' => pico_demo_list_sessions($config, $storageKey),
            ]);

        case 'send':
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                throw new RuntimeException('send 只允许 POST。', 405);
            }

            $currentUser = pico_demo_require_login();
            $storageKey = pico_demo_current_user_storage_key($currentUser);
            pico_demo_verify_csrf();
            $data = pico_demo_request_data();
            $sessionId = trim((string) ($data['session_id'] ?? ''));
            $content = trim((string) ($data['content'] ?? ''));

            if ($sessionId === '' || $content === '') {
                throw new RuntimeException('session_id 和消息内容不能为空。', 422);
            }

            $session = pico_demo_load_session($config, $storageKey, $sessionId);
            if ($session === null) {
                throw new RuntimeException('会话不存在。', 404);
            }

            pico_demo_guard_user_message($config, $content);

            pico_demo_append_user_message(
                $config,
                $storageKey,
                $sessionId,
                $content,
                (string) ($currentUser['displayName'] ?? $currentUser['username'])
            );

            $assistantMessages = pico_demo_send_to_pico($config, (string) $session['picoSessionId'], $content);
            $updatedSession = pico_demo_append_assistant_messages(
                $config,
                $storageKey,
                $sessionId,
                $assistantMessages,
                (string) $config['assistantName']
            );

            pico_demo_json_response([
                'ok' => true,
                'session' => $updatedSession,
                'sessions' => pico_demo_list_sessions($config, $storageKey),
            ]);

        default:
            throw new RuntimeException('未知接口动作。', 404);
    }
} catch (Throwable $e) {
    $status = $e->getCode();
    if (!is_int($status) || $status < 400 || $status > 599) {
        $status = 500;
    }

    pico_demo_json_response([
        'ok' => false,
        'message' => $e->getMessage(),
    ], $status);
}