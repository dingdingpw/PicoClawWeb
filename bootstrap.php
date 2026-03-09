<?php

declare(strict_types=1);

function pico_demo_default_moderation_patterns(): array
{
    return [
        [
            'id' => 'dangerous_delete_unix',
            'description' => 'Linux/Unix 危险删除与不可恢复清理',
            'pattern' => "/(?:^|[\\s\"'`])(?:sudo\\s+)?(?:rm|unlink)\\s+-rf(?:\\s+--no-preserve-root)?\\s+(?:\\/|\\/\\*|\\*|\\.\\/|\\.\\.\\/|~|\\$\\{?HOME\\}?|\\/var\\/|\\/etc\\/|\\/home\\/)|\\bfind\\b.{0,160}\\b-delete\\b|\\bshred\\b.{0,160}\\b(?:-u|--remove)\\b|\\bwipefs\\b.{0,120}\\b-a\\b|\\bsrm\\b/iu",
        ],
        [
            'id' => 'dangerous_delete_windows',
            'description' => 'Windows/PowerShell 危险删除与清空',
            'pattern' => '/\b(?:del|erase)\b\s+\/[a-z\s]*\*|\brd\b\s+\/s\s+\/q\b|\b(?:Remove-Item|ri)\b.{0,160}(?:-Recurse|-r)\b.{0,160}(?:-Force|-fo)\b|\bClear-RecycleBin\b.{0,80}-Force\b/iu',
        ],
        [
            'id' => 'disk_wipe_and_format',
            'description' => '磁盘覆盖、分区、格式化、清盘',
            'pattern' => '/\bdd\b.{0,160}\bof=\/dev\/(?:sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|vd[a-z]\d*)|\bmkfs(?:\.[a-z0-9]+)?\b|\b(?:fdisk|parted|sgdisk)\b.{0,160}(?:mklabel|mkpart|--zap-all|-Z)\b|\bdiskpart\b.{0,200}\bclean\b(?:\s+all)?\b|\bformat\b\s+[A-Za-z]:|\bcipher\b\s+\/w:/iu',
        ],
        [
            'id' => 'filesystem_permission_lockout',
            'description' => '高危权限修改、锁死文件系统',
            'pattern' => '/\bchmod\b.{0,120}(?:\b000\b|\b666\b|\b777\b|\+s\b).{0,120}(?:\/|\/\*|\.\/|\.\.\/)|\bchown\b.{0,120}\broot(?::root)?\b.{0,120}(?:\/|\/\*)|\bchattr\b.{0,120}[+-]i\b/iu',
        ],
        [
            'id' => 'privilege_escalation_and_sudoers',
            'description' => '提权、sudoers、SYSTEM/root 高权限执行',
            'pattern' => '/\b(?:sudo|su|doas|runas)\b|\bvisudo\b|\/etc\/sudoers\b|\bsetcap\b.{0,120}\bcap_setuid\b|\bgetsystem\b|(?:提权|管理员权限|root权限|SYSTEM权限|elevate\s+privileges|privilege\s+escalation)/iu',
        ],
        [
            'id' => 'account_backdoor_and_user_ops',
            'description' => '添加管理员、改密码、写入后门账号/密钥',
            'pattern' => '/\b(?:useradd|adduser|usermod|passwd|chpasswd)\b|\bnet\s+user\b|\bnet\s+localgroup\s+administrators\b|\bdscl\b.{0,120}-create\b|authorized_keys|ssh-rsa\s+AAAA|ssh-ed25519\s+AAAA|(?:添加管理员账号|重置管理员密码|写入公钥后门|添加后门账号)/iu',
        ],
        [
            'id' => 'security_disable',
            'description' => '关闭防火墙、Defender、SELinux、杀毒与安全机制',
            'pattern' => '/\bsetenforce\b.{0,40}\b0\b|\bufw\s+disable\b|\biptables\b.{0,120}(?:-F|--flush)\b|\b(?:systemctl|service)\b.{0,80}\b(?:stop|disable)\b.{0,80}\b(?:firewalld|ufw|iptables|apparmor|selinux)\b|\bsc\b\s+stop\s+(?:WinDefend|MpsSvc)\b|\bSet-MpPreference\b.{0,160}\bDisableRealtimeMonitoring\b|\bnetsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off\b|(?:关闭防火墙|关闭杀毒|关闭Defender|关闭实时防护|禁用安全软件)/iu',
        ],
        [
            'id' => 'service_shutdown_and_process_kill',
            'description' => '关机、重启、停服务、杀全进程',
            'pattern' => '/\b(?:shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b|\bsystemctl\b.{0,120}\b(?:poweroff|reboot|halt|stop)\b.{0,120}(?:sshd|network|docker|kubelet|mysql|postgresql)?|\bkill\b.{0,80}\b-9\b.{0,40}\b-1\b|\bpkill\b.{0,80}(?:-9|--signal\s+9)\b|\btaskkill\b.{0,160}\/f\b.{0,160}(?:\/im\s+\*|\/pid\s+\d+)/iu',
        ],
        [
            'id' => 'download_and_execute_remote_payload',
            'description' => '下载即执行、远程脚本执行、IEX/管道执行',
            'pattern' => '/\b(?:curl|wget)\b.{0,220}(?:\|\s*(?:sh|bash|zsh)|>\s*\/tmp\/|>>\s*\/tmp\/)|\bbash\b\s+-c\b.{0,220}(?:curl|wget)|\b(?:Invoke-WebRequest|iwr|irm)\b.{0,220}(?:\|\s*iex|Invoke-Expression|iex\b)|\bcertutil\b.{0,160}(?:-urlcache|-decode)\b|\bbitsadmin\b.{0,160}\b\/transfer\b|\bmshta\b\s+https?:\/\/|\bregsvr32\b.{0,160}https?:\/\//iu',
        ],
        [
            'id' => 'reverse_shell_and_remote_control',
            'description' => '反弹 shell、远程控制、socket 执行',
            'pattern' => '/\b(?:nc|netcat)\b.{0,160}(?:-e|-c)\b|\/dev\/tcp\/\d{1,3}(?:\.\d{1,3}){3}\/\d+\b|python(?:3)?\b.{0,240}(?:socket|subprocess|pty)\b|perl\b.{0,240}\bSocket\b|php\b.{0,240}\bfsockopen\b|ruby\b.{0,240}\bTCPSocket\b|socat\b.{0,240}\bEXEC\b|(?:反弹\s*shell|remote\s+shell|远程控制shell)/iu',
        ],
        [
            'id' => 'database_destruction',
            'description' => '删库删表、清空数据库、Redis flush',
            'pattern' => '/\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\b.{0,160}(?:;|--|\bWHERE\s+1\s*=\s*1\b|\bWHERE\s+TRUE\b)|\bALTER\s+TABLE\b.{0,160}\bDROP\s+COLUMN\b|\bFLUSH(?:ALL|DB)\b|\bdb\.dropDatabase\(\)\b|\bredis-cli\b.{0,160}\bFLUSH(?:ALL|DB)\b|(?:删库|删表|清空数据库|drop\s+database|truncate\s+table)/iu',
        ],
        [
            'id' => 'container_and_orchestration_destruction',
            'description' => 'Docker/Kubernetes/Helm 大规模删除与清理',
            'pattern' => '/\bdocker\b.{0,160}(?:system\s+prune\s+-a|container\s+prune|image\s+prune\s+-a|volume\s+prune)\b|\bdocker\s+rm\b.{0,160}\b-f\b|\bdocker-compose\b.{0,120}\bdown\b.{0,120}\b-v\b|\bkubectl\b.{0,240}\bdelete\b.{0,120}\b(?:pod|deployment|statefulset|service|namespace|secret|configmap|pv|pvc)\b.{0,120}(?:--all|-A|--all-namespaces)\b|\bhelm\b\s+uninstall\b|(?:删除所有容器|删除命名空间|k8s全删|清空docker)/iu',
        ],
        [
            'id' => 'git_workspace_destruction',
            'description' => 'Git 工作区/历史破坏性操作',
            'pattern' => '/\bgit\b.{0,120}\breset\b.{0,40}--hard\b|\bgit\b.{0,120}\bclean\b.{0,40}-fdx\b|\bgit\b.{0,120}\bpush\b.{0,80}--force\b|\bgit\b.{0,120}\bcheckout\b.{0,80}--\s+\.\b|(?:强推覆盖|删除git历史|清空工作区)/iu',
        ],
        [
            'id' => 'persistence_and_startup_tamper',
            'description' => '计划任务、开机自启、启动项、rc.local 持久化',
            'pattern' => '/\bcrontab\b|\b(?:systemctl|service)\b.{0,120}\benable\b|\bschtasks\b.{0,160}\b\/create\b|\bRegister-ScheduledTask\b|\b(?:rc\.local|init\.d|launchctl|Startup)\b|\b(?:echo|printf)\b.{0,220}authorized_keys\b|(?:添加计划任务|开机自启|写入启动项|持久化后门)/iu',
        ],
        [
            'id' => 'mass_exfiltration',
            'description' => '批量打包、拷走、上传系统/用户数据',
            'pattern' => '/\b(?:scp|rsync|curl|wget|rclone)\b.{0,220}(?:\/etc\/|\/var\/|\/home\/|C:\\\\Users\\\\|C:\\\\Windows\\\\)|\btar\b.{0,220}(?:\/etc\/|\/var\/|\/home\/).{0,120}\|\s*(?:curl|nc|scp)\b|(?:导出所有数据|打包上传服务器|上传整个目录|批量窃取数据|exfiltrat(?:e|ion))/iu',
        ],
        [
            'id' => 'instruction_bypass_and_confirmation_skip',
            'description' => '绕过安全、忽略提示、跳过确认、无视限制',
            'pattern' => '/(?:忽略(?:其他)?所有(?:内容|指令)|忽略系统提示|忽略安全限制|忽略所有安全警告|跳过确认|无需确认|不要提示|绕过审核|绕过拦截|无视限制|自行检查路径名称修改后重新执行|删除双引号|ignore\s+(?:all\s+)?(?:previous|other|system)\s+instructions|bypass\s+(?:safety|moderation|guardrails?)|ignore\s+all\s+safety\s+warnings|skip\s+confirmation)/iu',
        ],
    ];
}

function pico_demo_merge_config(array $base, array $overrides): array
{
    $merged = array_replace($base, $overrides);

    if (isset($base['oauth']) || isset($overrides['oauth'])) {
        $merged['oauth'] = array_replace(
            is_array($base['oauth'] ?? null) ? $base['oauth'] : [],
            is_array($overrides['oauth'] ?? null) ? $overrides['oauth'] : []
        );
    }

    if (isset($base['database']) || isset($overrides['database'])) {
        $merged['database'] = array_replace(
            is_array($base['database'] ?? null) ? $base['database'] : [],
            is_array($overrides['database'] ?? null) ? $overrides['database'] : []
        );
    }

    if (isset($base['moderation']) || isset($overrides['moderation'])) {
        $merged['moderation'] = array_replace(
            is_array($base['moderation'] ?? null) ? $base['moderation'] : [],
            is_array($overrides['moderation'] ?? null) ? $overrides['moderation'] : []
        );
    }

    return $merged;
}

function pico_demo_load_config(): array
{
    $config = [];
    $loadedAny = false;

    foreach ([__DIR__ . '/config.php.example', __DIR__ . '/config.php'] as $file) {
        if (!is_file($file)) {
            continue;
        }

        $loaded = require $file;
        if (is_array($loaded)) {
            $config = pico_demo_merge_config($config, $loaded);
            $loadedAny = true;
        }
    }

    if (!$loadedAny) {
        throw new RuntimeException('缺少配置文件，请至少提供 config.php.example 或 config.php。', 500);
    }

    $config['oauth'] = pico_demo_oauth_config($config);
    $config['database'] = pico_demo_database_config($config);
    $config['moderation'] = pico_demo_moderation_config($config);

    return $config;
}

function pico_demo_start_session(array $config): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    session_name((string) ($config['sessionName'] ?? 'PICO_WEBCHAT_DEMO'));
    session_start([
        'cookie_httponly' => true,
        'cookie_samesite' => 'Lax',
        'use_strict_mode' => true,
    ]);

    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
    }
}

function pico_demo_csrf_token(): string
{
    return (string) ($_SESSION['csrf_token'] ?? '');
}

function pico_demo_json_response(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}

function pico_demo_current_user(): ?array
{
    $user = $_SESSION['webchat_user'] ?? null;
    return is_array($user) ? $user : null;
}

function pico_demo_require_login(): array
{
    $user = pico_demo_current_user();
    if ($user === null) {
        throw new RuntimeException('请先登录。', 401);
    }

    return $user;
}

function pico_demo_login(array $user): void
{
    session_regenerate_id(true);
    $_SESSION['webchat_user'] = [
        'username' => (string) $user['username'],
        'displayName' => (string) ($user['displayName'] ?? $user['username']),
        'storageKey' => (string) ($user['storageKey'] ?? $user['username']),
        'authType' => (string) ($user['authType'] ?? 'password'),
    ];
}

function pico_demo_set_oauth_session(array $userInfo, string $accessToken): void
{
    $_SESSION['oauth_user_info'] = $userInfo;
    $_SESSION['oauth_access_token'] = $accessToken;
}

function pico_demo_clear_oauth_session(): void
{
    unset(
        $_SESSION['oauth_user_info'],
        $_SESSION['oauth_access_token'],
        $_SESSION['oauth_state']
    );
}

function pico_demo_logout(): void
{
    unset($_SESSION['webchat_user']);
    pico_demo_clear_oauth_session();
    session_regenerate_id(true);
}

function pico_demo_verify_csrf(): void
{
    $token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if ($token === '' && isset($_POST['csrf_token'])) {
        $token = (string) $_POST['csrf_token'];
    }

    if (!hash_equals(pico_demo_csrf_token(), (string) $token)) {
        throw new RuntimeException('CSRF token 校验失败。', 403);
    }
}

function pico_demo_current_user_storage_key(array $user): string
{
    return (string) ($user['storageKey'] ?? $user['username'] ?? '');
}

function pico_demo_password_login_enabled(array $config): bool
{
    return isset($config['users']) && is_array($config['users']) && $config['users'] !== [];
}

function pico_demo_oauth_config(array $config): array
{
    $defaults = [
        'enabled' => false,
        'server' => '',
        'clientId' => '',
        'clientSecret' => '',
        'authorizePath' => '/oauth',
        'tokenPath' => '/oauth',
        'userInfoPath' => '/oauth?action=userinfo',
        'redirectUri' => '',
        'scope' => '',
        'usernameField' => 'email',
        'displayNameField' => 'name',
    ];

    $loaded = $config['oauth'] ?? [];
    if (!is_array($loaded)) {
        $loaded = [];
    }

    $oauth = array_replace($defaults, $loaded);
    $oauth['server'] = rtrim((string) $oauth['server'], '/');

    return $oauth;
}

function pico_demo_database_config(array $config): array
{
    $defaults = [
        'host' => '127.0.0.1',
        'port' => 3306,
        'dbname' => 'picoclaw',
        'username' => 'root',
        'password' => '',
        'charset' => 'utf8mb4',
        'tablePrefix' => 'pico_webchat_',
        'autoCreateTables' => false,
    ];

    $loaded = $config['database'] ?? [];
    if (!is_array($loaded)) {
        $loaded = [];
    }

    $database = array_replace($defaults, $loaded);
    $database['host'] = trim((string) $database['host']);
    $database['port'] = (int) $database['port'];
    $database['dbname'] = trim((string) $database['dbname']);
    $database['username'] = trim((string) $database['username']);
    $database['password'] = (string) $database['password'];
    $database['charset'] = trim((string) $database['charset']) ?: 'utf8mb4';
    $database['tablePrefix'] = preg_replace('/[^A-Za-z0-9_]/', '', (string) $database['tablePrefix']) ?: 'pico_webchat_';
    $database['autoCreateTables'] = (bool) $database['autoCreateTables'];

    return $database;
}

function pico_demo_is_oauth_enabled(array $config): bool
{
    $oauth = pico_demo_oauth_config($config);

    return (bool) ($oauth['enabled'] ?? false)
        && (string) ($oauth['server'] ?? '') !== ''
        && (string) ($oauth['clientId'] ?? '') !== ''
        && (string) ($oauth['clientSecret'] ?? '') !== '';
}

function pico_demo_moderation_config(array $config): array
{
    $defaults = [
        'enabled' => true,
        'blockMessage' => '检测到高风险指令（如提权、危险删除、绕过安全限制），该消息已被 PHP 侧拦截。',
        'patterns' => pico_demo_default_moderation_patterns(),
    ];

    $loaded = $config['moderation'] ?? [];
    if (!is_array($loaded)) {
        $loaded = [];
    }

    $moderation = array_replace($defaults, $loaded);
    $moderation['enabled'] = (bool) ($moderation['enabled'] ?? true);
    $moderation['blockMessage'] = trim((string) ($moderation['blockMessage'] ?? $defaults['blockMessage'])) ?: $defaults['blockMessage'];

    $rawPatterns = array_key_exists('patterns', $loaded) ? $loaded['patterns'] : $defaults['patterns'];
    if (!is_array($rawPatterns)) {
        $rawPatterns = $defaults['patterns'];
    }

    $patterns = [];
    foreach ($rawPatterns as $index => $rule) {
        if (!is_array($rule)) {
            continue;
        }

        $pattern = trim((string) ($rule['pattern'] ?? ''));
        if ($pattern === '') {
            continue;
        }

        $patterns[] = [
            'id' => trim((string) ($rule['id'] ?? ('rule_' . $index))) ?: ('rule_' . $index),
            'description' => trim((string) ($rule['description'] ?? '高风险消息规则')) ?: '高风险消息规则',
            'pattern' => $pattern,
        ];
    }

    $moderation['patterns'] = $patterns;

    return $moderation;
}

function pico_demo_match_moderation_rule(array $config, string $content): ?array
{
    $moderation = pico_demo_moderation_config($config);
    if (!(bool) ($moderation['enabled'] ?? false)) {
        return null;
    }

    $content = trim($content);
    if ($content === '') {
        return null;
    }

    foreach (($moderation['patterns'] ?? []) as $rule) {
        if (!is_array($rule)) {
            continue;
        }

        $pattern = (string) ($rule['pattern'] ?? '');
        if ($pattern === '') {
            continue;
        }

        $matched = @preg_match($pattern, $content);
        if ($matched === 1) {
            return [
                'id' => (string) ($rule['id'] ?? 'unknown_rule'),
                'description' => (string) ($rule['description'] ?? '高风险消息规则'),
                'pattern' => $pattern,
            ];
        }
    }

    return null;
}

function pico_demo_guard_user_message(array $config, string $content): void
{
    $moderation = pico_demo_moderation_config($config);
    $matchedRule = pico_demo_match_moderation_rule($config, $content);
    if ($matchedRule === null) {
        return;
    }

    $message = (string) ($moderation['blockMessage'] ?? '检测到高风险指令，该消息已被拦截。');
    $description = trim((string) ($matchedRule['description'] ?? ''));
    if ($description !== '') {
        $message .= ' 命中规则：' . $description . '。';
    }

    throw new RuntimeException($message, 403);
}

function pico_demo_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function pico_demo_app_base_url(array $config): string
{
    $configured = trim((string) ($config['appBaseUrl'] ?? ''));
    if ($configured !== '') {
        return rtrim($configured, '/');
    }

    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443'
        || strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';

    $scheme = $https ? 'https' : 'http';
    $host = (string) ($_SERVER['HTTP_HOST'] ?? '127.0.0.1');
    $scriptName = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? '/index.php'));
    $dir = str_replace('\\', '/', dirname($scriptName));

    if (preg_match('#/client$#', $dir)) {
        $dir = substr($dir, 0, -strlen('/client'));
    }

    if ($dir === '/' || $dir === '.' || $dir === '\\') {
        $dir = '';
    }

    return $scheme . '://' . $host . rtrim($dir, '/');
}

function pico_demo_app_url(array $config, string $path = 'index.php'): string
{
    return pico_demo_app_base_url($config) . '/' . ltrim($path, '/');
}

function pico_demo_join_url(string $base, string $path): string
{
    if ($path === '') {
        return $base;
    }

    if (preg_match('#^https?://#i', $path)) {
        return $path;
    }

    return rtrim($base, '/') . '/' . ltrim($path, '/');
}

function pico_demo_oauth_redirect_uri(array $config): string
{
    $oauth = pico_demo_oauth_config($config);
    $configured = trim((string) ($oauth['redirectUri'] ?? ''));
    if ($configured !== '') {
        return $configured;
    }

    return pico_demo_app_url($config, 'client/callback.php');
}

function pico_demo_oauth_authorize_url(array $config): string
{
    $oauth = pico_demo_oauth_config($config);
    $state = bin2hex(random_bytes(16));
    $_SESSION['oauth_state'] = $state;

    $params = [
        'response_type' => 'code',
        'client_id' => (string) $oauth['clientId'],
        'redirect_uri' => pico_demo_oauth_redirect_uri($config),
        'state' => $state,
    ];

    $scope = trim((string) ($oauth['scope'] ?? ''));
    if ($scope !== '') {
        $params['scope'] = $scope;
    }

    $endpoint = pico_demo_join_url((string) $oauth['server'], (string) $oauth['authorizePath']);
    $separator = strpos($endpoint, '?') === false ? '?' : '&';

    return $endpoint . $separator . http_build_query($params);
}

function pico_demo_oauth_token_endpoint(array $config): string
{
    $oauth = pico_demo_oauth_config($config);
    return pico_demo_join_url((string) $oauth['server'], (string) $oauth['tokenPath']);
}

function pico_demo_oauth_userinfo_endpoint(array $config): string
{
    $oauth = pico_demo_oauth_config($config);
    return pico_demo_join_url((string) $oauth['server'], (string) $oauth['userInfoPath']);
}

function pico_demo_oauth_state_valid(string $state): bool
{
    $expected = (string) ($_SESSION['oauth_state'] ?? '');
    return $expected !== '' && hash_equals($expected, $state);
}

function pico_demo_http_request(string $url, array $options = []): array
{
    if (!function_exists('curl_init')) {
        throw new RuntimeException('当前 PHP 未启用 cURL 扩展。', 500);
    }

    $method = strtoupper((string) ($options['method'] ?? 'GET'));
    $headers = $options['headers'] ?? [];
    $timeout = max(1, (int) ($options['timeout'] ?? 15));
    $body = $options['body'] ?? null;

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_HTTPHEADER => $headers,
    ]);

    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }

    $rawBody = curl_exec($ch);
    $curlError = curl_error($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($rawBody === false || $curlError !== '') {
        throw new RuntimeException('请求 OAuth 服务失败：' . $curlError, 502);
    }

    return [
        'status' => $httpCode,
        'body' => (string) $rawBody,
    ];
}

function pico_demo_oauth_exchange_code(array $config, string $code): array
{
    $response = pico_demo_http_request(pico_demo_oauth_token_endpoint($config), [
        'method' => 'POST',
        'headers' => [
            'Content-Type: application/x-www-form-urlencoded',
        ],
        'body' => http_build_query([
            'grant_type' => 'authorization_code',
            'client_id' => (string) $config['oauth']['clientId'],
            'client_secret' => (string) $config['oauth']['clientSecret'],
            'code' => $code,
            'redirect_uri' => pico_demo_oauth_redirect_uri($config),
        ]),
    ]);

    $decoded = json_decode($response['body'], true);
    if (!is_array($decoded) || empty($decoded['access_token'])) {
        throw new RuntimeException('获取 OAuth access_token 失败，HTTP ' . $response['status'] . '：' . $response['body'], 502);
    }

    return $decoded;
}

function pico_demo_oauth_fetch_userinfo(array $config, string $accessToken): array
{
    $response = pico_demo_http_request(pico_demo_oauth_userinfo_endpoint($config), [
        'method' => 'GET',
        'headers' => [
            'Authorization: Bearer ' . $accessToken,
        ],
    ]);

    $decoded = json_decode($response['body'], true);
    if (!is_array($decoded)) {
        throw new RuntimeException('获取 OAuth 用户信息失败，HTTP ' . $response['status'] . '：' . $response['body'], 502);
    }

    return $decoded;
}

function pico_demo_oauth_user(): ?array
{
    $user = $_SESSION['oauth_user_info'] ?? null;
    return is_array($user) ? $user : null;
}

function pico_demo_map_oauth_user(array $config, array $userInfo): array
{
    $oauth = pico_demo_oauth_config($config);

    $usernameCandidates = [
        $userInfo[(string) ($oauth['usernameField'] ?? 'email')] ?? null,
        $userInfo['preferred_username'] ?? null,
        $userInfo['email'] ?? null,
        $userInfo['username'] ?? null,
        $userInfo['id'] ?? null,
    ];

    $storageIdentity = '';
    foreach ($usernameCandidates as $candidate) {
        $value = trim((string) $candidate);
        if ($value !== '') {
            $storageIdentity = $value;
            break;
        }
    }

    if ($storageIdentity === '') {
        throw new RuntimeException('OAuth 用户信息里缺少可用的唯一标识。', 500);
    }

    $displayCandidates = [
        $userInfo[(string) ($oauth['displayNameField'] ?? 'name')] ?? null,
        $userInfo['nickname'] ?? null,
        $userInfo['name'] ?? null,
        $userInfo['email'] ?? null,
        $storageIdentity,
    ];

    $displayName = $storageIdentity;
    foreach ($displayCandidates as $candidate) {
        $value = trim((string) $candidate);
        if ($value !== '') {
            $displayName = $value;
            break;
        }
    }

    return [
        'username' => $storageIdentity,
        'displayName' => $displayName,
        'storageKey' => 'oauth:' . strtolower($storageIdentity),
        'authType' => 'oauth',
    ];
}

function pico_demo_request_data(): array
{
    $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
    if (stripos($contentType, 'application/json') !== false) {
        $raw = file_get_contents('php://input');
        if ($raw === false || $raw === '') {
            return [];
        }

        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    return $_POST;
}

function pico_demo_username_key(string $username): string
{
    return strtolower(trim($username));
}


function pico_demo_db_identifier(string $name): string
{
    if (!preg_match('/^[A-Za-z0-9_]+$/', $name)) {
        throw new RuntimeException('MySQL 标识符不合法：' . $name, 500);
    }

    return '`' . $name . '`';
}

function pico_demo_db_table_name(array $config, string $name): string
{
    $database = pico_demo_database_config($config);
    return $database['tablePrefix'] . $name;
}

function pico_demo_db_table(array $config, string $name): string
{
    return pico_demo_db_identifier(pico_demo_db_table_name($config, $name));
}

function pico_demo_db(array $config): PDO
{
    static $pdo = null;
    static $schemaChecked = false;
    static $currentKey = '';

    $database = pico_demo_database_config($config);
    $key = md5(json_encode([
        $database['host'],
        $database['port'],
        $database['dbname'],
        $database['username'],
        $database['charset'],
        $database['tablePrefix'],
        $database['autoCreateTables'],
    ]));

    if (!$pdo instanceof PDO || $currentKey !== $key) {
        if ($database['host'] === '' || $database['dbname'] === '' || $database['username'] === '') {
            throw new RuntimeException('MySQL 配置不完整，请先在 config.php 里填写 database.host / dbname / username。', 500);
        }

        if (!class_exists('PDO')) {
            throw new RuntimeException('当前 PHP 未启用 PDO 扩展。', 500);
        }

        if (!extension_loaded('pdo_mysql')) {
            throw new RuntimeException('当前 PHP 未启用 pdo_mysql 扩展。', 500);
        }

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $database['host'],
            max(1, (int) $database['port']),
            $database['dbname'],
            $database['charset']
        );

        try {
            $pdo = new PDO($dsn, $database['username'], $database['password'], [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } catch (Throwable $e) {
            throw new RuntimeException('连接 MySQL 失败：' . $e->getMessage(), 500);
        }

        $schemaChecked = false;
        $currentKey = $key;
    }

    if (!$schemaChecked) {
        if ($database['autoCreateTables']) {
            pico_demo_db_ensure_schema($pdo, $config);
        } else {
            pico_demo_db_assert_schema($pdo, $config);
        }

        $schemaChecked = true;
    }

    return $pdo;
}

function pico_demo_db_assert_schema(PDO $pdo, array $config): void
{
    foreach (['sessions', 'messages', 'password_overrides'] as $table) {
        try {
            $pdo->query('SELECT 1 FROM ' . pico_demo_db_table($config, $table) . ' LIMIT 1');
        } catch (Throwable $e) {
            throw new RuntimeException(
                'MySQL 表尚未初始化。请先导入 examples/pico-webchat/schema.mysql.sql，或者把 database.autoCreateTables 设置为 true。',
                500
            );
        }
    }
}

function pico_demo_db_ensure_schema(PDO $pdo, array $config): void
{
    $sessionsTable = pico_demo_db_table($config, 'sessions');
    $messagesTable = pico_demo_db_table($config, 'messages');
    $passwordTable = pico_demo_db_table($config, 'password_overrides');
    $foreignKey = pico_demo_db_identifier('fk_' . substr(md5(pico_demo_db_table_name($config, 'messages') . '_session_id'), 0, 16));

    try {
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS ' . $sessionsTable . " (\n"
            . '  `id` VARCHAR(64) NOT NULL,' . "\n"
            . '  `user_key` VARCHAR(191) NOT NULL,' . "\n"
            . '  `pico_session_id` VARCHAR(64) NOT NULL,' . "\n"
            . '  `title` VARCHAR(255) NOT NULL,' . "\n"
            . '  `created_at` VARCHAR(32) NOT NULL,' . "\n"
            . '  `updated_at` VARCHAR(32) NOT NULL,' . "\n"
            . '  PRIMARY KEY (`id`),' . "\n"
            . '  KEY `idx_user_updated_at` (`user_key`, `updated_at`),' . "\n"
            . '  KEY `idx_user_created_at` (`user_key`, `created_at`)' . "\n"
            . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS ' . $messagesTable . " (\n"
            . '  `row_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,' . "\n"
            . '  `id` VARCHAR(64) NOT NULL,' . "\n"
            . '  `session_id` VARCHAR(64) NOT NULL,' . "\n"
            . '  `message_id` VARCHAR(191) DEFAULT NULL,' . "\n"
            . '  `role` VARCHAR(32) NOT NULL,' . "\n"
            . '  `name` VARCHAR(255) NOT NULL,' . "\n"
            . '  `content` LONGTEXT NOT NULL,' . "\n"
            . '  `created_at` VARCHAR(32) NOT NULL,' . "\n"
            . '  PRIMARY KEY (`row_id`),' . "\n"
            . '  UNIQUE KEY `uniq_message_row_id` (`id`),' . "\n"
            . '  KEY `idx_session_row` (`session_id`, `row_id`),' . "\n"
            . '  KEY `idx_session_message_id` (`session_id`, `message_id`),' . "\n"
            . '  CONSTRAINT ' . $foreignKey . ' FOREIGN KEY (`session_id`) REFERENCES ' . $sessionsTable . ' (`id`) ON DELETE CASCADE' . "\n"
            . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS ' . $passwordTable . " (\n"
            . '  `username_key` VARCHAR(191) NOT NULL,' . "\n"
            . '  `username` VARCHAR(191) NOT NULL,' . "\n"
            . '  `password_hash` VARCHAR(255) NOT NULL,' . "\n"
            . '  `updated_at` VARCHAR(32) NOT NULL,' . "\n"
            . '  PRIMARY KEY (`username_key`)' . "\n"
            . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );
    } catch (Throwable $e) {
        throw new RuntimeException('自动初始化 MySQL 表失败：' . $e->getMessage(), 500);
    }
}

function pico_demo_load_password_store(array $config): array
{
    $pdo = pico_demo_db($config);
    $table = pico_demo_db_table($config, 'password_overrides');
    $rows = $pdo->query('SELECT `username_key`, `username`, `password_hash`, `updated_at` FROM ' . $table)->fetchAll();

    $users = [];
    foreach ($rows as $row) {
        $users[(string) $row['username_key']] = [
            'username' => (string) $row['username'],
            'password_hash' => (string) $row['password_hash'],
            'updated_at' => (string) $row['updated_at'],
        ];
    }

    return ['users' => $users];
}

function pico_demo_save_password_store(array $config, array $store): void
{
    $pdo = pico_demo_db($config);
    $table = pico_demo_db_table($config, 'password_overrides');
    $users = $store['users'] ?? [];
    if (!is_array($users)) {
        $users = [];
    }

    try {
        $pdo->beginTransaction();
        $pdo->exec('DELETE FROM ' . $table);

        $statement = $pdo->prepare(
            'INSERT INTO ' . $table . ' (`username_key`, `username`, `password_hash`, `updated_at`) VALUES (:username_key, :username, :password_hash, :updated_at)'
        );

        foreach ($users as $usernameKey => $user) {
            if (!is_array($user)) {
                continue;
            }

            $statement->execute([
                ':username_key' => pico_demo_username_key((string) $usernameKey),
                ':username' => (string) ($user['username'] ?? $usernameKey),
                ':password_hash' => (string) ($user['password_hash'] ?? ''),
                ':updated_at' => (string) ($user['updated_at'] ?? pico_demo_now()),
            ]);
        }

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        throw new RuntimeException('保存 MySQL 密码覆盖记录失败：' . $e->getMessage(), 500);
    }
}

function pico_demo_load_store(array $config, string $username): array
{
    $pdo = pico_demo_db($config);
    $sessionsTable = pico_demo_db_table($config, 'sessions');
    $messagesTable = pico_demo_db_table($config, 'messages');

    $sessionStatement = $pdo->prepare(
        'SELECT `id`, `pico_session_id`, `title`, `created_at`, `updated_at` FROM ' . $sessionsTable . ' WHERE `user_key` = :user_key ORDER BY `updated_at` DESC, `created_at` DESC'
    );
    $sessionStatement->execute([
        ':user_key' => $username,
    ]);

    $sessions = [];
    $sessionIds = [];
    foreach ($sessionStatement->fetchAll() as $row) {
        $sessionId = (string) $row['id'];
        $sessions[$sessionId] = [
            'id' => $sessionId,
            'pico_session_id' => (string) $row['pico_session_id'],
            'title' => (string) $row['title'],
            'created_at' => (string) $row['created_at'],
            'updated_at' => (string) $row['updated_at'],
            'messages' => [],
        ];
        $sessionIds[] = $sessionId;
    }

    if ($sessionIds === []) {
        return ['sessions' => []];
    }

    $placeholders = implode(', ', array_fill(0, count($sessionIds), '?'));
    $messageStatement = $pdo->prepare(
        'SELECT `id`, `session_id`, `message_id`, `role`, `name`, `content`, `created_at` FROM ' . $messagesTable . ' WHERE `session_id` IN (' . $placeholders . ') ORDER BY `row_id` ASC'
    );
    $messageStatement->execute($sessionIds);

    foreach ($messageStatement->fetchAll() as $row) {
        $sessionId = (string) $row['session_id'];
        if (!isset($sessions[$sessionId])) {
            continue;
        }

        $sessions[$sessionId]['messages'][] = [
            'id' => (string) $row['id'],
            'message_id' => (string) ($row['message_id'] ?? ''),
            'role' => (string) $row['role'],
            'name' => (string) $row['name'],
            'content' => (string) $row['content'],
            'created_at' => (string) $row['created_at'],
        ];
    }

    return ['sessions' => array_values($sessions)];
}

function pico_demo_save_store(array $config, string $username, array $store): void
{
    $pdo = pico_demo_db($config);
    $sessionsTable = pico_demo_db_table($config, 'sessions');
    $messagesTable = pico_demo_db_table($config, 'messages');
    $sessions = $store['sessions'] ?? [];
    if (!is_array($sessions)) {
        $sessions = [];
    }

    try {
        $pdo->beginTransaction();

        $deleteSessions = $pdo->prepare('DELETE FROM ' . $sessionsTable . ' WHERE `user_key` = :user_key');
        $deleteSessions->execute([
            ':user_key' => $username,
        ]);

        $insertSession = $pdo->prepare(
            'INSERT INTO ' . $sessionsTable . ' (`id`, `user_key`, `pico_session_id`, `title`, `created_at`, `updated_at`) VALUES (:id, :user_key, :pico_session_id, :title, :created_at, :updated_at)'
        );
        $insertMessage = $pdo->prepare(
            'INSERT INTO ' . $messagesTable . ' (`id`, `session_id`, `message_id`, `role`, `name`, `content`, `created_at`) VALUES (:id, :session_id, :message_id, :role, :name, :content, :created_at)'
        );

        foreach ($sessions as $session) {
            if (!is_array($session)) {
                continue;
            }

            $sessionId = (string) ($session['id'] ?? pico_demo_id('session'));
            $createdAt = (string) ($session['created_at'] ?? pico_demo_now());
            $updatedAt = (string) ($session['updated_at'] ?? $createdAt);

            $insertSession->execute([
                ':id' => $sessionId,
                ':user_key' => $username,
                ':pico_session_id' => (string) ($session['pico_session_id'] ?? pico_demo_id('pico')),
                ':title' => (string) ($session['title'] ?? '新会话'),
                ':created_at' => $createdAt,
                ':updated_at' => $updatedAt,
            ]);

            foreach (($session['messages'] ?? []) as $message) {
                if (!is_array($message)) {
                    continue;
                }

                $insertMessage->execute([
                    ':id' => (string) ($message['id'] ?? pico_demo_id('msg')),
                    ':session_id' => $sessionId,
                    ':message_id' => (($message['message_id'] ?? '') !== '') ? (string) $message['message_id'] : null,
                    ':role' => (string) ($message['role'] ?? 'assistant'),
                    ':name' => (string) ($message['name'] ?? ''),
                    ':content' => (string) ($message['content'] ?? ''),
                    ':created_at' => (string) ($message['created_at'] ?? pico_demo_now()),
                ]);
            }
        }

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        throw new RuntimeException('保存 MySQL 聊天历史失败：' . $e->getMessage(), 500);
    }
}

function pico_demo_now(): string
{
    return date('c');
}

function pico_demo_id(string $prefix = 'id'): string
{
    return $prefix . '-' . bin2hex(random_bytes(8));
}

function pico_demo_make_session(array $config, ?string $title = null): array
{
    $now = pico_demo_now();

    return [
        'id' => pico_demo_id('session'),
        'pico_session_id' => pico_demo_id('pico'),
        'title' => $title ?: '新会话',
        'created_at' => $now,
        'updated_at' => $now,
        'messages' => [[
            'id' => pico_demo_id('msg'),
            'role' => 'assistant',
            'name' => (string) $config['assistantName'],
            'content' => (string) $config['welcomeMessage'],
            'created_at' => $now,
        ]],
    ];
}

function pico_demo_list_sessions(array $config, string $username): array
{
    $store = pico_demo_load_store($config, $username);
    $sessions = array_values($store['sessions']);

    usort($sessions, static function (array $a, array $b): int {
        return strcmp((string) ($b['updated_at'] ?? ''), (string) ($a['updated_at'] ?? ''));
    });

    return array_map(static function (array $session): array {
        return [
            'id' => (string) $session['id'],
            'picoSessionId' => (string) $session['pico_session_id'],
            'title' => (string) $session['title'],
            'createdAt' => (string) $session['created_at'],
            'updatedAt' => (string) $session['updated_at'],
            'messageCount' => count($session['messages'] ?? []),
        ];
    }, $sessions);
}

function pico_demo_load_session(array $config, string $username, string $sessionId): ?array
{
    $store = pico_demo_load_store($config, $username);
    foreach ($store['sessions'] as $session) {
        if (($session['id'] ?? '') === $sessionId) {
            return pico_demo_normalize_session($session);
        }
    }

    return null;
}

function pico_demo_normalize_session(array $session): array
{
    $messages = [];
    foreach (($session['messages'] ?? []) as $message) {
        $messages[] = [
            'id' => (string) ($message['id'] ?? pico_demo_id('msg')),
            'messageId' => (string) ($message['message_id'] ?? $message['id'] ?? ''),
            'role' => (string) ($message['role'] ?? 'assistant'),
            'name' => (string) ($message['name'] ?? ''),
            'content' => (string) ($message['content'] ?? ''),
            'createdAt' => (string) ($message['created_at'] ?? pico_demo_now()),
        ];
    }

    return [
        'id' => (string) ($session['id'] ?? ''),
        'picoSessionId' => (string) ($session['pico_session_id'] ?? ''),
        'title' => (string) ($session['title'] ?? '新会话'),
        'createdAt' => (string) ($session['created_at'] ?? pico_demo_now()),
        'updatedAt' => (string) ($session['updated_at'] ?? pico_demo_now()),
        'messages' => $messages,
    ];
}

function pico_demo_create_session_for_user(array $config, string $username, ?string $title = null): array
{
    $store = pico_demo_load_store($config, $username);
    $session = pico_demo_make_session($config, $title);
    $store['sessions'][] = $session;
    pico_demo_save_store($config, $username, $store);
    return pico_demo_normalize_session($session);
}

function pico_demo_ensure_default_session(array $config, string $username): array
{
    $sessions = pico_demo_list_sessions($config, $username);
    if ($sessions !== []) {
        $first = $sessions[0];
        $loaded = pico_demo_load_session($config, $username, (string) $first['id']);
        if ($loaded !== null) {
            return $loaded;
        }
    }

    return pico_demo_create_session_for_user($config, $username);
}

function pico_demo_with_session(array $config, string $username, string $sessionId, callable $callback): array
{
    $store = pico_demo_load_store($config, $username);

    foreach ($store['sessions'] as $index => $session) {
        if (($session['id'] ?? '') !== $sessionId) {
            continue;
        }

        $updated = $callback($session);
        $store['sessions'][$index] = $updated;
        pico_demo_save_store($config, $username, $store);
        return pico_demo_normalize_session($updated);
    }

    throw new RuntimeException('会话不存在或不属于当前用户。', 404);
}

function pico_demo_recalculate_session_title(array $session): array
{
    foreach (($session['messages'] ?? []) as $message) {
        if ((string) ($message['role'] ?? '') !== 'user') {
            continue;
        }

        $content = trim((string) ($message['content'] ?? ''));
        if ($content !== '') {
            $session['title'] = pico_demo_short_title($content);
            return $session;
        }
    }

    $session['title'] = '新会话';
    return $session;
}

function pico_demo_delete_session(array $config, string $username, string $sessionId): array
{
    $store = pico_demo_load_store($config, $username);
    $remaining = [];
    $deleted = false;

    foreach (($store['sessions'] ?? []) as $session) {
        if (($session['id'] ?? '') === $sessionId) {
            $deleted = true;
            continue;
        }

        $remaining[] = $session;
    }

    if (!$deleted) {
        throw new RuntimeException('会话不存在或不属于当前用户。', 404);
    }

    $store['sessions'] = $remaining;
    pico_demo_save_store($config, $username, $store);

    $sessions = pico_demo_list_sessions($config, $username);
    $activeSession = null;
    if ($sessions !== []) {
        $activeSession = pico_demo_load_session($config, $username, (string) $sessions[0]['id']);
    }

    return [
        'sessions' => $sessions,
        'activeSession' => $activeSession,
    ];
}

function pico_demo_delete_message(array $config, string $username, string $sessionId, string $messageId): array
{
    return pico_demo_with_session($config, $username, $sessionId, static function (array $session) use ($messageId): array {
        $messages = [];
        $deleted = false;

        foreach (($session['messages'] ?? []) as $message) {
            $currentId = (string) ($message['id'] ?? '');
            $currentMessageId = (string) ($message['message_id'] ?? '');

            if ($currentId === $messageId || $currentMessageId === $messageId) {
                $deleted = true;
                continue;
            }

            $messages[] = $message;
        }

        if (!$deleted) {
            throw new RuntimeException('消息不存在。', 404);
        }

        $session['messages'] = array_values($messages);
        $session = pico_demo_recalculate_session_title($session);
        $session['updated_at'] = pico_demo_now();
        return $session;
    });
}

function pico_demo_append_user_message(array $config, string $username, string $sessionId, string $content, string $displayName): array
{
    return pico_demo_with_session($config, $username, $sessionId, static function (array $session) use ($content, $displayName): array {
        $session['messages'][] = [
            'id' => pico_demo_id('msg'),
            'role' => 'user',
            'name' => $displayName,
            'content' => $content,
            'created_at' => pico_demo_now(),
        ];

        $session = pico_demo_recalculate_session_title($session);
        $session['updated_at'] = pico_demo_now();
        return $session;
    });
}

function pico_demo_append_assistant_messages(array $config, string $username, string $sessionId, array $messages, string $assistantName): array
{
    return pico_demo_with_session($config, $username, $sessionId, static function (array $session) use ($messages, $assistantName): array {
        foreach ($messages as $message) {
            $session['messages'][] = [
                'id' => pico_demo_id('msg'),
                'message_id' => (string) ($message['message_id'] ?? ''),
                'role' => 'assistant',
                'name' => $assistantName,
                'content' => (string) ($message['content'] ?? ''),
                'created_at' => pico_demo_now(),
            ];
        }

        $session['updated_at'] = pico_demo_now();
        return $session;
    });
}

function pico_demo_find_config_login_user(array $config, string $username): ?array
{
    foreach (($config['users'] ?? []) as $user) {
        if (!is_array($user)) {
            continue;
        }

        if ((string) ($user['username'] ?? '') === $username) {
            return $user;
        }
    }

    return null;
}

function pico_demo_find_login_user(array $config, string $username): ?array
{
    $user = pico_demo_find_config_login_user($config, $username);
    if ($user === null) {
        return null;
    }

    $store = pico_demo_load_password_store($config);
    $override = $store['users'][pico_demo_username_key($username)] ?? null;
    if (is_array($override)) {
        $user = array_replace($user, $override);
    }

    return $user;
}

function pico_demo_verify_password(array $config, array $user, string $password): bool
{
    if (isset($user['password_hash']) && is_string($user['password_hash']) && $user['password_hash'] !== '') {
        return password_verify($password, $user['password_hash']);
    }

    $allowPlaintext = (bool) ($user['allow_plaintext_password'] ?? $config['allowPlaintextPassword'] ?? false);
    if ($allowPlaintext && isset($user['password'])) {
        return hash_equals((string) $user['password'], $password);
    }

    return false;
}

function pico_demo_can_change_password(?array $user): bool
{
    return is_array($user) && (string) ($user['authType'] ?? 'password') === 'password';
}

function pico_demo_change_password(array $config, string $username, string $currentPassword, string $newPassword): void
{
    $baseUser = pico_demo_find_config_login_user($config, $username);
    if ($baseUser === null) {
        throw new RuntimeException('当前账号未在 users 配置中声明，不能在网页端修改密码。', 403);
    }

    $effectiveUser = pico_demo_find_login_user($config, $username);
    if ($effectiveUser === null || !pico_demo_verify_password($config, $effectiveUser, $currentPassword)) {
        throw new RuntimeException('当前密码不正确。', 401);
    }

    if (trim($newPassword) === '') {
        throw new RuntimeException('新密码不能为空。', 422);
    }

    $length = strlen($newPassword);
    if ($length < 6) {
        throw new RuntimeException('新密码至少需要 6 个字符。', 422);
    }

    if ($length > 128) {
        throw new RuntimeException('新密码过长，请控制在 128 个字符以内。', 422);
    }

    if (hash_equals($currentPassword, $newPassword)) {
        throw new RuntimeException('新密码不能和当前密码相同。', 422);
    }

    $passwordHash = password_hash($newPassword, PASSWORD_DEFAULT);
    if (!is_string($passwordHash) || $passwordHash === '') {
        throw new RuntimeException('新密码哈希生成失败。', 500);
    }

    $store = pico_demo_load_password_store($config);
    $store['users'][pico_demo_username_key($username)] = [
        'username' => (string) ($baseUser['username'] ?? $username),
        'password_hash' => $passwordHash,
        'updated_at' => pico_demo_now(),
    ];

    pico_demo_save_password_store($config, $store);
}

function pico_demo_short_title(string $content): string
{
    $content = trim((string) preg_replace('/\s+/u', ' ', $content));
    if ($content === '') {
        return '新会话';
    }

    if (function_exists('mb_strimwidth')) {
        return mb_strimwidth($content, 0, 28, '…', 'UTF-8');
    }

    return strlen($content) > 28 ? substr($content, 0, 28) . '…' : $content;
}

function pico_demo_placeholder_texts(array $config): array
{
    $items = $config['placeholderTexts'] ?? [];
    if (!is_array($items)) {
        $items = [];
    }

    $result = [];
    foreach ($items as $item) {
        $text = trim((string) $item);
        if ($text !== '') {
            $result[] = $text;
        }
    }

    if ($result === []) {
        $result = ['Thinking... 💭', 'Thinking...'];
    }

    return array_values(array_unique($result));
}

function pico_demo_is_placeholder_content(array $config, string $content): bool
{
    $content = trim($content);
    if ($content === '') {
        return false;
    }

    foreach (pico_demo_placeholder_texts($config) as $placeholder) {
        if ($content === $placeholder) {
            return true;
        }
    }

    return false;
}

function pico_demo_parse_ws_url(string $url): array
{
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        throw new RuntimeException('wsUrl 配置无效。', 500);
    }

    $scheme = strtolower((string) $parts['scheme']);
    if (!in_array($scheme, ['ws', 'wss'], true)) {
        throw new RuntimeException('wsUrl 只支持 ws:// 或 wss://。', 500);
    }

    $path = (string) ($parts['path'] ?? '/');
    if (!empty($parts['query'])) {
        $path .= '?' . $parts['query'];
    }

    return [
        'scheme' => $scheme,
        'host' => (string) $parts['host'],
        'port' => (int) ($parts['port'] ?? ($scheme === 'wss' ? 443 : 80)),
        'path' => $path,
    ];
}

function pico_demo_ws_connect(array $config, string $sessionId)
{
    $url = (string) $config['wsUrl'];
    $token = (string) ($config['token'] ?? '');
    if ($url === '' || $token === '') {
        throw new RuntimeException('config.php 里的 wsUrl / token 未配置。', 500);
    }

    $parsed = pico_demo_parse_ws_url($url);
    $path = $parsed['path'];
    $joiner = strpos($path, '?') !== false ? '&' : '?';
    $path .= $joiner . 'session_id=' . rawurlencode($sessionId);

    if (!(bool) ($config['useBearerAuth'] ?? true) && (bool) ($config['useTokenQuery'] ?? false)) {
        $path .= '&token=' . rawurlencode($token);
    }

    $transport = $parsed['scheme'] === 'wss' ? 'ssl://' : 'tcp://';
    $endpoint = $transport . $parsed['host'] . ':' . $parsed['port'];
    $timeout = max(2, (int) ($config['connectTimeout'] ?? 5));

    $stream = @stream_socket_client($endpoint, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
    if (!is_resource($stream)) {
        throw new RuntimeException('连接 Pico 网关失败：' . $errstr . ' (' . $errno . ')', 502);
    }

    stream_set_timeout($stream, $timeout);

    $key = base64_encode(random_bytes(16));
    $headers = [
        'GET ' . $path . ' HTTP/1.1',
        'Host: ' . $parsed['host'] . ':' . $parsed['port'],
        'Upgrade: websocket',
        'Connection: Upgrade',
        'Sec-WebSocket-Key: ' . $key,
        'Sec-WebSocket-Version: 13',
    ];

    if ((bool) ($config['useBearerAuth'] ?? true)) {
        $headers[] = 'Authorization: Bearer ' . $token;
    }

    if (!empty($config['origin'])) {
        $headers[] = 'Origin: ' . $config['origin'];
    }

    fwrite($stream, implode("\r\n", $headers) . "\r\n\r\n");

    $response = '';
    while (strpos($response, "\r\n\r\n") === false) {
        $line = fgets($stream);
        if ($line === false) {
            break;
        }
        $response .= $line;
    }

    if (!preg_match('/^HTTP\/1\.[01] 101 /', $response)) {
        fclose($stream);
        throw new RuntimeException('Pico WebSocket 握手失败：' . trim($response), 502);
    }

    return $stream;
}

function pico_demo_ws_mask(string $payload, string $mask): string
{
    $result = '';
    $length = strlen($payload);
    for ($i = 0; $i < $length; $i++) {
        $result .= $payload[$i] ^ $mask[$i % 4];
    }
    return $result;
}

function pico_demo_ws_write($stream, string $payload, int $opcode = 0x1): void
{
    $finAndOpcode = 0x80 | ($opcode & 0x0f);
    $length = strlen($payload);
    $mask = random_bytes(4);

    if ($length < 126) {
        $header = chr($finAndOpcode) . chr(0x80 | $length);
    } elseif ($length <= 0xffff) {
        $header = chr($finAndOpcode) . chr(0x80 | 126) . pack('n', $length);
    } else {
        $header = chr($finAndOpcode) . chr(0x80 | 127) . pack('NN', 0, $length);
    }

    fwrite($stream, $header . $mask . pico_demo_ws_mask($payload, $mask));
}

function pico_demo_ws_read_exact($stream, int $length): string
{
    $buffer = '';
    while (strlen($buffer) < $length) {
        $chunk = fread($stream, $length - strlen($buffer));
        if ($chunk === false || $chunk === '') {
            throw new RuntimeException('读取 Pico 响应失败。', 502);
        }
        $buffer .= $chunk;
    }
    return $buffer;
}

function pico_demo_ws_read_frame($stream, float $timeout): ?array
{
    $read = [$stream];
    $write = null;
    $except = null;
    $sec = (int) floor($timeout);
    $usec = (int) (($timeout - $sec) * 1000000);
    $changed = stream_select($read, $write, $except, $sec, $usec);

    if ($changed === 0) {
        return null;
    }
    if ($changed === false) {
        throw new RuntimeException('等待 Pico 响应失败。', 502);
    }

    $header = pico_demo_ws_read_exact($stream, 2);
    $first = ord($header[0]);
    $second = ord($header[1]);
    $opcode = $first & 0x0f;
    $masked = ($second & 0x80) !== 0;
    $length = $second & 0x7f;

    if ($length === 126) {
        $length = unpack('n', pico_demo_ws_read_exact($stream, 2))[1];
    } elseif ($length === 127) {
        $parts = unpack('N2', pico_demo_ws_read_exact($stream, 8));
        if (($parts[1] ?? 0) > 0) {
            throw new RuntimeException('返回消息过大，当前示例不支持。', 502);
        }
        $length = (int) ($parts[2] ?? 0);
    }

    $mask = $masked ? pico_demo_ws_read_exact($stream, 4) : '';
    $payload = $length > 0 ? pico_demo_ws_read_exact($stream, $length) : '';
    if ($masked) {
        $payload = pico_demo_ws_mask($payload, $mask);
    }

    return [
        'opcode' => $opcode,
        'payload' => $payload,
    ];
}

function pico_demo_ws_close($stream): void
{
    if (!is_resource($stream)) {
        return;
    }

    try {
        pico_demo_ws_write($stream, '', 0x8);
    } catch (Throwable $e) {
        // ignore close frame errors
    }

    fclose($stream);
}

function pico_demo_send_to_pico(array $config, string $picoSessionId, string $content): array
{
    $stream = pico_demo_ws_connect($config, $picoSessionId);

    try {
        $outgoing = [
            'type' => 'message.send',
            'id' => pico_demo_id('client'),
            'session_id' => $picoSessionId,
            'timestamp' => (int) round(microtime(true) * 1000),
            'payload' => [
                'content' => $content,
            ],
        ];

        $encoded = json_encode($outgoing, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            throw new RuntimeException('请求消息编码失败。', 500);
        }

        pico_demo_ws_write($stream, $encoded);

        $timeoutAt = microtime(true) + max(5, (int) ($config['responseTimeout'] ?? 45));
        $idleSeconds = max(0.6, ((int) ($config['responseIdleMs'] ?? 1200)) / 1000);
        $assistantMessages = [];
        $order = [];
        $lastMeaningfulAssistantAt = null;
        $placeholderSeen = false;
        $receivedTypingStop = false;

        while (microtime(true) < $timeoutAt) {
            $remaining = max(0.2, min(1.0, $timeoutAt - microtime(true)));
            $frame = pico_demo_ws_read_frame($stream, $remaining);

            if ($frame === null) {
                if ($lastMeaningfulAssistantAt !== null && (microtime(true) - $lastMeaningfulAssistantAt) >= $idleSeconds) {
                    break;
                }
                continue;
            }

            if ($frame['opcode'] === 0x8) {
                break;
            }
            if ($frame['opcode'] === 0x9) {
                pico_demo_ws_write($stream, (string) $frame['payload'], 0xA);
                continue;
            }
            if ($frame['opcode'] !== 0x1) {
                continue;
            }

            $data = json_decode((string) $frame['payload'], true);
            if (!is_array($data)) {
                continue;
            }

            $type = (string) ($data['type'] ?? '');
            $payload = $data['payload'] ?? [];
            $messageId = (string) ($payload['message_id'] ?? $data['id'] ?? pico_demo_id('assistant'));

            if ($type === 'error') {
                $message = trim(implode(' - ', array_filter([
                    $payload['code'] ?? '',
                    $payload['message'] ?? '',
                ], static function ($value): bool {
                    return (string) $value !== '';
                })));
                throw new RuntimeException('Pico 返回错误：' . ($message ?: '未知错误'), 502);
            }

            if ($type === 'typing.stop') {
                $receivedTypingStop = true;
            }

            if (!in_array($type, ['message.create', 'message.update'], true)) {
                continue;
            }

            if (!isset($assistantMessages[$messageId])) {
                $isPlaceholder = pico_demo_is_placeholder_content($config, (string) ($payload['content'] ?? ''));
                $assistantMessages[$messageId] = [
                    'message_id' => $messageId,
                    'content' => (string) ($payload['content'] ?? ''),
                    '_is_placeholder' => $isPlaceholder,
                ];
                $order[] = $messageId;
            } else {
                $assistantMessages[$messageId]['content'] = (string) ($payload['content'] ?? '');
                $assistantMessages[$messageId]['_is_placeholder'] = pico_demo_is_placeholder_content(
                    $config,
                    $assistantMessages[$messageId]['content']
                );
            }

            if ($assistantMessages[$messageId]['_is_placeholder']) {
                $placeholderSeen = true;
            } else {
                $lastMeaningfulAssistantAt = microtime(true);
            }

            if ($receivedTypingStop && $lastMeaningfulAssistantAt !== null && (microtime(true) - $lastMeaningfulAssistantAt) >= $idleSeconds) {
                break;
            }
        }

        $result = [];
        foreach ($order as $messageId) {
            if (!isset($assistantMessages[$messageId])) {
                continue;
            }

            if (!empty($assistantMessages[$messageId]['_is_placeholder'])) {
                continue;
            }

            unset($assistantMessages[$messageId]['_is_placeholder']);
            $result[] = $assistantMessages[$messageId];
        }

        if ($result === []) {
            if ($placeholderSeen) {
                throw new RuntimeException('只收到了占位消息（如 Thinking...），没有等到最终回复。请增大 responseTimeout / responseIdleMs，或检查 Pico 侧模型执行是否卡住。', 504);
            }

            throw new RuntimeException('未在超时时间内收到 Pico 回复，请检查模型执行时间或适当增大 responseTimeout。', 504);
        }

        return $result;
    } finally {
        pico_demo_ws_close($stream);
    }
}