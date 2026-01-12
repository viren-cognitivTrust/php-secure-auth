<?php
// login.php
require_once __DIR__ . '/config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET' && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die('Method not allowed');
}

if (SecureSession::isAuthenticated()) {
    header('Location: /dashboard.php');
    exit;
}

$error = '';
$timeout = isset($_GET['timeout']) && $_GET['timeout'] === '1';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    
    if (!RateLimiter::check($client_ip, 5, 300)) {
        http_response_code(429);
        $error = 'Too many login attempts. Please try again later.';
        AuditLog::log('LOGIN_RATE_LIMITED', null, ['ip' => $client_ip]);
    } else {
        $content_type = $_SERVER['CONTENT_TYPE'] ?? '';
        if (strpos($content_type, 'application/x-www-form-urlencoded') === false && strpos($content_type, 'multipart/form-data') === false) {
            http_response_code(415);
            die('Unsupported content type');
        }
        
        if (!isset($_POST['csrf_token']) || !CSRF::validateToken($_POST['csrf_token'])) {
            http_response_code(403);
            $error = 'Invalid security token. Please refresh and try again.';
            AuditLog::log('LOGIN_CSRF_FAILED', null, ['ip' => $client_ip]);
        } else {
            $email = $_POST['email'] ?? '';
            $password = $_POST['password'] ?? '';
            
            if (strlen($email) > 255 || strlen($password) > 128) {
                $error = 'Invalid credentials';
            } else {
                $email = InputValidator::validateEmail($email);
                
                if ($email === false) {
                    $error = 'Invalid credentials';
                } else {
                    try {
                        $db = getDbConnection();
                        $stmt = $db->prepare('SELECT id, email, password_hash, full_name, is_active, account_locked_until FROM users WHERE email = ? LIMIT 1');
                        $stmt->execute([$email]);
                        $user = $stmt->fetch();
                        
                        if ($user && $user['is_active']) {
                            if ($user['account_locked_until'] && strtotime($user['account_locked_until']) > time()) {
                                $error = 'Account temporarily locked. Please try again later.';
                                AuditLog::log('LOGIN_ACCOUNT_LOCKED', $user['id'], ['email' => $email]);
                            } elseif (password_verify($password, $user['password_hash'])) {
                                if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 3])) {
                                    $new_hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 3]);
                                    $update_stmt = $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
                                    $update_stmt->execute([$new_hash, $user['id']]);
                                }
                                
                                session_regenerate_id(true);
                                $_SESSION['user_id'] = $user['id'];
                                $_SESSION['email'] = $user['email'];
                                $_SESSION['full_name'] = $user['full_name'];
                                $_SESSION['authenticated'] = true;
                                $_SESSION['login_time'] = time();
                                
                                $update_stmt = $db->prepare('UPDATE users SET last_login = NOW(), failed_login_attempts = 0, account_locked_until = NULL WHERE id = ?');
                                $update_stmt->execute([$user['id']]);
                                
                                AuditLog::log('LOGIN_SUCCESS', $user['id'], ['email' => $email]);
                                
                                header('Location: /dashboard.php');
                                exit;
                            } else {
                                $update_stmt = $db->prepare('UPDATE users SET failed_login_attempts = failed_login_attempts + 1, account_locked_until = CASE WHEN failed_login_attempts >= 4 THEN DATE_ADD(NOW(), INTERVAL 15 MINUTE) ELSE NULL END WHERE id = ?');
                                $update_stmt->execute([$user['id']]);
                                
                                $error = 'Invalid credentials';
                                AuditLog::log('LOGIN_FAILED', $user['id'], ['email' => $email, 'reason' => 'invalid_password']);
                            }
                        } else {
                            $error = 'Invalid credentials';
                            AuditLog::log('LOGIN_FAILED', null, ['email' => $email, 'reason' => 'user_not_found']);
                        }
                    } catch (Exception $e) {
                        error_log('Login error: ' . $e->getMessage());
                        http_response_code(500);
                        $error = 'An error occurred. Please try again.';
                    }
                }
            }
        }
    }
}

$csrf_token = CSRF::generateToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Secure Application</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .container { background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h1 { margin-bottom: 1.5rem; color: #333; }
        .error { background: #fee; border: 1px solid #fcc; color: #c33; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .info { background: #fef9e7; border: 1px solid #f9e79f; color: #856404; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.5rem; color: #555; font-weight: 500; }
        input[type="email"], input[type="password"] { width: 100%; padding: 0.75rem; border: 1px solid #ddd; border-radius: 4px; font-size: 1rem; }
        input[type="email"]:focus, input[type="password"]:focus { outline: none; border-color: #4CAF50; }
        button { width: 100%; padding: 0.75rem; background: #4CAF50; color: white; border: none; border-radius: 4px; font-size: 1rem; cursor: pointer; font-weight: 500; }
        button:hover { background: #45a049; }
        .links { margin-top: 1rem; text-align: center; }
        .links a { color: #4CAF50; text-decoration: none; }
        .links a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Login</h1>
        <?php if ($timeout): ?>
            <div class="info">Your session has expired. Please login again.</div>
        <?php endif; ?>
        <?php if ($error): ?>
            <div class="error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
        <?php endif; ?>
        <form method="POST" action="/login.php">
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token, ENT_QUOTES, 'UTF-8'); ?>">
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" id="email" name="email" required maxlength="255" autocomplete="email">
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required maxlength="128" autocomplete="current-password">
            </div>
            <button type="submit">Login</button>
        </form>
        <div class="links">
            <p>Don't have an account? <a href="/register.php">Register</a></p>
            <p><a href="/reset-password.php">Forgot password?</a></p>
        </div>
    </div>
</body>
</html>

