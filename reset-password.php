<?php
// reset-password.php
require_once __DIR__ . '/config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET' && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die('Method not allowed');
}

$error = '';
$success = false;
$token = $_GET['token'] ?? '';
$step = $token ? 'reset' : 'request';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    
    if (!RateLimiter::check($client_ip . '_password_reset', 3, 3600)) {
        http_response_code(429);
        $error = 'Too many password reset attempts. Please try again later.';
        AuditLog::log('PASSWORD_RESET_RATE_LIMITED', null, ['ip' => $client_ip]);
    } else {
        $content_type = $_SERVER['CONTENT_TYPE'] ?? '';
        if (strpos($content_type, 'application/x-www-form-urlencoded') === false && strpos($content_type, 'multipart/form-data') === false) {
            http_response_code(415);
            die('Unsupported content type');
        }
        
        if (!isset($_POST['csrf_token']) || !CSRF::validateToken($_POST['csrf_token'])) {
            http_response_code(403);
            $error = 'Invalid security token. Please refresh and try again.';
            AuditLog::log('PASSWORD_RESET_CSRF_FAILED', null, ['ip' => $client_ip]);
        } else {
            if ($step === 'request') {
                $email = $_POST['email'] ?? '';
                $email = InputValidator::validateEmail($email);
                
                if ($email === false) {
                    $error = 'Invalid email address';
                } else {
                    try {
                        $db = getDbConnection();
                        $stmt = $db->prepare('SELECT id, email FROM users WHERE email = ? AND is_active = TRUE LIMIT 1');
                        $stmt->execute([$email]);
                        $user = $stmt->fetch();
                        
                        if ($user) {
                            $token_bytes = random_bytes(32);
                            $token = bin2hex($token_bytes);
                            $token_hash = hash('sha256', $token);
                            $expires_at = date('Y-m-d H:i:s', time() + 3600);
                            
                            $stmt = $db->prepare('INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)');
                            $stmt->execute([$user['id'], $token_hash, $expires_at]);
                            
                            AuditLog::log('PASSWORD_RESET_REQUESTED', $user['id'], ['email' => $email]);
                            
                            error_log("Password reset token for {$email}: {$token}");
                        }
                        
                        $success = true;
                    } catch (Exception $e) {
                        error_log('Password reset request error: ' . $e->getMessage());
                        http_response_code(500);
                        $error = 'An error occurred. Please try again.';
                    }
                }
            } elseif ($step === 'reset') {
                $token_input = $_POST['token'] ?? '';
                $password = $_POST['password'] ?? '';
                $password_confirm = $_POST['password_confirm'] ?? '';
                
                if (strlen($password) > 128 || strlen($token_input) !== 64) {
                    $error = 'Invalid input';
                } elseif ($password !== $password_confirm) {
                    $error = 'Passwords do not match';
                } elseif (!InputValidator::validatePassword($password)) {
                    $error = 'Password must be at least 12 characters and contain uppercase, lowercase, number, and special character';
                } else {
                    try {
                        $db = getDbConnection();
                        $token_hash = hash('sha256', $token_input);
                        
                        $stmt = $db->prepare('SELECT id, user_id, expires_at, used FROM password_reset_tokens WHERE token_hash = ? LIMIT 1');
                        $stmt->execute([$token_hash]);
                        $reset_token = $stmt->fetch();
                        
                        if (!$reset_token) {
                            $error = 'Invalid or expired reset token';
                            AuditLog::log('PASSWORD_RESET_INVALID_TOKEN', null, ['token_hash' => substr($token_hash, 0, 16)]);
                        } elseif ($reset_token['used']) {
                            $error = 'This reset token has already been used';
                            AuditLog::log('PASSWORD_RESET_TOKEN_REUSE', $reset_token['user_id'], ['token_id' => $reset_token['id']]);
                        } elseif (strtotime($reset_token['expires_at']) < time()) {
                            $error = 'This reset token has expired';
                            AuditLog::log('PASSWORD_RESET_TOKEN_EXPIRED', $reset_token['user_id'], ['token_id' => $reset_token['id']]);
                        } else {
                            $password_hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 3]);
                            
                            $db->beginTransaction();
                            
                            $stmt = $db->prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, account_locked_until = NULL WHERE id = ?');
                            $stmt->execute([$password_hash, $reset_token['user_id']]);
                            
                            $stmt = $db->prepare('UPDATE password_reset_tokens SET used = TRUE WHERE id = ?');
                            $stmt->execute([$reset_token['id']]);
                            
                            $db->commit();
                            
                            AuditLog::log('PASSWORD_RESET_COMPLETED', $reset_token['user_id'], ['token_id' => $reset_token['id']]);
                            
                            $success = true;
                        }
                    } catch (Exception $e) {
                        if ($db->inTransaction()) {
                            $db->rollBack();
                        }
                        error_log('Password reset error: ' . $e->getMessage());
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
    <title>Password Reset - Secure Application</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; padding: 1rem; }
        .container { background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h1 { margin-bottom: 1.5rem; color: #333; }
        .error { background: #fee; border: 1px solid #fcc; color: #c33; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .success { background: #efe; border: 1px solid #cfc; color: #3c3; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .info { background: #e3f2fd; border: 1px solid #90caf9; color: #1565c0; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.5rem; color: #555; font-weight: 500; }
        input[type="email"], input[type="password"] { width: 100%; padding: 0.75rem; border: 1px solid #ddd; border-radius: 4px; font-size: 1rem; }
        input:focus { outline: none; border-color: #4CAF50; }
        button { width: 100%; padding: 0.75rem; background: #4CAF50; color: white; border: none; border-radius: 4px; font-size: 1rem; cursor: pointer; font-weight: 500; }
        button:hover { background: #45a049; }
        .links { margin-top: 1rem; text-align: center; }
        .links a { color: #4CAF50; text-decoration: none; }
        .links a:hover { text-decoration: underline; }
        .requirements { font-size: 0.875rem; color: #666; margin-top: 0.25rem; }
    </style>
</head>
<body>
    <div class="container">
        <?php if ($step === 'request'): ?>
            <h1>Reset Password</h1>
            <?php if ($success): ?>
                <div class="success">If an account exists with that email, a password reset link has been sent. Check the server logs for the token in this demo environment.</div>
                <div class="links">
                    <p><a href="/login.php">Back to Login</a></p>
                </div>
            <?php else: ?>
                <?php if ($error): ?>
                    <div class="error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
                <?php endif; ?>
                <div class="info">Enter your email address and we'll send you a link to reset your password.</div>
                <form method="POST" action="/reset-password.php">
                    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token, ENT_QUOTES, 'UTF-8'); ?>">
                    <div class="form-group">
                        <label for="email">Email</label>
                        <input type="email" id="email" name="email" required maxlength="255" autocomplete="email">
                    </div>
                    <button type="submit">Request Reset</button>
                </form>
                <div class="links">
                    <p><a href="/login.php">Back to Login</a></p>
                </div>
            <?php endif; ?>
        <?php else: ?>
            <h1>Set New Password</h1>
            <?php if ($success): ?>
                <div class="success">Your password has been reset successfully. You can now <a href="/login.php">login</a> with your new password.</div>
            <?php else: ?>
                <?php if ($error): ?>
                    <div class="error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
                <?php endif; ?>
                <form method="POST" action="/reset-password.php?token=<?php echo htmlspecialchars($token, ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token, ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="token" value="<?php echo htmlspecialchars($token, ENT_QUOTES, 'UTF-8'); ?>">
                    <div class="form-group">
                        <label for="password">New Password</label>
                        <input type="password" id="password" name="password" required maxlength="128" autocomplete="new-password">
                        <div class="requirements">Min 12 chars, uppercase, lowercase, number, special character</div>
                    </div>
                    <div class="form-group">
                        <label for="password_confirm">Confirm Password</label>
                        <input type="password" id="password_confirm" name="password_confirm" required maxlength="128" autocomplete="new-password">
                    </div>
                    <button type="submit">Reset Password</button>
                </form>
                <div class="links">
                    <p><a href="/login.php">Back to Login</a></p>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </div>
</body>
</html>

