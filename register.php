<?php
// register.php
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
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    
    if (!RateLimiter::check($client_ip . '_register', 3, 3600)) {
        http_response_code(429);
        $error = 'Too many registration attempts. Please try again later.';
        AuditLog::log('REGISTER_RATE_LIMITED', null, ['ip' => $client_ip]);
    } else {
        $content_type = $_SERVER['CONTENT_TYPE'] ?? '';
        if (strpos($content_type, 'application/x-www-form-urlencoded') === false && strpos($content_type, 'multipart/form-data') === false) {
            http_response_code(415);
            die('Unsupported content type');
        }
        
        if (!isset($_POST['csrf_token']) || !CSRF::validateToken($_POST['csrf_token'])) {
            http_response_code(403);
            $error = 'Invalid security token. Please refresh and try again.';
            AuditLog::log('REGISTER_CSRF_FAILED', null, ['ip' => $client_ip]);
        } else {
            $email = $_POST['email'] ?? '';
            $password = $_POST['password'] ?? '';
            $password_confirm = $_POST['password_confirm'] ?? '';
            $full_name = $_POST['full_name'] ?? '';
            
            if (strlen($email) > 255 || strlen($password) > 128 || strlen($full_name) > 255) {
                $error = 'Input exceeds maximum allowed length';
            } elseif ($password !== $password_confirm) {
                $error = 'Passwords do not match';
            } else {
                $email = InputValidator::validateEmail($email);
                
                if ($email === false) {
                    $error = 'Invalid email address';
                } elseif (!InputValidator::validatePassword($password)) {
                    $error = 'Password must be at least 12 characters and contain uppercase, lowercase, number, and special character';
                } elseif (strlen($full_name) < 2) {
                    $error = 'Full name is required';
                } else {
                    try {
                        $db = getDbConnection();
                        
                        $stmt = $db->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
                        $stmt->execute([$email]);
                        if ($stmt->fetch()) {
                            $error = 'An account with this email already exists';
                            AuditLog::log('REGISTER_DUPLICATE_EMAIL', null, ['email' => $email]);
                        } else {
                            $password_hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 3]);
                            $full_name_sanitized = InputValidator::sanitizeString($full_name, 255);
                            
                            $stmt = $db->prepare('INSERT INTO users (email, password_hash, full_name, is_active) VALUES (?, ?, ?, TRUE)');
                            $stmt->execute([$email, $password_hash, $full_name_sanitized]);
                            
                            $user_id = $db->lastInsertId();
                            AuditLog::log('REGISTER_SUCCESS', $user_id, ['email' => $email]);
                            
                            $success = true;
                        }
                    } catch (Exception $e) {
                        error_log('Registration error: ' . $e->getMessage());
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
    <title>Register - Secure Application</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; padding: 1rem; }
        .container { background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h1 { margin-bottom: 1.5rem; color: #333; }
        .error { background: #fee; border: 1px solid #fcc; color: #c33; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .success { background: #efe; border: 1px solid #cfc; color: #3c3; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.5rem; color: #555; font-weight: 500; }
        input[type="email"], input[type="password"], input[type="text"] { width: 100%; padding: 0.75rem; border: 1px solid #ddd; border-radius: 4px; font-size: 1rem; }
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
        <h1>Register</h1>
        <?php if ($success): ?>
            <div class="success">Registration successful! You can now <a href="/login.php">login</a>.</div>
        <?php else: ?>
            <?php if ($error): ?>
                <div class="error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
            <?php endif; ?>
            <form method="POST" action="/register.php">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token, ENT_QUOTES, 'UTF-8'); ?>">
                <div class="form-group">
                    <label for="full_name">Full Name</label>
                    <input type="text" id="full_name" name="full_name" required maxlength="255" autocomplete="name" value="<?php echo isset($_POST['full_name']) ? htmlspecialchars($_POST['full_name'], ENT_QUOTES, 'UTF-8') : ''; ?>">
                </div>
                <div class="form-group">
                    <label for="email">Email</label>
                    <input type="email" id="email" name="email" required maxlength="255" autocomplete="email" value="<?php echo isset($_POST['email']) ? htmlspecialchars($_POST['email'], ENT_QUOTES, 'UTF-8') : ''; ?>">
                </div>
                <div class="form-group">
                    <label for="password">Password</label>
                    <input type="password" id="password" name="password" required maxlength="128" autocomplete="new-password">
                    <div class="requirements">Min 12 chars, uppercase, lowercase, number, special character</div>
                </div>
                <div class="form-group">
                    <label for="password_confirm">Confirm Password</label>
                    <input type="password" id="password_confirm" name="password_confirm" required maxlength="128" autocomplete="new-password">
                </div>
                <button type="submit">Register</button>
            </form>
            <div class="links">
                <p>Already have an account? <a href="/login.php">Login</a></p>
            </div>
        <?php endif; ?>
    </div>
</body>
</html>

