<?php
// dashboard.php
require_once __DIR__ . '/config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    die('Method not allowed');
}

SecureSession::requireAuth();

$user_id = $_SESSION['user_id'];
$email = $_SESSION['email'];
$full_name = $_SESSION['full_name'];
$login_time = $_SESSION['login_time'];

try {
    $db = getDbConnection();
    $stmt = $db->prepare('SELECT created_at, last_login FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$user_id]);
    $user_data = $stmt->fetch();
} catch (Exception $e) {
    error_log('Dashboard error: ' . $e->getMessage());
    http_response_code(500);
    die('An error occurred');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard - Secure Application</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; }
        .header { background: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1); padding: 1rem 2rem; display: flex; justify-content: space-between; align-items: center; }
        .header h1 { color: #333; font-size: 1.5rem; }
        .header .user-info { display: flex; align-items: center; gap: 1rem; }
        .header .logout-btn { padding: 0.5rem 1rem; background: #f44336; color: white; text-decoration: none; border-radius: 4px; font-weight: 500; }
        .header .logout-btn:hover { background: #da190b; }
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }
        .card { background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin-bottom: 1.5rem; }
        .card h2 { margin-bottom: 1rem; color: #333; }
        .info-grid { display: grid; gap: 1rem; }
        .info-item { padding: 0.75rem; background: #f9f9f9; border-radius: 4px; }
        .info-label { font-weight: 500; color: #666; margin-bottom: 0.25rem; }
        .info-value { color: #333; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Dashboard</h1>
        <div class="user-info">
            <span>Welcome, <?php echo htmlspecialchars($full_name, ENT_QUOTES, 'UTF-8'); ?></span>
            <a href="/logout.php" class="logout-btn">Logout</a>
        </div>
    </div>
    <div class="container">
        <div class="card">
            <h2>Account Information</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="info-label">Email</div>
                    <div class="info-value"><?php echo htmlspecialchars($email, ENT_QUOTES, 'UTF-8'); ?></div>
                </div>
                <div class="info-item">
                    <div class="info-label">Full Name</div>
                    <div class="info-value"><?php echo htmlspecialchars($full_name, ENT_QUOTES, 'UTF-8'); ?></div>
                </div>
                <div class="info-item">
                    <div class="info-label">Account Created</div>
                    <div class="info-value"><?php echo htmlspecialchars($user_data['created_at'], ENT_QUOTES, 'UTF-8'); ?></div>
                </div>
                <div class="info-item">
                    <div class="info-label">Last Login</div>
                    <div class="info-value"><?php echo htmlspecialchars($user_data['last_login'], ENT_QUOTES, 'UTF-8'); ?></div>
                </div>
                <div class="info-item">
                    <div class="info-label">Session Started</div>
                    <div class="info-value"><?php echo date('Y-m-d H:i:s', $login_time); ?></div>
                </div>
            </div>
        </div>
        <div class="card">
            <h2>Security Status</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="info-label">Session Security</div>
                    <div class="info-value">Active with IP and User-Agent validation</div>
                </div>
                <div class="info-item">
                    <div class="info-label">CSRF Protection</div>
                    <div class="info-value">Enabled</div>
                </div>
                <div class="info-item">
                    <div class="info-label">Session Timeout</div>
                    <div class="info-value">30 minutes of inactivity</div>
                </div>
            </div>
        </div>
    </div>
</body>
</html>

