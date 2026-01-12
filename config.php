<?php
// config.php - Application configuration and initialization

define('APP_ROOT', __DIR__);

// Validate all required configuration at startup
function validateConfig() {
    $required = [
        'DB_HOST' => getenv('DB_HOST'),
        'DB_NAME' => getenv('DB_NAME'),
        'DB_USER' => getenv('DB_USER'),
        'DB_PASS' => getenv('DB_PASS'),
        'SESSION_SECRET' => getenv('SESSION_SECRET'),
        'CSRF_SECRET' => getenv('CSRF_SECRET')
    ];
    
    foreach ($required as $key => $value) {
        if ($value === false || $value === '' || $value === null) {
            error_log("FATAL: Required configuration {$key} is missing or empty");
            http_response_code(500);
            die('Application configuration error. Service cannot start.');
        }
        
        if (strlen($value) < 32) {
            error_log("FATAL: Configuration {$key} does not meet minimum security requirements");
            http_response_code(500);
            die('Application configuration error. Service cannot start.');
        }
    }
    
    return $required;
}

$config = validateConfig();

// Secure session configuration - enforced before any session operations
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure', '1');
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.sid_length', '48');
ini_set('session.sid_bits_per_character', '6');
ini_set('session.gc_maxlifetime', '1800');
ini_set('session.cookie_lifetime', '0');

// Security headers - enforced for all responses
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Content-Security-Policy: default-src \'self\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data:; font-src \'self\'; connect-src \'self\'; frame-ancestors \'none\'; base-uri \'self\'; form-action \'self\'');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

// Database connection with secure defaults
function getDbConnection() {
    global $config;
    
    try {
        $dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', 
            $config['DB_HOST'], 
            $config['DB_NAME']
        );
        
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"
        ];
        
        $pdo = new PDO($dsn, $config['DB_USER'], $config['DB_PASS'], $options);
        return $pdo;
    } catch (PDOException $e) {
        error_log('Database connection failed: ' . $e->getMessage());
        http_response_code(500);
        die('Service temporarily unavailable');
    }
}

// Rate limiter - per-IP with automatic cleanup
class RateLimiter {
    private static $instances = [];
    private static $cleanup_probability = 0.01;
    
    public static function check($identifier, $max_attempts, $window_seconds) {
        $key = 'ratelimit_' . hash_hmac('sha256', $identifier, getenv('SESSION_SECRET'));
        
        if (mt_rand() / mt_getrandmax() < self::$cleanup_probability) {
            self::cleanup();
        }
        
        $now = time();
        
        if (!isset(self::$instances[$key])) {
            self::$instances[$key] = ['attempts' => [], 'locked_until' => 0];
        }
        
        if (self::$instances[$key]['locked_until'] > $now) {
            return false;
        }
        
        self::$instances[$key]['attempts'] = array_filter(
            self::$instances[$key]['attempts'],
            function($timestamp) use ($now, $window_seconds) {
                return ($now - $timestamp) < $window_seconds;
            }
        );
        
        if (count(self::$instances[$key]['attempts']) >= $max_attempts) {
            self::$instances[$key]['locked_until'] = $now + $window_seconds;
            return false;
        }
        
        self::$instances[$key]['attempts'][] = $now;
        return true;
    }
    
    private static function cleanup() {
        $now = time();
        foreach (self::$instances as $key => $data) {
            if (empty($data['attempts']) && $data['locked_until'] < $now) {
                unset(self::$instances[$key]);
            }
        }
    }
}

// Session management with security controls
class SecureSession {
    private static $started = false;
    private static $max_lifetime = 1800;
    
    public static function start() {
        if (self::$started) {
            return;
        }
        
        if (session_status() === PHP_SESSION_NONE) {
            session_name('SECURE_SESSID');
            session_start();
            self::$started = true;
            
            if (!isset($_SESSION['initiated'])) {
                session_regenerate_id(true);
                $_SESSION['initiated'] = time();
                $_SESSION['last_activity'] = time();
                $_SESSION['ip_address'] = self::getClientIp();
                $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? '';
            }
            
            if (!self::validate()) {
                self::destroy();
                session_start();
                $_SESSION['initiated'] = time();
                $_SESSION['last_activity'] = time();
                $_SESSION['ip_address'] = self::getClientIp();
                $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? '';
            }
            
            if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > self::$max_lifetime) {
                self::destroy();
                header('Location: /login.php?timeout=1');
                exit;
            }
            
            $_SESSION['last_activity'] = time();
            
            if (isset($_SESSION['last_regeneration']) && (time() - $_SESSION['last_regeneration']) > 300) {
                session_regenerate_id(true);
                $_SESSION['last_regeneration'] = time();
            } elseif (!isset($_SESSION['last_regeneration'])) {
                $_SESSION['last_regeneration'] = time();
            }
        }
    }
    
    private static function validate() {
        $current_ip = self::getClientIp();
        $current_ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
        
        if (!isset($_SESSION['ip_address']) || !isset($_SESSION['user_agent'])) {
            return false;
        }
        
        if (!hash_equals($_SESSION['ip_address'], $current_ip)) {
            error_log('Session validation failed: IP mismatch');
            return false;
        }
        
        if (!hash_equals($_SESSION['user_agent'], $current_ua)) {
            error_log('Session validation failed: User-Agent mismatch');
            return false;
        }
        
        return true;
    }
    
    public static function destroy() {
        if (session_status() === PHP_SESSION_ACTIVE) {
            $_SESSION = [];
            
            if (isset($_COOKIE[session_name()])) {
                setcookie(session_name(), '', time() - 3600, '/', '', true, true);
            }
            
            session_destroy();
            self::$started = false;
        }
    }
    
    public static function isAuthenticated() {
        return isset($_SESSION['user_id']) && isset($_SESSION['authenticated']) && $_SESSION['authenticated'] === true;
    }
    
    public static function requireAuth() {
        if (!self::isAuthenticated()) {
            header('Location: /login.php');
            exit;
        }
    }
    
    private static function getClientIp() {
        return $_SERVER['REMOTE_ADDR'] ?? '';
    }
}

// CSRF protection with constant-time validation
class CSRF {
    public static function generateToken() {
        if (!isset($_SESSION['csrf_token']) || !isset($_SESSION['csrf_token_time']) || (time() - $_SESSION['csrf_token_time']) > 3600) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['csrf_token_time'] = time();
        }
        return $_SESSION['csrf_token'];
    }
    
    public static function validateToken($token) {
        if (!isset($_SESSION['csrf_token']) || !isset($_SESSION['csrf_token_time'])) {
            return false;
        }
        
        if ((time() - $_SESSION['csrf_token_time']) > 3600) {
            return false;
        }
        
        return hash_equals($_SESSION['csrf_token'], $token);
    }
}

// Input validation and sanitization
class InputValidator {
    public static function validateEmail($email) {
        $email = filter_var($email, FILTER_SANITIZE_EMAIL);
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return false;
        }
        if (strlen($email) > 255) {
            return false;
        }
        return $email;
    }
    
    public static function validatePassword($password) {
        if (strlen($password) < 12) {
            return false;
        }
        if (strlen($password) > 128) {
            return false;
        }
        if (!preg_match('/[A-Z]/', $password)) {
            return false;
        }
        if (!preg_match('/[a-z]/', $password)) {
            return false;
        }
        if (!preg_match('/[0-9]/', $password)) {
            return false;
        }
        if (!preg_match('/[^A-Za-z0-9]/', $password)) {
            return false;
        }
        return true;
    }
    
    public static function sanitizeString($input, $max_length = 255) {
        $input = trim($input);
        $input = substr($input, 0, $max_length);
        return htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}

// Audit logging for security events
class AuditLog {
    public static function log($event_type, $user_id, $details) {
        $log_entry = sprintf(
            "[%s] EVENT=%s USER_ID=%s IP=%s DETAILS=%s\n",
            date('Y-m-d H:i:s'),
            $event_type,
            $user_id ?? 'anonymous',
            $_SERVER['REMOTE_ADDR'] ?? 'unknown',
            json_encode($details)
        );
        error_log($log_entry);
    }
}

// Initialize session for all requests
SecureSession::start();

?>

