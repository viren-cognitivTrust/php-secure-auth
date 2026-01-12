<?php
// logout.php
require_once __DIR__ . '/config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET' && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die('Method not allowed');
}

if (SecureSession::isAuthenticated()) {
    $user_id = $_SESSION['user_id'];
    AuditLog::log('LOGOUT', $user_id, ['initiated' => 'user']);
}

SecureSession::destroy();
header('Location: /login.php');
exit;

