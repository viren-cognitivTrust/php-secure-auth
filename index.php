<?php
// index.php - Redirect to login page
require_once __DIR__ . '/config.php';

if (SecureSession::isAuthenticated()) {
    header('Location: /dashboard.php');
} else {
    header('Location: /login.php');
}
exit;

