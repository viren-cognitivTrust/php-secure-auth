# PHP Secure Authentication Application

A production-ready PHP web application with secure user authentication, session management, and a protected dashboard. Built following OWASP security best practices.

## Features

- **User Registration** with strong password requirements
- **Secure Login** with rate limiting (5 attempts per 5 minutes)
- **Session Management** with 30-minute timeout
- **Automatic Session Regeneration** every 5 minutes
- **IP Address and User-Agent Validation**
- **CSRF Protection** on all forms
- **Account Lockout** after 5 failed login attempts (15 minutes)
- **Password Reset** with secure token (1 hour expiration)
- **Comprehensive Audit Logging**
- **Argon2id Password Hashing**
- **Prepared Statements** for all database queries
- **Security Headers** enforced
- **XSS Protection** via output encoding

## Requirements

- PHP 7.4 or higher (8.0+ recommended)
- MySQL 5.7+ or MariaDB 10.2+
- Apache with mod_rewrite and mod_headers (or Nginx equivalent)
- PHP Extensions: `pdo`, `pdo_mysql`, `session`, `hash`, `openssl`

## Installation

### 1. Database Setup

Execute the SQL schema:

```bash
mysql -u root -p < schema.sql
```

Or manually run the SQL commands from `schema.sql`.

### 2. Environment Configuration

Set the following environment variables (minimum 32 characters each):

```bash
export DB_HOST=your_database_host
export DB_NAME=secure_auth_db
export DB_USER=your_database_user
export DB_PASS=your_database_password
export SESSION_SECRET=your_session_secret
export CSRF_SECRET=your_csrf_secret
```

Generate secure secrets:

```bash
openssl rand -base64 48
```

**Important:** The application will NOT start if any required configuration is missing or less than 32 characters.

### 3. Web Server Configuration

#### Apache

- Ensure `.htaccess` is enabled
- Set document root to the application directory
- Configure HTTPS (mandatory for secure sessions)

#### Nginx

Configure equivalent security headers and HTTPS redirect. Example:

```nginx
server {
    listen 443 ssl;
    server_name your-domain.com;
    root /path/to/php-secure-auth;
    
    index index.php;
    
    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }
    
    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
    
    # Security headers
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
}
```

### 4. File Permissions

```bash
chmod 644 *.php
chmod 755 .
chmod 700 /path/to/session/directory
```

### 5. PHP Configuration

Ensure `session.save_path` is writable and secure:

```php
session.save_path = "/var/lib/php/sessions"
```

## File Structure

```
php-secure-auth/
├── config.php          # Core configuration and security classes
├── login.php           # Login page
├── register.php        # User registration
├── dashboard.php       # Protected dashboard
├── logout.php          # Session termination
├── reset-password.php  # Password reset functionality
├── schema.sql          # Database schema
├── .htaccess          # Apache security configuration
└── README.md          # This file
```

## Security Features

### Authentication
- Passwords hashed with Argon2id (memory_cost: 65536, time_cost: 4, threads: 3)
- Password requirements: minimum 12 characters, uppercase, lowercase, digit, special character
- Account lockout after 5 failed attempts (15-minute lockout)

### Session Security
- HttpOnly, Secure, and SameSite=Strict cookies
- 30-minute absolute timeout
- Automatic session ID regeneration every 5 minutes
- IP address and User-Agent validation
- Session fixation prevention

### CSRF Protection
- Token-based CSRF protection on all forms
- Constant-time token validation
- 1-hour token expiration

### Rate Limiting
- Login: 5 attempts per 5 minutes per IP
- Registration: 3 attempts per hour per IP
- Password reset: 3 attempts per hour per IP

### Input Validation
- Email validation with length limits (max 255 chars)
- Password length limits (12-128 chars)
- String sanitization with HTML entity encoding
- Content-Type validation for POST requests

### Database Security
- All queries use parameterized prepared statements
- PDO with `ATTR_EMULATE_PREPARES = false`
- UTF-8 encoding enforced
- Error handling without information disclosure

### Security Headers
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY
- X-XSS-Protection: 1; mode=block
- Content-Security-Policy (strict)
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy (restrictive)

## Usage

1. **Register a new account** at `/register.php`
2. **Login** at `/login.php`
3. **Access dashboard** at `/dashboard.php` (requires authentication)
4. **Reset password** at `/reset-password.php`

## Password Reset Flow

1. User requests password reset with email
2. System generates cryptographically random 32-byte token
3. Token is hashed (SHA-256) and stored in database
4. Token expires after 1 hour
5. Token is single-use only
6. In production, send token via email (currently logged for demo)

## Audit Logging

All security events are logged:
- Login success/failure
- Registration attempts
- Logout events
- Password reset requests/completions
- Rate limiting triggers
- CSRF validation failures
- Account lockouts

Logs include timestamp, event type, user ID, IP address, and sanitized details.

## Testing Checklist

- [ ] Environment variables configured
- [ ] Database schema created
- [ ] HTTPS configured and enforced
- [ ] Registration flow works
- [ ] Login with rate limiting
- [ ] Session timeout (30 minutes)
- [ ] CSRF protection on forms
- [ ] Password reset flow
- [ ] Account lockout after failed attempts
- [ ] Audit logs are being written
- [ ] Security headers present in responses

## Production Deployment

### Security Checklist

- [x] All environment variables set with strong values (32+ chars)
- [x] HTTPS enforced
- [x] Database credentials use least privilege
- [x] Session directory secured (700 permissions)
- [x] Error display disabled in production
- [x] Security headers configured
- [x] File upload disabled or strictly limited
- [x] Regular security updates applied
- [x] Monitoring and alerting configured

### Monitoring

- Monitor error logs for security events
- Review audit logs regularly
- Monitor failed login attempts
- Set up alerts for rate limit triggers
- Monitor session anomalies

## Notes

- **HTTPS is mandatory** - session cookies require the secure flag
- **No unsafe defaults** - application fails fast if configuration is missing
- **All security controls enabled by default** - cannot be disabled without code modification
- **Fails closed** - any security validation failure terminates the request safely

## License

This application is provided as-is for educational and production use.

