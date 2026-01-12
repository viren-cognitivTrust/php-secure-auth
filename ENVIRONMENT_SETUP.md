# Environment Variables Setup

## Required Environment Variables

The application requires the following environment variables to be set. All secrets must be at least 32 characters long.

### Database Configuration

```
DB_HOST=your_database_host
DB_NAME=secure_auth_db
DB_USER=your_database_user
DB_PASS=your_secure_database_password_minimum_32_characters
```

### Security Secrets

Generate secure secrets using:

```bash
openssl rand -base64 48
```

Then set:

```
SESSION_SECRET=your_session_secret_minimum_32_characters_cryptographically_random
CSRF_SECRET=your_csrf_secret_minimum_32_characters_cryptographically_random
```

## Setting Environment Variables

### Linux/macOS

Add to your shell profile (`~/.bashrc`, `~/.zshrc`, etc.):

```bash
export DB_HOST=localhost
export DB_NAME=secure_auth_db
export DB_USER=your_user
export DB_PASS=your_password
export SESSION_SECRET=your_session_secret
export CSRF_SECRET=your_csrf_secret
```

Or create a `.env` file and source it:

```bash
source .env
```

### Windows (PowerShell)

```powershell
$env:DB_HOST="localhost"
$env:DB_NAME="secure_auth_db"
$env:DB_USER="your_user"
$env:DB_PASS="your_password"
$env:SESSION_SECRET="your_session_secret"
$env:CSRF_SECRET="your_csrf_secret"
```

### Apache (.htaccess or httpd.conf)

```apache
SetEnv DB_HOST "localhost"
SetEnv DB_NAME "secure_auth_db"
SetEnv DB_USER "your_user"
SetEnv DB_PASS "your_password"
SetEnv SESSION_SECRET "your_session_secret"
SetEnv CSRF_SECRET "your_csrf_secret"
```

### Nginx (fastcgi_params)

```nginx
fastcgi_param DB_HOST "localhost";
fastcgi_param DB_NAME "secure_auth_db";
fastcgi_param DB_USER "your_user";
fastcgi_param DB_PASS "your_password";
fastcgi_param SESSION_SECRET "your_session_secret";
fastcgi_param CSRF_SECRET "your_csrf_secret";
```

## Verification

The application will fail to start with a clear error message if:
- Any required variable is missing
- Any secret is less than 32 characters

Check your PHP error logs to verify configuration is loaded correctly.

