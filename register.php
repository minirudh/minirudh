<?php
session_start();

$dbHost = '127.0.0.1';
$dbName = 'rockstar_rebel';
$dbUser = 'root';
$dbPassword = '';
$error = '';
$username = '';

if (isset($_SESSION['user_id'])) {
    header('Location: Home.html');
    exit;
}

if (empty($_SESSION['register_csrf'])) {
    $_SESSION['register_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim(isset($_POST['username']) ? $_POST['username'] : '');
    $password = isset($_POST['password']) ? $_POST['password'] : '';
    $csrfToken = isset($_POST['csrf_token']) ? $_POST['csrf_token'] : '';

    if (!hash_equals($_SESSION['register_csrf'], $csrfToken)) {
        $error = 'Please refresh the page and try again.';
    } elseif (!preg_match('/^[a-zA-Z0-9_-]{3,100}$/', $username)) {
        $error = 'Username must be 3-100 characters and contain only letters, numbers, underscores, or hyphen.';
    } elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters.';
    } else {
        try {
            $pdo = new PDO(
                "mysql:host={$dbHost};charset=utf8mb4",
                $dbUser,
                $dbPassword,
                array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION)
            );

            $pdo->exec(
                "CREATE DATABASE IF NOT EXISTS `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            );
            $pdo->exec("USE `{$dbName}`");
            $pdo->exec(
                'CREATE TABLE IF NOT EXISTS users (
                    id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(100) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )'
            );

            $check = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
            $check->execute(array('username' => $username));

            if ($check->fetch()) {
                $error = 'That username is already in use.';
            } else {
                $insert = $pdo->prepare(
                    'INSERT INTO users (username, password_hash) VALUES (:username, :password_hash)'
                );
                $insert->execute(array(
                    'username' => $username,
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT)
                ));

                header('Location: login.php?registered=1');
                exit;
            }
        } catch (PDOException $exception) {
            error_log('Registration database error: ' . $exception->getMessage());
            $error = 'MySQL is unavailable. Start MySQL in XAMPP, or check the database username and password in register.php.';
        }
    }
}

function escapeHtml($value)
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Create Account | Rockstar Rebel</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="topbar">
        <a class="brand" href="Home.html">ROCKSTAR <span>REBEL</span></a>
        <a class="shop-link" href="Home.html">Back to home</a>
    </div>
    <main class="login-page">
        <section class="login-card">
            <p class="small-title">Join the rebellion</p>
            <h1>CREATE ACCOUNT</h1>
            <?php if ($error !== ''): ?>
                <p class="login-error" role="alert"><?php echo escapeHtml($error); ?></p>
            <?php endif; ?>
            <form class="login-form" method="post" action="register.php">
                <input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['register_csrf']); ?>">
                <label for="username">Username</label>
                <input id="username" name="username" type="text" minlength="3" maxlength="100" pattern="[a-zA-Z0-9_-]+" autocomplete="username" value="<?php echo escapeHtml($username); ?>" required>
                <label for="password">Password</label>
                <input id="password" name="password" type="password" minlength="6" autocomplete="new-password" required>
                <button class="button" type="submit">CREATE ACCOUNT</button>
            </form>
            <p class="login-message">Already have an account? <a class="text-link" href="login.php">Log in</a></p>
        </section>
    </main>
</body>
</html>
