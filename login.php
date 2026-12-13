<?php
session_start();

$dbHost = '127.0.0.1';
$dbName = 'rockstar_rebel';
$dbUser = 'root';
$dbPassword = '';
$error = '';
$notice = isset($_GET['registered']) && $_GET['registered'] === '1'
    ? 'Account created. Log in with your new username and password.'
    : '';

if (isset($_SESSION['user_id'])) {
    header('Location: Home.html');
    exit;
}

if (empty($_SESSION['login_csrf'])) {
    $_SESSION['login_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim(isset($_POST['username']) ? $_POST['username'] : '');
    $password = isset($_POST['password']) ? $_POST['password'] : '';
    $csrfToken = isset($_POST['csrf_token']) ? $_POST['csrf_token'] : '';

    if (!hash_equals($_SESSION['login_csrf'], $csrfToken)) {
        $error = 'Please refresh the page and try again.';
    } elseif ($username === '' || $password === '') {
        $error = 'Enter your username and password.';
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

            $query = $pdo->prepare(
                'SELECT id, password_hash FROM users WHERE username = :username LIMIT 1'
            );
            $query->execute(array('username' => $username));
            $user = $query->fetch(PDO::FETCH_ASSOC);

            if ($user && password_verify($password, $user['password_hash'])) {
                session_regenerate_id(true);
                $_SESSION['user_id'] = $user['id'];
                header('Location: Home.html');
                exit;
            }

            $error = 'Incorrect username or password.';
        } catch (PDOException $exception) {
            error_log('Login database error: ' . $exception->getMessage());
            $error = 'MySQL is unavailable. Start MySQL in XAMPP, or check the database username and password in login.php.';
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
    <title>Login | Rockstar Rebel</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="topbar">
        <a class="brand" href="Home.html">ROCKSTAR <span>REBEL</span></a>
        <a class="shop-link" href="Home.html">Back to home</a>
    </div>
    <main class="login-page">
        <section class="login-card">
            <p class="small-title">Welcome back</p>
            <h1>LOGIN</h1>
            <?php if ($notice !== ''): ?>
                <p class="login-message" role="status"><?php echo escapeHtml($notice); ?></p>
            <?php endif; ?>
            <?php if ($error !== ''): ?>
                <p class="login-error" role="alert"><?php echo escapeHtml($error); ?></p>
            <?php endif; ?>
            <form class="login-form" method="post" action="login.php">
                <input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['login_csrf']); ?>">
                <label for="username">Username</label>
                <input id="username" name="username" type="text" autocomplete="username" required>
                <label for="password">Password</label>
                <input id="password" name="password" type="password" autocomplete="current-password" required>
                <button class="button" type="submit">LOG IN</button>
            </form>
            <p class="login-message">New here? <a class="text-link" href="register.php">Create an account</a></p>
        </section>
    </main>
</body>
</html>