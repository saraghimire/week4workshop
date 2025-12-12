<?php
// registration.php

// --- Configuration ---
$usersFile = _DIR_ . '/users.json';

// --- Helpers ---
function loadUsers($file) {
    if (!file_exists($file)) {
        // create file with empty array
        file_put_contents($file, json_encode([]));
    }
    $json = @file_get_contents($file);
    if ($json === false) return ['error' => 'Unable to read users file.'];
    $data = json_decode($json, true);
    if ($data === null) return ['error' => 'Users file contains invalid JSON.'];
    return ['data' => $data];
}

function saveUsers($file, $arr) {
    $json = json_encode($arr, JSON_PRETTY_PRINT);
    if ($json === false) return 'Failed to encode users to JSON.';
    $result = @file_put_contents($file, $json, LOCK_EX);
    if ($result === false) return 'Failed to write users file.';
    return true;
}

function validatePassword($pw) {
    // Example policy: min 8 chars, at least one letter, one number, and one special char
    if (strlen($pw) < 8) return 'Password must be at least 8 characters.';
    if (!preg_match('/[A-Za-z]/', $pw)) return 'Password must include at least one letter.';
    if (!preg_match('/\d/', $pw)) return 'Password must include at least one number.';
    if (!preg_match('/[^A-Za-z0-9]/', $pw)) return 'Password must include at least one special character.';
    return true;
}

// --- Form handling ---
$errors = [];
$success = null;
$name = '';
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // get & trim inputs
    $name = trim($_POST['name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm = $_POST['confirm_password'] ?? '';

    // validations
    if ($name === '') $errors['name'] = 'Name is required.';
    if ($email === '') {
        $errors['email'] = 'Email is required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Invalid email format.';
    }

    $pwValidation = validatePassword($password);
    if ($password === '') {
        $errors['password'] = 'Password is required.';
    } elseif ($pwValidation !== true) {
        $errors['password'] = $pwValidation;
    }

    if ($confirm === '') {
        $errors['confirm_password'] = 'Please confirm your password.';
    } elseif ($password !== $confirm) {
        $errors['confirm_password'] = 'Passwords do not match.';
    }

    // If no validation errors, proceed to read, check duplicates, save
    if (empty($errors)) {
        $loaded = loadUsers($usersFile);
        if (isset($loaded['error'])) {
            $errors['system'] = $loaded['error'];
        } else {
            $users = $loaded['data'];

            // check duplicate email
            $exists = false;
            foreach ($users as $u) {
                if (isset($u['email']) && strtolower($u['email']) === strtolower($email)) {
                    $exists = true;
                    break;
                }
            }
            if ($exists) {
                $errors['email'] = 'An account with this email already exists.';
            } else {
                // hash password
                $hash = password_hash($password, PASSWORD_DEFAULT);
                if ($hash === false) {
                    $errors['system'] = 'Failed to hash password.';
                } else {
                    $newUser = [
                        'name' => $name,
                        'email' => $email,
                        'password' => $hash,
                        'registered_at' => date('c')
                    ];
                    $users[] = $newUser;
                    $saveResult = saveUsers($usersFile, $users);
                    if ($saveResult === true) {
                        $success = 'Registration successful! You may now log in.';
                        // clear form fields after success
                        $name = $email = '';
                    } else {
                        $errors['system'] = $saveResult;
                    }
                }
            }
        }
    }
}

?>

<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>User Registration</title>
<style>
  body { font-family: Arial, sans-serif; max-width:700px; margin:2rem auto; padding:1rem; }
  .field { margin-bottom: 0.75rem; }
  label { display:block; font-weight:bold; margin-bottom:0.25rem; }
  input[type="text"], input[type="email"], input[type="password"] { width:100%; padding:0.5rem; }
  .error { color:#b00020; margin-top:0.25rem; }
  .success { color:#0a7a07; margin-bottom:1rem; }
  .system-error { background:#ffe6e6; padding:0.75rem; border-radius:4px; margin-bottom:1rem; }
</style>
</head>
<body>

<h1>Register</h1>

<?php if (!empty($errors['system'])): ?>
  <div class="system-error"><?=htmlspecialchars($errors['system'])?></div>
<?php endif; ?>

<?php if ($success): ?>
  <div class="success"><?=htmlspecialchars($success)?></div>
<?php endif; ?>

<form method="post" action="">
  <div class="field">
    <label for="name">Name</label>
    <input id="name" name="name" type="text" value="<?=htmlspecialchars($name)?>">
    <?php if (!empty($errors['name'])): ?><div class="error"><?=htmlspecialchars($errors['name'])?></div><?php endif; ?>
  </div>

  <div class="field">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" value="<?=htmlspecialchars($email)?>">
    <?php if (!empty($errors['email'])): ?><div class="error"><?=htmlspecialchars($errors['email'])?></div><?php endif; ?>
  </div>

  <div class="field">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="new-password">
    <?php if (!empty($errors['password'])): ?><div class="error"><?=htmlspecialchars($errors['password'])?></div><?php endif; ?>
    <small>At least 8 characters, include letter, number and special character.</small>
  </div>

  <div class="field">
    <label for="confirm_password">Confirm Password</label>
    <input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password">
    <?php if (!empty($errors['confirm_password'])): ?><div class="error"><?=htmlspecialchars($errors['confirm_password'])?></div><?php endif; ?>
  </div>

  <div class="field">
    <button type="submit">Register</button>
  </div>
</form>

</body>
</html>