<?php
// auth.php - Staff Key Authentication System (Refactored)

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $inputKey = $_POST['auth_key'] ?? '';

    // SECURITY FIX 1: Character-aware boundary checking (was: strlen(), a
    // byte count). mb_check_encoding() first rejects any input that is not
    // valid UTF-8 (blocking malformed multi-byte payloads outright), then
    // mb_strlen() counts logical characters instead of raw bytes, so the
    // 256-limit now enforces what the developer actually intended.
    if (!mb_check_encoding($inputKey, 'UTF-8') || mb_strlen($inputKey, 'UTF-8') > 256) {
        http_response_code(400);
        die("Invalid credential length.");
    }

    // The stored hash is pulled from the environment (.env), never hardcoded
    // or committed to source control.
    $stored_hash = getenv('AUTH_KEY_HASH'); // Argon2id hash, loaded from .env

    // SECURITY FIX 2: Memory-hard, salted verification (was: unsalted MD5
    // string comparison). password_verify() internally re-derives the hash
    // using the same Argon2id parameters (memory cost, time cost, salt)
    // that were used to create $stored_hash, and does so in constant time
    // to resist timing attacks — MD5's === comparison had neither property.
    if (password_verify($inputKey, $stored_hash)) {
        echo "Access Granted.";
    }
}

