<?php

final class VaultCipher
{
    private const CIPHER = 'aes-256-gcm';
    private const IV_LEN = 12;
    private const TAG_LEN = 16;

    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== 32) {
            throw new InvalidArgumentException('Key must be 256 bits.');
        }
    }

    public function encrypt(string $plaintext): string
    {
        $iv = random_bytes(self::IV_LEN);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $plaintext, self::CIPHER, $this->key, OPENSSL_RAW_DATA,
            $iv, $tag, '', self::TAG_LEN
        );
        if ($ciphertext === false) {
            throw new RuntimeException('Encryption failed.');
        }
        return base64_encode($iv . $ciphertext . $tag);
    }

    public function decrypt(string $packed): string
    {
        $raw = base64_decode($packed, true);
        if ($raw === false || strlen($raw) < self::IV_LEN + self::TAG_LEN) {
            throw new RuntimeException('Malformed payload.');
        }
        $iv = substr($raw, 0, self::IV_LEN);
        $tag = substr($raw, -self::TAG_LEN);
        $ciphertext = substr($raw, self::IV_LEN, -self::TAG_LEN);
        $plaintext = openssl_decrypt(
            $ciphertext, self::CIPHER, $this->key, OPENSSL_RAW_DATA,
            $iv, $tag
        );
        if ($plaintext === false) {
            throw new RuntimeException('Authentication tag mismatch: ciphertext may have been tampered with.');
        }
        return $plaintext;
    }
}