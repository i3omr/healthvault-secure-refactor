<?php

use PHPUnit\Framework\TestCase;

final class VaultCipherTest extends TestCase
{
    private VaultCipher $vault;

    protected function setUp(): void
    {
        $this->vault = new VaultCipher(random_bytes(32));
    }

    public function test_encrypt_decrypt_round_trip_returns_original_plaintext(): void
    {
        $plaintext = 'DIAGNOSIS: Stage-2 Carcinoma.';
        $packed = $this->vault->encrypt($plaintext);
        $this->assertSame($plaintext, $this->vault->decrypt($packed));
    }

    public function test_tampered_ciphertext_throws_authentication_exception(): void
    {
        $packed = $this->vault->encrypt('sensitive data');
        $raw = base64_decode($packed);
        $raw[20] = chr(ord($raw[20]) ^ 0xFF); // flip a ciphertext byte
        $tampered = base64_encode($raw);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches('/tag mismatch/i');
        $this->vault->decrypt($tampered);
    }

    public function test_credential_hash_matches_only_correct_key(): void
    {
        $hash = password_hash('doctorsecret', PASSWORD_ARGON2ID);
        $this->assertTrue(password_verify('doctorsecret', $hash));
        $this->assertFalse(password_verify('wrongkey', $hash));
    }
}