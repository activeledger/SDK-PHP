<?php

declare(strict_types=1);

namespace Activeledger\Tests;

use Activeledger\Identity;
use Activeledger\KeyPair;
use Activeledger\RecoveryPhrase;
use Activeledger\Secp256k1KeyPair;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Private key material stays out of debug output and stack traces. */
final class SecretHandlingTest extends TestCase
{
    public function testDebugOutputShowsThePublicHalfOnly(): void
    {
        $seed = str_repeat('S', 32);

        foreach ([KeyPair::fromSeed($seed), Secp256k1KeyPair::fromSeed($seed)] as $key) {
            // Signing makes the key pair cache its parsed private key.
            $key->sign('message');

            ob_start();
            var_dump(new Identity('stream', $key));
            $dump = ob_get_clean() . print_r($key, true);

            self::assertStringContainsString($key->publicKey(), $dump);
            self::assertStringNotContainsString($seed, $dump);
            self::assertSame(['keyType', 'publicKey', 'canSign'], array_keys($key->__debugInfo()));
        }
    }

    public function testDebugOutputOfAVerifyOnlyKeySaysItCannotSign(): void
    {
        $ml = KeyPair::fromPublicKeyBase64(KeyPair::generate()->publicKey());
        $secp = Secp256k1KeyPair::fromPublicKey(Secp256k1KeyPair::generate()->publicKey());

        foreach ([$ml, $secp] as $key) {
            self::assertSame(
                ['keyType' => $key->keyType()->value, 'publicKey' => $key->publicKey(), 'canSign' => false],
                $key->__debugInfo()
            );
        }
    }

    /** By name, so this runs on PHP 8.1 too, where the attribute has no effect. */
    #[DataProvider('secretParameters')]
    public function testSecretParametersAreMarkedSensitive(string $class, string $method, string $parameter): void
    {
        foreach ((new \ReflectionMethod($class, $method))->getParameters() as $candidate) {
            if ($candidate->getName() === $parameter) {
                self::assertCount(1, $candidate->getAttributes('SensitiveParameter'));
                return;
            }
        }
        self::fail("$class::$method has no parameter $parameter");
    }

    /** @return list<array{class-string, string, string}> */
    public static function secretParameters(): array
    {
        return [
            [KeyPair::class, '__construct', 'signingKey'],
            [KeyPair::class, '__construct', 'seed'],
            [KeyPair::class, 'fromSeed', 'seed'],
            [KeyPair::class, 'fromSeedBase64', 'seedBase64'],
            [KeyPair::class, 'guardSeed', 'seed'],
            [KeyPair::class, 'decode', 'value'],
            [KeyPair::class, 'fromPhrase', 'phrase'],
            [KeyPair::class, 'fromPhrase', 'passphrase'],
            [RecoveryPhrase::class, 'toSeed', 'phrase'],
            [RecoveryPhrase::class, 'toSeed', 'passphrase'],
            [RecoveryPhrase::class, 'deriveSeed', 'bip39Seed'],
            [RecoveryPhrase::class, 'validate', 'phrase'],
            [RecoveryPhrase::class, 'normaliseUtf8', 'value'],
            [Secp256k1KeyPair::class, '__construct', 'privateRaw'],
            [Secp256k1KeyPair::class, 'fromSeed', 'seed'],
            [Secp256k1KeyPair::class, 'fromKeys', 'privateKey'],
            [Secp256k1KeyPair::class, 'fromPhrase', 'phrase'],
            [Secp256k1KeyPair::class, 'fromPhrase', 'passphrase'],
            [Secp256k1KeyPair::class, 'fromLegacyPhrase', 'phrase'],
            [Secp256k1KeyPair::class, 'sec1PrivateKeyPem', 'scalar'],
            [Secp256k1KeyPair::class, 'compare', 'a'],
            [Secp256k1KeyPair::class, 'pem', 'der'],
            [Secp256k1KeyPair::class, 'pad', 'value'],
            [Secp256k1KeyPair::class, 'decodeHex', 'value'],
        ];
    }
}
