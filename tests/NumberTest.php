<?php

declare(strict_types=1);

namespace Activeledger\Tests;

use Activeledger\CanonicalJson;
use Activeledger\CanonicalJsonException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Canonical number formatting, against the published vectors.
 *
 * What gets signed is JSON.stringify($tx) and the ledger verifies by
 * re-stringifying the $tx it parsed, so JavaScript's number formatting is the
 * specification. A number written differently produces a signature the ledger
 * rejects as 1220, with nothing in the message about numbers.
 *
 * These exist because the `float` case in pq-vectors.json - 1, 0.1, -2.5, 0 -
 * sits entirely inside the range where every language already agrees.
 */
final class NumberTest extends TestCase
{
    /** @return list<array<string, mixed>> */
    private static function vectors(): array
    {
        $raw = file_get_contents(__DIR__ . '/data/number-vectors.json');
        self::assertNotFalse($raw, 'number-vectors.json is missing');

        return json_decode($raw, true)['vectors'];
    }

    public function testEveryPublishedNumberFormatsIdentically(): void
    {
        foreach (self::vectors() as $v) {
            self::assertSame(
                $v['expected'],
                CanonicalJson::jsNumber((float) $v['value']),
                "jsNumber({$v['name']})"
            );
        }
    }

    /** The formatter being right is not enough if the encoder does not call it. */
    public function testTheEncoderUsesIt(): void
    {
        foreach (self::vectors() as $v) {
            self::assertSame(
                '{"n":' . $v['expected'] . '}',
                CanonicalJson::encode(['n' => (float) $v['value']]),
                "encode({$v['name']})"
            );
        }
    }

    /**
     * A whole float above PHP_INT_MAX used to be cast to int and wrap.
     *
     * 1e19 came out as -8446744073709551616 - a negative number from a
     * positive input, with a PHP warning nobody reads in a signing path.
     */
    public function testLargeWholeFloatsNoLongerOverflowToNegative(): void
    {
        foreach ([1e19, 1e20, 5e18] as $value) {
            $encoded = CanonicalJson::encode(['n' => $value]);

            self::assertStringNotContainsString('-', $encoded, "1e19-class value went negative: $encoded");
        }

        self::assertSame('{"n":10000000000000000000}', CanonicalJson::encode(['n' => 1e19]));
    }

    public function testNegativeZeroLosesItsSign(): void
    {
        self::assertSame('{"n":0}', CanonicalJson::encode(['n' => -0.0]));
    }

    /**
     * JavaScript has no integer type, so the ledger holds every number as a
     * double. An integer that would come back as different digits is refused.
     */
    #[DataProvider('inexactIntegers')]
    public function testAnIntegerJavaScriptWouldChangeIsRefused(int $value): void
    {
        $this->expectException(CanonicalJsonException::class);
        $this->expectExceptionMessage("$value cannot be represented exactly");
        CanonicalJson::encode(['nested' => [['n' => $value]]]);
    }

    /** @return array<string, array{int}> */
    public static function inexactIntegers(): array
    {
        return [
            '2^53 + 1' => [9007199254740993],
            '-(2^53 + 1)' => [-9007199254740993],
            '2^60 + 1' => [1152921504606846977],
            'next to an accepted value' => [1152921504606847001],
            '2^62 + 1' => [4611686018427387905],
            'PHP_INT_MAX' => [PHP_INT_MAX],
            'PHP_INT_MIN + 1' => [PHP_INT_MIN + 1],
        ];
    }

    public function testAnIntegerThatIsExactAsADoubleIsWrittenAsJavaScriptWritesIt(): void
    {
        self::assertSame(
            '[9007199254740991,-9007199254740991,9007199254740992,-9007199254740992,9007199254740994,'
            . '4611686018427388000,-9223372036854776000]',
            CanonicalJson::encode([
                9007199254740991, -9007199254740991, 9007199254740992, -9007199254740992, 9007199254740994,
                4611686018427387904, PHP_INT_MIN,
            ])
        );
    }

    public function testAnIntegerJavaScriptPrintsUnchangedIsAccepted(): void
    {
        // Not exact as a double, but JavaScript prints the same digits.
        self::assertSame(
            '[1152921504606847000,-1152921504606847000]',
            CanonicalJson::encode([1152921504606847000, -1152921504606847000])
        );
        // 2^60 is exact and is written as JavaScript writes it.
        self::assertSame('[1152921504606847000]', CanonicalJson::encode([1152921504606846976]));
    }

    /** The doubles either side of a power of two are not evenly spaced. */
    public function testPowersOfTwoPrintTheShortestForm(): void
    {
        self::assertSame('5.960464477539063e-8', CanonicalJson::jsNumber(2 ** -24));
        self::assertSame('-5.960464477539063e-8', CanonicalJson::jsNumber(-(2 ** -24)));
        self::assertSame('6.189700196426902e+26', CanonicalJson::jsNumber(2.0 ** 89));
        self::assertSame('7.120236347223045e-307', CanonicalJson::jsNumber(2.0 ** -1017));
    }

    public function testExponentHasNoLeadingZeros(): void
    {
        self::assertSame('{"n":1e-7}', CanonicalJson::encode(['n' => 1e-7]));
        self::assertSame('{"n":1e+21}', CanonicalJson::encode(['n' => 1e21]));
    }

    /** Both sides of both boundaries - where implementations part company. */
    public function testThePlainExponentBoundaries(): void
    {
        self::assertSame('{"n":100000000000000000000}', CanonicalJson::encode(['n' => 1e20]));
        self::assertSame('{"n":1e+21}', CanonicalJson::encode(['n' => 1e21]));
        self::assertSame('{"n":0.000001}', CanonicalJson::encode(['n' => 1e-6]));
        self::assertSame('{"n":1e-7}', CanonicalJson::encode(['n' => 1e-7]));
    }
}
