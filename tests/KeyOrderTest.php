<?php

declare(strict_types=1);

namespace Activeledger\Tests;

use Activeledger\CanonicalJson;
use Activeledger\JsonObject;
use PHPUnit\Framework\TestCase;

/**
 * Canonical key order, against the published vectors.
 *
 * What gets signed is JSON.stringify($tx) and the ledger verifies by
 * re-stringifying the $tx it parsed. JavaScript writes array-index keys first
 * in ascending order and the rest in insertion order, so a signer that keeps
 * pure insertion order is refused as 1220 for {"b":1,"2":2}.
 */
final class KeyOrderTest extends TestCase
{
    /**
     * Turns a vector's ordered-pairs input into PHP values:
     * {"object": [[key, value], ...]} is a JsonObject built in that order,
     * {"array": [...]} is a list and anything else is a JSON scalar.
     */
    private static function build(mixed $spec): mixed
    {
        if (is_array($spec) && array_key_exists('object', $spec)) {
            $object = CanonicalJson::object();
            foreach ($spec['object'] as [$key, $value]) {
                $object->set($key, self::build($value));
            }
            return $object;
        }
        if (is_array($spec) && array_key_exists('array', $spec)) {
            return array_map(self::build(...), $spec['array']);
        }
        return $spec;
    }

    public function testEveryPublishedKeyOrderMatches(): void
    {
        $raw = file_get_contents(__DIR__ . '/data/key-order-vectors.json');
        self::assertNotFalse($raw, 'key-order-vectors.json is missing');
        $vectors = json_decode($raw, true)['vectors'];
        self::assertNotEmpty($vectors, 'the test would pass by not running');

        foreach ($vectors as $v) {
            self::assertSame($v['expected'], CanonicalJson::encode(self::build($v['input'])), $v['name']);
        }
    }

    public function testPlainArraysAreOrderedTheSameWay(): void
    {
        self::assertSame('{"1":3,"2":2,"b":1}', CanonicalJson::encode(['b' => 1, '2' => 2, 1 => 3]));
    }

    public function testReorderingDoesNotChangeTheObject(): void
    {
        $object = (new JsonObject())->set('b', 1)->set('2', 2);
        self::assertSame('{"2":2,"b":1}', CanonicalJson::encode($object));
        self::assertSame(['b', 2], array_keys($object->entries()));
    }

    public function testTheArrayIndexLimitIsComparedAsAString(): void
    {
        self::assertSame(
            '{"4294967294":1,"b":0,"4294967295":2,"10000000000":3}',
            CanonicalJson::encode(['b' => 0, '4294967294' => 1, '4294967295' => 2, '10000000000' => 3])
        );
    }
}
