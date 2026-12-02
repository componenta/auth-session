<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class PreAuthenticationLimitExceededTest extends TestCase
{
    public function testRateLimitCarriesTheRetryDelay(): void
    {
        $limit = new PreAuthenticationLimitExceeded(retryAfter: 30);

        self::assertInstanceOf(RuntimeException::class, $limit);
        self::assertSame(30, $limit->retryAfter);
        self::assertFalse($limit->capacityExceeded);
    }

    public function testCapacityLimitCarriesTheMinimumPositiveRetryDelay(): void
    {
        $limit = new PreAuthenticationLimitExceeded(retryAfter: 1, capacityExceeded: true);

        self::assertSame(1, $limit->retryAfter);
        self::assertTrue($limit->capacityExceeded);
    }

    #[DataProvider('nonPositiveRetryDelays')]
    public function testRejectsNonPositiveRetryDelays(int $retryAfter): void
    {
        $this->expectException(InvalidArgumentException::class);

        new PreAuthenticationLimitExceeded(retryAfter: $retryAfter);
    }

    /** @return iterable<string, array{int}> */
    public static function nonPositiveRetryDelays(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
    }
}
