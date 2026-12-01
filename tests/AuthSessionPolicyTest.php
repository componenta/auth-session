<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\ConcurrentSessionOverflow;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuthSessionPolicyTest extends TestCase
{
    public function testAcceptsEqualTimeoutsAtBothLimits(): void
    {
        $short = new AuthSessionPolicy(1, 1);
        self::assertSame(1, $short->idleTimeout);
        self::assertSame(1, $short->absoluteTimeout);
        self::assertNull($short->maximumConcurrentSessions);
        self::assertSame(ConcurrentSessionOverflow::RejectNew, $short->overflow);

        $long = new AuthSessionPolicy(315_360_000, 315_360_000, 1);
        self::assertSame(315_360_000, $long->idleTimeout);
        self::assertSame(315_360_000, $long->absoluteTimeout);
        self::assertSame(1, $long->maximumConcurrentSessions);
    }

    /** @return iterable<string, array{int, int, int|null, string}> */
    public static function invalidLimits(): iterable
    {
        yield 'zero idle' => [0, 1, null, 'idleTimeout'];
        yield 'too much idle' => [315_360_001, 315_360_001, null, 'idleTimeout'];
        yield 'too much absolute' => [1, 315_360_001, null, 'absoluteTimeout'];
        yield 'absolute before idle' => [2, 1, null, 'Absolute timeout must be greater'];
        yield 'zero concurrent' => [1, 1, 0, 'Maximum concurrent sessions'];
    }

    #[DataProvider('invalidLimits')]
    public function testRejectsInvalidSessionLimits(
        int $idle,
        int $absolute,
        ?int $maximum,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new AuthSessionPolicy($idle, $absolute, $maximum);
    }
}
