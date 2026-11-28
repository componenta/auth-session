<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\Session\SessionCredential;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use PHPUnit\Framework\TestCase;

final class SessionCredentialTest extends TestCase
{
    public function testGeneratesOpaque256BitWireCredential(): void
    {
        $credential = SessionCredential::generate()->toString();

        self::assertSame(43, strlen($credential));
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/D', $credential);
    }

    public function testRejectsMalformedWireCredential(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        SessionCredential::fromString('attacker-controlled');
    }

    public function testDebugOutputNeverContainsBearer(): void
    {
        $credential = SessionCredential::fromBytes(str_repeat('a', 32));

        self::assertSame(
            ['credential' => '[REDACTED]'],
            $credential->__debugInfo(),
        );
        self::assertSame(
            '{"credential":"[REDACTED]"}',
            json_encode($credential, JSON_THROW_ON_ERROR),
        );
        self::assertNotInstanceOf(\Stringable::class, $credential);
    }

    public function testSharedPrimitivePreservesTheDomainWireFormat(): void
    {
        $bytes = str_repeat("\xfb\xff", 16);
        $expected = rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');

        foreach ([
        SessionCredential::class,
        PreAuthenticationCredential::class,
        PreAuthenticationRequestToken::class,
        ] as $class) {
            $credential = $class::fromBytes($bytes);
            self::assertSame($expected, $credential->toString());
            self::assertSame($expected, $class::fromString($expected)->toString());
            // These are opaque strings, not decoded identifiers.
            $presented = str_repeat('a', 43);
            self::assertSame($presented, $class::fromString($presented)->toString());
            self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/D', $class::generate()->toString());
            foreach (['', str_repeat('a', 42), str_repeat('a', 44), str_repeat('a', 42) . '=', str_repeat('a', 42) . "\n"] as $value) {
                try {
                    $class::fromString($value);
                    self::fail('Malformed credential accepted.');
                } catch (\InvalidArgumentException) {
                    self::assertTrue(true);
                }
            }
            foreach (['', str_repeat('x', 31), str_repeat('x', 33)] as $value) {
                try {
                    $class::fromBytes($value);
                    self::fail('Invalid raw byte count accepted.');
                } catch (\InvalidArgumentException) {
                    self::assertTrue(true);
                }
            }
        }
    }

}
