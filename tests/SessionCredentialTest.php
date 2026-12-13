<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\SessionCredential;
use PHPUnit\Framework\Attributes\DataProvider;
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

    /** @return iterable<string, array{class-string<SessionCredential|PreAuthenticationCredential|PreAuthenticationRequestToken>, string, string}> */
    public static function credentialTypes(): iterable
    {
        yield 'session' => [SessionCredential::class, 'Session credential', 'credential'];
        yield 'pre-authentication' => [PreAuthenticationCredential::class, 'Pre-authentication credential', 'credential'];
        yield 'request' => [PreAuthenticationRequestToken::class, 'Pre-authentication request token', 'requestToken'];
    }

    /** @param class-string<SessionCredential|PreAuthenticationCredential|PreAuthenticationRequestToken> $class */
    #[DataProvider('credentialTypes')]
    public function testPreservesTheDomainWireFormat(string $class, string $label, string $key): void
    {
        $bytes = str_repeat("\xfb\xff", 16);
        $expected = '-__7__v_-__7__v_-__7__v_-__7__v_-__7__v_-_8';

        $credential = $class::fromBytes(bytes: $bytes);
        self::assertInstanceOf($class, $credential);
        self::assertSame([$key => '[REDACTED]'], $credential->__debugInfo());
        self::assertSame([$key => '[REDACTED]'], $credential->jsonSerialize());
        self::assertSame($expected, $credential->toString());
        self::assertSame($expected, $class::fromString(value: $expected)->toString());
        // These are opaque strings, not decoded identifiers.
        $presented = str_repeat('a', 43);
        self::assertSame($presented, $class::fromString($presented)->toString());
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/D', $class::generate()->toString());
        foreach (['', str_repeat('a', 42), str_repeat('a', 44), str_repeat('a', 42) . '=', str_repeat('a', 42) . "\n"] as $value) {
            try {
                $class::fromString($value);
                self::fail('Malformed credential accepted.');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame($label . ' is invalid.', $exception->getMessage());
            }
        }
        foreach (['', str_repeat('x', 31), str_repeat('x', 33)] as $value) {
            try {
                $class::fromBytes($value);
                self::fail('Invalid raw byte count accepted.');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame($label . ' source must contain exactly 32 bytes.', $exception->getMessage());
            }
        }
    }
}
