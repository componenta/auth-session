<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationGrant;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PreAuthenticationValueObjectsTest extends TestCase
{
    /** @return iterable<string, array{class-string<PreAuthenticationCredential|PreAuthenticationRequestToken>}> */
    public static function secretTypes(): iterable
    {
        yield 'credential' => [PreAuthenticationCredential::class];
        yield 'request token' => [PreAuthenticationRequestToken::class];
    }

    /** @param class-string<PreAuthenticationCredential|PreAuthenticationRequestToken> $secretType */
    #[DataProvider('secretTypes')]
    public function testBytesAndWireFactoriesPreserveTheOpaqueRepresentation(string $secretType): void
    {
        $bytes = str_repeat("\xff", 32);
        $wire = str_repeat('_', 42) . '8';

        self::assertSame($wire, $secretType::fromBytes($bytes)->toString());
        self::assertSame($wire, $secretType::fromString($wire)->toString());
    }

    /** @param class-string<PreAuthenticationCredential|PreAuthenticationRequestToken> $secretType */
    #[DataProvider('secretTypes')]
    public function testRejectsShortSourceBytes(string $secretType): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('source must contain exactly 32 bytes');

        $secretType::fromBytes(str_repeat('a', 31));
    }

    /** @param class-string<PreAuthenticationCredential|PreAuthenticationRequestToken> $secretType */
    #[DataProvider('secretTypes')]
    public function testRejectsPaddedWireValues(string $secretType): void
    {
        $this->expectException(InvalidArgumentException::class);

        $secretType::fromString(str_repeat('A', 42) . '=');
    }

    public function testGrantExposesOnlyTheTransactionIdInDebugOutput(): void
    {
        $id = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $created = new DateTimeImmutable('2030-01-01T00:00:00Z');
        $transaction = new PreAuthenticationTransaction($id, $created, $created->modify('+1 second'));
        $grant = new PreAuthenticationGrant(
            $transaction,
            PreAuthenticationCredential::generate(),
            PreAuthenticationRequestToken::generate(),
        );

        self::assertSame($transaction, $grant->transaction);
        self::assertSame([
            'transactionId' => $id->toString(),
            'credential' => '[REDACTED]',
            'requestToken' => '[REDACTED]',
        ], $grant->__debugInfo());
    }

    public function testTransactionRequiresExpiryAfterCreation(): void
    {
        $id = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $created = new DateTimeImmutable('2030-01-01T00:00:00Z');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must expire after creation');

        new PreAuthenticationTransaction($id, $created, $created);
    }

    public function testCredentialAndRequestTokenAreIndependentOpaqueSecrets(): void
    {
        $credential = PreAuthenticationCredential::generate();
        $requestToken = PreAuthenticationRequestToken::generate();

        self::assertSame(43, strlen($credential->toString()));
        self::assertSame(43, strlen($requestToken->toString()));
        self::assertNotSame($credential->toString(), $requestToken->toString());
        self::assertStringNotContainsString(
            $credential->toString(),
            json_encode($credential->__debugInfo(), JSON_THROW_ON_ERROR),
        );
        self::assertStringNotContainsString(
            $requestToken->toString(),
            json_encode($requestToken->__debugInfo(), JSON_THROW_ON_ERROR),
        );
        self::assertStringNotContainsString(
            $credential->toString(),
            json_encode($credential, JSON_THROW_ON_ERROR),
        );
        self::assertStringNotContainsString(
            $requestToken->toString(),
            json_encode($requestToken, JSON_THROW_ON_ERROR),
        );
        self::assertNotInstanceOf(\Stringable::class, $credential);
        self::assertNotInstanceOf(\Stringable::class, $requestToken);
    }
}
