<?php

declare(strict_types=1);

namespace Componenta\Auth\Session;

use Componenta\Stdlib\Base64UrlTokenValue;

/** Secret opaque bearer used to resume one authenticated session. */
final readonly class SessionCredential implements \JsonSerializable
{
    use Base64UrlTokenValue;

    /** @return positive-int */
    private static function rawByteCount(): int
    {
        return 32;
    }

    private static function invalidValueMessage(): string
    {
        return 'Session credential is invalid.';
    }

    private static function invalidLengthMessage(): string
    {
        return 'Session credential source must contain exactly 32 bytes.';
    }

    /** @return array{credential: string} */
    public function __debugInfo(): array
    {
        return ['credential' => '[REDACTED]'];
    }

    /** @return array{credential: string} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
