<?php

declare(strict_types=1);

namespace Componenta\Auth\Session;

use Componenta\Stdlib\Base64UrlTokenValue;

final readonly class PreAuthenticationRequestToken implements \JsonSerializable
{
    use Base64UrlTokenValue;

    /** @return positive-int */
    private static function rawByteCount(): int
    {
        return 32;
    }

    private static function invalidValueMessage(): string
    {
        return 'Pre-authentication request token is invalid.';
    }

    private static function invalidLengthMessage(): string
    {
        return 'Pre-authentication request token source must contain exactly 32 bytes.';
    }

    /** @return array{requestToken: string} */
    public function __debugInfo(): array
    {
        return ['requestToken' => '[REDACTED]'];
    }

    /** @return array{requestToken: string} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
