<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Exception;

final class PreAuthenticationLimitExceeded extends \RuntimeException
{
    public function __construct(
        public readonly int $retryAfter,
        public readonly bool $capacityExceeded = false,
    ) {
        if ($retryAfter < 1) {
            throw new \InvalidArgumentException('Pre-authentication retry delay must be positive.');
        }

        parent::__construct($capacityExceeded
            ? 'Pre-authentication storage is at capacity.'
            : 'Pre-authentication issuance is rate limited.');
    }
}
