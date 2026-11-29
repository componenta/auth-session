<?php

declare(strict_types=1);

namespace Componenta\Auth\Session;

use DateTimeImmutable;
use DateTimeZone;

final readonly class AssuranceRequirement
{
    /** @var list<string> */
    public array $requiredMethods;

    /** @var list<string> */
    public array $requiredCapabilities;

    /**
     * @param list<string> $requiredMethods
     * @param list<string> $requiredCapabilities
     */
    public function __construct(
        array $requiredMethods = [],
        array $requiredCapabilities = [],
        public ?int $maxAge = null,
    ) {
        if ($this->maxAge !== null && $this->maxAge < 0) {
            throw new \InvalidArgumentException(
                'Assurance maximum age must be non-negative.',
            );
        }

        $this->requiredMethods = self::copyIdentifiers($requiredMethods);
        $this->requiredCapabilities = self::copyIdentifiers($requiredCapabilities);
    }

    public function isSatisfiedBy(
        AuthSession $session,
        DateTimeImmutable $now,
    ): bool {
        if (
            $session->idleExpiresAt <= $now
            || $session->absoluteExpiresAt <= $now
            || $session->authenticatedAt > $now
            || ($session->reauthenticatedAt !== null && $session->reauthenticatedAt > $now)
            || !$this->matches($session->evidence)
        ) {
            return false;
        }

        if ($this->maxAge === null) {
            return true;
        }

        // Freshness is elapsed time, independent of the caller's time zone.
        // Wall-clock subtraction across a DST transition can be discontinuous.
        $cutoff = $now->setTimezone(new DateTimeZone('UTC'))
            ->modify(sprintf('-%d seconds', $this->maxAge));

        if ($session->authenticatedAt >= $cutoff) {
            return true;
        }

        if (
            $session->reauthenticatedAt !== null
            && $session->reauthenticatedAt >= $cutoff
            && $session->reauthenticationEvidence !== null
        ) {
            return $this->matches($session->reauthenticationEvidence);
        }

        return false;
    }

    private function matches(
        \Componenta\Auth\AuthenticationEvidence $evidence,
    ): bool {
        foreach ($this->requiredMethods as $method) {
            if (!$evidence->hasMethod($method)) {
                return false;
            }
        }

        foreach ($this->requiredCapabilities as $capability) {
            if (!$evidence->hasCapability($capability)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param list<string> $identifiers
     * @return list<string>
     */
    private static function copyIdentifiers(array $identifiers): array
    {
        $copy = [];

        foreach ($identifiers as $identifier) {
            if (
                $identifier === ''
                || strlen($identifier) > 128
                || preg_match('/\A[a-z0-9][a-z0-9._:-]*\z/D', $identifier) !== 1
            ) {
                throw new \InvalidArgumentException(
                    'Assurance identifier is invalid.',
                );
            }

            // A readonly array must not retain caller-owned reference elements.
            $copy[] = $identifier;
        }

        return $copy;
    }
}
