<?php

declare(strict_types=1);

namespace Componenta\Auth\Session;

use Componenta\Auth\AuthenticationEvidence;
use DateTimeImmutable;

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

        if (self::isFresh($session->authenticatedAt, $now, $this->maxAge)) {
            return true;
        }

        if (
            $session->reauthenticatedAt !== null
            && self::isFresh($session->reauthenticatedAt, $now, $this->maxAge)
            && $session->reauthenticationEvidence !== null
        ) {
            return $this->matches($session->reauthenticationEvidence);
        }

        return false;
    }

    private static function isFresh(DateTimeImmutable $proof, DateTimeImmutable $now, int $maxAge): bool
    {
        // Compare elapsed time directly. Parsing a large relative date can wrap the cutoff.
        $seconds = $now->getTimestamp() - $proof->getTimestamp();

        return $seconds < $maxAge
            || ($seconds === $maxAge && $now->getMicrosecond() <= $proof->getMicrosecond());
    }

    private function matches(
        AuthenticationEvidence $evidence,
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
            if (!AuthenticationEvidence::isValidIdentifier($identifier)) {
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
