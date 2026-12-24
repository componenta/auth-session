<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AssuranceRequirement;
use Componenta\Auth\Session\AuthSession;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class AuthSessionTest extends TestCase
{
    public function testAssuranceChecksEvidenceAndFreshness(): void
    {
        $session = self::session(
            new AuthenticationEvidence(
                ['webauthn'],
                ['user_verified', 'phishing_resistant'],
            ),
            reauthenticatedAt: new DateTimeImmutable('2030-01-01T00:09:00+00:00'),
            reauthenticationEvidence: new AuthenticationEvidence(
                ['webauthn'],
                ['user_verified', 'phishing_resistant'],
            ),
        );
        $requirement = new AssuranceRequirement(
            requiredCapabilities: ['phishing_resistant', 'user_verified'],
            maxAge: 120,
        );

        self::assertTrue($requirement->isSatisfiedBy(
            $session,
            new DateTimeImmutable('2030-01-01T00:10:00+00:00'),
        ));
        self::assertFalse($requirement->isSatisfiedBy(
            $session,
            new DateTimeImmutable('2030-01-01T00:12:01+00:00'),
        ));
    }

    public function testFreshWeakReauthenticationDoesNotRefreshStaleStrongEvidence(): void
    {
        $session = self::session(
            new AuthenticationEvidence(
                ['webauthn', 'recovery_code'],
                ['phishing_resistant', 'recovery'],
            ),
            reauthenticatedAt: new DateTimeImmutable(
                '2030-01-01T00:09:00+00:00',
            ),
            reauthenticationEvidence: new AuthenticationEvidence(
                ['recovery_code'],
                ['recovery'],
            ),
        );

        self::assertFalse((new AssuranceRequirement(
            requiredCapabilities: ['phishing_resistant'],
            maxAge: 120,
        ))->isSatisfiedBy(
            $session,
            new DateTimeImmutable('2030-01-01T00:10:00+00:00'),
        ));

        self::assertTrue((new AssuranceRequirement(
            requiredCapabilities: ['recovery'],
            maxAge: 120,
        ))->isSatisfiedBy(
            $session,
            new DateTimeImmutable('2030-01-01T00:10:00+00:00'),
        ));
    }

    public function testFreshHistoricalProofCannotRestoreRemovedCurrentAssurance(): void
    {
        $proof = new AuthenticationEvidence(['webauthn'], ['phishing_resistant']);
        $reauthenticatedAt = new DateTimeImmutable('2030-01-01T00:09:00+00:00');
        // Privilege-change rotation may replace current evidence while keeping
        // the earlier reauthentication timestamp and proof for history.
        $changed = self::session(
            new AuthenticationEvidence(['password'], ['knowledge']),
            reauthenticatedAt: $reauthenticatedAt,
            reauthenticationEvidence: $proof,
        );
        $retained = self::session(
            new AuthenticationEvidence(['password', 'webauthn'], ['knowledge', 'phishing_resistant']),
            reauthenticatedAt: $reauthenticatedAt,
            reauthenticationEvidence: $proof,
        );
        $now = new DateTimeImmutable('2030-01-01T00:10:00+00:00');

        foreach ([
            new AssuranceRequirement(requiredMethods: ['webauthn'], maxAge: 120),
            new AssuranceRequirement(requiredCapabilities: ['phishing_resistant'], maxAge: 120),
        ] as $requirement) {
            self::assertFalse($requirement->isSatisfiedBy($changed, $now));
            self::assertTrue($requirement->isSatisfiedBy($retained, $now));
        }
    }

    /** @return iterable<string, array{string, bool}> */
    public static function sessionLifetimes(): iterable
    {
        yield 'before idle expiry' => ['2030-01-01T00:29:59.999999Z', true];
        yield 'at idle expiry' => ['2030-01-01T00:30:00Z', false];
        yield 'past idle expiry' => ['2030-01-01T00:30:01Z', false];
        yield 'at absolute expiry' => ['2030-01-02T00:00:00Z', false];
        yield 'before authentication' => ['2029-12-31T23:59:59Z', false];
    }

    #[DataProvider('sessionLifetimes')]
    public function testAssuranceWithoutMaxAgeStillRequiresAnActiveSession(string $instant, bool $accepted): void
    {
        $session = self::session(new AuthenticationEvidence(['password']));
        $requirement = new AssuranceRequirement(['password']);
        self::assertSame($accepted, $requirement->isSatisfiedBy($session, new DateTimeImmutable($instant)));
    }

    public function testFutureReauthenticationDoesNotSatisfyUnboundedAssurance(): void
    {
        $proof = new AuthenticationEvidence(['webauthn'], ['phishing_resistant']);
        $session = self::session(
            $proof,
            reauthenticatedAt: new DateTimeImmutable('2030-01-01T00:09:00Z'),
            reauthenticationEvidence: $proof,
        );
        $requirement = new AssuranceRequirement(requiredCapabilities: ['phishing_resistant']);
        self::assertFalse($requirement->isSatisfiedBy($session, new DateTimeImmutable('2030-01-01T00:08:59Z')));
        self::assertTrue($requirement->isSatisfiedBy($session, new DateTimeImmutable('2030-01-01T00:09:00Z')));
    }

    /** @return iterable<string, array{string}> */
    public static function daylightSavingTransitions(): iterable
    {
        // Two unambiguous instants straddling local DST transitions.
        yield 'spring forward' => ['2030-03-10T07:01:00Z'];
        yield 'fall back' => ['2030-11-03T06:01:00Z'];
    }

    #[DataProvider('daylightSavingTransitions')]
    public function testFreshnessUsesElapsedSecondsAcrossTimezoneTransitions(string $instant): void
    {
        $utc = new DateTimeImmutable($instant);
        $local = $utc->setTimezone(new \DateTimeZone('America/New_York'));
        $proof = new AuthenticationEvidence(['password']);
        $requirement = new AssuranceRequirement(['password'], maxAge: 120);

        foreach ([119 => true, 120 => true, 121 => false] as $age => $expected) {
            $authenticated = $utc->modify(sprintf('-%d seconds', $age));
            $session = new AuthSession(
                Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
                Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
                $proof, 1, $authenticated, null, $authenticated,
                $utc->modify('+30 minutes'), $utc->modify('+8 hours'),
            );

            self::assertSame($expected, $requirement->isSatisfiedBy($session, $utc));
            self::assertSame($expected, $requirement->isSatisfiedBy($session, $local));
        }
    }

    public function testFreshnessAcceptsTheFullNonNegativeIntegerRange(): void
    {
        $session = self::session(new AuthenticationEvidence(['password']));
        $now = new DateTimeImmutable('2030-01-01T00:10:00.000001+00:00');

        self::assertTrue((new AssuranceRequirement(maxAge: PHP_INT_MAX))->isSatisfiedBy($session, $now));
        self::assertFalse((new AssuranceRequirement(maxAge: 600))->isSatisfiedBy($session, $now));
        self::assertTrue((new AssuranceRequirement(maxAge: 601))->isSatisfiedBy($session, $now));
    }

    public function testRejectsSecretMetadataKeys(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        self::session(
            new AuthenticationEvidence(['session']),
            metadata: ['csrf_token' => 'secret'],
        );
    }

    /** @return iterable<string, array{string, bool}> */
    public static function assuranceIdentifiers(): iterable
    {
        yield 'punctuation' => ['a-._:1', true];
        yield 'numeric' => ['0', true];
        yield 'length limit' => [str_repeat('a', 128), true];
        yield 'too long' => [str_repeat('a', 129), false];
        yield 'empty' => ['', false];
        yield 'invalid prefix' => ['.password', false];
        yield 'upper case' => ['Password', false];
        yield 'trailing newline' => ["otp\n", false];
    }

    #[DataProvider('assuranceIdentifiers')]
    public function testRequirementsUseEvidenceIdentifiers(string $identifier, bool $valid): void
    {
        if (!$valid) {
            $this->expectException(\InvalidArgumentException::class);
            $this->expectExceptionMessage('Assurance identifier is invalid.');
        }

        $requirement = new AssuranceRequirement([$identifier], [$identifier]);
        $session = self::session(new AuthenticationEvidence([$identifier], [$identifier]));

        self::assertTrue($requirement->isSatisfiedBy($session, $session->lastActiveAt));
    }

    public function testAssuranceMethodsAreAnOwnedSnapshotOfThePolicy(): void
    {
        $method = 'webauthn';
        $requirement = new AssuranceRequirement(requiredMethods: [&$method]);
        $method = 'password';
        $now = new DateTimeImmutable('2030-01-01T00:10:00+00:00');

        self::assertTrue($requirement->isSatisfiedBy(
            self::session(new AuthenticationEvidence(['webauthn'])),
            $now,
        ));
        self::assertFalse($requirement->isSatisfiedBy(
            self::session(new AuthenticationEvidence(['password'])),
            $now,
        ));
    }

    public function testMetadataRetainsValidatedValuesAfterCallerReferencesChange(): void
    {
        $device = 'Browser';
        $remembered = false;
        $session = self::session(
            new AuthenticationEvidence(['password']),
            metadata: ['device' => &$device, 'remembered' => &$remembered],
        );

        $device = new \stdClass();
        $remembered = true;

        self::assertSame(['device' => 'Browser', 'remembered' => false], $session->metadata);
    }

    public function testNumericMetadataNamesKeepTheirPhpArrayIdentity(): void
    {
        $metadata = ['0' => 'zero', '42' => 'numeric', '001' => 'leading zero', 'device' => 'Browser'];
        $session = self::session(
            new AuthenticationEvidence(['password']),
            metadata: $metadata,
        );

        self::assertSame($metadata, $session->metadata);
        self::assertSame('zero', $session->metadata['0']);
        self::assertSame('numeric', $session->metadata['42']);
        self::assertSame('leading zero', $session->metadata['001']);
    }

    public function testAssuranceCapabilitiesAreAnOwnedSnapshotOfThePolicy(): void
    {
        $capability = 'phishing_resistant';
        $requirement = new AssuranceRequirement(requiredCapabilities: [&$capability]);
        $capability = 'knowledge';
        $now = new DateTimeImmutable('2030-01-01T00:10:00+00:00');

        self::assertTrue($requirement->isSatisfiedBy(
            self::session(new AuthenticationEvidence(['webauthn'], ['phishing_resistant'])),
            $now,
        ));
        self::assertFalse($requirement->isSatisfiedBy(
            self::session(new AuthenticationEvidence(['password'], ['knowledge'])),
            $now,
        ));
    }

    /** @param array<array-key, scalar|null> $metadata */
    private static function session(
        AuthenticationEvidence $evidence,
        ?DateTimeImmutable $reauthenticatedAt = null,
        array $metadata = [],
        ?AuthenticationEvidence $reauthenticationEvidence = null,
    ): AuthSession {
        $created = new DateTimeImmutable('2030-01-01T00:00:00+00:00');
        $lastActive = new DateTimeImmutable('2030-01-01T00:09:00+00:00');

        return new AuthSession(
            uuid: Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            subjectId: Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            evidence: $evidence,
            credentialGeneration: 1,
            authenticatedAt: $created,
            reauthenticatedAt: $reauthenticatedAt,
            lastActiveAt: $lastActive,
            idleExpiresAt: new DateTimeImmutable('2030-01-01T00:30:00+00:00'),
            absoluteExpiresAt: new DateTimeImmutable('2030-01-02T00:00:00+00:00'),
            metadata: $metadata,
            reauthenticationEvidence: $reauthenticationEvidence,
        );
    }
}
