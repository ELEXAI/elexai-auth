<?php

declare(strict_types=1);

namespace Elexai\Auth;

/**
 * The signed-in user, as stated by a validated token.
 */
final class User
{
    /**
     * @param list<string> $roles
     * @param list<string> $groups
     * @param array<string, mixed> $claims All claims of the token.
     */
    public function __construct(
        public readonly string $sub,
        public readonly ?string $username = null,
        public readonly ?string $email = null,
        public readonly ?string $name = null,
        public readonly array $roles = [],
        public readonly array $groups = [],
        public readonly array $claims = [],
    ) {
    }

    /**
     * Keycloak puts realm roles under realm_access.roles; the ELEXAI realm also
     * maps them to a flat `roles` claim. Both are accepted. Group paths lose
     * their leading slash.
     *
     * @param array<string, mixed> $claims
     */
    public static function fromClaims(array $claims): self
    {
        $roles = array_merge(
            self::strings($claims['roles'] ?? []),
            self::strings($claims['realm_access']['roles'] ?? []),
        );
        $groups = array_map(
            static fn (string $g): string => ltrim($g, '/'),
            self::strings($claims['groups'] ?? []),
        );

        return new self(
            sub: (string) $claims['sub'],
            username: isset($claims['preferred_username']) ? (string) $claims['preferred_username'] : null,
            email: isset($claims['email']) ? (string) $claims['email'] : null,
            name: isset($claims['name']) ? (string) $claims['name'] : null,
            roles: array_values(array_unique($roles)),
            groups: array_values(array_unique($groups)),
            claims: $claims,
        );
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    /**
     * @param iterable<string> $roles
     */
    public function hasAnyRole(iterable $roles): bool
    {
        foreach ($roles as $role) {
            if ($this->hasRole($role)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return is_array($value) ? array_values(array_map('strval', $value)) : [];
    }
}
