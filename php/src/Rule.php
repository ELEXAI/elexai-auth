<?php

declare(strict_types=1);

namespace Elexai\Auth;

/**
 * Requests matching $method and $pathPrefix need one of $roles.
 * Method "*" matches every method.
 */
final class Rule
{
    public readonly string $method;

    /**
     * @param list<string> $roles
     */
    public function __construct(
        string $method,
        public readonly string $pathPrefix,
        public readonly array $roles,
    ) {
        $this->method = strtoupper($method);
    }

    public function matches(string $method, string $path): bool
    {
        return ($this->method === '*' || $this->method === strtoupper($method))
            && str_starts_with($path, $this->pathPrefix);
    }
}
