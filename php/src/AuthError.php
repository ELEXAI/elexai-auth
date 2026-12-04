<?php

declare(strict_types=1);

namespace Elexai\Auth;

use RuntimeException;

/**
 * A request that must be refused, with its HTTP status and OAuth error code
 * (RFC 6750): 401 invalid_request, 401 invalid_token or 403 insufficient_scope.
 */
final class AuthError extends RuntimeException
{
    public function __construct(
        public readonly int $status,
        public readonly string $error,
        public readonly string $description,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($description, $status, $previous);
    }

    /** JSON body: {"error": ..., "error_description": ...}. */
    public function body(): string
    {
        return json_encode(
            ['error' => $this->error, 'error_description' => $this->description],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );
    }

    /** Value of the WWW-Authenticate header. */
    public function challenge(): string
    {
        return sprintf('Bearer realm="elexai", error="%s"', $this->error);
    }

    /**
     * @return array<string, string>
     */
    public function headers(): array
    {
        return [
            'Content-Type' => 'application/json',
            'WWW-Authenticate' => $this->challenge(),
        ];
    }

    /** Send the error response with PHP's own output functions. */
    public function send(): void
    {
        http_response_code($this->status);
        foreach ($this->headers() as $name => $value) {
            header("$name: $value");
        }
        echo $this->body();
    }
}
