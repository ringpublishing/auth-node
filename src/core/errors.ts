export type RingAuthErrorCode =
    /** The token isn't a well-formed JWT. */
    | 'TOKEN_MALFORMED'
    /** The token's `exp` is in the past. */
    | 'TOKEN_EXPIRED'
    /** The signature can't be verified: bad signature, unknown signing key or disallowed algorithm. */
    | 'TOKEN_SIGNATURE_INVALID'
    /** The token is well-formed and authentic, but a claim is missing, malformed or fails a check. */
    | 'TOKEN_CLAIM_INVALID'
    /** The issuer (JWKS or token endpoint) couldn't be reached or answered with a server error — retryable. */
    | 'ISSUER_UNAVAILABLE'
    /** The issuer rejected the token exchange or returned an unusable response. */
    | 'EXCHANGE_FAILED'
    /** The caller or the library was configured with an unusable value (non-HTTPS issuer, unknown Ring API URL, …). */
    | 'INVALID_CONFIGURATION';

export interface RingAuthErrorOptions {
    cause?: unknown;
    /** HTTP status returned by the issuer, when the error stems from an issuer response. */
    status?: number;
}

/**
 * The only error type this library throws. Branch on `code`, not on `message` — messages are for
 * humans and may change. The underlying error, if any (e.g. from the JWT library or the HTTP
 * client), is available as `cause`.
 */
export class RingAuthError extends Error {
    public readonly code: RingAuthErrorCode;

    public readonly status?: number;

    constructor(code: RingAuthErrorCode, message: string, options: RingAuthErrorOptions = {}) {
        super(message);

        this.name = 'RingAuthError';
        this.code = code;
        this.status = options.status;

        if (options.cause !== undefined) {
            Object.defineProperty(this, 'cause', { configurable: true, value: options.cause, writable: true });
        }
    }
}

const JOSE_ERROR_CODES: Record<string, RingAuthErrorCode> = {
    ERR_JOSE_ALG_NOT_ALLOWED: 'TOKEN_SIGNATURE_INVALID',
    ERR_JWKS_MULTIPLE_MATCHING_KEYS: 'TOKEN_SIGNATURE_INVALID',
    ERR_JWKS_NO_MATCHING_KEY: 'TOKEN_SIGNATURE_INVALID',
    ERR_JWS_INVALID: 'TOKEN_MALFORMED',
    ERR_JWS_SIGNATURE_VERIFICATION_FAILED: 'TOKEN_SIGNATURE_INVALID',
    ERR_JWT_CLAIM_VALIDATION_FAILED: 'TOKEN_CLAIM_INVALID',
    ERR_JWT_EXPIRED: 'TOKEN_EXPIRED',
    ERR_JWT_INVALID: 'TOKEN_MALFORMED'
};

/**
 * Translates whatever `jose` (or the network layer beneath its remote JWKS fetch) threw into a
 * `RingAuthError`. `jose` errors are matched by their stable `code` string rather than
 * `instanceof`, which breaks when the consumer ends up with a second copy of `jose`. Anything not
 * recognized — JWKS timeouts, invalid JWKS responses, and raw network errors — is treated as the
 * issuer being unavailable, since that's the only remaining way verification can fail.
 */
export function toRingAuthError(error: unknown): RingAuthError {
    if (error instanceof RingAuthError) {
        return error;
    }

    const joseCode = (error as { code?: unknown } | null | undefined)?.code;
    const code = typeof joseCode === 'string' ? JOSE_ERROR_CODES[joseCode] : undefined;
    const message = error instanceof Error ? error.message : 'Unknown error';

    if (code) {
        return new RingAuthError(code, message, { cause: error });
    }

    return new RingAuthError('ISSUER_UNAVAILABLE', `Unable to fetch the issuer's signing keys: ${message}`, { cause: error });
}
