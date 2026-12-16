import { decodeJwt, type JWTPayload } from 'jose';
import { RingAuthError, toRingAuthError } from './errors.js';

/** Decodes a token's payload WITHOUT verifying it — only use for routing decisions, never for trust. */
export function decodeTokenPayload(token: string): JWTPayload {
    try {
        return decodeJwt(token);
    } catch (error) {
        const ringAuthError = toRingAuthError(error);

        // decodeJwt never touches the network, so anything but a JWT-format error is a malformed token.
        throw ringAuthError.code === 'TOKEN_MALFORMED'
            ? ringAuthError
            : new RingAuthError('TOKEN_MALFORMED', 'Token is not a valid JWT', { cause: error });
    }
}
