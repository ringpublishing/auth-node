import { describe, expect, it } from 'vitest';
import { RingAuthError, toRingAuthError } from '../../src/core/errors.js';

describe('RingAuthError', () => {
    it('carries a code, status and cause and is an Error', () => {
        const cause = new Error('boom');
        const error = new RingAuthError('EXCHANGE_FAILED', 'Token exchange failed', { cause, status: 401 });

        expect(error).toBeInstanceOf(Error);
        expect(error.name).toBe('RingAuthError');
        expect(error.code).toBe('EXCHANGE_FAILED');
        expect(error.status).toBe(401);
        expect((error as { cause?: unknown }).cause).toBe(cause);
    });

    it('has no cause or status when none is given', () => {
        const error = new RingAuthError('TOKEN_EXPIRED', 'expired');

        expect(error.status).toBeUndefined();
        expect('cause' in error).toBe(false);
    });
});

describe('toRingAuthError', () => {
    it.each([
        ['ERR_JWT_EXPIRED', 'TOKEN_EXPIRED'],
        ['ERR_JWT_CLAIM_VALIDATION_FAILED', 'TOKEN_CLAIM_INVALID'],
        ['ERR_JWT_INVALID', 'TOKEN_MALFORMED'],
        ['ERR_JWS_INVALID', 'TOKEN_MALFORMED'],
        ['ERR_JWS_SIGNATURE_VERIFICATION_FAILED', 'TOKEN_SIGNATURE_INVALID'],
        ['ERR_JWKS_NO_MATCHING_KEY', 'TOKEN_SIGNATURE_INVALID'],
        ['ERR_JWKS_MULTIPLE_MATCHING_KEYS', 'TOKEN_SIGNATURE_INVALID'],
        ['ERR_JOSE_ALG_NOT_ALLOWED', 'TOKEN_SIGNATURE_INVALID'],
        ['ERR_JWKS_TIMEOUT', 'ISSUER_UNAVAILABLE'],
        ['ERR_JWKS_INVALID', 'ISSUER_UNAVAILABLE'],
        ['ERR_JOSE_GENERIC', 'ISSUER_UNAVAILABLE']
    ])('maps the jose error code %s to %s, keeping the original as cause', (joseCode, expectedCode) => {
        const joseError = Object.assign(new Error('jose says no'), { code: joseCode });
        const error = toRingAuthError(joseError);

        expect(error).toBeInstanceOf(RingAuthError);
        expect(error.code).toBe(expectedCode);
        expect((error as { cause?: unknown }).cause).toBe(joseError);
    });

    it('treats an error without a jose code (e.g. a network failure) as the issuer being unavailable', () => {
        const networkError = new TypeError('fetch failed');

        expect(toRingAuthError(networkError)).toMatchObject({ code: 'ISSUER_UNAVAILABLE' });
    });

    it('copes with non-Error throwables', () => {
        expect(toRingAuthError(undefined).code).toBe('ISSUER_UNAVAILABLE');
        expect(toRingAuthError('nope').code).toBe('ISSUER_UNAVAILABLE');
    });

    it('returns a RingAuthError unchanged', () => {
        const original = new RingAuthError('TOKEN_CLAIM_INVALID', 'bad claim');

        expect(toRingAuthError(original)).toBe(original);
    });
});
