import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createRemoteJWKSet } from 'jose';
import { getJwks } from '../../src/core/jwks.js';

vi.mock('jose', () => ({
    createRemoteJWKSet: vi.fn(() => vi.fn())
}));

const mockedCreateRemoteJWKSet = vi.mocked(createRemoteJWKSet);

beforeEach(() => {
    mockedCreateRemoteJWKSet.mockClear();
});

describe('getJwks', () => {
    it('rejects a non-HTTPS issuer domain', () => {
        expect(() => getJwks('http://auth.ringpublishing.com')).toThrow('Token issuer must use HTTPS');
    });

    it('reports a non-HTTPS issuer domain as INVALID_CONFIGURATION', () => {
        let thrown: unknown;

        try {
            getJwks('http://auth.ringpublishing.com');
        } catch (error) {
            thrown = error;
        }

        expect(thrown).toMatchObject({ code: 'INVALID_CONFIGURATION', name: 'RingAuthError' });
    });

    it('builds the JWKS URL from the issuer domain', () => {
        getJwks('https://auth.example.test');

        expect(mockedCreateRemoteJWKSet).toHaveBeenCalledWith(new URL('https://auth.example.test/.well-known/jwks.json'));
    });

    it('strips a trailing slash from the issuer domain before building the JWKS URL', () => {
        getJwks('https://auth.example.test/trailing-slash/');

        expect(mockedCreateRemoteJWKSet).toHaveBeenCalledWith(new URL('https://auth.example.test/trailing-slash/.well-known/jwks.json'));
    });

    it('caches the JWKS per issuer domain instead of recreating it on every call', () => {
        const first = getJwks('https://auth.cached.test');
        const second = getJwks('https://auth.cached.test');

        expect(first).toBe(second);
        expect(mockedCreateRemoteJWKSet).toHaveBeenCalledTimes(1);
    });

    it('creates a separate JWKS for a different issuer domain', () => {
        getJwks('https://auth.one.test');
        getJwks('https://auth.two.test');

        expect(mockedCreateRemoteJWKSet).toHaveBeenCalledTimes(2);
    });
});
