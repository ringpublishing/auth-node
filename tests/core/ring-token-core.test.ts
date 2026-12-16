import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';
import { decodeJwt, jwtVerify } from 'jose';
import { assertRingTokenClaims, normalizeScope } from '../../src/core/claims.js';
import { exchangeTokenRequest } from '../../src/core/exchange.js';
import { getJwks } from '../../src/core/jwks.js';
import {
    buildAudience,
    exchangeTokenCore,
    exchangeTokenForApiUrlCore,
    verifyTokenCore
} from '../../src/core/ring-token-core.js';
import { resolveRingApiModuleCodeName } from '../../src/core/types.js';

vi.mock('jose', () => ({
    decodeJwt: vi.fn(),
    jwtVerify: vi.fn()
}));

vi.mock('../../src/core/claims.js', () => ({
    assertRingTokenClaims: vi.fn(),
    normalizeScope: vi.fn()
}));

vi.mock('../../src/core/exchange.js', () => ({
    exchangeTokenRequest: vi.fn()
}));

vi.mock('../../src/core/jwks.js', () => ({
    getJwks: vi.fn(() => 'mock-jwks')
}));

vi.mock('../../src/core/types.js', () => ({
    resolveRingApiModuleCodeName: vi.fn()
}));

const mockedJwtVerify = vi.mocked(jwtVerify);
const mockedDecodeJwt = vi.mocked(decodeJwt);
const mockedAssertRingTokenClaims = assertRingTokenClaims as Mock;
const mockedNormalizeScope = vi.mocked(normalizeScope);
const mockedExchangeTokenRequest = vi.mocked(exchangeTokenRequest);
const mockedResolveRingApiModuleCodeName = vi.mocked(resolveRingApiModuleCodeName);
const mockedGetJwks = vi.mocked(getJwks);

const SPACE_UUID = '11111111-1111-1111-1111-111111111111';

beforeEach(() => {
    vi.clearAllMocks();
});

describe('buildAudience', () => {
    it('joins the prefix, module code name, and space uuid with colons', () => {
        expect(buildAudience('com.ringpublishing', 'content-api', SPACE_UUID)).toBe(`com.ringpublishing:content-api:${SPACE_UUID}`);
    });
});

describe('verifyTokenCore', () => {
    const basePayload = { aud: `com.ringpublishing:traffic-analytics:${SPACE_UUID}`, ring_space_id: SPACE_UUID, scope: ['can_read'] };

    it('verifies against the JWKS for the given issuer and delegates claim validation', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: basePayload } as never);
        mockedNormalizeScope.mockReturnValue(['can_read']);

        await verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            claimChecks: { sub: false },
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        });

        expect(mockedGetJwks).toHaveBeenCalledWith('https://auth.ringpublishing.com');
        expect(mockedJwtVerify).toHaveBeenCalledWith('a.b.c', 'mock-jwks', {
            algorithms: ['ES256', 'RS256'],
            issuer: 'https://auth.ringpublishing.com'
        });
        expect(mockedAssertRingTokenClaims).toHaveBeenCalledWith(basePayload, { sub: false });
    });

    it('returns claims with the scope claim normalized', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: basePayload } as never);
        mockedNormalizeScope.mockReturnValue(['can_read', 'can_write']);

        const { claims } = await verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        });

        expect(mockedNormalizeScope).toHaveBeenCalledWith(basePayload.scope);
        expect(claims.scope).toEqual(['can_read', 'can_write']);
    });

    it('accepts a string aud that matches the expected audience', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: basePayload } as never);
        mockedNormalizeScope.mockReturnValue([]);

        await expect(verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        })).resolves.toBeDefined();
    });

    it('rejects a string aud that does not match the expected audience', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: { ...basePayload, aud: `com.ringpublishing:some-other-module:${SPACE_UUID}` } } as never);

        await expect(verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        })).rejects.toThrow('Token audience is invalid');
    });

    it('accepts an array aud that includes the expected audience', async () => {
        mockedJwtVerify.mockResolvedValue({
            payload: { ...basePayload, aud: ['something-else', `com.ringpublishing:traffic-analytics:${SPACE_UUID}`] }
        } as never);
        mockedNormalizeScope.mockReturnValue([]);

        await expect(verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        })).resolves.toBeDefined();
    });

    it('rejects an array aud that does not include the expected audience', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: { ...basePayload, aud: ['something-else'] } } as never);

        await expect(verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        })).rejects.toThrow('Token audience is invalid');
    });

    it('rejects a non-string, non-array aud with a clean error instead of crashing', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: { ...basePayload, aud: 42 } } as never);

        await expect(verifyTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            moduleCodeName: 'traffic-analytics',
            token: 'a.b.c'
        })).rejects.toThrow('Token audience is invalid');
    });
});

describe('verifyTokenCore error mapping', () => {
    const params = {
        audiencePrefix: 'com.ringpublishing',
        issuerDomain: 'https://auth.ringpublishing.com',
        moduleCodeName: 'traffic-analytics',
        token: 'a.b.c'
    };

    it('wraps a jose verification error in a RingAuthError carrying the original as cause', async () => {
        const joseError = Object.assign(new Error('"exp" claim timestamp check failed'), { code: 'ERR_JWT_EXPIRED' });

        mockedJwtVerify.mockRejectedValue(joseError);

        await expect(verifyTokenCore(params)).rejects.toMatchObject({ cause: joseError, code: 'TOKEN_EXPIRED', name: 'RingAuthError' });
    });

    it('reports a failure to fetch the JWKS as ISSUER_UNAVAILABLE', async () => {
        mockedJwtVerify.mockRejectedValue(Object.assign(new Error('timed out'), { code: 'ERR_JWKS_TIMEOUT' }));

        await expect(verifyTokenCore(params)).rejects.toMatchObject({ code: 'ISSUER_UNAVAILABLE' });
    });

    it('reports a wrong audience as TOKEN_CLAIM_INVALID', async () => {
        mockedJwtVerify.mockResolvedValue({ payload: { aud: 'other', ring_space_id: SPACE_UUID } } as never);

        await expect(verifyTokenCore(params)).rejects.toMatchObject({ code: 'TOKEN_CLAIM_INVALID' });
    });
});

describe('exchangeTokenCore', () => {
    it('decodes the space uuid from the token and exchanges for the target module', async () => {
        mockedDecodeJwt.mockReturnValue({ ring_space_id: SPACE_UUID });
        mockedExchangeTokenRequest.mockResolvedValue('exchanged-token');

        const accessToken = await exchangeTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            targetModuleCodeName: 'content-api',
            token: 'a.b.c'
        });

        expect(mockedDecodeJwt).toHaveBeenCalledWith('a.b.c');
        expect(mockedExchangeTokenRequest).toHaveBeenCalledWith(
            'https://auth.ringpublishing.com',
            'a.b.c',
            `com.ringpublishing:content-api:${SPACE_UUID}`
        );
        expect(accessToken).toBe('exchanged-token');
    });

    it('throws when the token has no ring_space_id claim', async () => {
        mockedDecodeJwt.mockReturnValue({});

        await expect(exchangeTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            targetModuleCodeName: 'content-api',
            token: 'a.b.c'
        })).rejects.toThrow('Token is missing a valid ring_space_id claim');
    });

    it('reports a missing ring_space_id claim as TOKEN_CLAIM_INVALID', async () => {
        mockedDecodeJwt.mockReturnValue({});

        await expect(exchangeTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            targetModuleCodeName: 'content-api',
            token: 'a.b.c'
        })).rejects.toMatchObject({ code: 'TOKEN_CLAIM_INVALID' });
    });

    it('reports an undecodable token as TOKEN_MALFORMED', async () => {
        mockedDecodeJwt.mockImplementation(() => {
            throw Object.assign(new Error('Invalid JWT'), { code: 'ERR_JWT_INVALID' });
        });

        await expect(exchangeTokenCore({
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            targetModuleCodeName: 'content-api',
            token: 'garbage'
        })).rejects.toMatchObject({ code: 'TOKEN_MALFORMED' });
    });
});

describe('exchangeTokenForApiUrlCore', () => {
    it('resolves the module code name from the API URL and delegates to exchangeTokenCore', async () => {
        mockedDecodeJwt.mockReturnValue({ ring_space_id: SPACE_UUID });
        mockedResolveRingApiModuleCodeName.mockReturnValue('content-api');
        mockedExchangeTokenRequest.mockResolvedValue('exchanged-token');

        const accessToken = await exchangeTokenForApiUrlCore({
            apiUrl: 'https://api.ringpublishing.com/content/v2/some-uuid',
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            ringApiHost: 'api.ringpublishing.com',
            token: 'a.b.c'
        });

        expect(mockedResolveRingApiModuleCodeName).toHaveBeenCalledWith('https://api.ringpublishing.com/content/v2/some-uuid', 'api.ringpublishing.com');
        expect(mockedExchangeTokenRequest).toHaveBeenCalledWith(
            'https://auth.ringpublishing.com',
            'a.b.c',
            `com.ringpublishing:content-api:${SPACE_UUID}`
        );
        expect(accessToken).toBe('exchanged-token');
    });

    it('propagates an unknown-API-path error from resolveRingApiModuleCodeName', async () => {
        mockedResolveRingApiModuleCodeName.mockImplementation(() => {
            throw new Error('Unknown Ring API path: https://api.ringpublishing.com/unknown/v1');
        });

        await expect(exchangeTokenForApiUrlCore({
            apiUrl: 'https://api.ringpublishing.com/unknown/v1',
            audiencePrefix: 'com.ringpublishing',
            issuerDomain: 'https://auth.ringpublishing.com',
            ringApiHost: 'api.ringpublishing.com',
            token: 'a.b.c'
        })).rejects.toThrow('Unknown Ring API path');
    });
});
