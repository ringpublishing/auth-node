import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RingAuthError as CoreRingAuthError } from '../src/core/errors.js';
import { exchangeTokenCore, exchangeTokenForApiUrlCore, verifyTokenCore } from '../src/core/ring-token-core.js';
import { RingAuthError, RingToken } from '../src/index.js';

vi.mock('../src/core/ring-token-core.js', () => ({
    exchangeTokenCore: vi.fn(),
    exchangeTokenForApiUrlCore: vi.fn(),
    verifyTokenCore: vi.fn()
}));

const mockedVerifyTokenCore = vi.mocked(verifyTokenCore);
const mockedExchangeTokenCore = vi.mocked(exchangeTokenCore);
const mockedExchangeTokenForApiUrlCore = vi.mocked(exchangeTokenForApiUrlCore);

it('exports RingAuthError so consumers can match on it', () => {
    expect(RingAuthError).toBe(CoreRingAuthError);
});

beforeEach(() => {
    vi.clearAllMocks();
});

describe('RingToken', () => {
    it('normalizes a Bearer-prefixed header once in the constructor and reuses the normalized token', async () => {
        mockedVerifyTokenCore.mockResolvedValue({ claims: {} } as never);

        const ringToken = new RingToken('Bearer a.b.c', { moduleCodeName: 'traffic-analytics' });

        await ringToken.verifyToken();

        expect(mockedVerifyTokenCore).toHaveBeenCalledWith(expect.objectContaining({ token: 'a.b.c' }));
    });

    describe('verifyToken', () => {
        it('delegates to verifyTokenCore with the audience prefix and issuer', async () => {
            mockedVerifyTokenCore.mockResolvedValue({ claims: { sub: 'user-uuid' } } as never);

            const ringToken = new RingToken('a.b.c', { moduleCodeName: 'traffic-analytics' });
            const result = await ringToken.verifyToken({ sub: true });

            expect(mockedVerifyTokenCore).toHaveBeenCalledWith({
                audiencePrefix: 'com.ringpublishing',
                claimChecks: { sub: true },
                issuerDomain: 'https://auth.ringpublishing.com',
                moduleCodeName: 'traffic-analytics',
                token: 'a.b.c'
            });
            expect(result).toEqual({ claims: { sub: 'user-uuid' } });
        });
    });

    describe('exchangeToken', () => {
        it('delegates to exchangeTokenCore with the audience prefix and issuer', async () => {
            mockedExchangeTokenCore.mockResolvedValue('exchanged-token');

            const ringToken = new RingToken('a.b.c', { moduleCodeName: 'traffic-analytics' });
            const accessToken = await ringToken.exchangeToken('content-api');

            expect(mockedExchangeTokenCore).toHaveBeenCalledWith({
                audiencePrefix: 'com.ringpublishing',
                issuerDomain: 'https://auth.ringpublishing.com',
                targetModuleCodeName: 'content-api',
                token: 'a.b.c'
            });
            expect(accessToken).toBe('exchanged-token');
        });
    });

    describe('exchangeTokenForApiUrl', () => {
        it('delegates to exchangeTokenForApiUrlCore with the given URL and the audience prefix and issuer', async () => {
            mockedExchangeTokenForApiUrlCore.mockResolvedValue('exchanged-token');

            const ringToken = new RingToken('a.b.c', { moduleCodeName: 'traffic-analytics' });
            const accessToken = await ringToken.exchangeTokenForApiUrl('https://api.ringpublishing.com/content/v2/some-uuid');

            expect(mockedExchangeTokenForApiUrlCore).toHaveBeenCalledWith({
                apiUrl: 'https://api.ringpublishing.com/content/v2/some-uuid',
                audiencePrefix: 'com.ringpublishing',
                issuerDomain: 'https://auth.ringpublishing.com',
                ringApiHost: 'api.ringpublishing.com',
                token: 'a.b.c'
            });
            expect(accessToken).toBe('exchanged-token');
        });
    });
});
