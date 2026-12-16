import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';
import got from 'got';
import { exchangeTokenRequest } from '../../src/core/exchange.js';

vi.mock('got', () => ({
    default: {
        post: vi.fn()
    }
}));

const mockedGotPost = got.post as Mock;

beforeEach(() => {
    vi.clearAllMocks();
});

describe('exchangeTokenRequest', () => {
    it('posts a token-exchange request to the issuer\'s /oauth2/token endpoint', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: 'exchanged-token' }), statusCode: 200 });

        await exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'com.ringpublishing:content-api:space-uuid');

        expect(mockedGotPost).toHaveBeenCalledWith('https://auth.ringpublishing.com/oauth2/token', expect.objectContaining({
            body: new URLSearchParams({
                audience: 'com.ringpublishing:content-api:space-uuid',
                grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
                subject_token: 'subject-token'
            }).toString(),
            headers: {
                'accept': 'application/json',
                'content-type': 'application/x-www-form-urlencoded'
            }
        }));
    });

    it('returns the access token from a successful response', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: 'exchanged-token' }), statusCode: 200 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience')).resolves.toBe('exchanged-token');
    });

    it('throws when the response status is not 2xx', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: 'exchanged-token' }), statusCode: 500 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toThrow('Token exchange failed');
    });

    it('reports a 5xx response as ISSUER_UNAVAILABLE, with the status', async () => {
        mockedGotPost.mockResolvedValue({ body: '', statusCode: 503 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toMatchObject({ code: 'ISSUER_UNAVAILABLE', status: 503 });
    });

    it('reports a 4xx response as EXCHANGE_FAILED, with the status', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ error: 'invalid_grant' }), statusCode: 400 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toMatchObject({ code: 'EXCHANGE_FAILED', status: 400 });
    });

    it('reports a 2xx response without an access_token as EXCHANGE_FAILED', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({}), statusCode: 200 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toMatchObject({ code: 'EXCHANGE_FAILED', status: 200 });
    });

    it('reports a network failure or timeout as ISSUER_UNAVAILABLE, keeping the original as cause', async () => {
        const networkError = new Error('ETIMEDOUT');

        mockedGotPost.mockRejectedValue(networkError);

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toMatchObject({ cause: networkError, code: 'ISSUER_UNAVAILABLE' });
    });

    it('rejects a non-HTTPS issuer as INVALID_CONFIGURATION', async () => {
        await expect(exchangeTokenRequest('http://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toMatchObject({ code: 'INVALID_CONFIGURATION' });
    });

    it('throws when a 2xx response is missing an access_token', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({}), statusCode: 200 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toThrow('Token exchange failed');
    });

    it('throws when a 2xx response has an empty access_token', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: '' }), statusCode: 200 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toThrow('Token exchange failed');
    });

    it('throws when the response has no body at all', async () => {
        mockedGotPost.mockResolvedValue({ body: '', statusCode: 200 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toThrow('Token exchange failed');
    });

    it('strips a trailing slash from the issuer domain before appending the token path', async () => {
        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: 'exchanged-token' }), statusCode: 200 });

        await exchangeTokenRequest('https://auth.ringpublishing.com/', 'subject-token', 'audience');

        expect(mockedGotPost).toHaveBeenCalledWith('https://auth.ringpublishing.com/oauth2/token', expect.anything());
    });

    it('does not log the response body when the exchange fails', async () => {
        const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

        mockedGotPost.mockResolvedValue({ body: JSON.stringify({ access_token: 'leaked-token' }), statusCode: 500 });

        await expect(exchangeTokenRequest('https://auth.ringpublishing.com', 'subject-token', 'audience'))
            .rejects.toThrow('Token exchange failed');

        expect(consoleErrorSpy).toHaveBeenCalledWith(expect.not.stringContaining('leaked-token'));

        consoleErrorSpy.mockRestore();
    });
});
