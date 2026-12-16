import got from 'got';
import { RingAuthError } from './errors.js';

interface TokenExchangeResponse {
    access_token?: string;
}

export async function exchangeTokenRequest(issuerDomain: string, subjectToken: string, audience: string): Promise<string> {
    const issuerUrl = new URL(issuerDomain);

    if (issuerUrl.protocol !== 'https:') {
        throw new RingAuthError('INVALID_CONFIGURATION', 'Token issuer must use HTTPS');
    }

    const issuer = issuerDomain.replace(/\/$/, '');

    let response;

    try {
        response = await got.post(`${issuer}/oauth2/token`, {
            body: new URLSearchParams({
                audience,
                grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
                subject_token: subjectToken
            }).toString(),
            headers: {
                'accept': 'application/json',
                'content-type': 'application/x-www-form-urlencoded'
            },
            retry: {
                limit: 0
            },
            throwHttpErrors: false,
            timeout: {
                connect: 200,
                response: 8000
            }
        });
    } catch (error) {
        throw new RingAuthError('ISSUER_UNAVAILABLE', 'Token exchange request could not be completed', { cause: error });
    }

    const { statusCode } = response;

    let responseBody: TokenExchangeResponse | undefined;

    try {
        responseBody = response.body ? JSON.parse(response.body) as TokenExchangeResponse : undefined;
    } catch {
        responseBody = undefined;
    }

    if (statusCode >= 500) {
        console.error(`Token exchange failed with status ${statusCode}`);
        throw new RingAuthError('ISSUER_UNAVAILABLE', `Token exchange failed: issuer responded with status ${statusCode}`, { status: statusCode });
    }

    if (statusCode < 200 || statusCode >= 300 || typeof responseBody?.access_token !== 'string' || !responseBody.access_token) {
        console.error(`Token exchange failed with status ${statusCode}`);
        throw new RingAuthError('EXCHANGE_FAILED', `Token exchange failed: issuer responded with status ${statusCode}`, { status: statusCode });
    }

    return responseBody.access_token;
}
