import { createRemoteJWKSet } from 'jose';
import { RingAuthError } from './errors.js';

const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

export function getJwks(issuerDomain: string): ReturnType<typeof createRemoteJWKSet> {
    const cachedJwks = jwksCache.get(issuerDomain);

    if (cachedJwks) {
        return cachedJwks;
    }

    const issuerUrl = new URL(issuerDomain);

    if (issuerUrl.protocol !== 'https:') {
        throw new RingAuthError('INVALID_CONFIGURATION', 'Token issuer must use HTTPS');
    }

    const jwks = createRemoteJWKSet(new URL(`${issuerDomain.replace(/\/$/, '')}/.well-known/jwks.json`));

    jwksCache.set(issuerDomain, jwks);

    return jwks;
}
