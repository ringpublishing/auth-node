import { exportJWK, generateKeyPair, SignJWT, createLocalJWKSet, jwtVerify, type JWK, type CryptoKey } from 'jose';
import { describe, expect, it } from 'vitest';
import { ALLOWED_SIGNING_ALGORITHMS } from '../../src/core/ring-token-core.js';

// Exercises the real `jose` (no mocks) with the library's algorithm allow-list.

async function createKey(alg: 'ES256' | 'RS256' | 'PS256' | 'ES384', kid: string): Promise<{ jwk: JWK; privateKey: CryptoKey }> {
    const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
    const jwk = { ...await exportJWK(publicKey), kid };

    return { jwk, privateKey: privateKey as CryptoKey };
}

async function sign(alg: string, kid: string, privateKey: CryptoKey): Promise<string> {
    return await new SignJWT({}).setProtectedHeader({ alg, kid }).setIssuer('https://issuer.test').sign(privateKey);
}

const verify = async (token: string, keys: JWK[]): Promise<unknown> => await jwtVerify(token, createLocalJWKSet({ keys }), {
    algorithms: ALLOWED_SIGNING_ALGORITHMS,
    issuer: 'https://issuer.test'
});

describe('signing algorithm allow-list', () => {
    it('is exactly ES256 and RS256', () => {
        expect(ALLOWED_SIGNING_ALGORITHMS).toEqual(['ES256', 'RS256']);
    });

    it('accepts an ES256 token signed by an EC key from the JWKS', async () => {
        const ec = await createKey('ES256', 'ec-1');
        const rsa = await createKey('RS256', 'rsa-1');

        await expect(verify(await sign('ES256', 'ec-1', ec.privateKey), [ec.jwk, rsa.jwk])).resolves.toBeDefined();
    });

    it('accepts an RS256 token signed by an RSA key from the JWKS', async () => {
        const ec = await createKey('ES256', 'ec-1');
        const rsa = await createKey('RS256', 'rsa-1');

        await expect(verify(await sign('RS256', 'rsa-1', rsa.privateKey), [ec.jwk, rsa.jwk])).resolves.toBeDefined();
    });

    it('rejects an RS256 token whose kid points at an EC key', async () => {
        const ec = await createKey('ES256', 'ec-1');
        const rsa = await createKey('RS256', 'rsa-1');
        const token = await sign('RS256', 'ec-1', rsa.privateKey);

        await expect(verify(token, [ec.jwk, rsa.jwk])).rejects.toMatchObject({ code: 'ERR_JWKS_NO_MATCHING_KEY' });
    });

    it('rejects an ES256 token whose kid points at an RSA key', async () => {
        const ec = await createKey('ES256', 'ec-1');
        const rsa = await createKey('RS256', 'rsa-1');
        const token = await sign('ES256', 'rsa-1', ec.privateKey);

        await expect(verify(token, [ec.jwk, rsa.jwk])).rejects.toMatchObject({ code: 'ERR_JWKS_NO_MATCHING_KEY' });
    });

    it('rejects an RS256 token when the JWKS key declares a different alg', async () => {
        const rsa = await createKey('RS256', 'rsa-1');
        const token = await sign('RS256', 'rsa-1', rsa.privateKey);

        await expect(verify(token, [{ ...rsa.jwk, alg: 'PS256' }])).rejects.toMatchObject({ code: 'ERR_JWKS_NO_MATCHING_KEY' });
    });

    it.each(['PS256', 'ES384'] as const)('rejects %s even when the JWKS holds a matching key', async (alg) => {
        const key = await createKey(alg, 'key-1');

        await expect(verify(await sign(alg, 'key-1', key.privateKey), [key.jwk])).rejects.toMatchObject({ code: 'ERR_JOSE_ALG_NOT_ALLOWED' });
    });
});
