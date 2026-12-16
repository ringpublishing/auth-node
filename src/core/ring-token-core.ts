import { jwtVerify, type JWTPayload } from 'jose';
import { assertRingTokenClaims, normalizeScope } from './claims.js';
import { decodeTokenPayload } from './decode.js';
import { RingAuthError, toRingAuthError } from './errors.js';
import { exchangeTokenRequest } from './exchange.js';
import { getJwks } from './jwks.js';
import { resolveRingApiModuleCodeName, type ClaimChecks, type RingTokenClaims } from './types.js';

/**
 * The only signing algorithms a Ring token may use. `jose` additionally matches the header `alg`
 * against the key type (and `alg`, when present) of the JWKS entry selected by `kid`, so an `RS256`
 * token can only be verified by an RSA key and an `ES256` token only by an EC key.
 */
export const ALLOWED_SIGNING_ALGORITHMS = ['ES256', 'RS256'];

export function buildAudience(audiencePrefix: string, moduleCodeName: string, spaceUuid: string): string {
    return `${audiencePrefix}:${moduleCodeName}:${spaceUuid}`;
}

function decodeTokenSpaceUuid(token: string): string {
    const spaceUuid = decodeTokenPayload(token).ring_space_id;

    if (typeof spaceUuid !== 'string' || !spaceUuid) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid ring_space_id claim');
    }

    return spaceUuid;
}

export interface VerifyTokenCoreParams {
    audiencePrefix: string;
    claimChecks?: ClaimChecks;
    issuerDomain: string;
    moduleCodeName: string;
    token: string;
}

export async function verifyTokenCore(params: VerifyTokenCoreParams): Promise<{ claims: RingTokenClaims }> {
    const jwks = getJwks(params.issuerDomain);
    let payload: JWTPayload;

    try {
        ({ payload } = await jwtVerify(params.token, jwks, {
            algorithms: ALLOWED_SIGNING_ALGORITHMS,
            issuer: params.issuerDomain
        }));
    } catch (error) {
        throw toRingAuthError(error);
    }

    const aud = payload.aud;

    assertRingTokenClaims(payload, params.claimChecks);

    const expectedAudience = buildAudience(params.audiencePrefix, params.moduleCodeName, payload.ring_space_id);
    const hasExpectedAudience = typeof aud === 'string'
        ? aud === expectedAudience
        : Array.isArray(aud) && aud.includes(expectedAudience);

    if (!hasExpectedAudience) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token audience is invalid');
    }

    // assertRingTokenClaims validates every known claim's shape but doesn't normalize scope (it
    // may still be the raw whitespace-delimited string form) into the array RingTokenClaims declares.
    return { claims: { ...payload, scope: normalizeScope(payload.scope) } };
}

export interface ExchangeTokenCoreParams {
    audiencePrefix: string;
    issuerDomain: string;
    targetModuleCodeName: string;
    token: string;
}

export async function exchangeTokenCore(params: ExchangeTokenCoreParams): Promise<string> {
    const spaceUuid = decodeTokenSpaceUuid(params.token);
    const audience = buildAudience(params.audiencePrefix, params.targetModuleCodeName, spaceUuid);

    return await exchangeTokenRequest(params.issuerDomain, params.token, audience);
}

export interface ExchangeTokenForApiUrlCoreParams extends Omit<ExchangeTokenCoreParams, 'targetModuleCodeName'> {
    apiUrl: string;
    /** The environment's Ring API host (e.g. `api.ringpublishing.com`); `apiUrl` must match it. */
    ringApiHost: string;
}

export async function exchangeTokenForApiUrlCore(params: ExchangeTokenForApiUrlCoreParams): Promise<string> {
    return await exchangeTokenCore({
        audiencePrefix: params.audiencePrefix,
        issuerDomain: params.issuerDomain,
        targetModuleCodeName: resolveRingApiModuleCodeName(params.apiUrl, params.ringApiHost),
        token: params.token
    });
}
