import { normalizeToken } from './core/claims.js';
import { RingAuthError, type RingAuthErrorCode } from './core/errors.js';
import { exchangeTokenCore, exchangeTokenForApiUrlCore, verifyTokenCore } from './core/ring-token-core.js';
import type { ClaimChecks, RingApiPath, RingTokenClaims } from './core/types.js';

const AUDIENCE_PREFIX = 'com.ringpublishing';
const ISSUER_DOMAIN = 'https://auth.ringpublishing.com';
const RING_API_HOST = 'api.ringpublishing.com';

export interface RingTokenConfig {
    /** This module's own code name — always used to build/validate the incoming token's expected `aud`. */
    moduleCodeName: string;
}

export interface RingAuthResult {
    claims: RingTokenClaims;
}

export class RingToken {
    private readonly moduleCodeName: string;

    private readonly token: string;

    constructor(tokenHeader: string, config: RingTokenConfig) {
        this.token = normalizeToken(tokenHeader);
        this.moduleCodeName = config.moduleCodeName;
    }

    public async verifyToken(claimChecks?: ClaimChecks): Promise<RingAuthResult> {
        const { claims } = await verifyTokenCore({
            audiencePrefix: AUDIENCE_PREFIX,
            claimChecks,
            issuerDomain: ISSUER_DOMAIN,
            moduleCodeName: this.moduleCodeName,
            token: this.token
        });

        return { claims };
    }

    public exchangeToken(targetModuleCodeName: string): Promise<string> {
        return exchangeTokenCore({
            audiencePrefix: AUDIENCE_PREFIX,
            issuerDomain: ISSUER_DOMAIN,
            targetModuleCodeName,
            token: this.token
        });
    }

    /** `apiUrl` is a full Ring API request URL, e.g. `https://api.ringpublishing.com/content/v2/{uuid}`. */
    public exchangeTokenForApiUrl(apiUrl: string): Promise<string> {
        return exchangeTokenForApiUrlCore({
            apiUrl,
            audiencePrefix: AUDIENCE_PREFIX,
            issuerDomain: ISSUER_DOMAIN,
            ringApiHost: RING_API_HOST,
            token: this.token
        });
    }
}

export { RingAuthError };
export type { ClaimChecks, RingApiPath, RingAuthErrorCode, RingTokenClaims };
