import { RingAuthError } from './errors.js';

export interface RingTokenClaims {
    ring_client_id: string;
    ring_module_id: string;
    ring_space_id: string;
    scope: string[];
    sub: string;
    exp: number;
    iss: string;
    /** JWTs may carry other claims beyond the ones validated by this library. */
    [claim: string]: unknown;
}

export type ClaimCheck<T> = boolean | string | ((value: T) => boolean);

/**
 * Known claims get a precisely-typed check; any other claim present in the token can still be
 * checked by name via the index signature, as either a plain string or a string array claim,
 * matching whichever shape it actually has at runtime. A known claim's basic shape is always
 * validated regardless of this object — see `assertRingTokenClaims` for how a per-claim check only
 * adds an extra, optional check on top of that guaranteed shape.
 */
export interface ClaimChecks {
    ring_client_id?: ClaimCheck<string>;
    ring_module_id?: ClaimCheck<string>;
    ring_space_id?: ClaimCheck<string>;
    scope?: ClaimCheck<string[]>;
    sub?: ClaimCheck<string>;
    [claimName: string]: ClaimCheck<string> | ClaimCheck<string[]> | undefined;
}

export type RingApiPath =
    | '/aureus/v1'
    | '/aureus/performance/v1'
    | '/content/v2'
    | '/cpm/v1'
    | '/modules-framework/v1'
    | '/pages/v1'
    | '/semantic-engine/v2'
    | '/traffic-analytics/v1'
    | '/videos/v1'
    | '/websites/v2';

/**
 * Snapshot of https://developer.ringpublishing.com/reference/public-api-catalog.html (paths
 * shown there are prefixed with `/_api`, stripped here). The path and the module code name used
 * to build an OAuth audience are deliberately different strings for most APIs (e.g. `/content/v2`
 * publishes as module `content-api`, `/cpm/v1` as `cp-monitor`) — needs re-syncing whenever
 * Ring's public API catalog changes.
 */
export const RING_API_MODULE_CODE_NAMES: Record<RingApiPath, string> = {
    '/aureus/v1': 'aureus',
    '/aureus/performance/v1': 'aureusperformancemonitor',
    '/content/v2': 'content-api',
    '/cpm/v1': 'cp-monitor',
    '/modules-framework/v1': 'modules-framework',
    '/pages/v1': 'pages',
    '/semantic-engine/v2': 'semantic-engine',
    '/traffic-analytics/v1': 'traffic-analytics',
    '/videos/v1': 'videos',
    '/websites/v2': 'websites-api'
};

const RING_API_PATHS_BY_LENGTH_DESC = (Object.keys(RING_API_MODULE_CODE_NAMES) as RingApiPath[])
    .sort((a, b) => b.length - a.length);

/**
 * Resolves the module code name for a full Ring API request URL (e.g.
 * `https://api.ringpublishing.com/content/v2/{uuid}`), matching the longest known `RingApiPath`
 * that prefixes the URL's path — so a trailing resource id doesn't prevent a match.
 *
 * Requires HTTPS and an exact match against `expectedHost` (Ring API host) so
 * that a URL pointing at an unexpected host can't be used to exchange a token that then gets sent
 * there, even though its path happens to match a known Ring API.
 */
export function resolveRingApiModuleCodeName(apiUrl: string, expectedHost: string): string {
    let url: URL;

    try {
        url = new URL(apiUrl);
    } catch (error) {
        throw new RingAuthError('INVALID_CONFIGURATION', `Ring API URL is not a valid URL: ${apiUrl}`, { cause: error });
    }

    const { protocol, host, pathname } = url;

    if (protocol !== 'https:') {
        throw new RingAuthError('INVALID_CONFIGURATION', `Ring API URL must use HTTPS: ${apiUrl}`);
    }

    if (host !== expectedHost) {
        throw new RingAuthError('INVALID_CONFIGURATION', `Unknown Ring API host: ${host}`);
    }

    const apiPath = RING_API_PATHS_BY_LENGTH_DESC.find(path => `${pathname}/`.startsWith(`${path}/`));

    if (!apiPath) {
        throw new RingAuthError('INVALID_CONFIGURATION', `Unknown Ring API path: ${apiUrl}`);
    }

    return RING_API_MODULE_CODE_NAMES[apiPath];
}
