import type { JWTPayload } from 'jose';
import { RingAuthError } from './errors.js';
import type { ClaimCheck, ClaimChecks, RingTokenClaims } from './types.js';

const UUID_PATTERN = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function normalizeToken(token: string): string {
    return token.replace(/^Bearer\s+/i, '');
}

export function normalizeScope(scope: string[] | string): string[] {
    return Array.isArray(scope) ? scope : scope.split(/\s+/).filter(Boolean);
}

function isValidScopeClaim(value: unknown): value is string[] | string {
    if (typeof value === 'string') {
        return true;
    }

    return Array.isArray(value) && value.every(item => typeof item === 'string');
}

function isUuid(value: unknown): value is string {
    return typeof value === 'string' && UUID_PATTERN.test(value);
}

function isNonEmptyString(value: unknown): value is string {
    return typeof value === 'string' && value.length > 0;
}

function isStringArray(value: unknown): value is string[] {
    return Array.isArray(value) && value.every(item => typeof item === 'string');
}

function equalsString(value: string, expected: string): boolean {
    return value === expected;
}

/**
 * Runs an extra, opt-in business check on top of a known claim's guaranteed shape (already
 * enforced unconditionally before this is called — see `assertRingTokenClaims`). `true`, `false`,
 * and omitting the claim are all no-ops here, since there is nothing left to validate by default.
 */
function runExtraClaimCheck<T>(
    claimName: string,
    value: T,
    check: ClaimCheck<T> | undefined,
    equalsCheck: (value: T, expected: string) => boolean
): void {
    if (check === undefined || check === true || check === false) {
        return;
    }

    if (typeof check === 'string') {
        if (!equalsCheck(value, check)) {
            throw new RingAuthError('TOKEN_CLAIM_INVALID', `Token's ${claimName} claim does not match the expected value`);
        }

        return;
    }

    if (!check(value)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', `Token's ${claimName} claim failed validation`);
    }
}

/**
 * Validates a claim with no guaranteed shape (i.e. not one of the known Ring claims) — it's only
 * checked when named explicitly. `true` falls back to a non-empty-string (or non-empty string
 * array) presence check. For a `string`/function check, `value` is dispatched to whichever shape
 * it actually has at runtime — a plain string or a string array — matching the `ClaimCheck<string>`
 * / `ClaimCheck<string[]>` the caller declared for it. `value` is unvalidated JWT payload data, so
 * it's narrowed to one of those two shapes before it ever reaches an equality check or a
 * caller-supplied predicate — otherwise a claim of some other type (e.g. a number) could crash a
 * predicate like `value => value.startsWith(...)` with a raw `TypeError`.
 */
function runCustomClaimCheck(
    claimName: string,
    value: unknown,
    check: ClaimCheck<string> | ClaimCheck<string[]> | undefined
): void {
    if (check === undefined || check === false) {
        return;
    }

    if (check === true) {
        if (!isNonEmptyString(value) && !(isStringArray(value) && value.length > 0)) {
            throw new RingAuthError('TOKEN_CLAIM_INVALID', `Token is missing a valid ${claimName} claim`);
        }

        return;
    }

    if (typeof check === 'string') {
        const matches = typeof value === 'string' ? equalsString(value, check) : isStringArray(value) && value.includes(check);

        if (!matches) {
            throw new RingAuthError('TOKEN_CLAIM_INVALID', `Token's ${claimName} claim does not match the expected value`);
        }

        return;
    }

    let passed = false;

    try {
        if (typeof value === 'string') {
            passed = (check as (value: string) => boolean)(value);
        } else if (isStringArray(value)) {
            passed = (check as (value: string[]) => boolean)(value);
        }
    } catch {
        passed = false;
    }

    if (!passed) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', `Token's ${claimName} claim failed validation`);
    }
}

// Claims that already have dedicated validation elsewhere and must never fall through to
// runCustomClaimCheck's plain-string treatment — `aud` can be an array and `exp` is a number.
const KNOWN_CLAIM_NAMES = ['sub', 'ring_client_id', 'ring_module_id', 'ring_space_id', 'scope', 'aud', 'exp'] as const;

/**
 * Validates Ring token claims. `ring_client_id`, `ring_module_id`, `ring_space_id`, `scope`, and
 * `sub` are guaranteed present, correctly shaped claims on every Ring token (along with `aud` and
 * `exp`, checked separately — see `buildAudience`/`hasExpectedAudience` and the `exp` check below)
 * — their basic shape is therefore always validated here, regardless of `claimChecks`.
 *
 * `claimChecks` only adds an optional, extra business-level check on top of that guaranteed shape:
 * a `string` requires an exact match (or, for `scope`, that the scope list contains that value),
 * and a function is a custom predicate. A boolean (`true`/`false`) has no effect here — it's a
 * no-op exactly like omitting the claim, since there's nothing left to conditionally validate.
 *
 * Claims outside the known set (e.g. custom, module-specific claims) have no guaranteed shape and
 * are only checked when named with a non-`false` value: `true` falls back to a non-empty-string
 * presence check, a `string`/function work as above, and `false` (or omitting the claim) leaves it
 * unchecked.
 */
export function assertRingTokenClaims(payload: JWTPayload, claimChecks: ClaimChecks = {}): asserts payload is RingTokenClaims {
    if (typeof payload.exp !== 'number') {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid expiration claim');
    }

    if (!isNonEmptyString(payload.sub)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid sub claim');
    }

    if (!isUuid(payload.ring_client_id)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid ring_client_id claim');
    }

    if (!isUuid(payload.ring_module_id)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid ring_module_id claim');
    }

    if (!isUuid(payload.ring_space_id)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid ring_space_id claim');
    }

    if (!isValidScopeClaim(payload.scope)) {
        throw new RingAuthError('TOKEN_CLAIM_INVALID', 'Token is missing a valid scope claim');
    }

    const scope = normalizeScope(payload.scope);

    runExtraClaimCheck('sub', payload.sub, claimChecks.sub, equalsString);
    runExtraClaimCheck('ring_client_id', payload.ring_client_id, claimChecks.ring_client_id, equalsString);
    runExtraClaimCheck('ring_module_id', payload.ring_module_id, claimChecks.ring_module_id, equalsString);
    runExtraClaimCheck('ring_space_id', payload.ring_space_id, claimChecks.ring_space_id, equalsString);
    runExtraClaimCheck('scope', scope, claimChecks.scope, (value, expected) => value.includes(expected));

    for (const [claimName, check] of Object.entries(claimChecks)) {
        if ((KNOWN_CLAIM_NAMES as readonly string[]).includes(claimName)) {
            continue;
        }

        runCustomClaimCheck(claimName, payload[claimName], check);
    }
}
