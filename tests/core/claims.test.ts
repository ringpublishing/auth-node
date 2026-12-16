import { describe, expect, it } from 'vitest';
import { assertRingTokenClaims, normalizeScope, normalizeToken } from '../../src/core/claims.js';

describe('normalizeToken', () => {
    it('strips a Bearer prefix', () => {
        expect(normalizeToken('Bearer abc.def.ghi')).toBe('abc.def.ghi');
    });

    it('strips a case-insensitive Bearer prefix', () => {
        expect(normalizeToken('bearer abc.def.ghi')).toBe('abc.def.ghi');
    });

    it('leaves a token without a Bearer prefix unchanged', () => {
        expect(normalizeToken('abc.def.ghi')).toBe('abc.def.ghi');
    });
});

describe('normalizeScope', () => {
    it('passes an array through unchanged', () => {
        expect(normalizeScope(['can_read', 'can_write'])).toEqual(['can_read', 'can_write']);
    });

    it('splits a whitespace-separated string', () => {
        expect(normalizeScope('can_read  can_write')).toEqual(['can_read', 'can_write']);
    });

    it('filters out empty segments from a string with extra whitespace', () => {
        expect(normalizeScope('  can_read ')).toEqual(['can_read']);
    });
});

const SPACE_UUID = '11111111-1111-1111-1111-111111111111';
const CLIENT_UUID = '22222222-2222-2222-2222-222222222222';
const MODULE_UUID = '33333333-3333-3333-3333-333333333333';

const VALID_PAYLOAD = {
    exp: Math.floor(Date.now() / 1000) + 3600,
    ring_client_id: CLIENT_UUID,
    ring_module_id: MODULE_UUID,
    ring_space_id: SPACE_UUID,
    scope: ['can_read', 'can_write'],
    sub: 'user-uuid'
};

describe('assertRingTokenClaims', () => {
    it('accepts a fully valid payload with no claimChecks', () => {
        expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD })).not.toThrow();
    });

    it('always throws when exp is missing, regardless of claimChecks', () => {
        const payloadWithoutExp: Record<string, unknown> = { ...VALID_PAYLOAD };

        delete payloadWithoutExp.exp;

        expect(() => assertRingTokenClaims(payloadWithoutExp)).toThrow('Token is missing a valid expiration claim');
    });

    it.each([
        { claimChecks: {}, description: 'a malformed known claim', payload: { ...VALID_PAYLOAD, ring_client_id: 'not-a-uuid' } },
        { claimChecks: { sub: 'someone-else' }, description: 'a known claim mismatching its string check', payload: { ...VALID_PAYLOAD } },
        { claimChecks: { scope: (): boolean => false }, description: 'a known claim failing its predicate', payload: { ...VALID_PAYLOAD } },
        { claimChecks: { custom_claim: true }, description: 'a missing custom claim', payload: { ...VALID_PAYLOAD } }
    ])('reports $description as a RingAuthError with code TOKEN_CLAIM_INVALID', ({ claimChecks, payload }) => {
        let thrown: unknown;

        try {
            assertRingTokenClaims(payload, claimChecks);
        } catch (error) {
            thrown = error;
        }

        expect(thrown).toMatchObject({ code: 'TOKEN_CLAIM_INVALID', name: 'RingAuthError' });
    });

    describe('default checks (empty or omitted claimChecks)', () => {
        it('runs the default check for every known claim', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, ring_client_id: 'not-a-uuid' }))
                .toThrow('Token is missing a valid ring_client_id claim');
        });

        it('rejects a ring_space_id claim that is not a UUID', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, ring_space_id: 'not-a-uuid' }))
                .toThrow('Token is missing a valid ring_space_id claim');
        });

        it('behaves the same for an explicit empty object as for omitting claimChecks', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, sub: '' }, {}))
                .toThrow('Token is missing a valid sub claim');
        });

        it('rejects a scope claim of the wrong shape', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, scope: [1, 2] }))
                .toThrow('Token is missing a valid scope claim');
        });
    });

    describe('non-empty claimChecks', () => {
        it('still validates a known claim\'s guaranteed shape even when it is not named at all', () => {
            const invalidPayload = { ...VALID_PAYLOAD, ring_client_id: 'not-a-uuid', ring_module_id: 'also-not-a-uuid' };

            expect(() => assertRingTokenClaims(invalidPayload, { sub: true })).toThrow('Token is missing a valid ring_client_id claim');
        });

        it('true adds no extra check beyond the guaranteed shape check', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, ring_client_id: 'not-a-uuid' }, { ring_client_id: true }))
                .toThrow('Token is missing a valid ring_client_id claim');

            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { ring_client_id: true })).not.toThrow();
        });

        it('a string requires an exact match', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { sub: 'someone-else' }))
                .toThrow('Token\'s sub claim does not match the expected value');

            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { sub: 'user-uuid' })).not.toThrow();
        });

        it('a string checks that scope contains that value, rather than equaling it exactly', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { scope: 'can_delete' }))
                .toThrow('Token\'s scope claim does not match the expected value');

            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { scope: 'can_write' })).not.toThrow();
        });

        it('a function runs as a custom predicate', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { scope: scope => scope.includes('can_delete') }))
                .toThrow('Token\'s scope claim failed validation');

            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { scope: scope => scope.includes('can_write') })).not.toThrow();
        });

        it('normalizes a whitespace-delimited scope string into an array before running the custom predicate', () => {
            const payloadWithStringScope = { ...VALID_PAYLOAD, scope: 'can_read can_write' };

            expect(() => assertRingTokenClaims(payloadWithStringScope, { scope: scope => scope.includes('can_delete') }))
                .toThrow('Token\'s scope claim failed validation');

            expect(() => assertRingTokenClaims(payloadWithStringScope, { scope: scope => scope.includes('can_write') })).not.toThrow();
        });

        it('false skips only the extra check, not the guaranteed shape check', () => {
            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD, ring_client_id: 'not-a-uuid' }, { ring_client_id: false }))
                .toThrow('Token is missing a valid ring_client_id claim');

            expect(() => assertRingTokenClaims({ ...VALID_PAYLOAD }, { ring_client_id: false })).not.toThrow();
        });

        it('checks an arbitrary, non-standard claim only when named', () => {
            const payloadWithCustomClaim = { ...VALID_PAYLOAD, custom_claim: 'expected-value' };

            expect(() => assertRingTokenClaims(payloadWithCustomClaim, { custom_claim: 'wrong-value' }))
                .toThrow('Token\'s custom_claim claim does not match the expected value');

            expect(() => assertRingTokenClaims(payloadWithCustomClaim, { custom_claim: 'expected-value' })).not.toThrow();
            expect(() => assertRingTokenClaims(payloadWithCustomClaim)).not.toThrow(); // not named -> not part of the default set, ignored
        });

        it('rejects a non-string custom claim with a validation error instead of crashing a custom predicate', () => {
            const payloadWithNumericCustomClaim = { ...VALID_PAYLOAD, custom_claim: 42 };

            expect(() => assertRingTokenClaims(payloadWithNumericCustomClaim, { custom_claim: (value: string) => value.startsWith('x') }))
                .toThrow('Token\'s custom_claim claim failed validation');
        });

        it('rejects a non-string custom claim checked with a string, without throwing', () => {
            const payloadWithNumericCustomClaim = { ...VALID_PAYLOAD, custom_claim: 42 };

            expect(() => assertRingTokenClaims(payloadWithNumericCustomClaim, { custom_claim: 'expected-value' }))
                .toThrow('Token\'s custom_claim claim does not match the expected value');
        });

        it('does not treat exp or aud as plain-string custom claims', () => {
            const payloadWithAud = { ...VALID_PAYLOAD, aud: ['com.ringpublishing:some-module:space'] };

            expect(() => assertRingTokenClaims({ ...payloadWithAud }, { exp: true })).not.toThrow();
            expect(() => assertRingTokenClaims({ ...payloadWithAud }, { aud: true })).not.toThrow();
        });

        it('supports a string-array custom claim with true, a string, and a predicate', () => {
            const payloadWithRoles = { ...VALID_PAYLOAD, roles: ['admin', 'editor'] };

            expect(() => assertRingTokenClaims({ ...payloadWithRoles }, { roles: true })).not.toThrow();
            expect(() => assertRingTokenClaims({ ...payloadWithRoles }, { roles: 'admin' })).not.toThrow();
            expect(() => assertRingTokenClaims({ ...payloadWithRoles }, { roles: 'superadmin' }))
                .toThrow('Token\'s roles claim does not match the expected value');
            expect(() => assertRingTokenClaims({ ...payloadWithRoles }, { roles: (roles: string[]) => roles.includes('admin') }))
                .not.toThrow();
            expect(() => assertRingTokenClaims({ ...payloadWithRoles }, { roles: (roles: string[]) => roles.includes('superadmin') }))
                .toThrow('Token\'s roles claim failed validation');
        });

        it('rejects an empty roles array with true, without throwing on the predicate path', () => {
            const payloadWithEmptyRoles = { ...VALID_PAYLOAD, roles: [] };

            expect(() => assertRingTokenClaims({ ...payloadWithEmptyRoles }, { roles: true }))
                .toThrow('Token is missing a valid roles claim');
        });
    });
});
