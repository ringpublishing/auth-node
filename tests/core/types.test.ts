import { describe, expect, it } from 'vitest';
import { RingAuthError } from '../../src/core/errors.js';
import { RING_API_MODULE_CODE_NAMES, resolveRingApiModuleCodeName } from '../../src/core/types.js';

const RING_API_HOST = 'api.ringpublishing.com';

describe('resolveRingApiModuleCodeName', () => {
    it('resolves a bare API path with no trailing resource id', () => {
        expect(resolveRingApiModuleCodeName('https://api.ringpublishing.com/cpm/v1', RING_API_HOST)).toBe('cp-monitor');
    });

    it('resolves a path followed by a trailing resource id', () => {
        expect(resolveRingApiModuleCodeName('https://api.ringpublishing.com/content/v2/some-content-uuid', RING_API_HOST)).toBe('content-api');
    });

    it('does not let a shorter path swallow a longer, more specific one', () => {
        expect(resolveRingApiModuleCodeName('https://api.ringpublishing.com/aureus/performance/v1', RING_API_HOST)).toBe('aureusperformancemonitor');
        expect(resolveRingApiModuleCodeName('https://api.ringpublishing.com/aureus/v1', RING_API_HOST)).toBe('aureus');
    });

    it('resolves every known RingApiPath', () => {
        for (const [apiPath, moduleCodeName] of Object.entries(RING_API_MODULE_CODE_NAMES)) {
            expect(resolveRingApiModuleCodeName(`https://api.ringpublishing.com${apiPath}`, RING_API_HOST)).toBe(moduleCodeName);
        }
    });

    it('throws for a URL whose path does not match any known Ring API', () => {
        expect(() => resolveRingApiModuleCodeName('https://api.ringpublishing.com/unknown/v1', RING_API_HOST))
            .toThrow('Unknown Ring API path');
    });

    it('does not match a path that merely shares a prefix with a known one', () => {
        expect(() => resolveRingApiModuleCodeName('https://api.ringpublishing.com/content/v20', RING_API_HOST))
            .toThrow('Unknown Ring API path');
    });

    it.each([
        'https://api.ringpublishing.com/unknown/v1',
        'http://api.ringpublishing.com/content/v2',
        'https://attacker.example/content/v2',
        'not a url'
    ])('reports %s as INVALID_CONFIGURATION', (apiUrl) => {
        let thrown: unknown;

        try {
            resolveRingApiModuleCodeName(apiUrl, RING_API_HOST);
        } catch (error) {
            thrown = error;
        }

        expect(thrown).toBeInstanceOf(RingAuthError);
        expect(thrown).toMatchObject({ code: 'INVALID_CONFIGURATION' });
    });

    it('throws for a non-HTTPS URL even when the host and path match', () => {
        expect(() => resolveRingApiModuleCodeName('http://api.ringpublishing.com/content/v2', RING_API_HOST))
            .toThrow('Ring API URL must use HTTPS');
    });

    it('throws for a URL whose host does not match the expected Ring API host, even with a known path', () => {
        expect(() => resolveRingApiModuleCodeName('https://attacker.example/content/v2', RING_API_HOST))
            .toThrow('Unknown Ring API host: attacker.example');
    });
});
