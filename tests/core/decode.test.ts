import { describe, expect, it, vi } from 'vitest';
import { decodeJwt } from 'jose';
import { decodeTokenPayload } from '../../src/core/decode.js';
import { RingAuthError } from '../../src/core/errors.js';

vi.mock('jose', () => ({
    decodeJwt: vi.fn()
}));

const mockedDecodeJwt = vi.mocked(decodeJwt);

function catchError(fn: () => unknown): unknown {
    try {
        fn();
    } catch (error) {
        return error;
    }

    return undefined;
}

describe('decodeTokenPayload', () => {
    it('returns the decoded payload', () => {
        mockedDecodeJwt.mockReturnValue({ sub: 'user-uuid' });

        expect(decodeTokenPayload('a.b.c')).toEqual({ sub: 'user-uuid' });
    });

    it('throws TOKEN_MALFORMED when jose rejects the token as invalid', () => {
        const joseError = Object.assign(new Error('Invalid JWT'), { code: 'ERR_JWT_INVALID' });

        mockedDecodeJwt.mockImplementation(() => {
            throw joseError;
        });

        expect(catchError(() => decodeTokenPayload('garbage'))).toMatchObject({ cause: joseError, code: 'TOKEN_MALFORMED' });
    });

    it('throws TOKEN_MALFORMED for any other decode failure, since decoding never touches the network', () => {
        mockedDecodeJwt.mockImplementation(() => {
            throw new TypeError('unexpected');
        });

        const error = catchError(() => decodeTokenPayload('garbage'));

        expect(error).toBeInstanceOf(RingAuthError);
        expect(error).toMatchObject({ code: 'TOKEN_MALFORMED' });
    });
});
