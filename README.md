# @ringpublishing/auth

Verifies and exchanges Ring platform tokens.

Full documentation: [Ring Publishing authentication](https://developer.ringpublishing.com/topics/public-api/authentication.html).

## Installation

```bash
npm install @ringpublishing/auth
```

Requires Node.js 22, 24 or 26.

## Usage

```ts
import { RingToken } from '@ringpublishing/auth';

const ringToken = new RingToken(request.headers['x-ring-token'], {
    moduleCodeName: 'my-module'
});

const { claims } = await ringToken.verifyToken();

// Build the request URL as `https://api.ringpublishing.com{apiPath}[/{uuid}]` — a trailing
// resource id is optional and API-specific, check Ring APIs catalogue: `https://api.ringpublishing.com`.
const requestUrl = `https://api.ringpublishing.com/content/v2/${contentUuid}`;
const accessToken = await ringToken.exchangeTokenForApiUrl(requestUrl);

const response = await fetch(requestUrl, {
    headers: { authorization: `Bearer ${accessToken}` }
});
```

## API reference

### `new RingToken(tokenHeader, config)`

- `tokenHeader` — the raw `x-ring-token` header value, with or without a `Bearer ` prefix.
- `config: RingTokenConfig`

```ts
interface RingTokenConfig {
    moduleCodeName: string; // required — this module's own code name, used to validate the
                             // incoming token's `aud` claim
}
```

Example:

```ts
const ringToken = new RingToken(`Bearer ${rawToken}`, {
    moduleCodeName: 'my-module'
});
```

### `verifyToken(claimChecks?: ClaimChecks): Promise<RingAuthResult>`

```ts
type ClaimCheck<T> = boolean | string | ((value: T) => boolean);

interface ClaimChecks {
    ring_client_id?: ClaimCheck<string>;
    ring_module_id?: ClaimCheck<string>;
    ring_space_id?: ClaimCheck<string>;
    scope?: ClaimCheck<string[]>;
    sub?: ClaimCheck<string>;
    [claimName: string]: ClaimCheck<string> | ClaimCheck<string[]> | undefined; // any other claim
}
```

#### Claims defined by Ring Publishing

`ring_client_id`, `ring_module_id`, `ring_space_id`, `scope`, and `sub` are guaranteed present,
correctly shaped claims on every Ring token (UUID pattern for the `ring_*_id` claims, shape check
for `scope`, non-empty for `sub`), same as `aud` and `exp` — so their basic shape is **always**
validated, regardless of `claimChecks`.

`claimChecks` only adds an optional, *extra* check on top of that guaranteed shape, per named claim:

- omitted → no extra check; the guaranteed shape check is all that runs
- a `string` → exists and strictly equals that value, except for `scope`, where it checks that the
  scope list *contains* that value rather than equaling it exactly
- a function → custom predicate

#### Additional, user-defined claims

Claims outside the known set (e.g. a custom, module-specific claim your tokens carry) have no
guaranteed shape and are only checked when named explicitly, per named claim. Such a claim can be
either a plain string or a string array — whichever shape it actually has at runtime is what a
`string`/function check is matched against:

- omitted, or `false` → not checked at all
- `true` → must be present as a non-empty string, or a non-empty array of strings
- a `string` → exists and strictly equals that value (or, if the claim is an array, that the array
  *contains* that value)
- a function → custom predicate, called with the claim's actual value (`string` or `string[]`)

Example call, adding extra checks for two known claims and one custom claim:

```ts
await ringToken.verifyToken({
    ring_client_id: '11111111-2222-3333-4444-555555555555', // must exactly equal this value
    scope: scope => scope.includes('can_write'),             // custom predicate
    my_custom_claim: true                                     // just must be present, non-empty
});
```

Return shape:

```ts
interface RingAuthResult {
    claims: RingTokenClaims;
}

interface RingTokenClaims {
    ring_client_id: string;
    ring_module_id: string;
    ring_space_id: string;
    scope: string[];
    sub: string;
    exp: number;
    iss: string;
    [claim: string]: unknown; // JWTs may carry other claims beyond the ones validated above
}
```

Example value:

```json
{
    "claims": {
        "ring_client_id": "a1b2c3d4-e5f6-4789-a012-3456789abcde",
        "ring_module_id": "b2c3d4e5-f6a7-4890-b123-456789abcdef",
        "ring_space_id": "c3d4e5f6-a7b8-4901-c234-56789abcdef0",
        "scope": ["can_read", "can_write"],
        "sub": "user-123",
        "exp": 1795046400,
        "iss": "https://auth.ringpublishing.com",
        "aud": "com.ringpublishing:my-module:c3d4e5f6-a7b8-4901-c234-56789abcdef0"
    }
}
```

### `exchangeToken(targetModuleCodeName: string): Promise<string>`

Independent of `verifyToken` — either can be called on its own, in any order. Exchanges the
token for an access token (a plain string, e.g.
`"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9..."`) scoped to audience
`com.ringpublishing:{targetModuleCodeName}:{ring_space_id}`.

### `exchangeTokenForApiUrl(apiUrl: string): Promise<string>`

Takes the **full** Ring API request URL you're about to call — e.g.
`https://api.ringpublishing.com/content/v2/{uuid}` — resolves its path to the matching module code
name, and delegates to `exchangeToken`. Returns the same kind of access-token string as
`exchangeToken`; it does not modify or return the URL itself. Build the full request URL first,
pass that same URL in here, then send the returned token as `Authorization: Bearer {accessToken}`
on the actual request.

Throws if the URL's path doesn't match any known Ring API.

Known `RingApiPath`s and their module code names:

| `apiUrl` path | module code name |
|---|---|
| `/aureus/v1` | `aureus` |
| `/aureus/performance/v1` | `aureusperformancemonitor` |
| `/content/v2` | `content-api` |
| `/cpm/v1` | `cp-monitor` |
| `/modules-framework/v1` | `modules-framework` |
| `/pages/v1` | `pages` |
| `/semantic-engine/v2` | `semantic-engine` |
| `/traffic-analytics/v1` | `traffic-analytics` |
| `/videos/v1` | `videos` |
| `/websites/v2` | `websites-api` |

`{apiPath}` above is always prefixed with `https://api.ringpublishing.com`, e.g.
`https://api.ringpublishing.com/content/v2`. A trailing resource id (e.g. content-api's
`/content/v2/{uuid}`) is optional and API-specific — consult the target API's own documentation for
its exact path shape.

## Error handling

Every failure this library raises is a `RingAuthError`.
Branch on `error.code`, not on `error.message` (messages are for humans and may change). The
underlying error, when there is one, is available as `error.cause`; for failures that stem from an
issuer response, `error.status` holds its HTTP status.

```ts
import { RingAuthError, type RingAuthErrorCode } from '@ringpublishing/auth';

function toHttpStatus(code: RingAuthErrorCode): number {
    switch (code) {
        case 'TOKEN_MALFORMED':
        case 'TOKEN_EXPIRED':
        case 'TOKEN_SIGNATURE_INVALID':
            return 401;
        case 'TOKEN_CLAIM_INVALID':
            return 403;
        case 'ISSUER_UNAVAILABLE':
            return 503; // retryable
        case 'EXCHANGE_FAILED':
            return 502;
        case 'INVALID_CONFIGURATION':
            return 500;
        default: {
            // Compile error here when a new code is added to `RingAuthErrorCode` and not handled above
            const unhandled: never = code;

            throw new Error(`Unhandled code: ${unhandled}`);
        }
    }
}

try {
    await ringToken.verifyToken();
} catch (error) {
    if (!(error instanceof RingAuthError)) {
        throw error;
    }

    return reply.status(toHttpStatus(error.code)).send();
}
```

| `code` | Meaning | Suggested HTTP status |
|---|---|---|
| `TOKEN_MALFORMED` | The token isn't a well-formed JWT. | 401 |
| `TOKEN_EXPIRED` | The token's `exp` is in the past. | 401 |
| `TOKEN_SIGNATURE_INVALID` | Bad signature, unknown signing key, or disallowed algorithm. | 401 |
| `TOKEN_CLAIM_INVALID` | The token is authentic but a claim is missing, malformed, fails a `claimChecks` check, or the `aud` isn't for this module. | 403 |
| `ISSUER_UNAVAILABLE` | The issuer's signing keys or token endpoint couldn't be reached, or it answered with a 5xx. | 503 (retry) |
| `EXCHANGE_FAILED` | The issuer rejected the token exchange (4xx) or returned an unusable response. | 401/502, depending on whether you want to surface the cause |
| `INVALID_CONFIGURATION` | An unusable value was passed in or configured: non-HTTPS issuer, an `apiUrl` that isn't a known Ring API URL. | 500 |

`RingAuthErrorCode` is exported as a type, which makes the `switch` above exhaustive: adding a code to it later fails compilation until handled.

## Contributing

This directory is mirrored, as-is, from an internal Ring Publishing monorepo — please open issues
and pull requests here; a maintainer will bring accepted changes back into the source repository.

To work on it locally:

```bash
npm install
npm run build   # tsc
npm run lint     # eslint
npm test         # vitest run --coverage
```

Please add or update unit tests in `tests/` for any behavioural change, and keep `README.md` and
`CHANGELOG.md` in sync with your change.
