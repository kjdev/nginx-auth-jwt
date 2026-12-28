# Directives

This document describes all directives provided by the nginx-auth-jwt module for JWT authentication configuration.

## Configuration Examples

For complete configuration examples, see [EXAMPLES.md](EXAMPLES.md).

## Directives

| Directive | Context |
|-----------|---------|
| [auth_jwt](#auth_jwt) | http, server, location, limit_except |
| [auth_jwt_type](#auth_jwt_type) | http, server, location, limit_except |
| [auth_jwt_claim_set](#auth_jwt_claim_set) | http |
| [auth_jwt_header_set](#auth_jwt_header_set) | http |
| [auth_jwt_key_file](#auth_jwt_key_file) | http, server, location, limit_except |
| [auth_jwt_key_request](#auth_jwt_key_request) | http, server, location, limit_except |
| [auth_jwt_key_cache](#auth_jwt_key_cache) | http, server, location |
| [auth_jwt_validate_exp](#auth_jwt_validate_exp) | http, server, location, limit_except |
| [auth_jwt_validate_sig](#auth_jwt_validate_sig) | http, server, location, limit_except |
| [auth_jwt_leeway](#auth_jwt_leeway) | http, server, location |
| [auth_jwt_phase](#auth_jwt_phase) | http, server, location |
| [auth_jwt_revocation_list_sub](#auth_jwt_revocation_list_sub) | http, server, location, limit_except |
| [auth_jwt_revocation_list_kid](#auth_jwt_revocation_list_kid) | http, server, location, limit_except |
| [auth_jwt_require](#auth_jwt_require) | http, server, location, limit_except |
| [auth_jwt_require_claim](#auth_jwt_require_claim) | http, server, location, limit_except |
| [auth_jwt_require_header](#auth_jwt_require_header) | http, server, location, limit_except |
| [auth_jwt_allow_nested](#auth_jwt_allow_nested) | http, server, location |
| [auth_jwt_www_authenticate](#auth_jwt_www_authenticate) | http, server, location, limit_except |

### auth_jwt

```text
Syntax:  auth_jwt string [token=$variable] | off;
Default: auth_jwt off;
Context: http, server, location, limit_except
```

Enables validation of JSON Web Token. The specified string is used as a realm. Parameter value can contain variables.

The optional `token` parameter specifies a variable that contains JSON Web Token. By default, JWT is passed in the `Authorization` header as a [Bearer Token](https://datatracker.ietf.org/doc/html/rfc6750). JWT may also be passed as a cookie or part of a query string:

```nginx
auth_jwt "closed site" token=$cookie_auth_token;
```

The special value `off` cancels the effect of the `auth_jwt` directive inherited from the previous configuration level.

### auth_jwt_type

```text
Syntax:  auth_jwt_type signed | encrypted | nested;
Default: auth_jwt_type signed;
Context: http, server, location, limit_except
```

Specifies the type of the token to validate.

- `signed` — JWS (signed JWT). The signature is verified
- `encrypted` — JWE (encrypted JWT). The decrypted plaintext is used as the JWT claims
- `nested` — a JWT whose JWE plaintext is a JWS. After decryption, the inner JWS signature is verified

For `encrypted` and `nested`, decryption keys are specified with [auth_jwt_key_file](#auth_jwt_key_file) or [auth_jwt_key_request](#auth_jwt_key_request).
The same directives are shared with signature verification, and the following JWKS keys are used for decryption:

- RSA private keys (JWKs that contain `d`)
- `oct` keys (`alg` is required)

Set the `alg` of an `oct` key to the key management algorithm it is used with (such as `dir` or `A256KW`).
A key used with `dir` can instead be limited to one content encryption algorithm by setting `alg` to that `enc` value (such as `A256GCM`).
An `oct` key without `alg` is not used for decryption.
A warning is logged when keys are loaded if an `oct` key with `use` set to `enc` has no `alg`.

EC / OKP keys are not used for decryption.
The following keys are not used for decryption either:

- Keys with a `use` other than `enc`
- Keys with a `key_ops` that contains neither `decrypt` nor `unwrapKey`
- RSA keys with an `alg` other than `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384` or `RSA-OAEP-512`

The `keyval` format cannot be used for decryption.
The presence of decryption keys is not checked when the configuration is loaded.
A request is rejected with 401 if no decryption key is obtained.

```nginx
location / {
    auth_jwt "closed site";
    auth_jwt_type encrypted;
    auth_jwt_key_file /etc/nginx/jwe.jwks;
}
```

Behavior of `encrypted`:

- No signature is verified. The JWE authentication tag detects tampering but does not authenticate the sender (see [SECURITY](SECURITY.md#jwe-handling))
- A nested JWT, marked by the `cty` header `JWT` or `application/jwt` (case-insensitive), is rejected
- `$jwt_header_<name>` returns the JWE protected header, and `$jwt_claim_<name>` returns the decrypted claims
- `$jwt_payload` returns the decrypted JSON with CR and LF replaced by spaces

Behavior of `nested`:

- The inner JWS extracted after decryption is verified with the signature verification keys (skipped when [auth_jwt_validate_sig](#auth_jwt_validate_sig) is `off`)
- A `nested` location with it `off` is reported with a warning at configuration load, because anyone holding the public encryption key can forge tokens
- A token whose inner JWS has the `alg` `none` is rejected regardless of [auth_jwt_validate_sig](#auth_jwt_validate_sig) and `alg` requirements
- A decrypted plaintext containing any byte other than `A-Z`, `a-z`, `0-9`, `-`, `_` and `.` (including `=` padding and line breaks) is rejected
- `$jwt_header_<name>` returns the header of the inner JWS
- Decryption keys and signature verification keys may be placed in the same JWKS

A request is rejected with 401 when the token type does not match the directive (for example, a JWE presented to a `signed` location).

Limitations:

- The JWE `zip` (compression) header is not supported
- For `nested`, [auth_jwt_revocation_list_kid](#auth_jwt_revocation_list_kid) checks only the `kid` of the inner JWS. To revoke a decryption key, remove it from the JWKS
  - A key removed from a fixed-path `auth_jwt_key_file` stays in use until nginx is reloaded. A path containing variables is read on every request
  - Keys cached from `auth_jwt_key_request` are used until the cache entry expires or is fetched again. With `proxy_cache`, its validity period also applies
- `encrypted` and `nested` open the token after the keys are obtained, so `$jwt_header_<name>` is empty while keys are being fetched. Using `$jwt_header_kid` in a key request URI or a key file path does not work
- At most 4 RSA-OAEP private key operations are run per request for each key file or key request response. With 5 or more eligible keys, give each a unique `kid` and have tokens specify it

### auth_jwt_claim_set

```text
Syntax:  auth_jwt_claim_set $variable name;
Default: -
Context: http
```

Sets the `$variable` to a JWT claim parameter identified by key name. For arrays, the variable keeps a list of array elements separated by commas.

```nginx
auth_jwt_claim_set $jwt_audience aud;
```

### auth_jwt_header_set

```text
Syntax:  auth_jwt_header_set $variable name;
Default: -
Context: http
```

Sets the `$variable` to a JOSE header parameter identified by key name. For arrays, the variable keeps a list of array elements separated by commas.

### auth_jwt_key_file

```text
Syntax:  auth_jwt_key_file file [jwks | keyval];
Default: -
Context: http, server, location, limit_except
```

Specifies a file for validating JWT signature. Parameter value can contain variables.

Specify `jwks` (default) or `keyval` as the file format:

- `jwks` — [JSON Web Key Set](https://datatracker.ietf.org/doc/html/rfc7517#section-5) format
- `keyval` — JSON in key-value format (e.g., `{"kid": "-----BEGIN PUBLIC KEY-----\nxx.."}`). **Values are restricted to PEM public keys.** Use a JWKS `kty: "oct"` entry to supply HMAC secrets.

The following JWKS keys are not used for signature verification (this also applies to keys fetched by [auth_jwt_key_request](#auth_jwt_key_request)):

- Keys with a `use` other than `sig`
- Keys with a `key_ops` that does not contain `verify`
- Keys whose `alg` is a JWE key management or content encryption algorithm (such as `RSA-OAEP`, `dir` or `A256GCM`)
- Keys whose `kid` or `alg` is present but empty or not a string

Unused keys are not matched by `kid`.
A JWKS with no key usable for verification or decryption fails to load (nginx does not start for an `auth_jwt_key_file` with a fixed path).

RSA public keys are limited to a modulus of 2048 to 16384 bits and an odd public exponent that is at least 3, smaller than the modulus and at most 64 bits long (this also applies to the `keyval` format).

Multiple `auth_jwt_key_file` directives can be specified on the same level:

```nginx
auth_jwt_key_file conf/key.jwks;
auth_jwt_key_file conf/keys.json keyval;
```

### auth_jwt_key_request

```text
Syntax:  auth_jwt_key_request uri [jwks | keyval];
Default: -
Context: http, server, location, limit_except
```

Allows retrieving a key from a subrequest for validating JWT signature and sets the URI where the subrequest will be sent to. Parameter value can contain variables.

Specify `jwks` (default) or `keyval` as the key format:

- `jwks` — [JSON Web Key Set](https://datatracker.ietf.org/doc/html/rfc7517#section-5) format
- `keyval` — JSON in key-value format. **Values are restricted to PEM public keys.** Use a JWKS `kty: "oct"` entry to supply HMAC secrets.

To avoid validation overhead, cache the key response using `proxy_cache`:

```nginx
proxy_cache_path /data/nginx/cache levels=1 keys_zone=foo:10m;

server {
  location / {
    auth_jwt          "closed site";
    auth_jwt_key_request /jwks_uri;
  }

  location = /jwks_uri {
    internal;
    proxy_cache foo;
    proxy_pass  http://idp.example.com/keys;
  }
}
```

Multiple `auth_jwt_key_request` directives can be specified on the same level:

```nginx
auth_jwt_key_request /jwks_uri;
auth_jwt_key_request /public_key keyval;
```

### auth_jwt_key_cache

```text
Syntax:  auth_jwt_key_cache time [refresh_on_miss];
Default: auth_jwt_key_cache 0;
Context: http, server, location
```

Keeps keys obtained by `auth_jwt_key_request` in the worker process for `time`.
`0` (default) disables caching and fetches the keys on every request.

- Only `auth_jwt_key_request` with a fixed URI is cached; a URI containing variables is not
- `auth_jwt_key_file` is not affected (a static path is read once at configuration load)
- If a fetch fails and the cached keys have not expired, the cached keys keep being used
- A response other than 200 is treated as a failed fetch
- A response without any key used by the [auth_jwt_type](#auth_jwt_type) of the location (verification keys for `signed`, decryption keys for `encrypted`, either for `nested`) is also treated as a failed fetch
- A response that lacks a kind of key (verification or decryption) which the unexpired cache holds is also treated as a failed fetch, even if the location does not use that kind (locations with different `auth_jwt_type` share the cache)
- When neither `auth_jwt_key_file` nor any unexpired cache holds a kind of key the location uses, the entries that can provide that kind are fetched again before expiry (not within 1 second of the last fetch of the entry; a `keyval` source is not refetched for missing decryption keys)
- If a fetch fails after expiry, the keys from that key source become unavailable; tokens verifiable with keys from other sources, such as `auth_jwt_key_file`, still validate
- A compressed response is rejected before the freshness check, so the fallback to unexpired cached keys does not apply
- Each cache entry must return the same key set to every request that uses it; for an endpoint that selects keys by request header or host, use `auth_jwt_key_request` with a variable URI or set `auth_jwt_key_cache 0` in that location

With `refresh_on_miss`, when the token's `kid` is not empty and matches none of the keys it is compared with, the keys are fetched again before expiry and the token is validated with the new keys.
The `kid` of a JWS is matched against the verification keys and the `kid` of a JWE against the decryption keys (`nested` matches both).
Verification keys are compared with cached keys only.
Decryption keys are compared with every loaded key, including those from `auth_jwt_key_file`.
When the `kid` of a JWE matches a loaded key but no key decrypts the token, the keys are refetched in the same way and decryption is retried (this covers a different key published under the same `kid`).
This avoids rejecting tokens with a new `kid` until expiry right after an IdP key rotation.

- At most one refetch per request
- To keep tokens with unknown `kid` from amplifying load on the IdP, a worker does not refetch a cache entry within 1 second of that entry's last fetch (the limit applies per `auth_jwt_key_request` entry, so several entries may be refetched by one request)
- Tokens with an empty `kid` do not trigger a refetch
- The refetch is triggered by the `kid` of a token before its signature is verified or it is decrypted; the 1 second limit above bounds the load
- Only cached `auth_jwt_key_request` keys are refetched; `auth_jwt_key_file` and `auth_jwt_key_request` with a variable URI are not reloaded

```nginx
location / {
  auth_jwt             "closed site";
  auth_jwt_key_request /jwks_uri;
  auth_jwt_key_cache   1h refresh_on_miss;
}
```

Each worker keeps its own cache per entry and reuses the cached keys without fetching while they are fresh.
The keys are fetched again when the entry expires, a needed kind of key is missing, or a `refresh_on_miss` refetch condition is met.
When combined with `proxy_cache`:

- A long `proxy_cache` validity makes the `refresh_on_miss` refetch receive the stale response too. Keep the `proxy_cache` validity at or below `auth_jwt_key_cache`
- When several requests detect expiry at the same time, each of them fetches. `proxy_cache_lock on` can reduce duplicate upstream fetches for the same `proxy_cache` key but does not guarantee a single fetch (several subrequests may still occur, for example after the lock age or timeout elapses)

### auth_jwt_validate_exp

```text
Syntax:  auth_jwt_validate_exp on | off;
Default: auth_jwt_validate_exp on;
Context: http, server, location, limit_except
```

Determines whether to validate the `exp` JWT claim.

> Note: This directive has no effect if `exp` is already verified by the `auth_jwt_require_claim` directive.

### auth_jwt_validate_sig

```text
Syntax:  auth_jwt_validate_sig on | off;
Default: auth_jwt_validate_sig on;
Context: http, server, location, limit_except
```

Determines whether to validate the JWT signature.

### auth_jwt_leeway

```text
Syntax:  auth_jwt_leeway time;
Default: auth_jwt_leeway 0s;
Context: http, server, location
```

Sets the maximum allowable leeway to compensate for clock skew when verifying the `exp` and `nbf` JWT claims.

### auth_jwt_phase

```text
Syntax:  auth_jwt_phase preaccess | access;
Default: auth_jwt_phase access;
Context: http, server, location
```

Specifies the nginx processing phase in which JWT authentication runs.

When `preaccess` is specified, on successful authentication this module
continues phase processing instead of skipping the remaining handlers of the
same PREACCESS phase, after resolving `$jwt_claim_*` and other variables.
This lets other modules registered in the same PREACCESS phase, such as
`limit_req`, `limit_conn`, or
[`nginx-ratelimit`](https://github.com/kjdev/nginx-ratelimit), key on those
claim variables (authentication is still enforced, since a failed
authentication finalizes the request with 401/500 as before).

> Note: The ACCESS phase is not executed when called from a subrequest. When called from a subrequest, `auth_jwt_key_request` cannot be processed (nested in-memory subrequest).
>
> Note: nginx core's `auth_delay` (brute-force delay for 401 responses) is
> only implemented in the ACCESS phase checker and does not exist in the
> PREACCESS phase. Consequently, when `auth_jwt_phase preaccess;` is set,
> `auth_delay` does not apply to the 401 responses returned by this module.

### auth_jwt_revocation_list_sub

```text
Syntax:  auth_jwt_revocation_list_sub file [reload=time];
Default: -
Context: http, server, location, limit_except
```

Specifies a file containing a list of JWT `sub` claims that deny authentication. The file must be a JSON object where each key is a JWT `sub` value to block.

With `reload=`, changes to the file are applied without reloading nginx.
Each worker calls `stat()` on the file at most once per `time`, and re-reads it only when its modification time, size, or inode changes.
The minimum `time` is `1s`, and the value is required.
Without `reload=`, the file is read once when the configuration is loaded.

- If a reload fails (file missing, invalid JSON, or not an object), the previous list is kept and an error is logged.
- A file with invalid content (invalid JSON or not an object) is not retried until it changes again. Open or read failures, such as a missing file or insufficient permissions, are retried every `time` even if the file is unchanged.
- A read failure at configuration load is a configuration error, with or without `reload=`.
- The same file specified in several places shares one state per path. If any of them has `reload=`, the file is followed, using the shortest interval.
- Workers check independently, and only while handling a request that looks up the revocation list, at most once per `time`. A worker checks the file only when a revocation lookup reaches it after `time` has elapsed since its last check, so no upper bound on the time until a change is applied is guaranteed, and reload times can differ between workers. A failed reload or an unchanged file signature leaves the previous list active.
- Update the file by writing a temporary file and calling `rename`. The modification time has one-second granularity, so an overwrite within the same second and with the same size is not detected.

File format:

```json
{"sub": any}
```

Example configuration:

```nginx
auth_jwt_revocation_list_sub /path/to/lockeduserslist.json;
```

Example file:

```json
{
  "lockedsub1": {"locked_at": "2023"},
  "lockedsub2": {"locked_reason": "bad user"},
  "lockedsub3": {"any_other_property": 1}
}
```

### auth_jwt_revocation_list_kid

```text
Syntax:  auth_jwt_revocation_list_kid file [reload=time];
Default: -
Context: http, server, location, limit_except
```

Specifies a file containing a list of JWT `kid` (Key ID) header values that deny authentication. The file must be a JSON object where each key is a JWT `kid` value to revoke.

> Note: Per [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515#page-11), `kid` is an optional parameter. However, when this directive is used, `kid` becomes **required** in the JWT header.

`reload=` behaves the same as in [auth_jwt_revocation_list_sub](#auth_jwt_revocation_list_sub).

The `kid` checked is that of the JWE for `encrypted` and that of the inner JWS for `nested`.

File format:

```json
{"kid": any}
```

Example configuration:

```nginx
auth_jwt_revocation_list_kid /path/to/lockedkidlist.json;
```

Example file:

```json
{
  "test2kid": {"revocation_reason": "unknown"}
}
```

### auth_jwt_require

```text
Syntax:  auth_jwt_require $value ... [error=code];
Default: -
Context: http, server, location, limit_except
```

Specifies additional checks for JWT validation. The value can contain text, variables, and their combination, and must start with a variable. Authentication succeeds only if all values are non-empty and not equal to `"0"`.

If any check fails, the 401 error code is returned. The optional `error` parameter allows redefining the error code to any HTTP status code in the range 400-599, excluding nginx internal codes 444 and 499.

The `error` parameter only applies to the variables listed in the same directive. When the same scope contains multiple `auth_jwt_require` directives, each `error` is tracked independently and the response status comes from the directive whose check actually failed (or 401 when that directive omitted `error=`).

```nginx
map $jwt_claim_iss $valid_jwt_iss {
    "good" 1;
}

location / {
    auth_jwt          "closed site";
    auth_jwt_key_file conf/keys.json;
    auth_jwt_require  $valid_jwt_iss;
}
```

When a token passed signature verification or decryption, `$jwt_claim_<name>`, `$jwt_claims` and `$jwt_payload` remain readable even after `auth_jwt_require` rejects it (including in access logs and at the `error_page` target).
If the target is a different location with `auth_jwt` enabled, they are replaced by the result of that location.
Take care not to forward values of unauthorized requests upstream.

To map separate `auth_jwt_require` directives onto distinct HTTP status codes, write each directive individually. A failure of `$valid_aud` returns 401; a failure of `$valid_scope` returns 403.

```nginx
location / {
    auth_jwt          "closed site";
    auth_jwt_key_file conf/keys.json;
    auth_jwt_require  $valid_aud;
    auth_jwt_require  $valid_scope error=403;
}
```

### auth_jwt_require_claim

```text
Syntax:  auth_jwt_require_claim claim_name operator $variable | json=string | string;
Default: -
Context: http, server, location, limit_except
```

Specifies a requirement for a claim in the JWT token. Multiple directives on the same level are evaluated with AND logic.

- `claim_name` — name of the JWT claim (e.g., `sub`, `roles`, `scope`)
- `operator` — comparison operator (see [Operators](#operators))
- value — one of:
  - `$variable` — an nginx variable containing a JSON value
  - `json=string` — a literal JSON value
  - `string` — a plain string value

```nginx
http {
  map $request_method $required_jwt_roles {
    "GET" '["SERVICE", "ADMINISTRATORS"]';
  }

  server {
    location = /verify {
      set $expected_iat 1697461110;

      auth_jwt_require_claim jti        eq 3949117906;
      auth_jwt_require_claim iat        eq json=1697461112;
      auth_jwt_require_claim iat        lt $expected_iat;
      auth_jwt_require_claim roles any $required_jwt_roles;

      # Regular expression match
      set $email_pattern '"@example\.com"';
      auth_jwt_require_claim email match $email_pattern;

      # Use \z for end-of-string anchor ($ conflicts with nginx variables)
      auth_jwt_require_claim sub match '\A[a-f0-9-]+\z';
    }
  }
}
```

#### JQ-like Field Paths

When `claim_name` (or `header_name`) begins with `.` or `[`, JQ-like field path syntax is used. This enables intuitive access to nested objects and arrays **without** requiring `auth_jwt_allow_nested`.

| Syntax | Description | Example |
|--------|-------------|---------|
| `.key` | Object key access | `.sub`, `.address.city` |
| `."quoted.key"` | Quoted key (for keys containing dots) | `."dotted.key"` |
| `[N]` | Array index access | `.roles[0]`, `.groups[1].name` |

```nginx
# Nested object access
auth_jwt_require_claim .address.city eq Tokyo;

# Array index access
auth_jwt_require_claim .roles[0] eq admin;

# Nested object + array
auth_jwt_require_claim .groups[0].name eq engineering;

# Quoted key (key contains dot)
auth_jwt_require_claim ."dotted.key" eq some_value;

# Nested array
auth_jwt_require_claim .matrix[0][1] eq json=2;

# Header access
auth_jwt_require_header .meta.version eq 2.0;
```

JQ-like paths and delimiter-based paths ([auth_jwt_allow_nested](#auth_jwt_allow_nested)) can coexist in the same configuration.

Invalid JQ-like path syntax is detected at nginx startup as a configuration error.

#### Operators

The following operators are available for use with `auth_jwt_require_claim` and `auth_jwt_require_header`:

| Operator | Description | Negation |
|----------|-------------|----------|
| `eq` | Equal | `!eq` |
| `gt` | Greater than | `!gt` |
| `ge` | Greater than or equal | `!ge` |
| `lt` | Less than | `!lt` |
| `le` | Less than or equal | `!le` |
| `in` | Value is in array or object | `!in` |
| `any` | Has intersection (arrays share at least one element) | `!any` |
| `match` | Regular expression match (PCRE) | `!match` |

Any operator can be negated by prefixing it with `!`. For example, `!eq` means "not equal" and `!any` means "has no intersection".

> **Note:** For the `match` operator, use `\A` and `\z` as anchors instead of `^` and `$`. The `$` character is interpreted as an nginx variable prefix and cannot be used in directive values.
> **Note:** A PCRE match limit (10,000 steps) is enforced for ReDoS defense. Patterns that cause excessive backtracking will be rejected due to match limit exceeded. Static patterns (literal values) are precompiled at config time for better performance.

**Backward-compatible aliases:**

| Alias | Equivalent |
|-------|------------|
| `ne` | `!eq` |
| `nin` | `!in` |
| `intersect` | `any` |
| `nintersect` | `!any` |

#### Comparison Rules

1. Two integer or real values are equal if their numeric values are equal. An integer value is never equal to a real value.
2. Two strings are equal if their UTF-8 content is identical byte by byte.
3. Two arrays are equal if they have the same number of elements and each element in the first array equals the corresponding element in the second array.
4. Two objects are equal if they have exactly the same keys and the value for each key in the first object equals the value of the corresponding key in the second object.

### auth_jwt_require_header

```text
Syntax:  auth_jwt_require_header header_name operator $variable | json=string | string;
Default: -
Context: http, server, location, limit_except
```

Specifies a requirement for a JOSE header in the JWT token. All capabilities are the same as for [auth_jwt_require_claim](#auth_jwt_require_claim).

### auth_jwt_allow_nested

```text
Syntax:  auth_jwt_allow_nested [delimiter=string] [quote=string];
Default: -
Context: http, server, location
```

Enables access to nested claims and headers in the JWT token using a delimiter-based path syntax.

> **Note:** For an alternative approach that supports array indexing, see [JQ-like Field Paths](#jq-like-field-paths) in the `auth_jwt_require_claim` section.

- `delimiter` — nesting delimiter character (default: `.`)
- `quote` — quote character for keys that contain the delimiter (default: `"`)

```nginx
auth_jwt_allow_nested;
auth_jwt_require_claim grants.access eq allow;
auth_jwt_require_claim '"grants.key"' eq dot;
```

JWT payload example:

```json
{
  "grants": {
    "access": "allow"
  },
  "grants.key": "dot"
}
```

### auth_jwt_www_authenticate

```text
Syntax:  auth_jwt_www_authenticate on | off | string;
Default: auth_jwt_www_authenticate on;
Context: http, server, location, limit_except
```

Controls the `WWW-Authenticate` response header that the module appends to Bearer token requests on authentication failure.

| Value | Behavior |
|-------|----------|
| `on` | Default behavior. Appends `Bearer realm="<realm>"`. When the token is invalid, also appends `, error="invalid_token"` |
| `off` | The module does not append the `WWW-Authenticate` header. Use this when you want full control over the header through `error_page` to a named location with `add_header WWW-Authenticate ...` |
| any string | Appends the given value as-is as the `WWW-Authenticate` header. Variables can be used |

The header is appended only when the request carries an `Authorization: Bearer ...` header and the response is 401. If the request has no `Bearer ` prefix or the token came from a variable specified by the `token=` parameter, the header is not appended even when `on` is in effect (existing behavior).

Suppressing with `off` and emitting from a named location:

```nginx
location /test {
    auth_jwt "test";
    auth_jwt_key_file /etc/nginx/keys/jwks.json;
    auth_jwt_www_authenticate off;
    error_page 401 = @test_unauthorized;
    proxy_pass http://test_backend;
}

location @test_unauthorized {
    internal;
    add_header WWW-Authenticate
        'Bearer resource_metadata="$test_metadata_uri", scope="$test_required_scope"'
        always;
    return 401;
}
```

Emitting directly via a custom string with variables:

```nginx
auth_jwt_www_authenticate 'Bearer resource_metadata="$test_metadata_uri", scope="$test_required_scope"';
```

## Embedded Variables

The module provides the following embedded variables:

| Variable | Description |
|----------|-------------|
| `$jwt_header_<name>` | Returns the value of the specified [JOSE header](https://datatracker.ietf.org/doc/html/rfc7515#section-4) |
| `$jwt_claim_<name>` | Returns the value of the specified [JWT claim](https://datatracker.ietf.org/doc/html/rfc7519#section-4). For arrays, elements are joined with commas |
| `$jwt_claims` | Returns all JWT claims as a JSON string |
| `$jwt_payload` | Returns the payload of a successfully validated token: the decrypted JSON (CR and LF replaced by spaces) for `encrypted`, the inner JWS (compact form) for `nested`, and empty for `signed` |
| `$jwt_nowtime` | Returns the current Unix timestamp |

`$jwt_header_<name>`, `$jwt_claim_<name>` and the variables defined by [auth_jwt_claim_set](#auth_jwt_claim_set) / [auth_jwt_header_set](#auth_jwt_header_set) are returned with CR and LF in the value replaced by spaces.

`$jwt_header_<name>` is also readable before signature verification and after it fails, so treat it as an unverified value.

## Supported Algorithms

The module supports the following JWS algorithms:

| Family | Algorithms |
|--------|-----------|
| HMAC | HS256, HS384, HS512 |
| RSA PKCS#1 v1.5 | RS256, RS384, RS512 |
| RSA-PSS | PS256, PS384, PS512 |
| ECDSA | ES256, ES384, ES512, ES256K |
| EdDSA | EdDSA (Ed25519, Ed448) |

When [auth_jwt_type](#auth_jwt_type) is `encrypted` or `nested`, the following JWE algorithms are supported.

| Kind | Algorithms |
|------|-----------|
| Key management (`alg`) | A128KW, A192KW, A256KW, A128GCMKW, A192GCMKW, A256GCMKW, dir, RSA-OAEP, RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512 |
| Content encryption (`enc`) | A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 |

RSA1_5, ECDH-ES and PBES2 are not supported, as in the commercial module.

## Related Documentation

- [README.md](../README.md): Module overview and quick start
- [DIRECTIVES.md](DIRECTIVES.md): Directive and variable reference
- [EXAMPLES.md](EXAMPLES.md): Configuration examples
- [INSTALL.md](INSTALL.md): Installation guide
- [SECURITY.md](SECURITY.md): Security considerations
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md): Troubleshooting
- [COMMERCIAL_COMPATIBILITY.md](COMMERCIAL_COMPATIBILITY.md): Commercial version compatibility
