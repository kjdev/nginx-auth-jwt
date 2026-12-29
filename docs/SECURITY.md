# Security Considerations

This document describes security considerations and best practices for deploying nginx-auth-jwt.

## JWT Signature Verification

### Do Not Disable Signature Verification

The `auth_jwt_validate_sig` directive controls whether JWT signatures are verified.

```nginx
# INSECURE: never use in production
auth_jwt_validate_sig off;
```

Disabling signature verification means the module accepts any JWT payload without cryptographic validation. An attacker can craft arbitrary tokens and gain unauthorized access.

**Note:** There is no legitimate production use case for disabling signature verification. The `off` option exists only for testing and debugging.

### Claim Validation Without Signature Verification

Even when `auth_jwt_validate_sig off` is set, `auth_jwt_require_claim` continues to validate claims. However, this provides no security because any client can forge claim values in an unsigned token.

Always keep `auth_jwt_validate_sig on` (the default) in production.

## Key Management Best Practices

### Prefer JWKS Format

Use JWKS (JSON Web Key Set) format for key management. JWKS supports key rotation and multiple keys simultaneously.

```nginx
# Recommended: JWKS format
auth_jwt_key_file /etc/nginx/keys/jwks.json;

# Also supported: keyval format (PEM public keys only)
auth_jwt_key_file /etc/nginx/keys/keys.json keyval;
```

### HMAC vs Asymmetric Keys

**HMAC (HS256/HS384/HS512):**
- The same secret is used for both signing and verification
- Any party holding the secret can forge tokens
- Use only when the token issuer and nginx are fully trusted and co-located
- Use a key at least as long as the hash output (HS256: 32 bytes, HS384: 48 bytes, HS512: 64 bytes; RFC 7518 section 3.2).
  A shorter key is still accepted for verification, but a warning is logged

**RSA/ECDSA/EdDSA (RS*/PS*/ES*/EdDSA):**
- Asymmetric: private key signs, public key verifies
- nginx only needs the public key — it cannot forge tokens
- Preferred for multi-party or distributed deployments

### Remote Key Fetching with Caching

When using `auth_jwt_key_request`, always configure `proxy_cache` to avoid a subrequest on every request. Use `internal` to prevent external access to the key endpoint.

```nginx
proxy_cache_path /data/nginx/cache levels=1 keys_zone=jwks_cache:10m;

server {
    location / {
        auth_jwt "protected";
        auth_jwt_key_request /jwks_uri;
    }

    location = /jwks_uri {
        internal;
        proxy_cache       jwks_cache;
        proxy_cache_valid 200 1h;
        proxy_pass        https://idp.example.com/.well-known/jwks.json;
        # Verify the IdP server certificate against the CA that issued it
        proxy_ssl_verify              on;
        proxy_ssl_trusted_certificate /etc/nginx/idp-ca.pem;
        proxy_ssl_server_name         on;
    }
}
```

**Note:** Always mark JWKS fetch locations as `internal` to prevent direct external access.

When the key response contains JWE decryption keys (RSA private keys or `oct` keys), `proxy_cache` writes them unencrypted to the disk cache.
In that case, use `auth_jwt_key_cache` (which keeps the keys in worker memory, for fixed URIs) instead of `proxy_cache`.
If you do use `proxy_cache`, put `proxy_cache_path` in a directory readable only by the nginx worker (on tmpfs if possible) and exclude it from backups.

### Protect Key Files

Ensure key files are readable only by the nginx worker process:

```bash
chmod 640 /etc/nginx/keys/jwks.json
chown root:nginx /etc/nginx/keys/jwks.json
```

## DoS Defense Mechanisms

### Expected Value Size Limit

The module enforces a 4 KiB (4096-byte) limit on expected values in `auth_jwt_require_claim` and `auth_jwt_require_header`. This helps reduce abuse from excessively large comparison values.

Values exceeding this limit are rejected during request-time requirement evaluation.

### Content-Encoding Detection

When fetching keys via `auth_jwt_key_request`, the module rejects subrequest responses that include a `Content-Encoding` header. This prevents compressed responses from being misinterpreted as key material.

Configure the upstream key server to return uncompressed responses, or suppress compression in the proxy configuration:

```nginx
location = /jwks_uri {
    internal;
    proxy_pass https://idp.example.com/keys;
    # Verify the IdP server certificate against the CA that issued it
    proxy_ssl_verify              on;
    proxy_ssl_trusted_certificate /etc/nginx/idp-ca.pem;
    proxy_ssl_server_name         on;
    # Prevent compressed responses
    proxy_set_header Accept-Encoding "";
}
```

### Subrequest In-Memory Read Limit

Key data fetched via `auth_jwt_key_request` is read entirely into memory within the nginx request processing pipeline. Avoid key endpoints that return excessively large responses.

### Regex Match Limit (ReDoS Defense)

When the `match` operator uses dynamic patterns (variable references), JWT claim values reach the regex engine at request time. To prevent CPU DoS via malicious backtracking patterns (ReDoS), the module enforces PCRE match limits:

- **Match limit**: 10,000 steps (1/1,000th of the PCRE default)
- **Depth limit**: 5,000 steps

When a limit is exceeded, the match is immediately aborted and the request is rejected (the error log records `auth_jwt: regex match limit exceeded`).

A dynamic pattern is compiled on every request, and a pattern longer than 1,024 bytes is rejected (the error log records `auth_jwt: regex pattern too large`).
The match limits bound execution cost only, not the cost of compiling the pattern.
Do not feed attacker-controllable values (such as JWT claims) into the pattern; reference only trusted variables (for example, values fixed with `map`).

**Note:** Static patterns (literal values) precompiled at config time are not affected by these limits. Only the dynamic pattern (variable reference) execution path is subject to these constraints.

## Input Validation

### Claim Comparison Types

When using `auth_jwt_require_claim`, be explicit about value types using the `json=` prefix for non-string types:

```nginx
# String comparison (unquoted value is treated as string)
auth_jwt_require_claim jti eq abc123;

# Integer comparison (use json= prefix)
auth_jwt_require_claim iat gt json=1700000000;

# Boolean comparison
auth_jwt_require_claim active eq json=true;

# Array intersection
auth_jwt_require_claim roles intersect json=["admin","editor"];
```

Without the `json=` prefix, all values are compared as strings. This can cause unexpected mismatches for numeric or boolean claims.

### Nested Claims

Enable nested claim access explicitly using `auth_jwt_allow_nested`:

```nginx
location /api/ {
    auth_jwt_allow_nested;
    auth_jwt_require_claim permissions.read eq allow;
}
```

Use the quote parameter to access claim names containing the delimiter character:

```nginx
auth_jwt_allow_nested delimiter=. quote=";
auth_jwt_require_claim '"parent.key"' eq value;
```

## Error Code Design

The module returns the following HTTP status codes:

- **401 Unauthorized**: Default error code. Returned when the token is missing, malformed, expired, signature verification fails, or claim/requirement checks fail.
- **403 Forbidden**: Returned when explicitly configured (e.g., `auth_jwt_require ... error=403`).

Use the `error` parameter in `auth_jwt_require` to explicitly return 403 when appropriate:

```nginx
auth_jwt_require $valid_role error=403;
```

Use `auth_jwt_revocation_list_sub` and `auth_jwt_revocation_list_kid` to deny specific tokens by `sub` or `kid`. Matching entries are rejected with 401.

## Revocation List Updates

A revocation list with `reload=` is monitored by each worker independently.

- A worker checks the file only when a revocation lookup reaches it after the `reload=` value has elapsed since its last check, so no upper bound on the time until a change is applied is guaranteed, and reload times can differ between workers. A failed reload or an unchanged file signature leaves the previous list active. Use a short value when prompt revocation matters (minimum `1s`).
- If a reload fails, the previous list is kept. Revocation is never disabled, but updates stay unapplied, so monitor the error log.
- Update the file by writing a temporary file and calling `rename`. The modification time has one-second granularity, and an overwrite within the same second and with the same size is not detected.
- Reloading is synchronous, so a worker is blocked while a large file is parsed (limit: 1 MiB).

## JWE Handling

- `auth_jwt_type encrypted` does not verify a signature. Successful decryption does not authenticate the sender: with RSA-OAEP anyone holding the public key can create a token with arbitrary claims, so use `nested` when the issuer must be authenticated
- With `auth_jwt_type nested`, turning [auth_jwt_validate_sig](DIRECTIVES.md#auth_jwt_validate_sig) `off` lets anyone holding the public encryption key forge tokens. Such a configuration is reported with a warning at load
- Decryption keys are RSA private keys or `oct` keys with `alg`, and may be placed in the same file as signature verification keys. Because they contain private key material, restrict their permissions as described in [Protect Key Files](#protect-key-files)
- Reasons for a decryption failure (key mismatch, tampering, unsupported algorithm, and so on) are not distinguished to the client; all of them result in 401
- RSA1_5, ECDH-ES and PBES2 are not supported. PKCS#1 v1.5 key decryption is not accepted, so there is no Bleichenbacher-style attack surface
- For `encrypted` and `nested`, claim values are not written to the logs for requirement mismatches (including expected values given by variables), revoked `sub` or expired tokens. This does not cover the `kid` of the revocation list or debug level logs (the token string)

## Known Limitations

- **Cost of loading decryption keys**: a variable `auth_jwt_key_file` and an uncached `auth_jwt_key_request` load, parse and check the private keys on every request, even for unauthenticated tokens. Use a static `auth_jwt_key_file` or [auth_jwt_key_cache](DIRECTIVES.md#auth_jwt_key_cache), and limit the request rate with `limit_req` as needed. `limit_req` can limit these requests only with `auth_jwt_phase access` (the default); with `preaccess`, authentication runs before `limit_req`, so rejected requests are not limited.
- **Nested subrequest key fetching**: `auth_jwt_key_request` cannot be used when the module runs inside a subrequest. Use `auth_jwt_phase preaccess` or `auth_jwt_key_file` in these scenarios.

## Related Documentation

- [README.md](../README.md): Module overview and quick start
- [DIRECTIVES.md](DIRECTIVES.md): Directive and variable reference
- [EXAMPLES.md](EXAMPLES.md): Configuration examples
- [INSTALL.md](INSTALL.md): Installation guide
- [SECURITY.md](SECURITY.md): Security considerations
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md): Troubleshooting
- [COMMERCIAL_COMPATIBILITY.md](COMMERCIAL_COMPATIBILITY.md): Commercial version compatibility
