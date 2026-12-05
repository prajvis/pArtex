# JWT Audience Mismatch Attacks

JWT audience (`aud`) claim mismatch attacks exploit weak or missing validation of intended recipient, allowing tokens issued for one service to be accepted by another.

## Techniques

### Cross-Service Token Reuse

JWT issued for Service (`aud=service-a`) is accepted by Service B because `aud` validation is not enforced. This is common when multiple microservices share same signing key but do not independently verify audience claim.

**Test**:
1. Authenticate to Service and capture JWT
2. Decode JWT and note `aud` claim value
3. Send same JWT to Service B's API endpoints
4. If Service B accepts it and grants access, audience validation is missing

This is especially prevalent in microservice architectures using shared JWT secret or shared JWK endpoint.

### Array Audience Bypass

When `aud` is array (`["app-1", "app-2"]`), some validators check if ANY value in array matches their expected audience than requiring exact match.

**Test**:
1. Forge JWT (using known weak secret or algorithm confusion) with `aud: ["legitimate-service", "attacker-service"]`
2. Submit to legitimate service
3. If accepted, validator uses `includes()` or `in` check than strict equality

Some libraries parse single-value `aud` as string but array `aud` differently — test both formats.

### Wildcard or Missing Audience

Tokens with no `aud` claim or with `aud: "*"` may be accepted universally by services that do not require claim.

**Test**:
1. Forge JWT with `aud` claim removed entirely
2. Forge JWT with `aud: "*"` or `aud: ""`
3. Submit to target services
4. If accepted, service does not require or validate audience claim

### Audience vs Authorized Party Confusion

`azp` (authorized party) claim identifies client that requested token, while `aud` identifies intended recipient. Some implementations check `azp` but not `aud`, or vice versa.

**Test**:
1. Obtain token and inspect both `aud` and `azp` claims
2. Modify `aud` while keeping `azp` valid (or vice versa)
3. If service only validates one claim, other can be manipulated

This is common with Google OAuth tokens where both claims are present but services may only check one.

### IdP Cross-Tenant Token Reuse

In multi-tenant Identity Providers (Azure AD, Auth0, Okta), tokens from Tenant may be accepted by applications in Tenant B because audience validation only checks IdP issuer (`iss`), not specific tenant.

**Test**:
1. Register application in Tenant (attacker-controlled)
2. Obtain token with `aud` set to target application's client ID
3. Submit token to target application in Tenant B
4. If application only validates `iss` matches IdP domain (e.g., `login.microsoftonline.com`) without checking tenant ID (`tid`), cross-tenant access is possible

Azure AD specific: applications using `common` endpoint (`/common/oauth2/v2.0/token`) must validate `tid` — many do not.

### Audience Claim Format Mismatch

Different IdPs format `aud` claim differently:
- Azure AD: typically Application ID (GUID)
- Auth0: typically API identifier URL (e.g., `https://api.example.com`)
- AWS Cognito: User Pool App Client ID

**Test**: If service expects URL format but receives GUID (or vice versa), validation logic may fail open than rejecting token.

## Impact

Successful audience mismatch attacks allow:
- **Lateral movement** between microservices using single compromised token
- **Privilege escalation** by using token from lower-privilege service on higher-privilege one
- **Cross-tenant access** in multi-tenant SaaS applications
- **Authentication bypass** when tokens from attacker-controlled applications are accepted

## Detection Indicators

- Multiple microservices sharing same JWT signing key
- `aud` claim containing generic value or wildcard
- Multi-tenant IdP without `tid` validation
- Services that accept tokens without verifying `aud` matches their own identifier
