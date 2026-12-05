# SAML Response Analyzer

**ID:** `hunt-saml-response-analyzer`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Analyzes SAML authentication flows by detecting SAML endpoints, SAMLResponse/SAMLRequest payloads, unsigned assertions, multiple assertion blocks (signature wrapping surface), XML comment injection in NameID, XSLT injection vectors, assertion timing attributes, NameID format disclosure, exposed metadata with WantAssertionsSigned=false, SAML parser fingerprints in error messages, and platform-specific SAML endpoints (ADFS, Keycloak, Okta). References `skills/oauth-misconfiguration/`.

## Detection criteria

- SAML endpoint paths: `/saml/login`, `/saml/acs`, `/saml2/idp/SSOService`, `/adfs/ls`, `/simplesaml`, `/auth/saml`, `/saml/metadata`
- `SAMLResponse=` or `SAMLRequest=` in POST body or URL parameters (base64-encoded XML)
- Decoded SAML XML analysis: missing `<ds:Signature>`, multiple `<saml:Assertion>` blocks, XML comments in NameID, XSLT transforms
- Timing attributes: `NotBefore`, `NotOnOrAfter` in decoded assertions
- NameID Format attribute disclosure
- SAML metadata with `EntityDescriptor`, `SPSSODescriptor` in response body
- `WantAssertionsSigned="false"` in metadata (unsigned assertions accepted)
- SAML parser fingerprints: Santuario, pysaml2, xmlsec1, ruby-saml, SimpleSAMLphp, Shibboleth
- SAML XML fragments leaked in error responses
- Platform endpoints: ADFS (`/adfs/ls`), Keycloak (`/auth/realms/*/protocol/saml`), Okta (`*.okta.com/sso/saml`)

## Signal output

- **Title:** `DETECT: SAML Endpoint`, `DETECT: SAMLResponse in Request`, `DETECT: Unsigned SAML Assertion`, `DETECT: Multiple SAML Assertions`, `DETECT: XML Comment in SAML NameID`, `DETECT: XSLT in SAML Response`, `DETECT: SAML Assertion Timing Attributes`, `DETECT: SAML NameID Format`, `DETECT: SAML Metadata Exposed`, `DETECT: WantAssertionsSigned=false in Metadata`, `DETECT: SAML Parser Disclosed (*)`, `DETECT: SAML XML Leaked in Error Response`, `DETECT: ADFS SAML Endpoint`, `DETECT: Keycloak SAML Endpoint`, `DETECT: Okta SAML Endpoint`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-saml-response-analyzer:<host>:<path>:<detection-type>`

## False positive rate

**Low** -- SAML detection is highly specific due to the unique nature of SAML XML payloads and endpoint naming conventions. Parser fingerprinting may occasionally match on non-SAML error pages mentioning the same library names. Metadata detection requires both the path pattern and XML content to match.

## Next steps

- Intercept SAML flow and decode base64 assertions
- Test signature wrapping: move signed element, inject unsigned assertion
- Test assertion replay: resubmit captured SAMLResponse
- If unsigned: forge assertions with arbitrary NameID
- If metadata exposed: extract signing certificates and consumer URLs
- Test XML injection: comment injection in NameID, XSLT payloads
- Check parser-specific CVEs based on disclosed SAML library

## Community workflow overlap

No direct community workflow overlap. SAML authentication analysis is a specialized detection not covered by existing community passive workflows.
