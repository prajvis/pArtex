# Hidden Parameter Discovery Leading to Password Disclosure (04700)

**Bounty:** $10,000

API endpoint exposed hidden/undocumented parameter causing server to return sensitive user data incl. passwords. Not in API docs — discoverable only through HTTP history analysis.

## Discovery Method

1. Enumerate all param names across app's HTTP history in Caido
2. Build custom wordlist from collected param names
3. Caido Automate w/ cluster bomb / pitchfork across HTTP method, API endpoint path components, param names + values
4. Response size/content differences → param causing server to return password data

**Intruder positions:**
```
§METHOD§ /v2/§endpoint§?§param§=§value§ HTTP/1.1
Host: api.target.com
authorization: Bearer {token}
```

## Key Technique

- App-specific param wordlists from Caido history outperform generic wordlists
- Fixed-schema endpoints may accept undocumented params altering response content
- Test each param against every available endpoint — cross-endpoint param leakage common

## Tools

- **Caido Automate** — cluster bomb / pitchfork multi-position fuzzing
- **Caido ParamFinder plugin** — automated hidden param discovery
- **Arjun** — standalone hidden param scanner
- **xnLinkFinder** — passive discovery from JS (`pip3 install xnLinkFinder`)

## Impact

- Sensitive data disclosure (PII, passwords, tokens)
- Access control bypass (fetching other users' data)
- Privilege escalation (`role=admin` param)
