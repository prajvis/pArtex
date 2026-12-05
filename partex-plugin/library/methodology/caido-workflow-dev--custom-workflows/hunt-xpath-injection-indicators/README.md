# XPath Injection Indicators

**ID:** `hunt-xpath-injection-indicators`
**Category:** Injection (Derived)
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies XPath injection indicators in responses: Java and PHP XPath exception class names (`XPathExpressionException`, `XPathException`, `DOMXPath`, `SimpleXML`, `javax.xml.xpath`), XML processor error strings (`libxml2`, `xmlParseError`, `Xalan`), partial XPath query fragments disclosed in error messages (predicates, `text()` axis, `count()` / `string()` expressions), and contextual surface signals when errors occur on SOAP endpoints or authentication paths. References `skills/xpath-injection/`.

## Detection criteria

- XPath exception class names in response body: `XPathExpressionException`, `XPathException`, `DOMXPath`, `SimpleXML`, `javax.xml.xpath`, `Error parsing.*XPath`
- XML/XPath processor strings: `libxml2`, `xmlParseError`, `Xalan`
- `invalid expression` string adjacent (within 200 chars) to `xpath`, `xquery`, `xml`, or `xsl` text
- XPath fragment disclosure: `//node[field/text()=`, `//node[@attr=`, `count(//node)`, `string(//node)`, `select="//`, `xpath="..."`
- SOAP envelope/body/fault combined with any of the above errors
- Auth/login path (`/login`, `/auth`, `/signin`, `/vpn`, `/webvpn`, `/admin/login`) combined with any XPath error or disclosure signal

## Signal output

- **Title:** `DETECT: XPath Exception in Response (<class>)`, `DETECT: XPath Processor Error in Response (<lib>)`, `DETECT: XPath Invalid Expression Error`, `DETECT: XPath Query Fragment Disclosed (<type>)`, `DETECT: SOAP Endpoint with XPath Error`, `DETECT: XPath Injection on Auth/Login Endpoint`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-xpath-injection-indicators:<host>:<path>:<signal-slug>`

## False positive rate

**Low** — XPath exception class names and query fragment disclosures are high-confidence signals. The `invalid expression` check requires adjacent XML/XPath context to reduce false positives from unrelated parsers. Auth-path and SOAP signals are additive and require a primary XPath signal to fire.

## Next steps

- Test with canonical XPath injection payloads: `' or '1'='1`, `' or 1=1 or 'a'='a`, `']), //*[contains(., '`
- For disclosed query structure, craft payloads to match the predicate (e.g., if `//user[username/text()=` is shown, test `admin' or '1'='1`)
- Use blind XPath injection: `' and count(//user)>0 and '1'='1` (true/false branching), `' and string-length(//user[1]/password)>5 and '1'='1` (exfil by length)
- On SOAP endpoints, inject into each XML element value and SOAP header
- On network appliance login pages, test `admin' or 1=1 or 'a'='a` in username with any password

## Community workflow overlap

None — no community workflows cover XPath injection detection.
