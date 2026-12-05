---
name: offensive-grpc
description: "gRPC-Web and gRPC browser-proxy pentest methodology. Covers grpc-web / grpc-web-text framing, buf curl and manual curl, reflection enumeration, payload decode/edit/re-encode, CORS on Envoy/APISIX proxies, JSON transcoding exposure, and JS bundle protobuf recon. Use when SPAs call /pkg.Service/Method via Envoy grpc_web or expose gRPC-JSON bridges."
---

# gRPC / gRPC-Web — Offensive Testing Methodology

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Browsers talk **gRPC-Web** through a proxy (Envoy, APISIX, grpcwebproxy). Unary and server-streaming only. Attack surface = framing + auth on proxy + CORS + accidental HTTP JSON transcoding of methods.

## Quick Workflow

1. Spot `application/grpc-web` / `application/grpc-web-text`, `x-grpc-web: 1` in traffic
2. Enumerate services (`buf curl --list-methods` if reflection on; else JS `.proto` / descriptors)
3. Replay with `buf curl` or decode-edit-encode frames (grpc-coder / Burp)
4. Test authZ per method; IDOR on request fields
5. Check CORS reflection + credentials; probe gRPC-JSON HTTP routes without grpc headers

---

## Protocol notes

| Mode | Content-Type |
|------|----------------|
| Binary | `application/grpc-web` |
| Text (base64 frames) | `application/grpc-web-text` |

Frame = 1 flag byte + 4-byte length + protobuf. Trailers may appear as frames with high bit set (`0x80`).

Common headers: `x-grpc-web`, `x-user-agent`, `grpc-timeout`, `grpc-encoding`.

---

## CLI testing

```bash
# Reflection list
buf curl --protocol grpcweb https://host.tld --list-methods

# Call with JSON body
buf curl --protocol grpcweb \
  -H 'Authorization: Bearer ...' \
  -d '{"id":"1"}' \
  https://host.tld/pkg.svc.v1.Service/Method
```

Manual text mode:

```bash
# Decode → edit with protoscope → encode (grpc-coder)
echo "$B64" | python3 grpc-coder.py --decode --type grpc-web-text | protoscope > msg.txt
# edit msg.txt
cat msg.txt | protoscope -s | python3 grpc-coder.py --encode --type grpc-web-text > body.b64

curl -i https://host.tld/pkg.svc.v1.Service/Method \
  -H 'Content-Type: application/grpc-web-text' \
  -H 'X-Grpc-Web: 1' \
  --data-binary @body.b64
```

Tooling: [buf curl](https://buf.build/), [grpc-pentest-suite / grpc-coder](https://github.com/nxenon/grpc-pentest-suite), grpcurl (native gRPC), Burp extension.

---

## CORS on the proxy

```bash
curl -i -X OPTIONS https://host/pkg.Service/Method \
  -H 'Origin: https://evil.tld' \
  -H 'Access-Control-Request-Method: POST' \
  -H 'Access-Control-Request-Headers: content-type,x-grpc-web,authorization'
```

Reflected Origin + `ACAC: true` → cross-site authenticated gRPC-Web (see `offensive-cors`).

---

## JS recon & transcoding

- Search bundles for service/method names, `.proto` fragments, embedded descriptors
- Envoy **gRPC-JSON transcoder** may expose `POST /v1/...` JSON without grpc-web framing — test unauthenticated
- Manipulate protobuf fields for XSS-in-admin-UI, SQLi in backends, mass assignment

---

## Detection / Defender View

- AuthN/Z on every method at application layer, not only edge path
- Strict CORS allow-list on grpc-web proxy; expose only needed trailers
- Disable reflection in production; don’t expose transcoder routes broadly

---

## Engagement Cheatsheet

```text
1) Filter Burp for grpc-web Content-Type
2) buf curl --list-methods / salvage protos from JS
3) Tamper IDs in decoded protobuf
4) OPTIONS CORS check from evil Origin
5) Hit JSON-transcoded HTTP twin paths
```

---

## Key References

- HackTricks: `pentesting-web/grpc-web-pentest.md`
- Related: `offensive-cors`, `offensive-idor`, `offensive-graphql`
