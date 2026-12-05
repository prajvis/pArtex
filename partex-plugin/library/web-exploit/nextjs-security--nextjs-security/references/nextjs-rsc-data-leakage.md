# React Server Component (RSC) Data Leakage in Next.js

## Overview

RSC in Next.js App Router execute on server and stream rendered output in proprietary wire format (RSC payload). RSC payload contains full serialized component tree — including props passed to server components that may contain sensitive data not intended for client exposure. Server/client component boundary can be misconfigured, causing server-side data to leak through serialized props, `__NEXT_DATA__` script tag, or RSC wire format.

## RSC Wire Format Inspection

RSC payloads are transmitted as streaming text format with numbered lines. Client interprets these to hydrate component tree:

```
0:["$","div",null,{"children":["$","$L1",null,{}]}]
1:["$","main",null,{"children":[["$","h1",null,{"children":"Dashboard"}],["$","$L2",null,{"userId":"usr_12345","email":"admin@example.com","role":"admin","apiKey":"sk-live-abc123def456"}]]}]
2:D{"name":"UserProfile","env":"server"}
```

**Accessing RSC payload:**

```http
# Add _rsc query parameter to request RSC format
GET /dashboard?_rsc=1 HTTP/1.1
Host: target.example.com
RSC: 1
Next-Router-State-Tree: %5B%22%22%5D

# Response: RSC wire format (text/x-component)
```

Alternatively, inspect browser Network tab — RSC payloads appear as fetch requests to same URL with RSC-specific headers.

## Sensitive Data in Server Component Props

Server components receive props that may include data fetched from databases or internal APIs. If these props contain more data than rendered output displays, excess leaks through RSC payload:

```javascript
// Server component — fetches full user record
async function UserProfile({ userId }) {
    const user = await db.users.findById(userId);
    // user contains: { id, name, email, role, apiKey, hashedPassword, ssn }

    return (
        <div>
            <h1>{user.name}</h1>
            <p>{user.email}</p>
            {/* Only name and email are rendered, but ALL props are serialized */}
        </div>
    );
}

// Parent component passes the full object as props
async function Dashboard() {
    const user = await getCurrentUser();
    return <UserProfile user={user} />;
    // The entire `user` object — including apiKey, hashedPassword, ssn —
    // is serialized into the RSC payload
}
```

**Detection:**

1. Load page in browser
2. Open DevTools Network tab, filter for fetch/XHR requests
3. Find requests with `RSC: 1` header or `text/x-component` content type
4. Search response for sensitive field names: `password`, `secret`, `key`, `token`, `ssn`, `apiKey`
5. Compare visible page content with RSC payload — any extra fields are data leakage

## __NEXT_DATA__ Over-Serialization (Pages Router)

In Pages Router, `getServerSideProps` and `getStaticProps` return data that is serialized into `<script id="__NEXT_DATA__">` tag. Over-fetching in these functions exposes server-side data to client:

```javascript
// Vulnerable: returns entire database record including sensitive fields
export async function getServerSideProps(context) {
    const user = await db.users.findById(context.req.session.userId);
    return {
        props: {
            user  // includes: id, name, email, role, passwordHash, mfaSecret, apiKeys
        }
    };
}
```

**Inspection:**

```javascript
// Browser console — read all serialized props
JSON.parse(document.getElementById('__NEXT_DATA__').textContent)
```

```bash
# curl — extract __NEXT_DATA__ from page source
curl -s "https://target.example.com/dashboard" | \
  grep -o '<script id="__NEXT_DATA__"[^>]*>[^<]*</script>' | \
  sed 's/<[^>]*>//g' | python3 -m json.tool
```

## `use server` Boundary Violations

`"use server"` directive marks functions as server actions, but it does not prevent data from flowing to client through return values or component props:

```javascript
// Server action — returns sensitive data in the response
"use server"
export async function getUserData(userId) {
    const user = await db.users.findById(userId);
    return user;  // Full record sent to client as action response
}
```

Server action response is serialized and sent to client. If action returns more data than client needs, it leaks through response.

**Testing server action responses:**

```http
POST /dashboard HTTP/1.1
Host: target.example.com
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary
Next-Action: abc123def456

------WebKitFormBoundary
Content-Disposition: form-data; name="1_userId"

usr_12345
------WebKitFormBoundary--
```

Inspect response body for serialized data that includes fields beyond what UI displays.

## RSC State Tree Enumeration

`__next_router_state_tree` header reveals component tree structure, which can be manipulated to request specific components:

```http
GET /dashboard HTTP/1.1
Host: target.example.com
RSC: 1
Next-Router-State-Tree: ["",{"children":["dashboard",{"children":["admin",{"children":["__PAGE__",{}]}]}]}]
```

By modifying state tree, attacker can:
- Request components for routes they should not access
- Enumerate application's component hierarchy
- Trigger server-side data fetching for arbitrary route segments

## Detection Methodology

### Step 1: Identify RSC usage

```bash
# Check for App Router indicators
curl -s "https://target.example.com/" -H "RSC: 1" | head -5
# RSC payload format: lines starting with digits followed by colons
# e.g., 0:["$","div",null,...]
```

### Step 2: Extract and search RSC payloads

```bash
# Fetch RSC payload for a page
curl -s "https://target.example.com/dashboard" \
  -H "RSC: 1" \
  -H "Next-Router-State-Tree: %5B%22%22%5D" | \
  grep -iE "(password|secret|key|token|api.?key|hash|ssn|credit)"
```

### Step 3: Compare visible content with serialized data

Load page normally and note what is displayed. Then inspect RSC payload or `__NEXT_DATA__` for additional fields not shown in UI. Any extra fields are potential data leakage.

### Step 4: Test server action responses

Intercept server action calls in Caido, inspect response payloads for over-exposed fields.

## Validation and Impact

**CONFIRM:** Extract RSC payload or `__NEXT_DATA__` content that contains fields not visible in rendered page (e.g., `passwordHash`, `apiKey`, `internalId`, `mfaSecret`).

**EXPLOIT:** Use leaked credentials (API keys, tokens) for further access, or use leaked internal data (user IDs, email addresses, roles) for targeted attacks.

**Severity:** **P2** for leakage of credentials, API keys, or PII. **P3** for leakage of internal identifiers or non-sensitive configuration. **P4** for leakage of data user already has legitimate access to (redundant exposure).

## Key Takeaways

- Server components serialize their entire prop tree into RSC payload. Developers must sanitize props to include only client-safe fields before passing them to rendered components.
- `__NEXT_DATA__` script tag in Pages Router contains everything returned by `getServerSideProps` — it is directly readable by client.
- RSC payloads are not encrypted or obfuscated. They are structured text that can be parsed to extract all server-provided data.
- Defense: create DTOs (Data Transfer Objects) that explicitly whitelist fields for client exposure. Never pass raw database records or API responses as component props.
- Server actions should return only minimal data needed for UI update, not full database records.
