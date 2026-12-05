# XMPP Null Participant Field Injection — Persistent Crash-Loop DoS

## Overview

XMPP-based messaging platforms failing to validate `participant` field in group message stanzas are vulnerable to persistent DoS. Malformed `participant` value (non-digit string instead of valid phone number) causes parser to return `null`, triggering null pointer exception in receiving client. Crash replays on every app reopen — all group members affected simultaneously; recovery requires manual intervention with secondary consequence of permanent group chat history loss.

## Indicators of Vulnerability

- App uses XMPP stanzas with `participant` attribute identifying sender in group messages
- `participant` expected to be digit-only phone number (5–20 chars) but no server-side or client-side enforcement
- Non-numeric string (e.g., JID fragment `c@s.whatsapp.net`) accepted by server and forwarded to all recipients
- Client resolves invalid value to `null` rather than rejecting message → null pointer exception on render
- Crash is persistent: every app launch re-renders stored message, re-triggering exception
- No recovery path without reinstall or manual group deletion

## Exploitation Methodology

1. **Join target group.** Attacker must be legitimate MUC member for stanzas to be accepted and routed.
2. **Intercept and decrypt outbound XMPP traffic.** XMPP over WebSocket is encrypted. Extract session keys from browser DevTools memory (web client) or use custom proxy/Caido plugin capable of decrypting transport.
3. **Craft malformed stanza.** Replace valid digit-string `participant` with non-numeric JID fragment. Stanza must otherwise be structurally valid so server forwards it.
4. **Inject stanza.** Replay through intercepted session. Server routes to all group members.
5. **Observe crash-loop.** All members crash on render. Each subsequent app launch reloads message from local storage and crashes. Group permanently inaccessible.

## Example Requests and Responses

### Valid group message stanza (baseline)

```xml
<message
  to="[group-id]@g.us"
  type="groupchat"
  id="msg-001">
  <participant
    jid="15551234567@s.example.net" <!-- digit-only local-part -->
  />
  <body>Hello group</body>
</message>
```

### Malformed stanza — null participant injection

```xml
<message
  to="[group-id]@g.us"
  type="groupchat"
  id="msg-002">
  <participant
    jid="c@s.example.net"   <!-- MALFORMED: "c" is not digit-only -->
                             <!-- Parser fails to cast to integer phone number → null -->
                             <!-- Null pointer dereference on render -->
  />
  <body>Hello group</body>
</message>
```

### Client-side null pointer exception (representative)

```
FATAL EXCEPTION: main
java.lang.NullPointerException
  at d.g.ba.ba.run(Unknown Source)   <!-- message render thread; participant is null -->
  at java.lang.Thread.run(Thread.java:818)
```

Exception fires in render thread. Malformed message persisted to local storage before rendering → recurs on every launch.

## Validation and Impact Demonstration

**CONFIRM** — Send malformed stanza from attacker account. Confirm:
- Server returns delivery acknowledgement (no rejection)
- Stanza appears in traffic without error IQ stanza

If server rejects with `<error type="modify"><bad-request/></error>` → server validates, attack surface absent.

**EXPLOIT** — Reproduce on controlled test device:
1. Set up two-member test group (attacker + controlled victim)
2. Inject malformed stanza
3. Confirm victim crashes on receipt
4. Close/reopen app → confirm crash recurs
5. Confirm group history inaccessible

**POC**

| Property | Evidence |
|---|---|
| Group-wide impact | All members crash from single injected message |
| Persistent crash loop | Each app reopen reproduces crash without further attacker action |
| Data loss | Group history unrecoverable without reinstall or group deletion |

Severity: **P2 High** — persistent unavailability for all group members; secondary permanent data loss; requires only group membership.

## Key Takeaways

- **Participant field validation must be server-side.** Non-digit value should be rejected at ingestion, not passed to all recipients.
- **Persistent crash loops more severe than transient crashes.** Single malformed message surviving to local storage becomes DoS persisting across restarts.
- **Group-channel multiplier.** One member's message fan-out to all participants → single stanza scales to entire group.
- **Browser-based XMPP clients expose session keys in DevTools memory** — low barrier for interception and modification.
- **Recovery requiring reinstallation indicates missing safe-parse fallback.** Robust implementation skips unrenderable messages and logs warning rather than crashing.
