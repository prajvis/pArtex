# Missing Consent Enforcement on Role Assignment

Some platforms expose API endpoint that allows authenticated user with admin access to add arbitrary users to resource in privileged roles — without target user receiving or accepting invitation. Server performs role-granting action immediately, bypassing any invitation or consent flow that exists in UI. This is **missing authorization / consent bypass**, distinct from classic CSRF.

---

## Indicators

- Application has "invite user" or "add collaborator" feature with invitation/accept flow in UI
- Intercepting "invite" action reveals direct API call that adds user, rather than sending invitation token
- Calling addition endpoint directly (without invitation being sent or accepted) succeeds
- No server-side check that target user has accepted invitation before role is granted

---

## Exploitation Methodology

1. Navigate to role assignment or invitation feature and intercept outbound API request
2. Identify whether request sends invitation (which target must accept) or directly grants role
3. Replay direct addition call with arbitrary `user_id` — confirm target is added without any invitation
4. Verify by checking resource's member list or by logging in as target user

---

## Example

```javascript
new AsyncRequest('/media/manager/page_task_permissions/')
  .setData({
    action_type: 'ADD_PERSON',
    page_id: page,
    user_id: user,
    tasks: ['task']
  })
  .send()
```

Running while authenticated as resource admin adds `user_id` to specified role without any invitation sent or accepted.

---

## Key Takeaways

- **Invitation flows must be enforced server-side** — UI-only invitation steps are bypassable by calling underlying API directly
- **This is consent bypass, not classic CSRF** — attacker already holds admin access; vulnerability is that server performs privileged action granting roles to third parties without requiring third party's consent
- Related patterns: invitation flows bypassable by calling acceptance/addition endpoint directly; "add member" or "add collaborator" features where consent from recipient is expected but not enforced
