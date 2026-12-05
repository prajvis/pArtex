# Case Scope (startup hard gate; machine-checked by case_guard.py)

> MUST: create this file before ACT. No scope → you may only read docs/route; active actions against the target are forbidden.

- status: granted | pending | denied
- gate_mode: ask | act   (default: ask; `act` only when the skill was launched with --default-act)
- auth_basis: written_contract | bug_bounty_scope | ctf_public | own_system | lab_only | public_designated_test
- evidence_of_auth: {authorization letter path / "i'm working at this company" confirmation / platform scope link / "CTF public"}
- scope_targets: {domains and/or IP ranges and/or asset list, including exclusions}
- scope_exclusions: {explicitly forbidden targets/actions}
- depth: recon_only | poc_only | full_chain | lateral | persistence
- egress_policy: {egress restrictions}
- cleanup_policy: {cleanup requirements}
- blue_team_notified: yes | no
- data_handling: {sensitive-data handling}
