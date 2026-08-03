# 05 — Rules card (PIN THIS)

These are the hard architectural constraints from the GungnirPT
specification §0. Generated code must obey all of them. They never
bend for convenience, for a demo, or to ship faster.

## The fourteen rules

1. All tool execution goes through the adapter interface. Never run
   tools on the host.
2. Scope is validated before every execution. Out-of-scope targets are
   blocked at the application level and at the network level.
3. R4 and R5 actions require an approved approval record before
   dispatch. No exceptions.
4. AI recommends. Humans approve. The worker executes. AI never
   executes dangerous actions.
5. Raw tool output is untrusted. It passes through the sanitizer
   before any AI context use.
6. AI output is a suggestion, not truth. It needs human verification
   before becoming a confirmed finding.
7. No recursive AI-on-AI reasoning without provenance labels on every
   artifact. Reasoning depth is capped at 2.
8. Every mutating action writes an audit-chain entry. The audit chain
   is append-only and tamper-evident.
9. Tool containers run non-root, drop all capabilities, are
   resource-limited, and have scoped egress only.
10. Internal service calls use the internal-secret header, never a
    user JWT.
11. Credentials are ephemeral. Credential values never appear in logs,
    audit records, or output.
12. Every artifact has a provenance record tracing origin from raw
    output to report.
13. Human verification state is tracked on every finding and evidence
    item.
14. Tool manifests are signed and image digests are pinned. Unsigned
    or mismatched manifests are rejected.

## Always-deny capabilities

These can never be unlocked, regardless of risk level or approval:

- Reading the host filesystem (`fs:read:host`)
- Persistent credentials (`cred:persist`)
- Unsafe code execution (`code:execute:unsafe`)

## Always-blocked operations

- Self-approval (a user approving their own request) — blocked in UI
  and at the API
- Mutating `audit_chain` rows after insert — DB trigger raises
- Mutating `policy_decisions` rows after insert — DB trigger raises
- Raw tool output injected directly into an AI prompt — sanitizer is
  not optional

## Risk taxonomy (deterministic, no runtime judgment)

| Level | Meaning | Approval | Default isolation profile |
|---|---|---|---|
| R0 | Informational | None | A |
| R1 | Passive recon | None | A |
| R2 | Active recon | Per engagement policy | B |
| R3 | Vulnerability analysis | Per engagement policy | B |
| R4 | Exploit validation | Required | C |
| R5 | High-risk / sensitive | Required, possibly dual | D |

Unknown actions default to R2 with a warning flag.

## If a generated change appears to require breaking one of these rules

Stop. The rule is the design. Fix the code, not the rule. If something
genuinely cannot be implemented within these constraints, the
constraint is correct and the feature is the thing that needs to be
re-thought.
