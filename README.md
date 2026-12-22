# ConsentGate

Scoped delegation, budget policy, and tamper-evident audit for AI agents —
built for the Terminal 3 Build+Scale Agent Micro Grant.

Agents should act on private data and money only inside a grant the owner
signed: one agent DID, named actions, per-action and total budget caps, an
endpoint allowlist, an expiry, and instant revocation. The agent only ever
sends `{{user.field}}` placeholders (the Terminal 3 model); real values are
substituted inside the T3 enclave, never in the agent's context or logs.
Every decision lands in a hash-chained audit log, and the dashboard reports
unique agent DIDs and decision counts — the traction proof the grant asks for.

## Run

```bash
npm test          # policy, placeholder, audit tests
npm run demo      # end-to-end scenario: grant, allow, deny, revoke, dashboard
npm start         # HTTP API on :8787  (/grant /act /revoke /dashboard)
```

## Terminal 3 integration

`src/t3n.js` connects with the official `@terminal3/t3n-sdk`: set
`T3N_API_KEY` (from the Terminal 3 claim page) and it authenticates to a
`did:t3n:` tenant DID on the sandbox network. Without a key it reports
`not_configured` honestly — no fake DID, no simulated traction.

Lineage: policy engine evolved from Tollgate (Kite x402 budget sessions,
13/13 tests) and OrbitGuard (Stellar policy vault, 9/9 tests).
