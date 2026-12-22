import { test } from "node:test";
import assert from "node:assert/strict";
import { createGate } from "../src/gate.js";
import { createAuditLog } from "../src/audit.js";
import { checkPlaceholders, containsRawSecret } from "../src/placeholders.js";

const cfg = { agentDid: "did:t3n:a1", actions: ["pay_api"], maxPerActionUsd: 2, maxTotalUsd: 3, ttlSeconds: 600, allowedHosts: ["api.example.com"] };

test("grant then allowed action records spend", () => {
  const g = createGate(); g.grant(cfg);
  const v = g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 1.5 });
  assert.equal(v.allowed, true); assert.equal(v.remainingUsd, 1.5);
});
test("no grant denied", () => {
  const g = createGate();
  assert.equal(g.act({ agentDid: "did:t3n:none", action: "pay_api" }).reason, "no_grant");
});
test("undelegated action denied", () => {
  const g = createGate(); g.grant(cfg);
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "wire_money" }).reason, "action_not_delegated");
});
test("host allowlist enforced", () => {
  const g = createGate(); g.grant(cfg);
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://evil.net/x", amountUsd: 1 }).reason, "endpoint_forbidden");
});
test("per-action and total caps enforced", () => {
  const g = createGate(); g.grant(cfg);
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 2.5 }).reason, "per_action_limit_exceeded");
  g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 2 });
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 2 }).reason, "total_limit_exceeded");
});
test("revoke blocks further actions", () => {
  const g = createGate(); g.grant(cfg); g.revoke(cfg.agentDid);
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 1 }).reason, "grant_revoked");
});
test("placeholder must be granted", () => {
  const g = createGate(); g.grant(cfg);
  const v = g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 1, payload: "{{user.passport_no}}", grantedFields: [] });
  assert.equal(v.reason, "placeholder_not_granted");
  assert.deepEqual(checkPlaceholders("{{user.a}} {{user.b}}", ["user.a"]).denied, ["user.b"]);
});
test("raw secret payload rejected", () => {
  const g = createGate(); g.grant(cfg);
  assert.equal(containsRawSecret("key sk-1234567890abcdefghij"), true);
  assert.equal(g.act({ agentDid: cfg.agentDid, action: "pay_api", payload: "sk-1234567890abcdefghij" }).reason, "raw_secret_in_payload");
});
test("audit chain verifies and dashboard counts unique DIDs", () => {
  const g = createGate(); g.grant(cfg);
  g.act({ agentDid: cfg.agentDid, action: "pay_api", url: "https://api.example.com/x", amountUsd: 1 });
  const d = g.dashboard();
  assert.equal(d.uniqueAgentDids, 1); assert.equal(d.allowed, 1); assert.equal(d.audit.ok, true);
  const log = createAuditLog(); log.append({ a: 1 }); log.append({ b: 2 });
  assert.equal(log.verify().ok, true);
});
