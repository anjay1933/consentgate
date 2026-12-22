// ConsentGate: one decision point before an agent acts on private data or money.
import { createGrant } from "./policy.js";
import { createAuditLog } from "./audit.js";
import { checkPlaceholders, containsRawSecret } from "./placeholders.js";

export function createGate() {
  const grants = new Map();
  const audit = createAuditLog();
  const users = new Set();
  function grant(cfg) {
    const g = createGrant(cfg);
    grants.set(cfg.agentDid, g);
    users.add(cfg.agentDid);
    audit.append({ type: "grant_created", agentDid: cfg.agentDid, actions: cfg.actions });
    return g.summary();
  }
  function act({ agentDid, action, url, amountUsd = 0, payload = "", grantedFields = [] }) {
    const g = grants.get(agentDid);
    if (!g) { audit.append({ type: "denied", agentDid, action, reason: "no_grant" }); return { allowed: false, reason: "no_grant" }; }
    if (containsRawSecret(payload)) { audit.append({ type: "denied", agentDid, action, reason: "raw_secret_in_payload" }); return { allowed: false, reason: "raw_secret_in_payload" }; }
    const ph = checkPlaceholders(payload, grantedFields);
    if (!ph.ok) { audit.append({ type: "denied", agentDid, action, reason: "placeholder_not_granted", denied: ph.denied }); return { allowed: false, reason: "placeholder_not_granted", denied: ph.denied }; }
    const verdict = g.record({ action, url, amountUsd });
    audit.append({ type: verdict.allowed ? "allowed" : "denied", agentDid, action, amountUsd, reason: verdict.reason || null, placeholders: ph.found });
    return verdict;
  }
  function revoke(agentDid) {
    const g = grants.get(agentDid);
    if (!g) return { revoked: false, reason: "no_grant" };
    const r = g.revoke();
    audit.append({ type: "grant_revoked", agentDid });
    return r;
  }
  // Traction dashboard: unique agent DIDs + decisions, the proof the
  // Terminal 3 grant asks for (credits consumed per unique DID + analytics).
  function dashboard() {
    const entries = audit.list();
    return {
      uniqueAgentDids: users.size,
      totalDecisions: entries.filter((e) => e.type === "allowed" || e.type === "denied").length,
      allowed: entries.filter((e) => e.type === "allowed").length,
      denied: entries.filter((e) => e.type === "denied").length,
      audit: audit.verify(),
      grants: [...grants.values()].map((g) => g.summary()),
    };
  }
  return { grant, act, revoke, dashboard, audit };
}
