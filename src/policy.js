// ConsentGate policy engine: scoped delegation for AI agents.
// A grant names one agent DID, the actions it may take, per-action and total
// budget caps, an endpoint allowlist, and an expiry. Grants are revocable.
export function createGrant({ agentDid, actions = [], maxPerActionUsd, maxTotalUsd, ttlSeconds, allowedHosts = [], now = () => Date.now() } = {}) {
  if (!agentDid || typeof agentDid !== "string") throw new TypeError("agentDid required");
  for (const [n, v] of Object.entries({ maxPerActionUsd, maxTotalUsd, ttlSeconds }))
    if (!Number.isFinite(v) || v <= 0) throw new TypeError(`${n} must be positive`);
  const expiresAt = now() + ttlSeconds * 1000;
  let spent = 0, revoked = false;
  const ledger = [];
  function evaluate({ action, url, amountUsd = 0 }) {
    if (revoked) return { allowed: false, reason: "grant_revoked" };
    if (now() > expiresAt) return { allowed: false, reason: "grant_expired" };
    if (actions.length && !actions.includes(action)) return { allowed: false, reason: "action_not_delegated", action };
    if (url && allowedHosts.length) {
      let host; try { host = new URL(url).hostname; } catch { return { allowed: false, reason: "invalid_url" }; }
      if (!allowedHosts.includes(host)) return { allowed: false, reason: "endpoint_forbidden", host };
    }
    if (!Number.isFinite(amountUsd) || amountUsd < 0) return { allowed: false, reason: "invalid_amount" };
    if (amountUsd > maxPerActionUsd) return { allowed: false, reason: "per_action_limit_exceeded", limitUsd: maxPerActionUsd };
    if (spent + amountUsd > maxTotalUsd) return { allowed: false, reason: "total_limit_exceeded", remainingUsd: r6(maxTotalUsd - spent) };
    return { allowed: true, remainingUsd: r6(maxTotalUsd - spent - amountUsd) };
  }
  function record(req) {
    const v = evaluate(req);
    if (!v.allowed) return v;
    spent = r6(spent + (req.amountUsd || 0));
    const entry = { ...req, at: new Date(now()).toISOString() };
    ledger.push(entry);
    return { allowed: true, entry, spentUsd: spent, remainingUsd: r6(maxTotalUsd - spent) };
  }
  return {
    agentDid, evaluate, record,
    revoke: () => { revoked = true; return { revoked: true }; },
    summary: () => ({ agentDid, actions, maxPerActionUsd, maxTotalUsd, spentUsd: spent, remainingUsd: r6(maxTotalUsd - spent), expiresAt: new Date(expiresAt).toISOString(), revoked, calls: ledger.length, ledger: [...ledger] }),
  };
}
const r6 = (n) => Math.round(n * 1e6) / 1e6;
