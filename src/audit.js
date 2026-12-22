// Tamper-evident audit log: hash-chained entries. Any edit breaks the chain.
import { createHash } from "node:crypto";
export function createAuditLog() {
  const entries = [];
  let head = "GENESIS";
  function append(event) {
    const body = { seq: entries.length + 1, at: new Date().toISOString(), prev: head, ...event };
    const hash = createHash("sha256").update(JSON.stringify(body)).digest("hex");
    const entry = { ...body, hash };
    entries.push(entry); head = hash;
    return entry;
  }
  function verify() {
    let prev = "GENESIS";
    for (const e of entries) {
      const { hash, ...body } = e;
      if (body.prev !== prev) return { ok: false, at: e.seq, reason: "prev_mismatch" };
      if (createHash("sha256").update(JSON.stringify(body)).digest("hex") !== hash)
        return { ok: false, at: e.seq, reason: "hash_mismatch" };
      prev = hash;
    }
    return { ok: true, entries: entries.length, head };
  }
  return { append, verify, list: () => [...entries] };
}
