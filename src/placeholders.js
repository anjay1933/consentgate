// Placeholder discipline (Terminal 3 model): the agent only ever sends
// {{user.field}} placeholders, never raw private values. ConsentGate checks
// that every placeholder is covered by the owner's delegation grant before
// the request may leave; real substitution happens inside the T3 enclave.
const RE = /\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}/g;
export function extractPlaceholders(text) {
  return [...String(text).matchAll(RE)].map((m) => m[1]);
}
export function checkPlaceholders(text, grantedFields = []) {
  const found = extractPlaceholders(text);
  const denied = found.filter((f) => !grantedFields.includes(f));
  return { ok: denied.length === 0, found, denied };
}
// Reject payloads that look like they carry raw secrets instead of placeholders.
export function containsRawSecret(text) {
  const s = String(text);
  return /-----BEGIN|sk-[A-Za-z0-9]{20,}|0x[0-9a-fA-F]{64}\b/.test(s);
}
