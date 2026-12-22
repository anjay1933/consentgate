import { createServer } from "node:http";
import { createGate } from "./gate.js";
const gate = createGate();
const send = (res, code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj, null, 2)); };
createServer(async (req, res) => {
  let body = ""; for await (const c of req) body += c;
  const json = body ? JSON.parse(body) : {};
  try {
    if (req.url === "/grant") return send(res, 200, gate.grant(json));
    if (req.url === "/act") { const v = gate.act(json); return send(res, v.allowed ? 200 : 403, v); }
    if (req.url === "/revoke") return send(res, 200, gate.revoke(json.agentDid));
    if (req.url === "/dashboard") return send(res, 200, gate.dashboard());
    return send(res, 404, { error: "not_found", routes: ["/grant", "/act", "/revoke", "/dashboard"] });
  } catch (e) { return send(res, 400, { error: String(e.message || e) }); }
}).listen(process.env.PORT || 8787, () => console.log("ConsentGate listening on", process.env.PORT || 8787));
