// Terminal 3 (T3N) adapter. Uses the official @terminal3/t3n-sdk when a
// T3N_API_KEY is present (claim page: https://www.terminal3.io/claim-page).
// Without a key it reports "not_configured" honestly instead of faking a DID.
export async function connectT3n({ apiKey = process.env.T3N_API_KEY, env = process.env.T3N_ENV || "sandbox" } = {}) {
  if (!apiKey) return { status: "not_configured", hint: "Set T3N_API_KEY from the Terminal 3 claim page" };
  let sdk;
  try { sdk = await import("@terminal3/t3n-sdk"); }
  catch { return { status: "sdk_missing", hint: "npm install @terminal3/t3n-sdk" }; }
  const { T3nClient, setEnvironment, loadWasmComponent, resolveTrustAnchor, eth_get_address, metamask_sign, createEthAuthInput } = sdk;
  setEnvironment(env);
  const wasmComponent = await loadWasmComponent();
  const address = eth_get_address(apiKey);
  const client = new T3nClient({
    wasmComponent,
    trustAnchor: resolveTrustAnchor(env),
    handlers: { EthSign: metamask_sign(address, undefined, apiKey) },
  });
  await client.handshake();
  const did = await client.authenticate(createEthAuthInput(address));
  return { status: "connected", tenantDid: did.value, client };
}
