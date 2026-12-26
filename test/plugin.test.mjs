// Tests for @qedfy/plugin-qedfy: real receipts, real x402 clients, the real QEDFY gateway code, a strict enclave mock.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto as wc, generateKeyPairSync, sign as edSign, createHash } from "node:crypto";
import { recoverTypedDataAddress } from "viem";
import { generatePrivateKey } from "viem/accounts";
import plugin, { verifyStats, usdcToAtoms, atomsToUsdc, buildCheckRequest, preflightCheck, verifyReceipt, qedfyPlugin } from "../dist/index.js";

const GATEWAY = process.env.QEDFY_GATEWAY_MAIN; // path to the live gateway main.js (strike4_2 fix)
const fx1 = JSON.parse(readFileSync(new URL("./fixtures/01.json", import.meta.url)));
const fx2 = JSON.parse(readFileSync(new URL("./fixtures/02.json", import.meta.url)));
const SAFE = "0x06ff39b10ac09d48f391aadec277b6e093676826", USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

test("real live receipts (Base mainnet, 23.12) verify offline against the pinned issuer key", async () => {
  const v1 = await verifyReceipt({ receipt_hex: fx1.receipt_hex, request: fx1.request });
  assert.equal(v1.valid, true, v1.reasons.join(";")); assert.equal(v1.verdict, fx1.verdict); assert.equal(v1.receiptSha256, fx1.receipt_sha256);
  const v1r = await verifyReceipt({ receipt_hex: fx1.receipt_hex, request: fx1.request }, { expectedAmountAtoms: 250000, expectedPayer: fx1.payer });
  assert.equal(v1r.valid, true, v1r.reasons.join(";")); assert.equal(v1r.requestMatches, true);
  assert.equal((await verifyReceipt({ receipt_hex: fx1.receipt_hex }, { expectedPayer: "0x" + "12".repeat(20) })).valid, false, "foreign payer rejected");
  const v2 = await verifyReceipt({ receipt_hex: fx2.receipt_hex });
  assert.equal(v2.valid, true, v2.reasons.join(";"));
  const bad = fx1.receipt_hex.slice(0, -2) + (fx1.receipt_hex.endsWith("00") ? "01" : "00");
  assert.equal((await verifyReceipt({ receipt_hex: bad })).valid, false);
  assert.equal((await verifyReceipt({ receipt_hex: fx1.receipt_hex, request: fx1.request + " " })).valid, false);
});

test("USDC amounts: decimals → integer atoms, no floats", () => {
  assert.equal(usdcToAtoms("90000", "x"), 90000000000n);
  assert.equal(usdcToAtoms("0.25", "x"), 250000n);
  assert.equal(usdcToAtoms("1,234.5 USDC", "x"), 1234500000n);
  assert.throws(() => usdcToAtoms("-1", "x")); assert.throws(() => usdcToAtoms("0.0000001", "x")); assert.throws(() => usdcToAtoms("abc", "x"));
  assert.equal(atomsToUsdc(250000n), "0.25"); assert.equal(atomsToUsdc(80000000000n), "80000");
  assert.equal(buildCheckRequest(100000000000n, 20000000000n, 90000000000n),
    '{"graph":{"floor":20000000000,"reserve":100000000000,"scenarios":[[90000000000]],"unit":"USDC_micro"},"kind":"time_reserve_netting"}');
});

test("plugin shape: 3 actions, paid action only valid with a payer key", async () => {
  assert.equal(plugin, qedfyPlugin);
  assert.deepEqual(plugin.actions.map((a) => a.name), ["QEDFY_STATUS", "QEDFY_MAX_SAFE_PAYOUT", "QEDFY_PREFLIGHT_CHECK"]);
  const pre = plugin.actions[2];
  assert.equal(await pre.validate({ getSetting: () => undefined }, {}), false);
  assert.equal(await pre.validate({ getSetting: (k) => (k === "QEDFY_PAYER_PRIVATE_KEY" ? "0x" + "1".repeat(64) : undefined) }, {}), true);
  const max = plugin.actions[1];
  const out = []; const r = await max.handler({}, { content: {} }, undefined, { parameters: { reserve_usdc: "1000", floor_usdc: "200" } }, async (c) => (out.push(c), []));
  assert.equal(r.success, true); assert.equal(r.data.maxSafePayoutUsdc, "800"); assert.match(out[0].text, /800 USDC/);
});

// ---------- end-to-end: plugin → real @x402 client → real gateway code → strict enclave mock issuing signed receipts ----------
const { privateKey: edPriv, publicKey: edPub } = generateKeyPairSync("ed25519");
const TEST_KEY = edPub.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const sha = (s) => createHash("sha256").update(s).digest();
function receipt(reqText, verdict, payer, amount) {
  const f = Buffer.alloc(332);
  f.write("M4-CALL-v1", 0, "ascii"); f.writeBigUInt64BE(8453n, 16);
  sha(reqText).copy(f, 56); sha(JSON.stringify({ verdict })).copy(f, 88);
  Buffer.from(payer.slice(2), "hex").copy(f, 120); Buffer.alloc(32, 0xab).copy(f, 140);
  f.writeBigUInt64BE(75488693n, 172); Buffer.alloc(32, 0xcd).copy(f, 180); f.writeBigUInt64BE(BigInt(amount), 212);
  f.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)), 220); f[228] = 1; f[229] = verdict === "ALLOW" ? 1 : 2;
  edSign(null, f.subarray(0, 268), edPriv).copy(f, 268);
  return f.toString("hex");
}
const EXPECT = { scheme: "exact", network: "eip155:8453", amount: "250000", payTo: SAFE, asset: USDC, maxTimeoutSeconds: 300, extra: { name: "USD Coin", version: "2" } };
const OFFER = { x402Version: 2, error: "PAYMENT-SIGNATURE header is required", resource: { url: "https://p8090.m357.opf-mainnet-rofl-35.rofl.app/v1/call", description: "QEDFY", mimeType: "application/json" }, accepts: [EXPECT], extensions: { "payment-identifier": { info: { required: true } } } };
const DOMAIN = { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" };
const TYPES = { TransferWithAuthorization: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }] };
let enclaveMode = "ok"; const seen = { paidCalls: 0, unpaidCalls: 0 };

async function setupGateway() {
  const M = await import(GATEWAY);
  M.__setUpstreamForTest(async (url, init) => {
    const body = new TextDecoder().decode(init.body);
    const ps = init.headers["payment-signature"];
    const offer402 = () => new Response(JSON.stringify(OFFER), { status: 402, headers: { "content-type": "application/json", "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(enclaveMode === "badPayTo" ? { ...OFFER, accepts: [{ ...EXPECT, payTo: "0x" + "99".repeat(20) }] } : enclaveMode === "expensive" ? { ...OFFER, accepts: [{ ...EXPECT, amount: "5000000" }] } : OFFER)).toString("base64") } });
    if (!ps) { seen.unpaidCalls++; return offer402(); }
    seen.paidCalls++;
    if (enclaveMode === "busy") return new Response(JSON.stringify({ status: "Busy", reason: "gas reserve" }), { status: 503, headers: { "content-type": "application/json" } });
    const p = JSON.parse(Buffer.from(ps, "base64").toString());
    for (const k of ["scheme", "network", "amount", "payTo"]) assert.equal(p.accepted[k], EXPECT[k], "accepted." + k);
    const au = p.payload.authorization;
    const signer = (await recoverTypedDataAddress({ domain: DOMAIN, types: TYPES, primaryType: "TransferWithAuthorization", message: { from: au.from, to: au.to, value: BigInt(au.value), validAfter: BigInt(au.validAfter), validBefore: BigInt(au.validBefore), nonce: au.nonce }, signature: p.payload.signature })).toLowerCase();
    assert.equal(signer, au.from.toLowerCase(), "EIP-3009 signer");
    const g = JSON.parse(body).graph;
    const verdict = g.reserve - g.scenarios[0][0] >= g.floor ? "ALLOW" : "BLOCK";
    let hex = receipt(body, verdict, au.from.toLowerCase(), 250000);
    if (enclaveMode === "tampered") hex = hex.slice(0, 600) + (hex[600] === "0" ? "1" : "0") + hex.slice(601);
    return new Response(JSON.stringify({ result: { verdict }, m4call01: hex }), { status: 200, headers: { "content-type": "application/json", "PAYMENT-RESPONSE": Buffer.from(JSON.stringify({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453" })).toString("base64") } });
  });
  return (input, init) => M.handler(new Request(input, init));
}

test("E2E BLOCK: 90k payout from 100k with 20k floor → signed BLOCK, verified offline, safeToExecute=false", { skip: !GATEWAY }, async () => {
  const f = await setupGateway(); enclaveMode = "ok";
  const r = await preflightCheck({ reserveAtoms: 100000000000n, floorAtoms: 20000000000n, payoutAtoms: 90000000000n, payerPrivateKey: generatePrivateKey(), fetch: f, trustedKeys: [TEST_KEY] });
  assert.equal(r.verdict, "BLOCK"); assert.equal(r.safeToExecute, false); assert.equal(r.verification.valid, true, r.reason);
  assert.equal(r.verification.requestMatches, true); assert.equal(r.tx, "0x" + "ab".repeat(32)); assert.equal(r.paidAtoms, "250000");
});

test("E2E ALLOW: 50k payout → ALLOW, safeToExecute=true", { skip: !GATEWAY }, async () => {
  const f = await setupGateway(); enclaveMode = "ok";
  const r = await preflightCheck({ reserveAtoms: 100000000000n, floorAtoms: 20000000000n, payoutAtoms: 50000000000n, payerPrivateKey: generatePrivateKey(), fetch: f, trustedKeys: [TEST_KEY] });
  assert.equal(r.verdict, "ALLOW"); assert.equal(r.safeToExecute, true);
});

test("fail-closed: hostile offer (wrong payTo / network / asset / price above cap) → refuses BEFORE signing any payment", async () => {
  for (const bad of [{ payTo: "0x" + "99".repeat(20) }, { network: "eip155:1" }, { asset: "0x" + "11".repeat(20) }, { amount: "5000000" }]) {
    let paidHeaderSeen = false;
    const f = async (input, init) => {
      if (new Headers(init?.headers).get("payment-signature") || new Headers(init?.headers).get("x-payment")) paidHeaderSeen = true;
      return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": Buffer.from(JSON.stringify({ ...OFFER, accepts: [{ ...EXPECT, ...bad }] })).toString("base64") } });
    };
    const r = await preflightCheck({ reserveAtoms: 1000000n, floorAtoms: 0n, payoutAtoms: 1n, payerPrivateKey: generatePrivateKey(), fetch: f });
    assert.equal(r.safeToExecute, false); assert.match(r.reason, /offer rejected, nothing paid/, JSON.stringify(bad)); assert.equal(paidHeaderSeen, false, JSON.stringify(bad));
  }
});

test("E2E fail-closed through the real gateway: price above cap is refused before payment", { skip: !GATEWAY }, async () => {
  const f = await setupGateway(); enclaveMode = "expensive"; const before = seen.paidCalls;
  const r = await preflightCheck({ reserveAtoms: 1000000n, floorAtoms: 0n, payoutAtoms: 1n, payerPrivateKey: generatePrivateKey(), fetch: f, trustedKeys: [TEST_KEY] });
  assert.equal(r.safeToExecute, false); assert.match(r.reason, /exceeds cap/); assert.equal(seen.paidCalls, before); enclaveMode = "ok";
});

test("E2E fail-closed: tampered receipt → not ALLOW; enclave busy after payment → 'do NOT sign a new payment'", { skip: !GATEWAY }, async () => {
  const f = await setupGateway();
  enclaveMode = "tampered";
  let r = await preflightCheck({ reserveAtoms: 100000000000n, floorAtoms: 0n, payoutAtoms: 1n, payerPrivateKey: generatePrivateKey(), fetch: f, trustedKeys: [TEST_KEY] });
  assert.equal(r.safeToExecute, false); assert.match(r.reason, /offline verification/);
  enclaveMode = "busy";
  r = await preflightCheck({ reserveAtoms: 100000000000n, floorAtoms: 0n, payoutAtoms: 1n, payerPrivateKey: generatePrivateKey(), fetch: f, trustedKeys: [TEST_KEY] });
  assert.equal(r.safeToExecute, false); assert.match(r.reason, /HTTP 503.*do NOT sign a new payment/);
  enclaveMode = "ok";
});

test("E2E through the ElizaOS action handler (settings via runtime.getSetting, params via options.parameters)", { skip: !GATEWAY }, async () => {
  const f = await setupGateway(); enclaveMode = "ok";
  const realFetch = globalThis.fetch; globalThis.fetch = f;
  try {
    // the action uses the pinned production key, so a test-key receipt must come back as NOT verified → fail-closed
    const rt = { getSetting: (k) => ({ QEDFY_PAYER_PRIVATE_KEY: generatePrivateKey() })[k] };
    const out = [];
    const r = await plugin.actions[2].handler(rt, { content: {} }, undefined, { parameters: { reserve_usdc: "100000", floor_usdc: "20000", payout_usdc: "50000" } }, async (c) => (out.push(c), []));
    assert.equal(r.data.safeToExecute, false, "receipt signed by an unknown key must never yield ALLOW");
    assert.match(out[0].text, /do NOT execute/);
    const r2 = await plugin.actions[2].handler({ getSetting: () => undefined }, { content: {} }, undefined, { parameters: {} });
    assert.equal(r2.data.safeToExecute, false); assert.match(r2.text, /QEDFY_PAYER_PRIVATE_KEY is not set/);
  } finally { globalThis.fetch = realFetch; }
});

test("signed /v1/stats: valid signature accepted, tampered stats or foreign key rejected", async () => {
  const { canonical } = await import("../dist/verify.js");
  const stats = { halted: false, p1_enabled: true, price_atoms: 250000, paid: 3 };
  const h = createHash("sha256").update(canonical({ domain: "QEDFY-P1-STATS-v1", node_pubkey: TEST_KEY, stats })).digest();
  const doc = { node_pubkey: TEST_KEY, stats, signed_sha256: h.toString("hex"), signature: edSign(null, h, edPriv).toString("hex") };
  assert.equal(await verifyStats(doc, [TEST_KEY]), true);
  assert.equal(await verifyStats({ ...doc, stats: { ...stats, halted: true } }, [TEST_KEY]), false);
  assert.equal(await verifyStats(doc), false, "not the pinned production key");
});
