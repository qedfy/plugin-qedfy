/**
 * @qedfy/plugin-qedfy — ElizaOS plugin: pre-execution solvency check before an agent moves USDC on Base.
 *
 * Actions
 *  - QEDFY_STATUS           free   live node status (price, open/halted) via https://api.qedfy.com/v1/stats
 *  - QEDFY_MAX_SAFE_PAYOUT  free   largest payout that keeps the reserve above its floor (computed locally)
 *  - QEDFY_PREFLIGHT_CHECK  paid   0.25 USDC over x402 on Base → signed ALLOW/BLOCK verdict + 332-byte M4CALL01
 *                                  receipt, verified offline (Ed25519) before the result is returned.
 *                                  0.1.2: paid DIRECTLY to the enclave; the payment is signed ONCE and only ever re-sent
 *                                  (202 settling, 502/503/504, network) — never re-signed (no double payment).
 *
 * Non-custodial: the payer key stays in the agent's own settings (QEDFY_PAYER_PRIVATE_KEY, a separate small
 * fee wallet — never the treasury key). Fail-closed: any error means "do not execute the payout".
 */
import type { Action, ActionResult, HandlerCallback, IAgentRuntime, Memory, Plugin, State } from "@elizaos/core";
import { qedfyPaidCall } from "@qedfy/guard";
import { privateKeyToAccount } from "viem/accounts";
import { canonical, verifyReceipt, QEDFY_NODE_KEYS, sha256Hex, hexToBytes, type VerifyResult } from "./verify.js";

export { verifyReceipt, canonical, QEDFY_NODE_KEYS } from "./verify.js";

export const QEDFY_API_URL = "https://api.qedfy.com";
/** Paid calls go here by default: the enclave itself (the gateway may turn a pending payment into a generic 503). */
export const QEDFY_NODE_URL = "https://p8090.m357.opf-mainnet-rofl-35.rofl.app";
export const QEDFY_SAFE = "0x06ff39b10ac09d48f391aadec277b6e093676826";
export const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const BASE_NETWORK = "eip155:8453";
export const DEFAULT_MAX_PRICE_ATOMS = 250000n;
const UA = "qedfy-plugin-elizaos/0.1.2";

// ---------- amounts: decimal USDC strings → integer micro-USDC, no floats ----------
const MAX_ATOMS = BigInt(Number.MAX_SAFE_INTEGER);
export function usdcToAtoms(v: unknown, field: string): bigint {
  const s = String(v ?? "").trim().replace(/[\s_,]/g, "").replace(/usdc$/i, "");
  const m = /^(\d+)(?:\.(\d{0,6}))?$/.exec(s);
  if (!m) throw new Error(`${field}: expected a non-negative USDC amount with at most 6 decimals, got "${String(v)}"`);
  const atoms = BigInt(m[1]) * 1_000_000n + BigInt((m[2] ?? "").padEnd(6, "0") || "0");
  if (atoms > MAX_ATOMS) throw new Error(`${field}: amount too large`);
  return atoms;
}
export const atomsToUsdc = (a: bigint): string => {
  const s = a.toString().padStart(7, "0");
  return (s.slice(0, -6) + "." + s.slice(-6)).replace(/\.?0+$/, "") || "0";
};
export const maxSafePayoutAtoms = (reserve: bigint, floor: bigint): bigint => (reserve > floor ? reserve - floor : 0n);

/** Canonical request body for the node (same shape @qedfy/guard sends; positive scenario = outflow). */
export function buildCheckRequest(reserve: bigint, floor: bigint, payout: bigint): string {
  return canonical({ kind: "time_reserve_netting", graph: { unit: "USDC_micro", reserve: Number(reserve), floor: Number(floor), scenarios: [[Number(payout)]] } });
}

// ---------- settings ----------
type Getter = { getSetting?: (k: string) => unknown };
const setting = (rt: Getter | undefined, k: string): string | undefined => {
  const v = rt?.getSetting?.(k);
  if (v !== undefined && v !== null && String(v) !== "") return String(v);
  const env = (globalThis as any).process?.env?.[k];
  return env ? String(env) : undefined;
};
const apiUrl = (rt?: Getter) => (setting(rt, "QEDFY_API_URL") ?? QEDFY_API_URL).replace(/\/$/, "");
const payUrl = (rt?: Getter) => (setting(rt, "QEDFY_PAY_URL") ?? QEDFY_NODE_URL).replace(/\/$/, "");
const maxPrice = (rt?: Getter) => BigInt(setting(rt, "QEDFY_MAX_PRICE_ATOMS") ?? DEFAULT_MAX_PRICE_ATOMS.toString());

const b64json = (s: string) => {
  const t = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(t + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0))));
};

/** Read the 402 offer and refuse to pay anything but 0.25 USDC (or the configured cap) in USDC on Base to the QEDFY Safe. */
export async function checkOffer(url: string, body: string, cap: bigint, f: typeof fetch = fetch): Promise<{ ok: true; amount: bigint } | { ok: false; reason: string }> {
  const r = await f(url, { method: "POST", headers: { "content-type": "application/json", "user-agent": UA }, body });
  if (r.status !== 402) return { ok: false, reason: `expected HTTP 402 offer, got ${r.status}` };
  const h = r.headers.get("payment-required");
  if (!h) return { ok: false, reason: "offer has no PAYMENT-REQUIRED header" };
  const a = (b64json(h).accepts ?? [])[0] ?? {};
  if (a.network !== BASE_NETWORK) return { ok: false, reason: `unexpected network ${a.network}` };
  if (String(a.payTo).toLowerCase() !== QEDFY_SAFE) return { ok: false, reason: `unexpected payTo ${a.payTo}` };
  if (String(a.asset).toLowerCase() !== USDC_BASE) return { ok: false, reason: `unexpected asset ${a.asset}` };
  const amount = BigInt(a.amount ?? a.maxAmountRequired ?? -1);
  if (amount < 0n || amount > cap) return { ok: false, reason: `price ${amount} atoms exceeds cap ${cap}` };
  return { ok: true, amount };
}

export interface PreflightOutcome {
  verdict: "ALLOW" | "BLOCK" | "INVALID" | null;
  safeToExecute: boolean;
  receiptHex?: string;
  receiptSha256?: string | null;
  verification?: VerifyResult;
  tx?: string;
  paidAtoms?: string;
  reason?: string;
}

/**
 * The paid check. Exposed for use outside ElizaOS (scripts, tests). Never throws: errors come back as safeToExecute=false.
 * Money path (0.1.2): direct to the enclave (`payUrl`, default QEDFY_NODE_URL). The EIP-3009 authorization is signed
 * exactly ONCE; on 202 (settling), 502/503/504 or a network error the SAME payment-signature is re-sent for up to
 * `waitSec` seconds. A USDC nonce settles at most once, so a retry can never charge twice.
 */
export async function preflightCheck(opts: {
  reserveAtoms: bigint; floorAtoms: bigint; payoutAtoms: bigint; payerPrivateKey: `0x${string}`;
  payUrl?: string; maxPriceAtoms?: bigint; fetch?: typeof fetch; trustedKeys?: readonly string[]; waitSec?: number;
  /** @deprecated since 0.1.2 — only used for free reads; payments go to `payUrl`. */
  apiUrl?: string;
}): Promise<PreflightOutcome> {
  const f = opts.fetch ?? fetch;
  const node = (opts.payUrl ?? QEDFY_NODE_URL).replace(/\/v1\/call$/, "").replace(/\/$/, "");
  const url = node + "/v1/call";
  const cap = opts.maxPriceAtoms ?? DEFAULT_MAX_PRICE_ATOMS;
  const body = buildCheckRequest(opts.reserveAtoms, opts.floorAtoms, opts.payoutAtoms);
  let offer: Awaited<ReturnType<typeof checkOffer>>;
  try { offer = await checkOffer(url, body, cap, f); }
  catch (e) { return { verdict: null, safeToExecute: false, reason: "error before payment (nothing paid): " + String((e as Error)?.message ?? e) }; }
  if (!offer.ok) return { verdict: null, safeToExecute: false, reason: "offer rejected, nothing paid: " + offer.reason };
  const account = privateKeyToAccount(opts.payerPrivateKey);
  const keys = opts.trustedKeys ?? QEDFY_NODE_KEYS;
  let r: Awaited<ReturnType<typeof qedfyPaidCall>>;
  try {
    r = await qedfyPaidCall(body, { feePayer: account, maxPriceAtoms: Number(cap), nodeUrl: node, trustedKeys: keys, fetch: f, waitSec: opts.waitSec });
  } catch (e) {
    const m = String((e as Error)?.message ?? e);
    const before = /nothing charged|expected 402 offer/.test(m);
    return { verdict: null, safeToExecute: false, reason: before ? "offer rejected, nothing paid: " + m
      : "no valid receipt — the payment was signed ONCE and NOT re-signed; do NOT sign a new payment for this request (state may be settling): " + m };
  }
  const v = await verifyReceipt({ receipt_hex: r.receiptHex, request: body }, { trustedKeys: keys, expectedAmountAtoms: Number(offer.amount), expectedPayer: account.address });
  return {
    verdict: v.verdict, safeToExecute: v.valid && v.verdict === "ALLOW", receiptHex: r.receiptHex, receiptSha256: v.receiptSha256, verification: v,
    tx: r.tx ?? v.fields?.tx, paidAtoms: v.fields ? String(v.fields.amountAtoms) : undefined,
    reason: v.valid ? undefined : "receipt failed offline verification: " + v.reasons.join("; "),
  };
}

// ---------- ElizaOS glue ----------
type Params = Record<string, unknown>;
const paramsOf = (message: Memory, options?: unknown): Params => {
  const o = (options as { parameters?: Params } | undefined)?.parameters ?? (options as Params | undefined) ?? {};
  const c = ((message as any)?.content ?? {}) as Params;
  return { ...c, ...o };
};
const pick = (p: Params, ...keys: string[]) => keys.map((k) => p[k]).find((v) => v !== undefined && v !== null && v !== "");
const reply = async (cb: HandlerCallback | undefined, text: string, data: Record<string, unknown>) => { if (cb) await cb({ text, actions: [], ...({ data } as object) } as any); };

const usdParam = (name: string, description: string, example: string) => ({ name, description, required: true, schema: { type: "string" as const }, examples: [example] });

/** Verify the node-signed /v1/stats document (Ed25519 over sha256(canonical({domain, node_pubkey, stats}))). */
export async function verifyStats(j: any, trustedKeys: readonly string[] = QEDFY_NODE_KEYS): Promise<boolean> {
  try {
    if (!j || !trustedKeys.includes(j.node_pubkey)) return false;
    const h = await sha256Hex(canonical({ domain: "QEDFY-P1-STATS-v1", node_pubkey: j.node_pubkey, stats: j.stats }));
    if (h !== j.signed_sha256) return false;
    const k = await crypto.subtle.importKey("raw", hexToBytes(j.node_pubkey) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, hexToBytes(j.signature) as BufferSource, hexToBytes(h) as BufferSource);
  } catch { return false; }
}

export const qedfyStatusAction: Action = {
  name: "QEDFY_STATUS",
  similes: ["QEDFY_HEALTH", "CHECK_QEDFY_NODE"],
  description: "Free. Shows whether the QEDFY pre-execution verification service on Base is live, its price (0.25 USDC) and the issuer key.",
  validate: async () => true,
  handler: async (runtime: IAgentRuntime, message: Memory, _s?: State, _o?: unknown, callback?: HandlerCallback): Promise<ActionResult> => {
    try {
      const r = await fetch(apiUrl(runtime as Getter) + "/v1/stats", { headers: { "user-agent": UA } });
      const j: any = await r.json();
      const sig = await verifyStats(j);
      const s = j?.stats ?? {};
      const open = sig && !!s.p1_enabled && !s.halted;
      const keyOk = sig;
      const data = { open, halted: !!s.halted, priceUsdc: s.price_atoms !== undefined ? atomsToUsdc(BigInt(s.price_atoms)) : null, signatureVerified: sig, network: BASE_NETWORK, issuer: QEDFY_NODE_KEYS[0] };
      const text = !sig ? "QEDFY stats signature did NOT verify against the pinned issuer key — treat the service as unavailable."
        : `QEDFY node ${open ? "is open for checks" : "is not accepting checks right now"}; price ${data.priceUsdc ?? "?"} USDC on Base; stats signed by the pinned issuer key.`;
      await reply(callback, text, data);
      return { success: r.ok && keyOk, text, data } as ActionResult;
    } catch (e) {
      const text = "QEDFY status unavailable: " + String((e as Error).message);
      await reply(callback, text, {});
      return { success: false, text } as ActionResult;
    }
  },
  examples: [[{ name: "{{user}}", content: { text: "Is the QEDFY check service up?" } }, { name: "{{agent}}", content: { text: "QEDFY node is open; price 0.25 USDC.", actions: ["QEDFY_STATUS"] } }]] as any,
} as Action;

export const qedfyMaxSafePayoutAction: Action = {
  name: "QEDFY_MAX_SAFE_PAYOUT",
  similes: ["MAX_SAFE_PAYOUT", "SAFE_PAYOUT_LIMIT"],
  description: "Free, local, no payment. The largest single USDC payout that keeps the treasury reserve at or above its floor.",
  parameters: [usdParam("reserve_usdc", "Current treasury USDC balance", "1000"), usdParam("floor_usdc", "Minimum USDC that must remain", "200")],
  validate: async () => true,
  handler: async (_rt: IAgentRuntime, message: Memory, _s?: State, options?: unknown, callback?: HandlerCallback): Promise<ActionResult> => {
    try {
      const p = paramsOf(message, options);
      const reserve = usdcToAtoms(pick(p, "reserve_usdc", "reserve"), "reserve_usdc");
      const floor = usdcToAtoms(pick(p, "floor_usdc", "floor"), "floor_usdc");
      const max = maxSafePayoutAtoms(reserve, floor);
      const text = `Largest payout that keeps the floor: ${atomsToUsdc(max)} USDC (local arithmetic, not a signed verdict).`;
      const data = { maxSafePayoutUsdc: atomsToUsdc(max), maxSafePayoutAtoms: max.toString() };
      await reply(callback, text, data);
      return { success: true, text, data } as ActionResult;
    } catch (e) {
      const text = String((e as Error).message);
      await reply(callback, text, {});
      return { success: false, text } as ActionResult;
    }
  },
  examples: [[{ name: "{{user}}", content: { text: "Treasury has 1000 USDC, floor 200 — how much can I pay out?" } }, { name: "{{agent}}", content: { text: "Largest payout that keeps the floor: 800 USDC.", actions: ["QEDFY_MAX_SAFE_PAYOUT"] } }]] as any,
} as Action;

export const qedfyPreflightCheckAction: Action = {
  name: "QEDFY_PREFLIGHT_CHECK",
  similes: ["QEDFY_CHECK", "SOLVENCY_CHECK_BEFORE_PAYOUT", "PRE_EXECUTION_CHECK"],
  description:
    "Paid (0.25 USDC on Base via x402, from the separate fee wallet in QEDFY_PAYER_PRIVATE_KEY). Before a USDC payout, get a signed ALLOW/BLOCK verdict that the treasury stays above its floor, " +
    "with a 332-byte Ed25519 receipt verified offline. BLOCK or any error means: do NOT execute the payout.",
  parameters: [
    usdParam("reserve_usdc", "Current treasury USDC balance", "100000"),
    usdParam("floor_usdc", "Minimum USDC that must remain after the payout", "20000"),
    usdParam("payout_usdc", "The payout amount the agent intends to send", "90000"),
  ],
  validate: async (runtime: IAgentRuntime) => !!setting(runtime as Getter, "QEDFY_PAYER_PRIVATE_KEY"),
  handler: async (runtime: IAgentRuntime, message: Memory, _s?: State, options?: unknown, callback?: HandlerCallback): Promise<ActionResult> => {
    let outcome: PreflightOutcome;
    try {
      const key = setting(runtime as Getter, "QEDFY_PAYER_PRIVATE_KEY");
      if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error("QEDFY_PAYER_PRIVATE_KEY is not set (0x + 64 hex) — use a separate small fee wallet, never the treasury key");
      const p = paramsOf(message, options);
      outcome = await preflightCheck({
        reserveAtoms: usdcToAtoms(pick(p, "reserve_usdc", "reserve"), "reserve_usdc"),
        floorAtoms: usdcToAtoms(pick(p, "floor_usdc", "floor"), "floor_usdc"),
        payoutAtoms: usdcToAtoms(pick(p, "payout_usdc", "payout", "amount_usdc"), "payout_usdc"),
        payerPrivateKey: key as `0x${string}`, payUrl: payUrl(runtime as Getter), maxPriceAtoms: maxPrice(runtime as Getter),
      });
    } catch (e) {
      outcome = { verdict: null, safeToExecute: false, reason: String((e as Error).message) };
    }
    const text = outcome.safeToExecute
      ? `QEDFY verdict ALLOW (receipt ${outcome.receiptSha256?.slice(0, 16)}…, verified offline). The payout keeps the floor.`
      : outcome.verdict === "BLOCK"
        ? `QEDFY verdict BLOCK (receipt ${outcome.receiptSha256?.slice(0, 16)}…). Do NOT execute this payout.`
        : `QEDFY check did not produce a valid ALLOW — do NOT execute the payout. ${outcome.reason ?? ""}`.trim();
    const data = { verdict: outcome.verdict, safeToExecute: outcome.safeToExecute, receiptSha256: outcome.receiptSha256, receiptHex: outcome.receiptHex, tx: outcome.tx, reason: outcome.reason };
    await reply(callback, text, data);
    return { success: outcome.verdict !== null && !!outcome.verification?.valid, text, data } as ActionResult;
  },
  examples: [[{ name: "{{user}}", content: { text: "Before sending 90,000 USDC, check that the 100,000 USDC treasury stays above 20,000." } }, { name: "{{agent}}", content: { text: "QEDFY verdict BLOCK. Do NOT execute this payout.", actions: ["QEDFY_PREFLIGHT_CHECK"] } }]] as any,
} as Action;

export const qedfyPlugin: Plugin = {
  name: "qedfy",
  description: "Pre-execution solvency check for agent payouts on Base: signed ALLOW/BLOCK verdict (Intel TDX, Ed25519 M4CALL01) for 0.25 USDC over x402. Non-custodial, fail-closed.",
  actions: [qedfyStatusAction, qedfyMaxSafePayoutAction, qedfyPreflightCheckAction],
} as Plugin;

export default qedfyPlugin;
