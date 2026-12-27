# API reference — @qedfy/plugin-qedfy

Generated from the published type declarations / source. Every exported symbol is listed with its signature and doc comment.

## `index.ts`

### `re-exports`

```ts
export { verifyReceipt, canonical, QEDFY_NODE_KEYS } from "./verify.js";
```

### `QEDFY_API_URL`

```ts
export const QEDFY_API_URL = "https://api.qedfy.com";
```

### `QEDFY_NODE_URL`

Paid calls go here by default: the enclave itself (the gateway may turn a pending payment into a generic 503).

```ts
export const QEDFY_NODE_URL = "https://p8090.m357.opf-mainnet-rofl-35.rofl.app";
```

### `QEDFY_SAFE`

```ts
export const QEDFY_SAFE = "0x06ff39b10ac09d48f391aadec277b6e093676826";
```

### `USDC_BASE`

```ts
export const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
```

### `BASE_NETWORK`

```ts
export const BASE_NETWORK = "eip155:8453";
```

### `DEFAULT_MAX_PRICE_ATOMS`

```ts
export const DEFAULT_MAX_PRICE_ATOMS = 250000n;
```

### `usdcToAtoms`

```ts
export function usdcToAtoms(v: unknown, field: string): bigint { … }
```

### `atomsToUsdc`

```ts
export const atomsToUsdc = (a: bigint): string => {
```

### `maxSafePayoutAtoms`

```ts
export const maxSafePayoutAtoms = (reserve: bigint, floor: bigint): bigint => (reserve > floor ? reserve - floor : 0n);
```

### `buildCheckRequest`

Canonical request body for the node (same shape @qedfy/guard sends; positive scenario = outflow).

```ts
export function buildCheckRequest(reserve: bigint, floor: bigint, payout: bigint): string { … }
```

### `checkOffer`

Read the 402 offer and refuse to pay anything but 0.25 USDC (or the configured cap) in USDC on Base to the QEDFY Safe.

```ts
export async function checkOffer(url: string, body: string, cap: bigint, f: typeof fetch = fetch): Promise< { … }
```

### `PreflightOutcome`

```ts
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
```

### `preflightCheck`

The paid check. Exposed for use outside ElizaOS (scripts, tests). Never throws: errors come back as safeToExecute=false. Money path (0.1.2): direct to the enclave (`payUrl`, default QEDFY_NODE_URL). The EIP-3009 authorization is signed exactly ONCE; on 202 (settling), 502/503/504 or a network error the SAME payment-signature is re-sent for up to `waitSec` seconds. A USDC nonce settles at most once, so a retry can never charge twice.

```ts
export async function preflightCheck(opts: {
  reserveAtoms: bigint; floorAtoms: bigint; payoutAtoms: bigint; payerPrivateKey: `0x${string}`;
  payUrl?: string; maxPriceAtoms?: bigint; fetch?: typeof fetch; trustedKeys?: readonly string[]; waitSec?: number;
  /** @deprecated since 0.1.2 — only used for free reads; payments go to `payUrl`. */
  apiUrl?: string;
}): Promise<PreflightOutcome> { … }
```

### `verifyStats`

Verify the node-signed /v1/stats document (Ed25519 over sha256(canonical({domain, node_pubkey, stats}))).

```ts
export async function verifyStats(j: any, trustedKeys: readonly string[] = QEDFY_NODE_KEYS): Promise<boolean> { … }
```

### `qedfyStatusAction`

Free. Shows whether the QEDFY pre-execution verification service on Base is live, its price (0.25 USDC) and the issuer key.

```ts
export const qedfyStatusAction: Action  // name: QEDFY_STATUS
```

### `qedfyMaxSafePayoutAction`

Free, local, no payment. The largest single USDC payout that keeps the treasury reserve at or above its floor.

```ts
export const qedfyMaxSafePayoutAction: Action  // name: QEDFY_MAX_SAFE_PAYOUT
```

### `qedfyPreflightCheckAction`

Paid (0.25 USDC on Base via x402, from the separate fee wallet in QEDFY_PAYER_PRIVATE_KEY). Before a USDC payout, get a signed ALLOW/BLOCK verdict that the treasury stays above its floor, 

```ts
export const qedfyPreflightCheckAction: Action  // name: QEDFY_PREFLIGHT_CHECK
```

### `qedfyPlugin`

Pre-execution solvency check for agent payouts on Base: signed ALLOW/BLOCK verdict (Intel TDX, Ed25519 M4CALL01) for 0.25 USDC over x402. Non-custodial, fail-closed.

```ts
export const qedfyPlugin: Plugin  // name: qedfy
```

### `default export`

```ts
export default qedfyPlugin;
```
