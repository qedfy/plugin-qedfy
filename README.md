# @qedfy/plugin-qedfy

[![npm](https://img.shields.io/npm/v/@qedfy/plugin-qedfy)](https://www.npmjs.com/package/@qedfy/plugin-qedfy) [![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/qedfy/plugin-qedfy) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/qedfy/plugin-qedfy/badge)](https://scorecard.dev/viewer/?uri=github.com/qedfy/plugin-qedfy)

⭐ **If QEDFY is useful to you, please star this repository** — it helps other agent builders find it. Try a receipt check in your browser: https://qedfy.com/verify.html

ElizaOS plugin: before your agent sends a USDC payout on Base, get a **signed ALLOW/BLOCK verdict** that the treasury stays at or above its floor.

- Verdict computed inside an Intel TDX enclave (Oasis ROFL), signed with Ed25519 as a 332-byte **M4CALL01** receipt.
- The plugin **verifies the receipt offline** (pinned issuer key, request hash, payer, amount) before it reports anything.
- Price: **0.25 USDC per check**, paid over [x402](https://x402.org) on Base from a separate small fee wallet. No account, no API key, no KYC.
- Non-custodial and **fail-closed**: BLOCK, an unverifiable receipt or any error → `safeToExecute: false`.

## Install

```bash
npm i @qedfy/plugin-qedfy
```

```ts
import qedfyPlugin from "@qedfy/plugin-qedfy";

export const character = {
  name: "Treasurer",
  plugins: [qedfyPlugin],
  settings: { secrets: { QEDFY_PAYER_PRIVATE_KEY: process.env.QEDFY_PAYER_PRIVATE_KEY } },
};
```

## Actions

| Action | Cost | What it does |
|---|---|---|
| `QEDFY_STATUS` | free | Is the service open, current price; the stats document is signature-checked against the pinned key. |
| `QEDFY_MAX_SAFE_PAYOUT` | free | Largest payout that keeps `reserve − payout ≥ floor` (local arithmetic, not a signed verdict). |
| `QEDFY_PREFLIGHT_CHECK` | 0.25 USDC | Signed ALLOW/BLOCK for `reserve_usdc`, `floor_usdc`, `payout_usdc`. Returns `verdict`, `safeToExecute`, `receiptSha256`, `receiptHex`, `tx`. |

Amounts are decimal USDC strings (`"90000"`, `"0.25"`); they are converted to integer micro-USDC without floating point.

## Settings

| Setting | Required | Default |
|---|---|---|
| `QEDFY_PAYER_PRIVATE_KEY` | only for `QEDFY_PREFLIGHT_CHECK` | — |
| `QEDFY_MAX_PRICE_ATOMS` | no | `250000` (0.25 USDC) — the plugin refuses any offer above this |
| `QEDFY_PAY_URL` | no | the enclave `https://p8090.m357.opf-mainnet-rofl-35.rofl.app` — where paid checks go |
| `QEDFY_API_URL` | no | `https://api.qedfy.com` — free status reads only |

Use a **separate fee wallet** holding a few USDC on Base. Never put the treasury key here.

Before signing anything the plugin checks the 402 offer: network `eip155:8453`, asset USDC (`0x8335…2913`), recipient the QEDFY Safe (`0x06FF…6826`), price ≤ cap. Anything else is refused with nothing paid.

**Signed once, never twice.** Since 0.1.2 the paid check goes straight to the enclave. The EIP-3009 authorization is signed exactly once; if the answer is 202 (settling), 502/503/504 or a dropped connection, the plugin re-sends the *same* payment signature (up to 90 s). A USDC nonce settles at most once, so a retry cannot charge twice. If there is still no receipt, the result says so explicitly: do not sign a new payment for that request.

## Use outside ElizaOS

```ts
import { preflightCheck, usdcToAtoms } from "@qedfy/plugin-qedfy";

const r = await preflightCheck({
  reserveAtoms: usdcToAtoms("100000", "reserve"),
  floorAtoms: usdcToAtoms("20000", "floor"),
  payoutAtoms: usdcToAtoms("90000", "payout"),
  payerPrivateKey: process.env.QEDFY_PAYER_PRIVATE_KEY as `0x${string}`,
});
if (!r.safeToExecute) throw new Error("QEDFY: do not execute — " + (r.verdict ?? r.reason));
```

`verifyReceipt` is exported too, so a counterparty can check a receipt you hand them without trusting you.

## Links

- Source: https://github.com/qedfy/plugin-qedfy (releases are published from GitHub Actions with npm provenance)
- Service and docs: https://qedfy.com
- Remote MCP server: `https://api.qedfy.com/mcp`
- Contact: 402@qedfy.com · security: security@qedfy.com

The verdict is a mathematical check of the numbers you submit; it is not financial, legal or investment advice.

MIT License.

## Documentation

- [FAQ](docs/FAQ.md) — what QEDFY checks, price, verdicts, receipts, “signed once, never twice”
- [API reference](docs/API.md) — every exported function, type and option
- [Troubleshooting](docs/TROUBLESHOOTING.md) — every error message and what to do
- Spec for agents: https://qedfy.com/llms-full.txt · OpenAPI: https://qedfy.com/openapi.json
