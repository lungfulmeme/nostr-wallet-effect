# Examples

These examples are typechecked by `pnpm check` and import directly from `../src/index.js` so they stay aligned with the library source. They are intended as copyable application flows; replace the placeholder import with `nostr-wallet-effect` in a real app.

Networked examples read `NWC_PAIRING_STRING` from the environment. Keep pairing strings out of source control.

- [`basic.ts`](./basic.ts) — connect, inspect wallet info, read balance, and request a zap invoice from a Lightning address.
- [`notifications.ts`](./notifications.ts) — subscribe to verified NWC notifications and wait for an incoming payment or accepted hold invoice.
- [`payment-session.ts`](./payment-session.ts) — create an invoice through `Session`, stream state changes until a terminal state, and optionally cancel with `CANCEL_AFTER_SECONDS`.
- [`hold-invoice.ts`](./hold-invoice.ts) — create a hold invoice, await `hold_invoice_accepted`, then settle with its preimage (or set `HOLD_INVOICE_ACTION=cancel`).
- [`extensions.ts`](./extensions.ts) — inspect capabilities, check `get_budget`, create a BOLT12 offer, request a BIP-321 receive URI, and reconcile with `lookup_payment`.
- [`cashu.ts`](./cashu.ts) — read the multi-mint balance, receive a Cashu token (`CASHU_TOKEN`), and pay a NUT-18 payment request (`CASHU_PAYMENT_REQUEST`).
- [`injected-relay.ts`](./injected-relay.ts) — run the signing and publish pipeline offline against an injected `Relay` service for tests.

## Environment

```sh
export NWC_PAIRING_STRING='nostr+walletconnect://...'
export INVOICE_AMOUNT_SATS=21             # payment-session.ts
export CANCEL_AFTER_SECONDS=0             # payment-session.ts; >0 cancels after delay
export HOLD_INVOICE_ACTION=settle         # hold-invoice.ts; or cancel
```

Each example exports `program` and `run`; call `run()` from an application boundary or provide the module to your Effect runtime.
