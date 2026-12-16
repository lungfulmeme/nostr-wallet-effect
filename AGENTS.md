# AGENTS.md

`nostr-wallet-effect` is an Effect 4 TypeScript client library for Nostr Wallet Connect (NIP-47), optional NWC extensions, and zaps. It is ESM-only and client-side. Source lives in `src/`, behavior tests in `test/`, and typechecked usage flows in `examples/`.

## Verification

Run `pnpm check` before handing off a change; it runs typecheck, lint, format check, and tests. Run `pnpm run check:package` as well whenever `package.json`, exports, build configuration, or the public API surface changes. Both commands must pass.

## Where to work

Read the owning file before editing the matching branch:

- **NWC methods and notifications** — read `src/nwc.ts`. It owns pairing parsing, encryption negotiation, request/response verification, decryption, result decoding, and all protocol methods. Add a new method here.
- **Wire schemas** — read `src/schema.ts`. External payloads, filters, events, results, and notification bodies are decoded through these schemas.
- **Relay transport** — read `src/relay.ts`. It owns the persistent WebSocket manager, request exchanges, publishes, notification `subscribe` streams, reconnect, and scope cleanup.
- **Payment sessions** — read `src/session.ts`. It owns `PaymentState`, the `SubscriptionRef` state stream, invoice creation/payment polling, and cancellation.
- **Crypto** — read `src/codec.ts` and `src/nip44.ts` before touching signing, event verification, NIP-04, or NIP-44. Crypto changes require official-vector coverage and forgery/tampering tests.
- **Failures** — read `src/errors.ts`. Expected failures are tagged errors that belong in the Effect error channel, not thrown exceptions.
- **Tests** — read the matching file in `test/`: `nwc.test.ts`, `relay.test.ts`, `session.test.ts`, `zap.test.ts`, `nip44.test.ts`, or `codec.test.ts`. Tests use `@effect/vitest` and injected `Relay` / `HttpClient` services; they never hit a live relay or wallet.
- **Examples** — read `examples/README.md` before adding or changing a usage flow.

## Invariants

- **Verify before decrypt.** Response events must be kind `23195`; notification events must be kind `23197` for `nip44_v2` or `23196` for `nip04`. Check wallet author pubkey, required `e`/`p` tags, recomputed event id, and Schnorr signature before touching ciphertext.
- **Encryption negotiation.** Prefer `nip44_v2`; fall back to `nip04` when kind `13194` does not advertise `nip44_v2`. Request events carry `["encryption", scheme]` and `["p", walletPubkey]`. Preserve per-call `{ encryption }` and `{ timeoutSeconds }` overrides.
- **Persistent relay behavior.** Exchanges and subscriptions share one socket per relay URL. On reconnect, resend `REQ` with the same subscription id; never republish an already-published request event. Ending a subscription stream sends `CLOSE` without closing the shared socket.
- **Schema boundaries.** Decode unknown inputs and response payloads with `Schema`; keep `exactOptionalPropertyTypes` happy by conditionally spreading optional fields rather than assigning `undefined`.
- **Tagged errors.** Expected failures are `Schema.TaggedError` values. Only unexpected defects should throw or die.
- **Lazy effects.** Library functions return `Effect` or `Stream` values and never start runtimes. `Effect.runPromise` belongs in examples and application entrypoints.
- **No shared request state.** Pass `NwcInfo` explicitly and keep per-call state local. Do not introduce module-level mutable response arrays or globals.
- **Injectable services.** Use the `Relay` service for socket traffic and Effect `HttpClient` for HTTP so tests stay deterministic.
- **ESM imports.** TypeScript source imports use `.js` extensions for local modules.
- **Single relay URL.** `NwcInfo` currently models one relay URL; multi-relay pairing is not implemented yet.

## Workflows

### Add or change an NWC method

1. Define or update the result schema in `src/schema.ts` (or a notification shape when applicable).
2. Implement the wrapper in `src/nwc.ts` through `requestRaw` using the exact protocol method name; map idiomatic camelCase inputs to protocol snake_case fields and forward explicit falsy values.
3. Add a fake-relay test in `test/nwc.test.ts` asserting the method name, params, decoded result, and at least one relevant wallet-error or malformed-response path.
4. Update the method table and relevant prose in `README.md`; add or update a flow in `examples/` when the method has a user-facing lifecycle.

Done when the new method is schema-decoded, tagged-error-safe, covered by a fake-relay test, documented, and `pnpm check` passes.

### Change notifications or relay subscriptions

1. Implement the change in `src/nwc.ts`, `src/relay.ts`, or both.
2. Cover forgery/wrong-kind/wrong-author rejection in `test/nwc.test.ts`; cover shared-socket reuse, unsubscribe `CLOSE`, reconnect resubscribe, and cleanup in `test/relay.test.ts`.
3. Update the Notifications / Relay sections of `README.md` if behavior or public types change.

Done when forged and malformed events are rejected before decryption, subscription lifecycle is covered, and `pnpm check` passes.

### Change package surface or dependencies

1. Update `package.json` and lockfile if dependencies change.
2. Run `pnpm run check:package` in addition to `pnpm check`.
3. Update `README.md` exports/API sections when public methods or types change.

Done when both commands pass and the packed tarball contains the expected `dist/` files.
