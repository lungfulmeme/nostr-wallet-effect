# nostr-wallet-effect

An Effect-native TypeScript library for [Nostr Wallet Connect (NIP-47)](https://github.com/nostr-protocol/nips/blob/master/47.md) and zaps, with [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) v2 encryption and NIP-04 fallback. It also implements the Cashu Wallet Connect (CWC) extension: the `receive_cashu` and `pay_cashu_request` methods, a multi-mint `get_balance` breakdown, and local parsers for Cashu token and NUT-18 payment request strings.

This is an Effect port of [supertestnet/nwcjs](https://github.com/supertestnet/nwcjs), the original vanilla JavaScript implementation. See the original project for that codebase; this repository contains only the Effect implementation in [`src/`](./src).

## What changed in the Effect port

- **NIP-44 v2 by default with NIP-47 negotiation.** Connection info events (kind `13194`) are read for the `encryption` tag; `nip44_v2` is preferred and `nip04` is kept as a fallback for legacy wallets. Request events include the negotiated `["encryption", scheme]` tag.
- **Verified responses before decryption.** Every NWC response must be kind `23195`, be authored by the paired wallet pubkey, carry the matching `e` (request id) and `p` (app pubkey) tags, have a recomputed event id, and pass Schnorr signature verification before any ciphertext is decrypted. The relay filter also constrains `authors` to the wallet. Notification events are verified the same way before decryption.
- **NWC extensions and notifications.** Supports keysend (`pay_keysend`), hold invoices (`make_hold_invoice` / `settle_hold_invoice` / `cancel_hold_invoice`), payment lookup (`lookup_payment`), transaction history (`list_transactions`), BOLT12 offers (`make_offer`), connection budgets (`get_budget`), connection revocation (`logout`), BIP-321 payments and receive URIs (`pay` / `receive`), info-event capability discovery, verified payment notification streams (`payment_received`, `payment_sent`, `hold_invoice_accepted`), and Cashu ecash support (`receive_cashu`, `pay_cashu_request`, multi-mint `get_balance`).
- **Persistent relay connections.** `Relay.layer` keeps one WebSocket per relay URL, correlates responses and subscriptions by subscription id, reconnects with exponential backoff, and automatically re-subscribes pending exchanges and notification streams without ever republishing a request event. Pending exchanges still honor their individual timeouts.
- **Effect-native payment sessions.** The `Session` module exposes a schema-tagged payment state machine (`Idle`, `Ready`, `CreatingInvoice`, `AwaitingPayment`, `Settled`, `Expired`, `Canceled`, `Failed`) driven by a `SubscriptionRef` stream, with background invoice polling, an overall payment timeout, and cancellation by fiber interruption.
- **Lazy, composable effects.** Every operation returns an `Effect` instead of starting work immediately. No method runs its own runtime or hides a `Promise` inside the library.
- **Typed failures.** Invalid pairing strings, crypto failures, relay failures, timeouts, wallet error responses, and malformed responses are distinct tagged errors in the `E` channel — not `undefined`, `alert()`, or a global `response` array.
- **Schemas at the boundary.** Pairing URIs, relay events, filters, wallet responses, session state, and LNURL payloads are validated with Effect `Schema` before use.
- **Injectable services.** WebSocket relay traffic goes through the `Relay` service and LNURL HTTP traffic goes through Effect's `HttpClient`, so tests supply deterministic layers instead of hitting the network.
- **No global mutable state.** Each caller owns its `NwcInfo`; unlike the original library, concurrent requests no longer race over a shared global response array.
- **Request-matched responses.** NWC requests are correlated by `#e` (the request event id) and `#p` (the app pubkey), and the relay subscription is opened before the request event is published, which removes the original 1-second sleep race.

## Install

This repo uses **pnpm** (pinned in `packageManager` with a committed `pnpm-lock.yaml`, matching the Rat Stack toolchain):

```sh
pnpm install
pnpm check
pnpm run check:package
```

`pnpm install` runs the `prepare` script (`lefthook install`), installing committed git hooks:

- **pre-commit** formats staged files with `oxfmt` and lints staged JavaScript/TypeScript with `oxlint --deny-warnings`.
- **pre-push** runs the full `pnpm check` gate and the package build/publish gate (`pnpm run check:package`).
- Hooks are a local convenience and can be bypassed with `--no-verify`; CI remains authoritative.

`pnpm run check:package` builds `dist/`, runs `publint`, checks ESM type resolution with `@arethetypeswrong/cli --profile esm-only`, and does `pnpm pack --dry-run`. CI (`.github/workflows/ci.yml`) runs `pnpm install --frozen-lockfile`, `pnpm check`, and `pnpm run check:package` on Node 26 with read-only permissions and concurrency cancellation.

Requires pnpm 12.23.0, Node 26+ (Vitest 5's supported engine), or a modern browser runtime with WebCrypto and `WebSocket`. Requires Node 26+ when building the published package.

## Quick start

```ts
import { Effect, Layer } from "effect";
import { FetchHttpClient } from "effect/http";
import { Nwc, Relay, Zap } from "nostr-wallet-effect";

const program = Effect.gen(function* () {
  // Parses the pairing URI, reads the wallet's kind 13194 info event, and
  // chooses nip44_v2 when advertised (otherwise nip04). The resolved scheme is
  // stored on info.encryption so later calls do not renegotiate.
  const info = yield* Nwc.connect(pairingString);
  yield* Effect.log(`Encryption: ${info.encryption}`);

  const wallet = yield* Nwc.getInfo(info);
  yield* Effect.log(`Wallet: ${wallet.alias ?? wallet.pubkey}`);

  const { balance } = yield* Nwc.getBalance(info);
  yield* Effect.log(`Balance: ${balance} msats`);

  const invoice = yield* Nwc.makeInvoice(info, 100, "hello world");
  yield* Effect.log(`Invoice: ${invoice.invoice}`);

  const preimage = yield* Nwc.didPaymentSucceed(info, invoice.invoice ?? "");
  yield* Effect.log(`Paid? ${preimage || "not yet"}`);

  const [zapInvoice, checkingId] = yield* Zap.getZapRequest("supertestnet@stacker.news", 100);
  const receipt = yield* Zap.checkZapStatus(zapInvoice, checkingId);
  yield* Effect.log(receipt === "not paid yet" ? "Zap pending" : "Zap paid");
}).pipe(Effect.provide(Layer.mergeAll(Relay.layer, FetchHttpClient.layer)));

await Effect.runPromise(program);
```

`Effect.runPromise` belongs at your application boundary (CLI entrypoint, event handler, framework integration). Library code should return `Effect` values so callers can compose, retry, time out, or trace them.

More concrete flows live in [`examples/`](./examples/README.md): [notifications](./examples/notifications.ts), [payment sessions](./examples/payment-session.ts), [hold invoices](./examples/hold-invoice.ts), [extension methods](./examples/extensions.ts), a [Cashu example](./examples/cashu.ts), and an [offline injected-relay example](./examples/injected-relay.ts).

## API

### Connection, encryption negotiation, and pairing

```ts
import { Nwc } from "nostr-wallet-effect";

const info = yield * Nwc.connect(pairingString);
```

- `Nwc.parseNwcString(pairingString)` returns `NwcInfo` (`walletPubkey`, `appPrivkey`, `appPubkey`, `relay`, optional `lud16`) or fails with `InvalidPairingString`. The `secret` parameter is the app private key; the app pubkey is derived automatically. It does not touch the relay.
- `Nwc.connect(pairingString, options?)` parses the URI, requests the wallet's kind `13194` info event (`authors: [walletPubkey]`), and returns `NwcInfo` with `encryption` set to `"nip44_v2"` or `"nip04"`. Pass `{ encryption: "nip44_v2" }` or `{ encryption: "nip04" }` to skip negotiation and force a scheme. If the info event is missing, has no `encryption` tag, or times out, NIP-47's default `nip04` is selected.
- `Nwc.negotiateEncryption(info, options?)` returns the chosen `NwcEncryption` without modifying `info`.
- `Nwc.getWalletInfoEvent(info, options?)` returns the raw kind `13194` `NostrEvent` (or `undefined` if the relay returns none), failing with `RelayError` / `RelayTimeout`.
- `Nwc.encryptionFromInfoEvent(event)` parses the `encryption` tag (space-separated schemes, e.g. `"nip44_v2 nip04"`) into `"nip44_v2" | "nip04"`.
- `Nwc.capabilitiesFromInfoEvent(event)` returns `{ encryption, methods, extensions, notifications }` parsed from the kind `13194` info event (`content` methods, plus `encryption`, `extensions`, and `notifications` tags).

Every other NWC method resolves encryption the same way: `options.encryption`, then `info.encryption`, otherwise it fetches the info event and negotiates. Each request event carries `["encryption", "nip44_v2" | "nip04"]` and `["p", walletPubkey]`; responses are decrypted with the same scheme. Passing `info` from `Nwc.connect` avoids an extra info-event round trip per request.

### NWC methods

All request methods accept an optional last argument `{ timeoutSeconds?: number, encryption?: "nip44_v2" | "nip04" }` (timeout defaults to `3` seconds). The timeout applies to each relay exchange.

| Function                                                       | NWC method            | Result                                               |
| -------------------------------------------------------------- | --------------------- | ---------------------------------------------------- |
| `Nwc.getInfo(info, options?)`                                  | `get_info`            | `GetInfoResult`                                      |
| `Nwc.getBalance(info, options?)`                               | `get_balance`         | `{ balance, max_sendable?, mints? }` (msats)         |
| `Nwc.makeInvoice(info, amountSats, description?, options?)`    | `make_invoice`        | `Transaction`                                        |
| `Nwc.makeHoldInvoice(info, amountSats, details, options?)`     | `make_hold_invoice`   | `Transaction`                                        |
| `Nwc.settleHoldInvoice(info, preimage, options?)`              | `settle_hold_invoice` | `Transaction`                                        |
| `Nwc.cancelHoldInvoice(info, paymentHash, options?)`           | `cancel_hold_invoice` | `Transaction`                                        |
| `Nwc.checkInvoice(info, invoice, options?)`                    | `lookup_invoice`      | `Transaction`                                        |
| `Nwc.didPaymentSucceed(info, invoice, options?)`               | `lookup_invoice`      | `preimage` or `false`                                |
| `Nwc.payInvoice(info, invoice, amountMsats?, options?)`        | `pay_invoice`         | `{ preimage, fees_paid? }`                           |
| `Nwc.tryToPayInvoice(info, invoice, amountMsats?, options?)`   | `pay_invoice`         | request event id                                     |
| `Nwc.payKeysend(info, amountSats, pubkey, details?, options?)` | `pay_keysend`         | `{ preimage, fees_paid? }`                           |
| `Nwc.lookupPayment(info, params, options?)`                    | `lookup_payment`      | `PaymentRecord`                                      |
| `Nwc.listTransactions(info, params?, options?)`                | `list_transactions`   | `{ transactions, total_count? }`                     |
| `Nwc.makeOffer(info, params?, options?)`                       | `make_offer`          | `MakeOfferResult`                                    |
| `Nwc.getBudget(info, options?)`                                | `get_budget`          | `GetBudgetResult` (empty when unbudgeted)            |
| `Nwc.logout(info, options?)`                                   | `logout`              | `void`                                               |
| `Nwc.payBip321(info, params, options?)` (alias `pay`)          | `pay`                 | `Bip321PayResult`                                    |
| `Nwc.receiveBip321(info, params?, options?)` (alias `receive`) | `receive`             | `{ bip321, transaction_id? }`                        |
| `Nwc.receiveCashu(info, params, options?)`                     | `receive_cashu`       | `ReceiveCashuResult`                                 |
| `Nwc.payCashuRequest(info, params, options?)`                  | `pay_cashu_request`   | `PayCashuRequestResult` (`token?` when no transport) |
| `Nwc.notifications(info, options?)`                            | stream (23196/23197)  | `Stream<NwcNotification, RelayError, Relay>`         |

`makeHodlInvoice`, `settleHodlInvoice`, and `cancelHodlInvoice` remain as aliases of the extension 03 `Hold` names for backwards compatibility.

`payKeysend` accepts `{ preimage?, tlvRecords?, metadata? }` and sends `amount` in msats and `tlv_records` when provided. `lookupPayment` accepts either `{ transactionId }`, a BOLT11 selector `{ paymentHash }` / `{ invoice }` (or both), or the extension selector `{ paymentType, lookup }` — for example `{ paymentType: "bolt12", lookup: { offer_id, payment_hash } }` or `{ paymentType: "bolt12", lookup: { invoice } }`.

`makeOffer` accepts `{ amount?, description?, issuer?, singleUse?, expiresAt?, metadata? }`; omit `amount` or pass `null` for a variable-amount offer, and it decodes `{ offer_id, offer, amount, single_use, ... }`.

`getBudget` returns `{}` when the connection has no configured budget; a zero `total_budget` is a real zero spending limit and is kept distinct from an absent budget. `logout` sends empty params and treats a wallet `UNAUTHORIZED` response as a successful logout, since the connection is already revoked.

`payBip321` accepts `{ payment, amount?, maxFee?, payerNote?, metadata? }` and maps `maxFee` / `payerNote` to `max_fee` / `payer_note`. `receiveBip321` accepts `{ amount?, description?, metadata? }` and returns `{ bip321, transaction_id? }`; `Nwc.pay` and `Nwc.receive` are aliases for the method-name spellings.

`tryToPayInvoice` publishes the signed request without waiting for the payment result and returns the request event id. Follow up with `didPaymentSucceed` (or `checkInvoice`) to see whether it settled; it also honors the resolved encryption scheme and includes the `encryption` tag.

Every response is authenticated before decryption. The client checks the event kind, author pubkey, request/app tags, recomputed event id, and signature. A response with invalid metadata fails with `ResponseDecodeError`; a tampered id or invalid signature fails with `CryptoError` whose `operation` is `"verify"`.

`listTransactions` accepts `{ from?, until?, limit?, offset?, unpaid?, type?: "incoming" | "outgoing" }`. Unlike the legacy library, falsy filters such as `offset: 0` and `unpaid: false` are forwarded when you pass them explicitly.

### Cashu (ecash) methods

Implements the Cashu Wallet Connect (CWC) extension on top of NIP-47. Wallet info events can advertise the `receive_cashu` and `pay_cashu_request` methods.

`Nwc.receiveCashu(info, params, options?)` accepts `{ token }` and sends the `receive_cashu` request. The token is parsed locally first, so malformed tokens fail with `InvalidCashuToken` before any relay exchange. Supported token serializations (NUT-00): `cashuA` + base64url(JSON) (version A), `cashuB` + base64url(CBOR) (version B), and the `cashu:` URI form; standard base64 payload characters are also accepted. Required proof/keyset fields and positive integer proof amounts are validated, duplicate JSON/CBOR keys are rejected, and mint URLs are normalized by stripping trailing slashes. The response is decoded as `ReceiveCashuResult` (`{ amount, mint_url }`).

`Nwc.payCashuRequest(info, params, options?)` accepts `{ paymentRequest, amount? }` (mapping `paymentRequest` to the protocol's `payment_request` param) and sends the `pay_cashu_request` request. The payment request is parsed locally first, failing with `InvalidPaymentRequest` on malformed input. Supported request encodings (NUT-18): `creqA` + base64url(CBOR), with a JSON payload (base64url or standard base64) also accepted; duplicate keys are rejected, transport tags may have multiple values, and requests with `a` or `sm` must set the unit `u`. The response is decoded as `PayCashuRequestResult` (`{ amount, token? }`); the `token` field is present when the payment request has no transport and the token must be delivered out-of-band.

`Nwc.getBalance` now decodes the CWC extended balance: `{ balance, max_sendable?, mints? }`, where `mints` is an array of `MintBalance` (`{ mint_url, balance, unit }`). Wallets that only return `{ balance }` keep working.

### Notifications

`Nwc.notifications(info, options?)` returns an Effect `Stream` of verified wallet notifications using NWC extension 02:

```ts
import { Nwc } from "nostr-wallet-effect";
import { Effect, Stream } from "effect";

const received =
  yield *
  Nwc.notifications(info).pipe(
    Stream.filter((event) => event.notification_type === "payment_received"),
    Stream.take(1),
    Stream.runHead,
  );
```

- Negotiates encryption (or uses `options.encryption` / `info.encryption`) and subscribes to kind `23197` for `nip44_v2` or kind `23196` for `nip04`, filtered by the wallet author and `#p` app pubkey.
- Every notification event is checked for kind, wallet author, `p` tag, event id, and Schnorr signature before decryption; decrypted JSON must match `NwcNotificationSchema` (`{ notification_type, notification }`).
- Invalid, forged, or malformed notification events are skipped so one bad relay event does not terminate the stream; relay failures surface as `RelayError`.
- Supports the documented notification types, including `payment_received`, `payment_sent`, and extension 03's `hold_invoice_accepted`.

### Payment sessions

`Session` wraps a connected `NwcInfo` in an Effect-native state machine with automatic polling and cancellation:

```ts
import { Effect, Fiber, Stream } from "effect";
import { Session } from "nostr-wallet-effect";

const session =
  yield *
  Session.make(info, {
    pollIntervalMillis: 1000,
    paymentTimeoutSeconds: 120,
  });

const state = yield * session.state; // Latest PaymentState
const changes = session.changes; // Stream<PaymentState>, starting with current state

const invoice = yield * session.createInvoice(100, "coffee");
const settled =
  yield *
  session.changes.pipe(
    Stream.filter((state) => state._tag === "Settled"),
    Stream.runHead,
  );

// Or pay an existing lightning invoice and poll its status:
const eventId = yield * session.payInvoice("lnbc1...");
setTimeout(() => Effect.runFork(session.cancel), 5000);
```

- `Session.make(info, options?)` requires `Scope` and `Relay` (use `Effect.scoped` or `Session.layer`). The session captures `Relay` so its methods need no services.
- `Session.connect(pairingString, options?)` negotiates encryption via `Nwc.connect` and returns a ready session.
- `Session.layer(info, options?)` and `Session.layerFromPairing(pairingString, options?)` provide the `PaymentSession` context service.
- `session.createInvoice(amountSats, description?, options?)` transitions through `CreatingInvoice` → `AwaitingPayment` and forks a waiter fiber. The waiter calls `Nwc.checkInvoice` with `Effect.retry(Schedule.spaced(pollIntervalMillis))` for pending invoices (and transient relay timeouts/errors), bounded by `Effect.timeoutOption(paymentTimeoutSeconds)`. Settled invoices move to `Settled`; expired or timed-out invoices move to `Expired`; terminal errors move to `Failed`.
- `session.payInvoice(invoice, amountMsats?, options?)` publishes via `Nwc.tryToPayInvoice` and starts the same waiter for `lookup_invoice`.
- `session.cancel` interrupts the waiter fiber and moves to `Canceled` (preserving the invoice when one was being awaited). `session.reset` interrupts the waiter and moves to `Idle`.
- `session.changes` is a `Stream` backed by a `SubscriptionRef`, so subscribers see the current state and every subsequent transition.

`PaymentState` is a `Schema.TaggedUnion` with cases `Idle`, `Negotiating`, `Ready`, `CreatingInvoice`, `AwaitingPayment`, `Settled`, `Expired`, `Canceled`, and `Failed`.

### Zaps

```ts
const [invoice, checkingId] = yield* Zap.getZapRequest(lnAddress, amountSats, relays?)
const status = yield* Zap.checkZapStatus(invoice, checkingId, relays?, options?)
```

- `getZapRequest` requires `HttpClient.HttpClient` (provide `FetchHttpClient.layer` in browsers/Node) and fails with `LnurlError | CryptoError`.
- `checkZapStatus` requires `Relay` and returns a kind `9735` receipt event or `"not paid yet"`. A relay timeout with no receipt is a valid "not paid yet" outcome.

### Low-level modules

- `Nip44`: NIP-44 v2 cryptography.
  - `getConversationKey(privateKeyHex, publicKeyHex)` — secp256k1 ECDH shared x-coordinate + HKDF-SHA256 extract with the `"nip44-v2"` salt.
  - `getMessageKeys(conversationKey, nonce)` — HKDF expand to ChaCha20 key/nonce + HMAC key.
  - `calcPaddedLen(length)` — NIP-44 padding length calculation.
  - `encrypt(plaintext, conversationKey, nonce?)` / `decrypt(payload, conversationKey)` — versioned base64 payload encrypt/decrypt; random 32-byte nonce by default.
  - `encryptMessage(privateKeyHex, publicKeyHex, plaintext)` / `decryptMessage(privateKeyHex, publicKeyHex, payload)` — keypair convenience wrappers.
  - Payloads are validated for NIP-44 version, minimum length, base64 encoding, MAC (constant-time comparison), padding (including zero padding bytes and extended `u32` length prefixes), and UTF-8.
- `Crypto`: legacy NIP-04 helpers (`encrypt`, `decrypt` with `?iv=` payloads) plus `hexToBytes`, `bytesToHex`, `sha256Hex`, `getPublicKeyHex`, `randomPrivateKeyHex`, `signEvent`, and `verifyEvent`.
- `Relay`: Effect service with `exchange` and `publish`.
  - `Relay.layer` creates a persistent connection manager per relay URL. Requests are sent over the shared WebSocket, subscriptions and response handlers are keyed by subscription id, and reconnects use exponential backoff (`250ms` initial, factor `2`, `30s` cap).
  - On reconnect, active exchanges re-send their `REQ` subscriptions with the same subscription id. An exchange's request `EVENT` is published at most once for that exchange and is not republished after a reconnect.
  - Pending exchanges are not failed immediately on disconnect; they wait for reconnect or their own `timeoutSeconds`, then fail with `RelayTimeout`. `publish` waits for the connection to open and waits a short flush interval (default `500ms`) before resolving.
  - `Relay.makeLayer(options?)` accepts `createSocket` for tests plus reconnect timing and publish flush overrides. Closing the layer scope closes sockets, cancels reconnect timers, and fails pending operations with `RelayError`.
- `Cashu`: local Cashu token and NUT-18 payment request parsers.
  - `parseCashuToken(token)` parses `cashuA...` / `cashuB...` serialized tokens (NUT-00) into a normalized `ParsedCashuToken` (`{ mints: [{ mint, amount }], unit?, memo? }`).
  - `parsePaymentRequest(request)` parses `creqA...` encoded requests (NUT-18 CBOR, JSON fallback) into a `PaymentRequest`.
  - Both parsers reject duplicate JSON/CBOR map keys and malformed inputs with the tagged errors `InvalidCashuToken` / `InvalidPaymentRequest`.
- Schemas and types: `NwcInfoSchema`, `NwcEncryptionSchema`, `NwcResponseSchema`, `TransactionSchema`, `TlvRecordSchema`, `NwcNotificationSchema`, `PaymentRecordSchema`, `MakeOfferResultSchema`, `GetBudgetResultSchema`, `Bip321PayResultSchema`, `Bip321ReceiveResultSchema`, `NostrEventSchema`, `NostrFilterSchema`, `PaymentStateSchema`, and their derived types. Cashu/NUT-18 schemas: `ReceiveCashuResultSchema`, `PayCashuRequestResultSchema`, `MintBalanceSchema`, `CashuTokenV3JsonSchema`, `CashuTokenV4Schema`, `ParsedCashuTokenSchema`, and `PaymentRequestSchema`.

## Errors

All expected failures are `Schema.TaggedError` values, so `Effect.catchTag` can handle them individually:

| Tag                     | Meaning                                                                                                                              |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `InvalidPairingString`  | Pairing URI is malformed or missing `secret` / `relay`                                                                               |
| `InvalidCashuToken`     | A Cashu token string (or its payload) is malformed                                                                                   |
| `InvalidPaymentRequest` | A NUT-18 payment request string (or its payload) is malformed                                                                        |
| `CryptoError`           | Key parsing, shared-key derivation, signing, event verification, NIP-04/NIP-44 encryption/decryption, or payload validation failed   |
| `RelayError`            | WebSocket connection failed, closed, or sent an invalid event before a response                                                      |
| `RelayTimeout`          | Relay did not send a matching event within the timeout                                                                               |
| `WalletError`           | Wallet returned an NWC error object (`code`, `message`, `method`), including `UNSUPPORTED_ENCRYPTION`                                |
| `ResponseDecodeError`   | Response metadata was untrusted, or the decrypted response was not valid JSON, failed its schema, or named a different `result_type` |
| `LnurlError`            | LNURL endpoint, callback, or response was invalid                                                                                    |

```ts
const balance =
  yield *
  Nwc.getBalance(info).pipe(Effect.catchTag("RelayTimeout", () => Effect.succeed({ balance: 0 })));
```

Use `Effect.catchTag` for expected, recoverable failures; defects and interruptions stay outside the error channel.

## Services and testing

`Relay` and `HttpClient` are Effect services supplied at the composition root:

```ts
Effect.provide(Layer.mergeAll(Relay.layer, FetchHttpClient.layer));
```

Tests supply fake implementations through `Layer.succeed(Relay, { exchange, publish, subscribe })` or `Effect.provideService(HttpClient.HttpClient, stubClient)` and run with `@effect/vitest`'s `it.effect`:

```ts
it.effect("getBalance decodes the wallet response", () =>
  Effect.gen(function* () {
    const result = yield* Nwc.getBalance(info).pipe(Effect.provide(fakeRelayLayer));
    assert.deepStrictEqual(result, { balance: 3456 });
  }),
);
```

The test suite covers the Cashu token and NUT-18 request parsers, `receive_cashu`, `pay_cashu_request`, and the extended `get_balance` breakdown, plus pairing parsing, the official NIP-44 v2 test vectors (conversation keys, message keys, short and long payloads, extended length-prefix boundary cases, and invalid payloads), NIP-44 message round trips, NIP-47 encryption negotiation and NIP-04 fallback, NIP-04 encryption, event signing/verification, response forgery/tampering rejection, NWC request/response round trips against a fake wallet relay, wallet errors, timeouts, response decoding failures, persistent relay socket reuse/reconnect/resubscribe behavior, payment session polling/cancellation/expiry/error states, pay_invoice, pay_keysend, hold invoice extension 03 methods, payment lookup, invoice listing, BOLT12 offers, connection budgets (including empty and zero), logout/revocation handling, BIP-321 pay and receive, capability discovery, verified notification streams (NIP-44 and NIP-04), subscription reconnect/resubscribe, LNURL zap requests, and zap receipts:

```sh
pnpm check             # typecheck + oxlint --deny-warnings + oxfmt --check + vitest
pnpm run check:package # build + publint + attw (esm-only) + pnpm pack --dry-run
```

The package exports a built ESM entrypoint (`dist/index.js` + `dist/index.d.ts`); the build runs on `prepack` and in the package check. `dist/` is generated and ignored by git.

## Design notes (inspired by Rat Stack)

This port follows the working rules from [ratstack.sh](https://ratstack.sh):

- Descriptions are lazy Effects; `Effect.gen` sequences steps and `Effect.fn("Nwc.method")` attaches a named span to each operation.
- External data is decoded through `Schema` at the boundary instead of casts or hand-written parsing.
- Expected failures are typed tagged errors; only unexpected crashes become defects.
- Services (`Relay`) capture construction dependencies and are supplied by a `Layer`; methods do not read globals or start their own runtime.
- Long-lived resources (relay sockets, reconnect timers, polling fibers) are scoped and cleaned up on interruption or layer shutdown.
- Behavior tests run through supplied services with `@effect/vitest`, not live network calls.
- Strict TypeScript, `oxlint --deny-warnings`, `oxfmt --check`, and Vitest form the local check floor (`pnpm check`); lefthook enforces format/lint on commit and the full gate on push.
- Package publication is fenced separately: `tsc` build to `dist`, `publint`, `@arethetypeswrong/cli --profile esm-only`, and `pnpm pack --dry-run` (`pnpm run check:package`).
- pnpm with an exact pin and committed lockfile (`pnpm@12.23.0`), deterministic `allowBuilds` policy, and CI enforcing the same gates.

## Limitations and compatibility

- NIP-44 v2 is implemented for NWC payloads and preferred during negotiation; NIP-04 is retained for legacy wallets and explicit `{ encryption: "nip04" }`. NIP-44's full `u16`/`u32` length-prefix scheme is supported (practical payload sizes are limited by available memory). The bundled upstream vector file still lists 65536+ lengths as invalid from the pre-extension spec; those are valid under the current NIP-44 extended-prefix rules and are covered by boundary tests instead.
- The published package is ESM-only (`"type": "module"`, `exports.import`); CommonJS consumers should use dynamic `import()`.
- `parseNwcString` reads one `relay` parameter. NIP-47 allows multiple relay parameters; the model currently stores a single relay URL.
- Zap receipt verification is not part of the current `checkZapStatus` helper; NWC responses are verified before decryption.

## License

CC0 1.0 Universal. See [`LICENSE`](./LICENSE).
