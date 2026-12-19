import { schnorr } from "@noble/curves/secp256k1.js";
import { assert, describe, it } from "@effect/vitest";
import { Effect, Layer, Stream } from "effect";
import * as Crypto from "../src/codec.js";
import {
  Nip44,
  Nwc,
  Relay,
  RelayTimeout,
  type NostrEvent,
  type NwcEncryption,
  type NwcInfo,
  type RelayRequest,
  type RelayService,
  type RelaySubscribeRequest,
} from "../src/index.js";
import { creq, v3Token } from "./fixtures/cashu.js";

const hex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "hex"));

const fixture = Effect.gen(function* () {
  const walletPrivkey = "22".repeat(32);
  const appPrivkey = "11".repeat(32);
  const walletPubkey = yield* Crypto.getPublicKeyHex(walletPrivkey);
  const appPubkey = yield* Crypto.getPublicKeyHex(appPrivkey);
  const info: NwcInfo = {
    walletPubkey,
    appPrivkey,
    appPubkey,
    relay: "wss://relay.example",
  };
  const info44: NwcInfo = { ...info, encryption: "nip44_v2" };
  return { info, info44, walletPrivkey };
});

const pairingString = (info: NwcInfo): string =>
  `nostr+walletconnect://${info.walletPubkey}?relay=${encodeURIComponent(info.relay)}&secret=${info.appPrivkey}`;

const relayLayer = (service: Partial<RelayService>): Layer.Layer<Relay> =>
  Layer.succeed(Relay, {
    exchange: (request) => Effect.succeed([request.event as NostrEvent]),
    publish: () => Effect.void,
    subscribe: () => Stream.empty,
    ...service,
  });

const schemeFromEvent = (event: NostrEvent): NwcEncryption =>
  event.tags.find((tag) => tag[0] === "encryption")?.[1] === "nip44_v2" ? "nip44_v2" : "nip04";

const walletEncrypt = (
  scheme: NwcEncryption,
  walletPrivkey: string,
  counterpartyPubkey: string,
  plaintext: string,
) =>
  scheme === "nip44_v2"
    ? Nip44.encryptMessage(walletPrivkey, counterpartyPubkey, plaintext)
    : Crypto.encrypt(walletPrivkey, counterpartyPubkey, plaintext);

const walletDecrypt = (
  scheme: NwcEncryption,
  walletPrivkey: string,
  counterpartyPubkey: string,
  content: string,
) =>
  scheme === "nip44_v2"
    ? Nip44.decryptMessage(walletPrivkey, counterpartyPubkey, content)
    : Crypto.decrypt(walletPrivkey, counterpartyPubkey, content);

const walletResponse = (
  walletPrivkey: string,
  walletPubkey: string,
  request: NostrEvent,
  payload: unknown,
) =>
  Effect.gen(function* () {
    const scheme = schemeFromEvent(request);
    const content = yield* walletEncrypt(
      scheme,
      walletPrivkey,
      request.pubkey,
      JSON.stringify(payload),
    );
    return yield* Crypto.signEvent(
      {
        kind: 23195,
        content,
        tags: [
          ["p", request.pubkey],
          ["e", request.id],
        ],
        created_at: 1700000000,
        pubkey: walletPubkey,
      },
      walletPrivkey,
    );
  });

const walletInfoEvent = (walletPrivkey: string, walletPubkey: string, encryptionTag?: string) =>
  Crypto.signEvent(
    {
      kind: 13194,
      content:
        "get_info get_balance make_invoice lookup_invoice pay_invoice list_transactions receive_cashu pay_cashu_request",
      tags: encryptionTag === undefined ? [] : [["encryption", encryptionTag]],
      created_at: 1700000000,
      pubkey: walletPubkey,
    },
    walletPrivkey,
  );

const walletNotification = (
  scheme: NwcEncryption,
  kind: 23196 | 23197,
  walletPrivkey: string,
  walletPubkey: string,
  recipientPubkey: string,
  payload: unknown,
) =>
  Effect.gen(function* () {
    const content = yield* walletEncrypt(
      scheme,
      walletPrivkey,
      recipientPubkey,
      JSON.stringify(payload),
    );
    return yield* Crypto.signEvent(
      {
        kind,
        content,
        tags: [["p", recipientPubkey]],
        created_at: 1700000000,
        pubkey: walletPubkey,
      },
      walletPrivkey,
    );
  });

const requestBodyOf = (walletPrivkey: string, event: NostrEvent) =>
  walletDecrypt(schemeFromEvent(event), walletPrivkey, event.pubkey, event.content).pipe(
    Effect.map(
      (plaintext) =>
        JSON.parse(plaintext) as {
          readonly method: string;
          readonly params: Record<string, unknown>;
        },
    ),
  );

describe("Nwc", () => {
  it.effect("getBalance sends a NIP-44 encrypted signed request and decodes the response", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observed: RelayRequest | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            observed = request;
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const plaintext = yield* walletDecrypt(
              schemeFromEvent(event),
              walletPrivkey,
              event.pubkey,
              event.content,
            );
            const body = JSON.parse(plaintext) as {
              method: string;
              params: Record<string, unknown>;
            };
            assert.strictEqual(body.method, "get_balance");
            assert.deepStrictEqual(body.params, {});
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: { balance: 3456 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.getBalance(info, { timeoutSeconds: 1 }).pipe(Effect.provide(layer));
      assert.deepStrictEqual(result, { balance: 3456 });
      const event = observed?.event;
      assert.isDefined(event);
      if (event === undefined || observed === undefined) return;
      assert.strictEqual(event.kind, 23194);
      assert.strictEqual(event.pubkey, info.appPubkey);
      assert.deepStrictEqual(event.tags, [
        ["encryption", "nip44_v2"],
        ["p", info.walletPubkey],
      ]);
      assert.deepStrictEqual(observed.filter, {
        kinds: [23195],
        authors: [info.walletPubkey],
        "#e": [event.id],
        "#p": [info.appPubkey],
        limit: 1,
      });
      assert.strictEqual(observed.url, info.relay);
      assert.isTrue(schnorr.verify(hex(event.sig), hex(event.id), hex(event.pubkey)));

      const requestPlaintext = yield* walletDecrypt(
        "nip44_v2",
        walletPrivkey,
        event.pubkey,
        event.content,
      );
      assert.deepStrictEqual(JSON.parse(requestPlaintext), {
        method: "get_balance",
        params: {},
      });
    }),
  );

  it.effect("connect negotiates NIP-44 from the wallet info event and reuses it", () =>
    Effect.gen(function* () {
      const { info, walletPrivkey } = yield* fixture;
      const infoEvent = yield* walletInfoEvent(walletPrivkey, info.walletPubkey, "nip44_v2 nip04");
      const exchanges: Array<RelayRequest> = [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            exchanges.push(request);
            if (request.filter.kinds?.includes(13194)) return [infoEvent];
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            assert.strictEqual(schemeFromEvent(event), "nip44_v2");
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: { balance: 42 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const connected = yield* Nwc.connect(pairingString(info)).pipe(Effect.provide(layer));
      assert.strictEqual(connected.encryption, "nip44_v2");
      assert.strictEqual(connected.walletPubkey, info.walletPubkey);
      assert.strictEqual(connected.relay, info.relay);

      const result = yield* Nwc.getBalance(connected).pipe(Effect.provide(layer));
      assert.deepStrictEqual(result, { balance: 42 });
      assert.strictEqual(exchanges.length, 2);
      assert.deepStrictEqual(exchanges[0]?.filter, {
        kinds: [13194],
        authors: [info.walletPubkey],
        limit: 1,
      });
      const requestEvent = exchanges[1]?.event;
      assert.isDefined(requestEvent);
      if (requestEvent === undefined) return;
      assert.deepStrictEqual(requestEvent.tags, [
        ["encryption", "nip44_v2"],
        ["p", info.walletPubkey],
      ]);
      const plaintext = yield* walletDecrypt(
        "nip44_v2",
        walletPrivkey,
        requestEvent.pubkey,
        requestEvent.content,
      );
      assert.deepStrictEqual(JSON.parse(plaintext), {
        method: "get_balance",
        params: {},
      });
    }),
  );

  it.effect("falls back to NIP-04 when the info event does not advertise nip44_v2", () =>
    Effect.gen(function* () {
      const { info, walletPrivkey } = yield* fixture;
      const infoEvent = yield* walletInfoEvent(walletPrivkey, info.walletPubkey);
      let requestEvent: NostrEvent | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            if (request.filter.kinds?.includes(13194)) return [infoEvent];
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            requestEvent = event;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: { balance: 7 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const connected = yield* Nwc.connect(pairingString(info)).pipe(Effect.provide(layer));
      assert.strictEqual(connected.encryption, "nip04");
      const result = yield* Nwc.getBalance(connected).pipe(Effect.provide(layer));
      assert.deepStrictEqual(result, { balance: 7 });
      assert.isDefined(requestEvent);
      if (requestEvent === undefined) return;
      assert.deepStrictEqual(requestEvent.tags, [
        ["encryption", "nip04"],
        ["p", info.walletPubkey],
      ]);
      const plaintext = yield* walletDecrypt(
        "nip04",
        walletPrivkey,
        requestEvent.pubkey,
        requestEvent.content,
      );
      assert.deepStrictEqual(JSON.parse(plaintext), {
        method: "get_balance",
        params: {},
      });
    }),
  );

  it.effect("negotiateEncryption defaults to NIP-04 when no info event arrives", () =>
    Effect.gen(function* () {
      const { info } = yield* fixture;
      const layer = relayLayer({
        exchange: () =>
          Effect.fail(
            new RelayTimeout({
              relay: info.relay,
              operation: "info",
              seconds: 0.01,
            }),
          ),
      });
      const scheme = yield* Nwc.negotiateEncryption(info, { timeoutSeconds: 0.01 }).pipe(
        Effect.provide(layer),
      );
      assert.strictEqual(scheme, "nip04");
    }),
  );

  it.effect("an explicit encryption option skips info-event negotiation", () =>
    Effect.gen(function* () {
      const { info, walletPrivkey } = yield* fixture;
      const exchanges: Array<RelayRequest> = [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            exchanges.push(request);
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            assert.strictEqual(schemeFromEvent(event), "nip04");
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: { balance: 9 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.getBalance(info, { encryption: "nip04" }).pipe(
        Effect.provide(layer),
      );
      assert.deepStrictEqual(result, { balance: 9 });
      assert.strictEqual(exchanges.length, 1);
      assert.strictEqual(exchanges[0]?.filter.kinds?.[0], 23195);
      assert.deepStrictEqual(exchanges[0]?.event?.tags, [
        ["encryption", "nip04"],
        ["p", info.walletPubkey],
      ]);
    }),
  );

  it.effect("makeInvoice converts sats to msats and surfaces wallet errors as WalletError", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const plaintext = yield* walletDecrypt(
              schemeFromEvent(event),
              walletPrivkey,
              event.pubkey,
              event.content,
            );
            const body = JSON.parse(plaintext) as {
              params: Record<string, unknown>;
            };
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "make_invoice",
              error: { code: "RESTRICTED", message: "spending limit reached" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const error = yield* Nwc.makeInvoice(info, 250, "coffee").pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "WalletError");
      if (error._tag === "WalletError") {
        assert.strictEqual(error.code, "RESTRICTED");
        assert.strictEqual(error.method, "make_invoice");
      }
      assert.deepStrictEqual(observedParams, {
        amount: 250_000,
        description: "coffee",
      });
    }),
  );

  it.effect("didPaymentSucceed returns the preimage only when lookup_invoice has one", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const makeLayer = (result: unknown) =>
        relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
                result_type: "lookup_invoice",
                result,
              });
              return [responseEvent];
            }).pipe(Effect.orDie),
        });

      const paid = yield* Nwc.didPaymentSucceed(info, "lnbc1invoice").pipe(
        Effect.provide(
          makeLayer({
            state: "settled",
            invoice: "lnbc1invoice",
            preimage: "preimage123",
          }),
        ),
      );
      assert.strictEqual(paid, "preimage123");

      const pending = yield* Nwc.didPaymentSucceed(info, "lnbc1invoice").pipe(
        Effect.provide(makeLayer({ state: "pending", invoice: "lnbc1invoice" })),
      );
      assert.strictEqual(pending, false);
    }),
  );

  it.effect("rejects a malformed response with ResponseDecodeError", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: { balance: "not-a-number" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const error = yield* Nwc.getBalance(info).pipe(Effect.provide(layer), Effect.flip);
      assert.strictEqual(error._tag, "ResponseDecodeError");
      if (error._tag === "ResponseDecodeError") {
        assert.strictEqual(error.method, "get_balance");
      }
    }),
  );

  it.effect("rejects a response signed by a different pubkey before decrypting", () =>
    Effect.gen(function* () {
      const { info44: info } = yield* fixture;
      const attackerPrivkey = "33".repeat(32);
      const attackerPubkey = yield* Crypto.getPublicKeyHex(attackerPrivkey);
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const forged = yield* Crypto.signEvent(
              {
                kind: 23195,
                content: "not-valid-nip44-ciphertext",
                tags: [
                  ["p", info.appPubkey],
                  ["e", event.id],
                ],
                created_at: 1700000000,
                pubkey: attackerPubkey,
              },
              attackerPrivkey,
            );
            return [forged];
          }).pipe(Effect.orDie),
      });
      const error = yield* Nwc.getBalance(info).pipe(Effect.provide(layer), Effect.flip);
      assert.strictEqual(error._tag, "ResponseDecodeError");
      if (error._tag === "ResponseDecodeError") {
        assert.include(error.reason, "paired wallet pubkey");
      }
    }),
  );

  it.effect("rejects responses with the wrong kind or missing request/app tags", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const cases: ReadonlyArray<{
        readonly name: string;
        readonly build: (request: NostrEvent) => Effect.Effect<NostrEvent, unknown>;
      }> = [
        {
          name: "wrong kind",
          build: (request) =>
            Crypto.signEvent(
              {
                kind: 23194,
                content: "irrelevant",
                tags: [
                  ["p", info.appPubkey],
                  ["e", request.id],
                ],
                created_at: 1700000000,
                pubkey: info.walletPubkey,
              },
              walletPrivkey,
            ),
        },
        {
          name: "wrong e tag",
          build: () =>
            Crypto.signEvent(
              {
                kind: 23195,
                content: "irrelevant",
                tags: [
                  ["p", info.appPubkey],
                  ["e", "ff".repeat(32)],
                ],
                created_at: 1700000000,
                pubkey: info.walletPubkey,
              },
              walletPrivkey,
            ),
        },
        {
          name: "wrong p tag",
          build: (request) =>
            Crypto.signEvent(
              {
                kind: 23195,
                content: "irrelevant",
                tags: [
                  ["p", "ff".repeat(32)],
                  ["e", request.id],
                ],
                created_at: 1700000000,
                pubkey: info.walletPubkey,
              },
              walletPrivkey,
            ),
        },
      ];

      for (const testCase of cases) {
        const layer = relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const responseEvent = yield* testCase.build(event);
              return [responseEvent];
            }).pipe(Effect.orDie),
        });
        const error = yield* Nwc.getBalance(info).pipe(Effect.provide(layer), Effect.flip);
        assert.strictEqual(error._tag, "ResponseDecodeError", testCase.name);
      }
    }),
  );

  it.effect("rejects a response with tampered content or an invalid signature", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const makeLayer = (mutate: (event: NostrEvent) => NostrEvent): Layer.Layer<Relay> =>
        relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const valid = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
                result_type: "get_balance",
                result: { balance: 1 },
              });
              return [mutate(valid)];
            }).pipe(Effect.orDie),
        });

      const tamperedError = yield* Nwc.getBalance(info).pipe(
        Effect.provide(makeLayer((event) => ({ ...event, content: `${event.content}AAAA` }))),
        Effect.flip,
      );
      assert.strictEqual(tamperedError._tag, "CryptoError");
      if (tamperedError._tag === "CryptoError") {
        assert.strictEqual(tamperedError.operation, "verify");
      }

      const signatureError = yield* Nwc.getBalance(info).pipe(
        Effect.provide(makeLayer((event) => ({ ...event, sig: "00".repeat(64) }))),
        Effect.flip,
      );
      assert.strictEqual(signatureError._tag, "CryptoError");
      if (signatureError._tag === "CryptoError") {
        assert.strictEqual(signatureError.operation, "verify");
      }
    }),
  );

  it.effect("propagates relay timeouts as RelayTimeout", () =>
    Effect.gen(function* () {
      const { info44: info } = yield* fixture;
      const layer = relayLayer({
        exchange: () =>
          Effect.fail(
            new RelayTimeout({
              relay: info.relay,
              operation: "get_info",
              seconds: 0.01,
            }),
          ),
      });
      const error = yield* Nwc.getInfo(info, { timeoutSeconds: 0.01 }).pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "RelayTimeout");
    }),
  );

  it.effect("tryToPayInvoice publishes the signed request and returns its event id", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let published: NostrEvent | undefined;
      const layer = relayLayer({
        publish: (_url, event) =>
          Effect.sync(() => {
            published = event;
          }),
      });
      const eventId = yield* Nwc.tryToPayInvoice(info, "lnbc1invoice", 21_000).pipe(
        Effect.provide(layer),
      );
      assert.strictEqual(published?.id, eventId);
      assert.strictEqual(published?.kind, 23194);
      if (published === undefined) return;
      assert.deepStrictEqual(published.tags, [
        ["encryption", "nip44_v2"],
        ["p", info.walletPubkey],
      ]);
      const plaintext = yield* walletDecrypt(
        "nip44_v2",
        walletPrivkey,
        published.pubkey,
        published.content,
      );
      assert.deepStrictEqual(JSON.parse(plaintext), {
        method: "pay_invoice",
        params: { invoice: "lnbc1invoice", amount: 21_000 },
      });
    }),
  );

  it.effect("listTransactions forwards filters including zero offset", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const plaintext = yield* walletDecrypt(
              schemeFromEvent(event),
              walletPrivkey,
              event.pubkey,
              event.content,
            );
            observedParams = (JSON.parse(plaintext) as { params: Record<string, unknown> }).params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "list_transactions",
              result: {
                transactions: [{ type: "incoming", amount: 1000, state: "settled" }],
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const result = yield* Nwc.listTransactions(info, {
        limit: 5,
        offset: 0,
        unpaid: false,
        type: "incoming",
      }).pipe(Effect.provide(layer));
      assert.deepStrictEqual(observedParams, {
        limit: 5,
        offset: 0,
        unpaid: false,
        type: "incoming",
      });
      assert.strictEqual(result.transactions.length, 1);
      assert.strictEqual(result.transactions[0]?.amount, 1000);
    }),
  );

  it.effect(
    "capabilitiesFromInfoEvent parses methods, extensions, notifications, and encryption",
    () =>
      Effect.gen(function* () {
        const { info, walletPrivkey } = yield* fixture;
        const infoEvent = yield* Crypto.signEvent(
          {
            kind: 13194,
            content: "pay_invoice get_balance make_hold_invoice",
            tags: [
              ["encryption", "nip44_v2 nip04"],
              ["extensions", "02 03 08"],
              ["notifications", "payment_received payment_sent"],
            ],
            created_at: 1700000000,
            pubkey: info.walletPubkey,
          },
          walletPrivkey,
        );
        assert.deepStrictEqual(Nwc.capabilitiesFromInfoEvent(infoEvent), {
          encryption: "nip44_v2",
          methods: ["pay_invoice", "get_balance", "make_hold_invoice"],
          extensions: ["02", "03", "08"],
          notifications: ["payment_received", "payment_sent"],
        });
      }),
  );

  it.effect("payInvoice sends pay_invoice and decodes preimage and fees", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedMethod: string | undefined;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            observedMethod = body.method;
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay_invoice",
              result: { preimage: "ab".repeat(32), fees_paid: 12 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const result = yield* Nwc.payInvoice(info, "lnbc1payment", 21_000).pipe(
        Effect.provide(layer),
      );
      assert.strictEqual(observedMethod, "pay_invoice");
      assert.deepStrictEqual(observedParams, { invoice: "lnbc1payment", amount: 21_000 });
      assert.deepStrictEqual(result, { preimage: "ab".repeat(32), fees_paid: 12 });
    }),
  );

  it.effect("payKeysend sends msats, pubkey, preimage, TLV records, and metadata", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedMethod: string | undefined;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            observedMethod = body.method;
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay_keysend",
              result: { preimage: "cd".repeat(32), fees_paid: 5 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const result = yield* Nwc.payKeysend(info, 15, "03" + "aa".repeat(32), {
        preimage: "ef".repeat(32),
        tlvRecords: [{ type: 5482373484, value: "ab" }],
        metadata: { comment: "boost" },
      }).pipe(Effect.provide(layer));
      assert.strictEqual(observedMethod, "pay_keysend");
      assert.deepStrictEqual(observedParams, {
        amount: 15_000,
        pubkey: "03" + "aa".repeat(32),
        preimage: "ef".repeat(32),
        tlv_records: [{ type: 5482373484, value: "ab" }],
        metadata: { comment: "boost" },
      });
      assert.deepStrictEqual(result, { preimage: "cd".repeat(32), fees_paid: 5 });
    }),
  );

  it.effect("hold invoice methods use the NIP-47 extension 03 method names and params", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const calls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> =
        [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            calls.push(body);
            const result =
              body.method === "make_hold_invoice"
                ? {
                    type: "incoming",
                    state: "pending",
                    payment_hash: body.params["payment_hash"],
                    amount: body.params["amount"],
                  }
                : {};
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: body.method,
              result,
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const paymentHash = "12".repeat(32);
      const made = yield* Nwc.makeHoldInvoice(info, 10, {
        paymentHash,
        description: "held",
        descriptionHash: "34".repeat(32),
        expiry: 600,
        minCltvExpiryDelta: 144,
        metadata: { comment: "hold" },
      }).pipe(Effect.provide(layer));
      assert.strictEqual(made.payment_hash, paymentHash);
      yield* Nwc.settleHoldInvoice(info, "56".repeat(32)).pipe(Effect.provide(layer));
      yield* Nwc.cancelHoldInvoice(info, paymentHash).pipe(Effect.provide(layer));
      assert.deepStrictEqual(calls, [
        {
          method: "make_hold_invoice",
          params: {
            amount: 10_000,
            payment_hash: paymentHash,
            description: "held",
            description_hash: "34".repeat(32),
            expiry: 600,
            min_cltv_expiry_delta: 144,
            metadata: { comment: "hold" },
          },
        },
        { method: "settle_hold_invoice", params: { preimage: "56".repeat(32) } },
        { method: "cancel_hold_invoice", params: { payment_hash: paymentHash } },
      ]);
    }),
  );

  it.effect("lookupPayment supports transaction_id, BOLT11, and extension selectors", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const seenParams: Array<Record<string, unknown>> = [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "lookup_payment");
            seenParams.push(body.params);
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "lookup_payment",
              result: {
                transaction_id: "tx-1",
                type: "outgoing",
                state: "settled",
                payment_type: "bolt11",
                amount: 21_000,
                created_at: 1700000000,
                details: {
                  payment_hash: "ab".repeat(32),
                  preimage: "cd".repeat(32),
                },
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const byHash = yield* Nwc.lookupPayment(info, { paymentHash: "ab".repeat(32) }).pipe(
        Effect.provide(layer),
      );
      const byId = yield* Nwc.lookupPayment(info, { transactionId: "tx-1" }).pipe(
        Effect.provide(layer),
      );
      yield* Nwc.lookupPayment(info, {
        paymentType: "bolt11",
        lookup: { payment_hash: "ab".repeat(32) },
      }).pipe(Effect.provide(layer));
      assert.strictEqual(byHash.transaction_id, "tx-1");
      assert.strictEqual(byId.type, "outgoing");
      assert.deepStrictEqual(byHash.details, {
        payment_hash: "ab".repeat(32),
        preimage: "cd".repeat(32),
      });
      assert.deepStrictEqual(seenParams, [
        { payment_hash: "ab".repeat(32) },
        { transaction_id: "tx-1" },
        { payment_type: "bolt11", lookup: { payment_hash: "ab".repeat(32) } },
      ]);
    }),
  );

  it.effect("notifications verifies, decrypts, and skips invalid or mismatched events", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const payload = {
        notification_type: "payment_received",
        notification: {
          type: "incoming",
          state: "settled",
          invoice: "lnbc1notify",
          payment_hash: "ab".repeat(32),
          preimage: "cd".repeat(32),
          amount: 1000,
        },
      } as const;
      const valid = yield* walletNotification(
        "nip44_v2",
        23197,
        walletPrivkey,
        info.walletPubkey,
        info.appPubkey,
        payload,
      );
      const attackerPrivkey = "33".repeat(32);
      const attackerPubkey = yield* Crypto.getPublicKeyHex(attackerPrivkey);
      const forged = yield* walletNotification(
        "nip44_v2",
        23197,
        attackerPrivkey,
        attackerPubkey,
        info.appPubkey,
        payload,
      );
      const wrongKind = yield* walletNotification(
        "nip44_v2",
        23196,
        walletPrivkey,
        info.walletPubkey,
        info.appPubkey,
        payload,
      );
      const tampered = { ...valid, content: `${valid.content}AAAA` };
      let observedSubscribe: RelaySubscribeRequest | undefined;
      const layer = relayLayer({
        subscribe: (request) => {
          observedSubscribe = request;
          return Stream.fromArray([forged, wrongKind, tampered, valid]);
        },
      });
      const received = yield* Nwc.notifications(info).pipe(
        Stream.runCollect,
        Effect.provide(layer),
      );
      assert.lengthOf(received, 1);
      assert.strictEqual(received[0]?.notification_type, "payment_received");
      assert.strictEqual(received[0]?.notification.invoice, "lnbc1notify");
      assert.strictEqual(received[0]?.notification.amount, 1000);
      assert.deepStrictEqual(observedSubscribe, {
        url: info.relay,
        filter: {
          kinds: [23197],
          authors: [info.walletPubkey],
          "#p": [info.appPubkey],
        },
      });
    }),
  );

  it.effect("notifications uses kind 23196 and NIP-04 when NIP-04 is negotiated", () =>
    Effect.gen(function* () {
      const { info, walletPrivkey } = yield* fixture;
      const infoNip04: NwcInfo = { ...info, encryption: "nip04" };
      const payload = {
        notification_type: "hold_invoice_accepted",
        notification: {
          type: "incoming",
          state: "accepted",
          payment_hash: "12".repeat(32),
          amount: 5000,
          settle_deadline: 800_000,
        },
      };
      const valid = yield* walletNotification(
        "nip04",
        23196,
        walletPrivkey,
        info.walletPubkey,
        info.appPubkey,
        payload,
      );
      let observedKinds: ReadonlyArray<number> | undefined;
      const layer = relayLayer({
        subscribe: (request) => {
          observedKinds = request.filter.kinds;
          return Stream.fromArray([valid]);
        },
      });
      const received = yield* Nwc.notifications(infoNip04).pipe(
        Stream.runCollect,
        Effect.provide(layer),
      );
      assert.deepStrictEqual(observedKinds, [23196]);
      assert.lengthOf(received, 1);
      assert.strictEqual(received[0]?.notification_type, "hold_invoice_accepted");
      assert.strictEqual(received[0]?.notification.settle_deadline, 800_000);
    }),
  );

  it.effect("makeOffer sends BOLT12 offer params and decodes fixed and variable offers", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const calls: Array<Record<string, unknown>> = [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "make_offer");
            calls.push(body.params);
            const fixed = body.params["amount"] !== undefined;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "make_offer",
              result: {
                offer_id: fixed ? "ab".repeat(32) : "cd".repeat(32),
                offer: fixed ? "lno1fixed" : "lno1variable",
                amount: fixed ? body.params["amount"] : null,
                ...(fixed ? { description: "coffee" } : {}),
                ...(fixed ? { issuer: "example.com" } : {}),
                single_use: fixed ? true : false,
                created_at: 1700000000,
                ...(fixed ? { expires_at: 1700000100 } : {}),
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const fixed = yield* Nwc.makeOffer(info, {
        amount: 123_000,
        description: "coffee",
        issuer: "example.com",
        singleUse: true,
        expiresAt: 1700000100,
        metadata: { order: "42" },
      }).pipe(Effect.provide(layer));
      const variable = yield* Nwc.makeOffer(info).pipe(Effect.provide(layer));

      assert.strictEqual(fixed.offer, "lno1fixed");
      assert.strictEqual(fixed.amount, 123_000);
      assert.isTrue(fixed.single_use);
      assert.strictEqual(fixed.expires_at, 1700000100);
      assert.strictEqual(variable.offer, "lno1variable");
      assert.isNull(variable.amount);
      assert.isFalse(variable.single_use);
      assert.deepStrictEqual(calls, [
        {
          amount: 123_000,
          description: "coffee",
          issuer: "example.com",
          single_use: true,
          expires_at: 1700000100,
          metadata: { order: "42" },
        },
        {},
      ]);
    }),
  );

  it.effect("getBudget decodes configured, zero, and absent budgets", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const results: ReadonlyArray<Record<string, unknown>> = [
        {
          used_budget: 10_000,
          total_budget: 100_000,
          renews_at: 1693876973,
          renewal_period: "monthly",
        },
        {
          used_budget: 0,
          total_budget: 0,
          renewal_period: "never",
        },
        {},
      ];
      let callIndex = 0;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "get_budget");
            assert.deepStrictEqual(body.params, {});
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_budget",
              result: results[callIndex++] ?? {},
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const configured = yield* Nwc.getBudget(info).pipe(Effect.provide(layer));
      const zero = yield* Nwc.getBudget(info).pipe(Effect.provide(layer));
      const absent = yield* Nwc.getBudget(info).pipe(Effect.provide(layer));

      assert.deepStrictEqual(configured, results[0]);
      assert.strictEqual(zero.total_budget, 0);
      assert.strictEqual(zero.renewal_period, "never");
      assert.isUndefined(zero.renews_at);
      assert.deepStrictEqual(absent, {});
      assert.isUndefined(absent.total_budget);
    }),
  );

  it.effect("logout revokes with empty params and treats UNAUTHORIZED as success", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let calls = 0;
      let mode: "success" | "unauthorized" | "restricted" = "success";
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "logout");
            assert.deepStrictEqual(body.params, {});
            calls += 1;
            const payload =
              mode === "success"
                ? { result_type: "logout", result: {} }
                : {
                    result_type: "logout",
                    error: {
                      code: mode === "unauthorized" ? "UNAUTHORIZED" : "RESTRICTED",
                      message: "revoked",
                    },
                  };
            const responseEvent = yield* walletResponse(
              walletPrivkey,
              info.walletPubkey,
              event,
              payload,
            );
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      yield* Nwc.logout(info).pipe(Effect.provide(layer));
      mode = "unauthorized";
      yield* Nwc.logout(info).pipe(Effect.provide(layer));
      mode = "restricted";
      const error = yield* Nwc.logout(info).pipe(Effect.provide(layer), Effect.flip);
      assert.strictEqual(calls, 3);
      assert.strictEqual(error._tag, "WalletError");
      if (error._tag === "WalletError") {
        assert.strictEqual(error.code, "RESTRICTED");
      }
    }),
  );

  it.effect("payBip321 forwards pay params and decodes payment result", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "pay");
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay",
              result: {
                transaction_id: "tx-bip321",
                state: "settled",
                instruction_type: "bolt12",
                amount: 123_000,
                fees_paid: 1000,
                payment_hash: "ab".repeat(32),
                preimage: "cd".repeat(32),
                payer_proof: "lnp1proof",
                txid: "onchain-tx",
                created_at: 1700000000,
                settled_at: 1700000005,
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });
      const result = yield* Nwc.payBip321(info, {
        payment: "bitcoin:?lno=lno1offer",
        amount: 123_000,
        maxFee: 1000,
        payerNote: "thanks",
        metadata: { memo: "test" },
      }).pipe(Effect.provide(layer));

      assert.strictEqual(Nwc.pay, Nwc.payBip321);
      assert.deepStrictEqual(observedParams, {
        payment: "bitcoin:?lno=lno1offer",
        amount: 123_000,
        max_fee: 1000,
        payer_note: "thanks",
        metadata: { memo: "test" },
      });
      assert.strictEqual(result.transaction_id, "tx-bip321");
      assert.strictEqual(result.instruction_type, "bolt12");
      assert.strictEqual(result.fees_paid, 1000);
      assert.strictEqual(result.payer_proof, "lnp1proof");
      assert.strictEqual(result.txid, "onchain-tx");
      assert.strictEqual(result.settled_at, 1700000005);
    }),
  );

  it.effect("receiveBip321 forwards optional params and decodes the BIP-321 URI", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const calls: Array<Record<string, unknown>> = [];
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "receive");
            calls.push(body.params);
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "receive",
              result: {
                bip321: "bitcoin:?lightning=lnbc1&lno=lno1",
                transaction_id: "receive-1",
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const variable = yield* Nwc.receiveBip321(info).pipe(Effect.provide(layer));
      const fixed = yield* Nwc.receive(info, {
        amount: 50_000,
        description: "tip",
        metadata: { source: "app" },
      }).pipe(Effect.provide(layer));

      assert.strictEqual(Nwc.receive, Nwc.receiveBip321);
      assert.strictEqual(variable.bip321, "bitcoin:?lightning=lnbc1&lno=lno1");
      assert.strictEqual(variable.transaction_id, "receive-1");
      assert.strictEqual(fixed.bip321, "bitcoin:?lightning=lnbc1&lno=lno1");
      assert.deepStrictEqual(calls, [
        {},
        { amount: 50_000, description: "tip", metadata: { source: "app" } },
      ]);
    }),
  );

  it.effect("receiveCashu forwards the token and decodes the result", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "receive_cashu");
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "receive_cashu",
              result: { amount: 10, mint_url: "https://8333.space:3338" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.receiveCashu(info, { token: v3Token }).pipe(Effect.provide(layer));
      assert.deepStrictEqual(observedParams, { token: v3Token });
      assert.deepStrictEqual(result, { amount: 10, mint_url: "https://8333.space:3338" });
    }),
  );

  it.effect("receiveCashu fails before any relay exchange when the token is malformed", () =>
    Effect.gen(function* () {
      const { info44: info } = yield* fixture;
      let exchanged = false;
      const layer = relayLayer({
        exchange: () => {
          exchanged = true;
          return Effect.succeed([]);
        },
      });
      const error = yield* Nwc.receiveCashu(info, { token: "not-a-token" }).pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "InvalidCashuToken");
      assert.isFalse(exchanged);
    }),
  );

  it.effect("payCashuRequest forwards the request and decodes a result without a token", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            assert.strictEqual(body.method, "pay_cashu_request");
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay_cashu_request",
              result: { amount: 5000 },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.payCashuRequest(info, { payment_request: creq }).pipe(
        Effect.provide(layer),
      );
      assert.deepStrictEqual(observedParams, { payment_request: creq });
      assert.deepStrictEqual(result, { amount: 5000 });
    }),
  );

  it.effect("payCashuRequest forwards the amount override and returns a token", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay_cashu_request",
              result: { amount: 5000, token: "cashuAexample" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.payCashuRequest(info, {
        payment_request: creq,
        amount: 5000,
      }).pipe(Effect.provide(layer));
      assert.deepStrictEqual(observedParams, { payment_request: creq, amount: 5000 });
      assert.deepStrictEqual(result, { amount: 5000, token: "cashuAexample" });
    }),
  );

  it.effect("payCashuRequest fails before any relay exchange when the request is malformed", () =>
    Effect.gen(function* () {
      const { info44: info } = yield* fixture;
      let exchanged = false;
      const layer = relayLayer({
        exchange: () => {
          exchanged = true;
          return Effect.succeed([]);
        },
      });
      const error = yield* Nwc.payCashuRequest(info, { payment_request: "nope" }).pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "InvalidPaymentRequest");
      assert.isFalse(exchanged);
    }),
  );

  it.effect("receiveCashu surfaces wallet errors as WalletError", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "receive_cashu",
              error: { code: "INVALID_TOKEN", message: "token rejected by mint" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const error = yield* Nwc.receiveCashu(info, { token: v3Token }).pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "WalletError");
      if (error._tag === "WalletError") {
        assert.strictEqual(error.method, "receive_cashu");
        assert.strictEqual(error.code, "INVALID_TOKEN");
      }
      assert.deepStrictEqual(observedParams, { token: v3Token });
    }),
  );

  it.effect("payCashuRequest surfaces wallet errors as WalletError", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      let observedParams: Record<string, unknown> | undefined;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const body = yield* requestBodyOf(walletPrivkey, event);
            observedParams = body.params;
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "pay_cashu_request",
              error: { code: "NO_COMPATIBLE_MINT", message: "no mint accepts the request" },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const error = yield* Nwc.payCashuRequest(info, { payment_request: creq }).pipe(
        Effect.provide(layer),
        Effect.flip,
      );
      assert.strictEqual(error._tag, "WalletError");
      if (error._tag === "WalletError") {
        assert.strictEqual(error.method, "pay_cashu_request");
        assert.strictEqual(error.code, "NO_COMPATIBLE_MINT");
      }
      assert.deepStrictEqual(observedParams, { payment_request: creq });
    }),
  );

  it.effect("getBalance decodes the extended CWC balance with per-mint breakdown", () =>
    Effect.gen(function* () {
      const { info44: info, walletPrivkey } = yield* fixture;
      const layer = relayLayer({
        exchange: (request) =>
          Effect.gen(function* () {
            const event = request.event;
            if (event === undefined) return yield* Effect.die("missing event");
            const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
              result_type: "get_balance",
              result: {
                balance: 50000,
                max_sendable: 30000,
                mints: [{ mint_url: "https://mint.example.com", balance: 30000, unit: "msat" }],
              },
            });
            return [responseEvent];
          }).pipe(Effect.orDie),
      });

      const result = yield* Nwc.getBalance(info).pipe(Effect.provide(layer));
      assert.deepStrictEqual(result, {
        balance: 50000,
        max_sendable: 30000,
        mints: [{ mint_url: "https://mint.example.com", balance: 30000, unit: "msat" }],
      });
    }),
  );
});
