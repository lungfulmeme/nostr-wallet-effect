import { schnorr } from "@noble/curves/secp256k1.js";
import { assert, describe, it } from "@effect/vitest";
import { Effect, Layer } from "effect";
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
} from "../src/index.js";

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
      content: "get_info get_balance make_invoice lookup_invoice pay_invoice list_transactions",
      tags: encryptionTag === undefined ? [] : [["encryption", encryptionTag]],
      created_at: 1700000000,
      pubkey: walletPubkey,
    },
    walletPrivkey,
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
});
