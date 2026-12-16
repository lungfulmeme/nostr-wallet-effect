import { schnorr } from "@noble/curves/secp256k1.js";
import { assert, describe, it } from "@effect/vitest";
import { Effect, Layer, Stream } from "effect";
import { HttpClient, HttpClientResponse } from "effect/http";
import * as Crypto from "../src/codec.js";
import { Relay, RelayTimeout, Zap, type NostrEvent, type RelayService } from "../src/index.js";

const hex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "hex"));

const relayLayer = (service: Partial<RelayService>): Layer.Layer<Relay> =>
  Layer.succeed(Relay, {
    exchange: () => Effect.succeed([]),
    publish: () => Effect.void,
    subscribe: () => Stream.empty,
    ...service,
  });

describe("Zap", () => {
  it.effect("getZapRequest fetches LNURL pay params and returns invoice + checking id", () =>
    Effect.gen(function* () {
      const walletPrivkey = "22".repeat(32);
      const walletPubkey = yield* Crypto.getPublicKeyHex(walletPrivkey);
      let zapEventRequested: string | undefined;
      const seenRequests: Array<string> = [];

      const client = HttpClient.make((request, url) =>
        Effect.sync(() => {
          seenRequests.push(url.toString());
          if (url.pathname.endsWith("/.well-known/lnurlp/alice")) {
            return HttpClientResponse.fromWeb(
              request,
              new Response(
                JSON.stringify({
                  callback: "https://example.test/lnurlp/callback",
                  nostrPubkey: walletPubkey,
                }),
                {
                  status: 200,
                  headers: { "content-type": "application/json" },
                },
              ),
            );
          }
          const nostr = url.searchParams.get("nostr");
          if (nostr !== null) zapEventRequested = nostr;
          assert.strictEqual(url.searchParams.get("amount"), "500000");
          return HttpClientResponse.fromWeb(
            request,
            new Response(JSON.stringify({ pr: "lnbc1fakeinvoice" }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        }),
      );

      const [invoice, checkingId] = yield* Zap.getZapRequest("alice@example.test", 500, [
        "wss://relay.one",
        "wss://relay.two",
      ]).pipe(Effect.provideService(HttpClient.HttpClient, client));

      assert.strictEqual(invoice, "lnbc1fakeinvoice");
      assert.isDefined(zapEventRequested);
      if (zapEventRequested === undefined) return;
      const event = JSON.parse(zapEventRequested) as NostrEvent;
      assert.strictEqual(event.kind, 9734);
      assert.strictEqual(event.pubkey, checkingId);
      assert.isTrue(schnorr.verify(hex(event.sig), hex(event.id), hex(event.pubkey)));
      assert.deepStrictEqual(event.tags, [
        ["relays", "wss://relay.one", "wss://relay.two"],
        ["amount", "500000"],
        ["p", walletPubkey],
        ["e", checkingId],
      ]);
      assert.isTrue(
        seenRequests.some((url) => url.startsWith("https://example.test/.well-known/lnurlp/alice")),
      );
    }),
  );

  it.effect("checkZapStatus returns the receipt only when its bolt11 matches", () =>
    Effect.gen(function* () {
      const receipt: NostrEvent = {
        id: "aa".repeat(32),
        pubkey: "bb".repeat(32),
        created_at: 1700000000,
        kind: 9735,
        tags: [["bolt11", "lnbc1invoice"]],
        content: "",
        sig: "cc".repeat(64),
      };
      const layer = relayLayer({
        exchange: () => Effect.succeed([receipt]),
      });
      const found = yield* Zap.checkZapStatus("lnbc1invoice", "checking-id").pipe(
        Effect.provide(layer),
      );
      assert.deepStrictEqual(found, receipt);

      const mismatch = yield* Zap.checkZapStatus("lnbc1other", "checking-id").pipe(
        Effect.provide(layer),
      );
      assert.strictEqual(mismatch, "not paid yet");
    }),
  );

  it.effect("checkZapStatus treats timeouts as not paid yet", () =>
    Effect.gen(function* () {
      const layer = relayLayer({
        exchange: () =>
          Effect.fail(
            new RelayTimeout({
              relay: "wss://relay.example",
              operation: "checkZapStatus",
              seconds: 3,
            }),
          ),
      });
      const status = yield* Zap.checkZapStatus("lnbc1invoice", "checking-id").pipe(
        Effect.provide(layer),
      );
      assert.strictEqual(status, "not paid yet");
    }),
  );
});
