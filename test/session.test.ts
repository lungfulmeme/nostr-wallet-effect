import { assert, describe, it } from "@effect/vitest";
import { Effect, Fiber, Layer, Stream } from "effect";
import { TestClock } from "effect/testing";
import * as Crypto from "../src/codec.js";
import {
  Nip44,
  Relay,
  Session,
  type NostrEvent,
  type NwcInfo,
  type RelayService,
} from "../src/index.js";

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
    encryption: "nip44_v2",
  };
  return { info, walletPrivkey };
});

const relayLayer = (service: Partial<RelayService>): Layer.Layer<Relay> =>
  Layer.succeed(Relay, {
    exchange: () => Effect.succeed([]),
    publish: () => Effect.void,
    subscribe: () => Stream.empty,
    ...service,
  });

const walletResponse = (
  walletPrivkey: string,
  walletPubkey: string,
  request: NostrEvent,
  payload: unknown,
) =>
  Effect.gen(function* () {
    const content = yield* Nip44.encryptMessage(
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

const requestBody = (walletPrivkey: string, request: NostrEvent) =>
  Effect.gen(function* () {
    const plaintext = yield* Nip44.decryptMessage(walletPrivkey, request.pubkey, request.content);
    return JSON.parse(plaintext) as {
      method: string;
      params: Record<string, unknown>;
    };
  });

const yieldUntil = (predicate: () => boolean): Effect.Effect<void, never> =>
  Effect.gen(function* () {
    for (let attempt = 0; attempt < 2000; attempt++) {
      if (predicate()) return;
      yield* Effect.yieldNow;
    }
    return yield* Effect.die(new Error("Condition was not met before the yield budget ran out"));
  });

const waitForState = (
  session: Session.PaymentSessionService,
  tag: Session.PaymentState["_tag"],
): Effect.Effect<Session.PaymentState, never> =>
  Effect.gen(function* () {
    for (let attempt = 0; attempt < 2000; attempt++) {
      const state = yield* session.state;
      if (state._tag === tag) return state;
      yield* Effect.yieldNow;
    }
    return yield* Effect.die(
      new Error(`State ${tag} was not reached before the yield budget ran out`),
    );
  });

const stateTags = (states: ReadonlyArray<Session.PaymentState>): Array<string> =>
  states.map((state) => state._tag);

describe("Session", () => {
  it.effect("createInvoice polls until settled and streams state transitions", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { info, walletPrivkey } = yield* fixture;
        let lookupCount = 0;
        const layer = relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const body = yield* requestBody(walletPrivkey, event);
              if (body.method === "make_invoice") {
                const responseEvent = yield* walletResponse(
                  walletPrivkey,
                  info.walletPubkey,
                  event,
                  {
                    result_type: "make_invoice",
                    result: {
                      type: "incoming",
                      state: "pending",
                      invoice: "lnbc1sessioninvoice",
                      amount: body.params.amount,
                    },
                  },
                );
                return [responseEvent];
              }
              if (body.method === "lookup_invoice") {
                lookupCount += 1;
                const settled = lookupCount >= 2;
                const responseEvent = yield* walletResponse(
                  walletPrivkey,
                  info.walletPubkey,
                  event,
                  {
                    result_type: "lookup_invoice",
                    result: {
                      type: "incoming",
                      state: settled ? "settled" : "pending",
                      invoice: body.params.invoice,
                      ...(settled ? { preimage: "preimage-session" } : {}),
                    },
                  },
                );
                return [responseEvent];
              }
              return yield* Effect.die(`Unexpected method ${body.method}`);
            }).pipe(Effect.orDie),
        });

        const session = yield* Session.make(info, {
          pollIntervalMillis: 1000,
          paymentTimeoutSeconds: 10,
        }).pipe(Effect.provide(layer));
        assert.strictEqual((yield* session.state)._tag, "Ready");

        const collector = yield* session.changes.pipe(
          Stream.take(4),
          Stream.runCollect,
          Effect.forkChild,
        );
        yield* Effect.yieldNow;

        const transaction = yield* session.createInvoice(5, "coffee");
        assert.strictEqual(transaction.invoice, "lnbc1sessioninvoice");

        yield* yieldUntil(() => lookupCount >= 1);
        assert.strictEqual((yield* session.state)._tag, "AwaitingPayment");
        yield* TestClock.adjust("1 second");
        const settled = yield* waitForState(session, "Settled");
        assert.strictEqual(settled._tag, "Settled");
        if (settled._tag === "Settled") {
          assert.strictEqual(settled.invoice, "lnbc1sessioninvoice");
          assert.strictEqual(settled.preimage, "preimage-session");
        }

        const states = yield* Fiber.join(collector);
        assert.deepStrictEqual(stateTags(states), [
          "Ready",
          "CreatingInvoice",
          "AwaitingPayment",
          "Settled",
        ]);

        const settledLookups = lookupCount;
        yield* TestClock.adjust("5 seconds");
        yield* Effect.yieldNow;
        assert.strictEqual(lookupCount, settledLookups);
      }),
    ),
  );

  it.effect("cancel interrupts the polling fiber and stops further lookups", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { info, walletPrivkey } = yield* fixture;
        let lookupCount = 0;
        const layer = relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const body = yield* requestBody(walletPrivkey, event);
              if (body.method === "make_invoice") {
                const responseEvent = yield* walletResponse(
                  walletPrivkey,
                  info.walletPubkey,
                  event,
                  {
                    result_type: "make_invoice",
                    result: {
                      type: "incoming",
                      state: "pending",
                      invoice: "lnbc1cancel",
                    },
                  },
                );
                return [responseEvent];
              }
              lookupCount += 1;
              const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
                result_type: "lookup_invoice",
                result: { state: "pending", invoice: "lnbc1cancel" },
              });
              return [responseEvent];
            }).pipe(Effect.orDie),
        });

        const session = yield* Session.make(info, {
          pollIntervalMillis: 1000,
          paymentTimeoutSeconds: 30,
        }).pipe(Effect.provide(layer));
        yield* session.createInvoice(1);
        yield* yieldUntil(() => lookupCount >= 1);

        const canceled = yield* session.cancel;
        assert.strictEqual(canceled, undefined);
        const state = yield* session.state;
        assert.strictEqual(state._tag, "Canceled");
        if (state._tag === "Canceled") {
          assert.strictEqual(state.invoice, "lnbc1cancel");
        }

        const lookupsAtCancel = lookupCount;
        yield* TestClock.adjust("10 seconds");
        for (let i = 0; i < 10; i++) yield* Effect.yieldNow;
        assert.strictEqual(lookupCount, lookupsAtCancel);
        assert.strictEqual((yield* session.state)._tag, "Canceled");

        yield* session.reset;
        assert.strictEqual((yield* session.state)._tag, "Idle");
      }),
    ),
  );

  it.effect("moves to Expired when the payment timeout elapses", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { info, walletPrivkey } = yield* fixture;
        let lookupCount = 0;
        const layer = relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const body = yield* requestBody(walletPrivkey, event);
              if (body.method === "make_invoice") {
                const responseEvent = yield* walletResponse(
                  walletPrivkey,
                  info.walletPubkey,
                  event,
                  {
                    result_type: "make_invoice",
                    result: { state: "pending", invoice: "lnbc1timeout" },
                  },
                );
                return [responseEvent];
              }
              lookupCount += 1;
              const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
                result_type: "lookup_invoice",
                result: { state: "pending", invoice: "lnbc1timeout" },
              });
              return [responseEvent];
            }).pipe(Effect.orDie),
        });

        const session = yield* Session.make(info, {
          pollIntervalMillis: 1000,
          paymentTimeoutSeconds: 2,
        }).pipe(Effect.provide(layer));
        yield* session.createInvoice(1);
        yield* yieldUntil(() => lookupCount >= 1);
        yield* TestClock.adjust("3 seconds");
        const expired = yield* waitForState(session, "Expired");
        assert.strictEqual(expired._tag, "Expired");
        if (expired._tag === "Expired") {
          assert.strictEqual(expired.invoice, "lnbc1timeout");
        }

        const lookupsAtExpiry = lookupCount;
        yield* TestClock.adjust("5 seconds");
        for (let i = 0; i < 10; i++) yield* Effect.yieldNow;
        assert.strictEqual(lookupCount, lookupsAtExpiry);
      }),
    ),
  );

  it.effect("moves to Failed when invoice creation returns a wallet error", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { info, walletPrivkey } = yield* fixture;
        const layer = relayLayer({
          exchange: (request) =>
            Effect.gen(function* () {
              const event = request.event;
              if (event === undefined) return yield* Effect.die("missing event");
              const responseEvent = yield* walletResponse(walletPrivkey, info.walletPubkey, event, {
                result_type: "make_invoice",
                error: { code: "RESTRICTED", message: "not allowed" },
              });
              return [responseEvent];
            }).pipe(Effect.orDie),
        });

        const session = yield* Session.make(info).pipe(Effect.provide(layer));
        const error = yield* session.createInvoice(1).pipe(Effect.flip);
        assert.strictEqual(error._tag, "WalletError");
        const state = yield* session.state;
        assert.strictEqual(state._tag, "Failed");
        if (state._tag === "Failed") {
          assert.strictEqual(state.reason, "RESTRICTED: not allowed");
        }
      }),
    ),
  );
});
