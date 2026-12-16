import { Effect, Ref, Stream } from "effect";
import { Nwc, Relay, type NostrEvent, type RelayService } from "../src/index.js";

const pairingString = `nostr+walletconnect://${"22".repeat(32)}?relay=${encodeURIComponent("wss://relay.example")}&secret=${"11".repeat(32)}`;

/** Exercise the request pipeline offline with an injected Relay service. */
export const program = Effect.gen(function* () {
  const published = yield* Ref.make<ReadonlyArray<NostrEvent>>([]);
  const relay: RelayService = {
    exchange: () => Effect.succeed([]),
    publish: (_url, event) => Ref.update(published, (events) => [...events, event]),
    subscribe: () => Stream.empty,
  };

  const info = yield* Nwc.parseNwcString(pairingString);
  const info44 = { ...info, encryption: "nip44_v2" as const };
  const requestId = yield* Nwc.tryToPayInvoice(info44, "lnbc1example", 21_000).pipe(
    Effect.provideService(Relay, relay),
  );

  const events = yield* Ref.get(published);
  const request = events[0];
  yield* Effect.log(
    `Published request ${requestId} (kind ${request?.kind ?? "missing"}, tags ${JSON.stringify(request?.tags ?? [])})`,
  );
});

export const run = () => Effect.runPromise(program);
