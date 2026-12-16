import { Duration, Effect, Fiber, Option, Stream } from "effect";
import { Relay, Session } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";
export const amountSats = Number(process.env["INVOICE_AMOUNT_SATS"] ?? "21");
export const cancelAfterSeconds = Number(process.env["CANCEL_AFTER_SECONDS"] ?? "0");

/**
 * Create an invoice, print it, and wait for the session to reach a terminal state.
 * Set CANCEL_AFTER_SECONDS to a positive number to demonstrate cancellation.
 */
export const program = Effect.scoped(
  Effect.gen(function* () {
    const session = yield* Session.connect(pairingString, {
      pollIntervalMillis: 1000,
      paymentTimeoutSeconds: 120,
    });

    const cancelFiber =
      cancelAfterSeconds > 0
        ? yield* session.cancel.pipe(
            Effect.delay(Duration.seconds(cancelAfterSeconds)),
            Effect.forkChild,
          )
        : undefined;

    const invoice = yield* session.createInvoice(amountSats, "nostr-wallet-effect example");
    yield* Effect.log(`Pay this invoice: ${invoice.invoice ?? "(no invoice returned)"}`);

    const finalState = yield* session.changes.pipe(
      Stream.filter(
        (state) =>
          state._tag === "Settled" ||
          state._tag === "Expired" ||
          state._tag === "Canceled" ||
          state._tag === "Failed",
      ),
      Stream.take(1),
      Stream.runHead,
    );
    yield* Effect.log(Option.getOrUndefined(finalState));

    if (cancelFiber !== undefined) {
      yield* Fiber.interrupt(cancelFiber);
    }
  }),
).pipe(Effect.provide(Relay.layer));

export const run = () => Effect.runPromise(program);
