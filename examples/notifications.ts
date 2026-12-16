import { Effect, Stream } from "effect";
import { Nwc, Relay } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";

/** Subscribe to verified wallet notifications until the first incoming payment arrives. */
export const program = Effect.gen(function* () {
  const info = yield* Nwc.connect(pairingString);

  const received = yield* Nwc.notifications(info).pipe(
    Stream.tap((event) =>
      Effect.log(
        `Notification: ${event.notification_type} (${event.notification.amount ?? 0} msats)`,
      ),
    ),
    Stream.filter(
      (event) =>
        event.notification_type === "payment_received" ||
        event.notification_type === "hold_invoice_accepted",
    ),
    Stream.take(1),
    Stream.runCollect,
  );

  const notification = received[0];
  if (notification === undefined) {
    yield* Effect.log("Notification stream ended without a notification");
    return;
  }
  yield* Effect.log(
    `Received ${notification.notification_type}: payment_hash=${notification.notification.payment_hash ?? "unknown"}`,
  );
}).pipe(Effect.provide(Relay.layer));

export const run = () => Effect.runPromise(program);
