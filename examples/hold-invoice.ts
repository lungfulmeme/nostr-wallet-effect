import { Effect, Fiber, Stream } from "effect";
import { Crypto, Nwc, Relay } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";
export const holdAction = process.env["HOLD_INVOICE_ACTION"] ?? "settle";

/**
 * Create a hold invoice, wait for the payer to lock funds, then settle or cancel it.
 * Set HOLD_INVOICE_ACTION=cancel to cancel instead of settling.
 */
export const program = Effect.scoped(
  Effect.gen(function* () {
    const info = yield* Nwc.connect(pairingString);

    const preimage = Crypto.randomPrivateKeyHex();
    const preimageBytes = yield* Crypto.hexToBytes(preimage);
    const paymentHash = Crypto.sha256Hex(preimageBytes);

    // Open the notification stream before creating the invoice so acceptance cannot be missed.
    const accepted = yield* Nwc.notifications(info).pipe(
      Stream.filter(
        (event) =>
          event.notification_type === "hold_invoice_accepted" &&
          event.notification.payment_hash === paymentHash,
      ),
      Stream.take(1),
      Stream.runCollect,
      Effect.forkChild,
    );

    const holdInvoice = yield* Nwc.makeHoldInvoice(info, 100, {
      paymentHash,
      description: "Hold invoice example",
    });
    yield* Effect.log(`Share this hold invoice: ${holdInvoice.invoice ?? "(missing)"}`);
    yield* Effect.log(`payment_hash=${paymentHash}`);
    yield* Effect.log("Waiting for hold_invoice_accepted notification...");

    const notifications = yield* Fiber.join(accepted);
    yield* Effect.log(notifications);

    if (holdAction === "cancel") {
      yield* Nwc.cancelHoldInvoice(info, paymentHash);
      yield* Effect.log(`Canceled hold invoice ${paymentHash}`);
    } else {
      yield* Nwc.settleHoldInvoice(info, preimage);
      yield* Effect.log(`Settled hold invoice with preimage ${preimage}`);
    }
  }),
).pipe(Effect.provide(Relay.layer));

export const run = () => Effect.runPromise(program);
