import { Effect } from "effect";
import { Nwc, Relay } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";

/**
 * Inspect wallet capabilities, check the connection budget, create a BOLT12 offer,
 * request a BIP-321 receive URI, and look up the resulting payment record when present.
 */
export const program = Effect.gen(function* () {
  const info = yield* Nwc.connect(pairingString);

  const infoEvent = yield* Nwc.getWalletInfoEvent(info);
  if (infoEvent !== undefined) {
    const capabilities = Nwc.capabilitiesFromInfoEvent(infoEvent);
    yield* Effect.log(
      `Methods: ${capabilities.methods.join(", ") || "(none)"}; extensions: ${capabilities.extensions.join(", ") || "(none)"}`,
    );
  }

  const budget = yield* Nwc.getBudget(info);
  if (budget.total_budget === undefined) {
    yield* Effect.log("No budget configured for this connection");
  } else {
    yield* Effect.log(
      `Budget: ${budget.used_budget ?? 0}/${budget.total_budget} msats (${budget.renewal_period})`,
    );
  }

  const offer = yield* Nwc.makeOffer(info, {
    amount: 21_000,
    description: "Example BOLT12 offer",
    singleUse: false,
  });
  yield* Effect.log(`BOLT12 offer: ${offer.offer} (offer_id ${offer.offer_id})`);

  const receive = yield* Nwc.receiveBip321(info, {
    amount: 21_000,
    description: "Example BIP-321 receive",
  });
  yield* Effect.log(`BIP-321 receive URI: ${receive.bip321}`);

  if (receive.transaction_id !== undefined) {
    const record = yield* Nwc.lookupPayment(info, { transactionId: receive.transaction_id });
    yield* Effect.log(
      `Lookup ${record.transaction_id}: ${record.state} ${record.amount} msats via ${record.payment_type}`,
    );
  }
}).pipe(Effect.provide(Relay.layer));

export const run = () => Effect.runPromise(program);
