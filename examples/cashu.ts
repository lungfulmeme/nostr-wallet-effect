import { Effect } from "effect";
import { Cashu, Nwc, Relay } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";
export const cashuToken = process.env["CASHU_TOKEN"] ?? "";
export const paymentRequest = process.env["CASHU_PAYMENT_REQUEST"] ?? "";

/**
 * Read the multi-mint balance, receive a Cashu token, and pay a NUT-18
 * payment request (supplying an amount override when the request has none).
 */
export const program = Effect.gen(function* () {
  const info = yield* Nwc.connect(pairingString);

  const balance = yield* Nwc.getBalance(info);
  const mints =
    balance.mints === undefined
      ? []
      : balance.mints.map((mint) => `${mint.mint_url}=${mint.balance} ${mint.unit}`);
  yield* Effect.log(
    `Balance: ${balance.balance} msats` +
      (balance.max_sendable === undefined ? "" : ` (max sendable ${balance.max_sendable})`) +
      (mints.length > 0 ? `; mints: ${mints.join(", ")}` : ""),
  );

  if (cashuToken !== "") {
    const received = yield* Nwc.receiveCashu(info, { token: cashuToken });
    yield* Effect.log(`Received ${received.amount} of ${received.mint_url}`);
  }

  if (paymentRequest !== "") {
    const parsed = yield* Cashu.parsePaymentRequest(paymentRequest);
    const params =
      parsed.a === undefined
        ? { payment_request: paymentRequest, amount: 5000 }
        : { payment_request: paymentRequest };
    const paid = yield* Nwc.payCashuRequest(info, params);
    yield* Effect.log(
      `Paid ${paid.amount} msats` + (paid.token === undefined ? "" : " (token returned)"),
    );
  }
}).pipe(Effect.provide(Relay.layer));

export const run = () => Effect.runPromise(program);
