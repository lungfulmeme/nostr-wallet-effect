import { Effect, Layer } from "effect";
import { FetchHttpClient } from "effect/http";
import { Nwc, Relay, Zap } from "../src/index.js";

export const pairingString = process.env["NWC_PAIRING_STRING"] ?? "";

export const program = Effect.gen(function* () {
  const info = yield* Nwc.connect(pairingString);
  yield* Effect.log(`Encryption: ${info.encryption}`);
  const wallet = yield* Nwc.getInfo(info);
  yield* Effect.log(`Wallet: ${wallet.alias ?? wallet.pubkey ?? "unknown"}`);

  const balance = yield* Nwc.getBalance(info);
  yield* Effect.log(`Balance: ${balance.balance} msats`);

  const [invoice, checkingId] = yield* Zap.getZapRequest("supertestnet@stacker.news", 100);
  yield* Effect.log(`Zap invoice: ${invoice} (checking id ${checkingId})`);
}).pipe(Effect.provide(Layer.mergeAll(Relay.layer, FetchHttpClient.layer)));

export const run = () => Effect.runPromise(program);
