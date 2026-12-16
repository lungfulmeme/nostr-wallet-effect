import { Effect } from "effect";
import { HttpClient, HttpClientResponse } from "effect/http";
import * as Crypto from "./codec.js";
import { CryptoError, LnurlError, RelayError, errorMessage } from "./errors.js";
import { Relay } from "./relay.js";
import {
  InvoiceResponseSchema,
  LnurlPayResponseSchema,
  type EventDraft,
  type NostrEvent,
} from "./schema.js";

export type ZapRequest = readonly [invoice: string, checkingId: string];

export const getZapRequest = Effect.fn("Zap.getZapRequest")(function* (
  lnAddress: string,
  amountSats: number,
  relays: ReadonlyArray<string> = ["wss://nostr.mom"],
): Effect.fn.Return<ZapRequest, LnurlError | CryptoError, HttpClient.HttpClient> {
  const parts = lnAddress.split("@");
  const name = parts[0];
  const domain = parts[1];
  if (parts.length !== 2 || name === undefined || !name || domain === undefined || !domain) {
    return yield* new LnurlError({
      url: lnAddress,
      reason: "Expected a lightning address like name@domain",
    });
  }
  const url = `https://${domain}/.well-known/lnurlp/${name}`;
  const client = (yield* HttpClient.HttpClient).pipe(HttpClient.filterStatusOk);
  const lnurlResponse = yield* client.get(url).pipe(
    Effect.flatMap(HttpClientResponse.schemaBodyJson(LnurlPayResponseSchema)),
    Effect.mapError((cause) => new LnurlError({ url, reason: errorMessage(cause) })),
  );
  const amountMsats = amountSats * 1000;
  const privateKey = Crypto.randomPrivateKeyHex();
  const pubkey = yield* Crypto.getPublicKeyHex(privateKey);
  const draft: EventDraft = {
    kind: 9734,
    content: "",
    tags: [
      ["relays", ...relays],
      ["amount", String(amountMsats)],
      ["p", lnurlResponse.nostrPubkey],
      ["e", pubkey],
    ],
    created_at: Math.floor(Date.now() / 1000),
    pubkey,
  };
  const event = yield* Crypto.signEvent(draft, privateKey);
  let callbackUrl: URL;
  try {
    callbackUrl = new URL(lnurlResponse.callback);
  } catch (cause) {
    return yield* new LnurlError({
      url: lnurlResponse.callback,
      reason: `Invalid LNURL callback URL: ${errorMessage(cause)}`,
    });
  }
  callbackUrl.searchParams.set("amount", String(amountMsats));
  callbackUrl.searchParams.set("nostr", JSON.stringify(event));
  const invoiceResponse = yield* client.get(callbackUrl.toString()).pipe(
    Effect.flatMap(HttpClientResponse.schemaBodyJson(InvoiceResponseSchema)),
    Effect.mapError(
      (cause) =>
        new LnurlError({
          url: callbackUrl.toString(),
          reason: errorMessage(cause),
        }),
    ),
  );
  return [invoiceResponse.pr, pubkey] as const;
});

export const checkZapStatus = Effect.fn("Zap.checkZapStatus")(function* (
  invoice: string,
  checkingId: string,
  relays: ReadonlyArray<string> = ["wss://nostr.mom"],
  options: { readonly timeoutSeconds?: number } = {},
): Effect.fn.Return<NostrEvent | "not paid yet", RelayError, Relay> {
  const relayUrl = relays[0];
  if (relayUrl === undefined) {
    return yield* new RelayError({
      relay: "",
      reason: "At least one relay URL is required",
    });
  }
  const relay = yield* Relay;
  const events = yield* relay
    .exchange({
      url: relayUrl,
      filter: { kinds: [9735], "#e": [checkingId], limit: 1 },
      timeoutSeconds: options.timeoutSeconds ?? 3,
      operation: "checkZapStatus",
    })
    .pipe(Effect.catchTag("RelayTimeout", () => Effect.succeed([] as ReadonlyArray<NostrEvent>)));
  const receipt = events[0];
  if (receipt === undefined) return "not paid yet";
  const bolt11Tag = receipt.tags.find((tag) => tag[0] === "bolt11");
  if (bolt11Tag === undefined || bolt11Tag[1] !== invoice) {
    return "not paid yet";
  }
  return receipt;
});
