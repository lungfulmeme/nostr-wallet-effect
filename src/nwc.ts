import { Effect, Schema } from "effect";
import * as Crypto from "./codec.js";
import {
  CryptoError,
  InvalidPairingString,
  RelayError,
  RelayTimeout,
  ResponseDecodeError,
  WalletError,
  errorMessage,
} from "./errors.js";
import * as Nip44 from "./nip44.js";
import { Relay } from "./relay.js";
import {
  GetBalanceResultSchema,
  GetInfoResultSchema,
  ListTransactionsResultSchema,
  NwcInfoSchema,
  NwcResponseSchema,
  TransactionSchema,
  type EventDraft,
  type GetBalanceResult,
  type GetInfoResult,
  type ListTransactionsResult,
  type NostrEvent,
  type NwcEncryption,
  type NwcInfo,
  type Transaction,
} from "./schema.js";

export type NwcRequestOptions = {
  readonly timeoutSeconds?: number;
  readonly encryption?: NwcEncryption;
};

export type NwcRequestError =
  | CryptoError
  | RelayError
  | RelayTimeout
  | WalletError
  | ResponseDecodeError;

export type HodlInvoiceDetails = {
  readonly paymentHash?: string;
  readonly expiry?: number;
  readonly description?: string;
  readonly descHash?: string;
};

export type ListTransactionsParams = {
  readonly from?: number;
  readonly until?: number;
  readonly limit?: number;
  readonly offset?: number;
  readonly unpaid?: boolean;
  readonly type?: "incoming" | "outgoing";
};

const decodeResult = <A>(
  schema: Schema.Codec<A, unknown, never, never>,
  method: string,
  value: unknown,
): Effect.Effect<A, ResponseDecodeError> =>
  Schema.decodeUnknownEffect(schema)(value).pipe(
    Effect.mapError(
      (error) =>
        new ResponseDecodeError({
          method,
          reason: error.message,
        }),
    ),
  );

export const parseNwcString = Effect.fn("Nwc.parsePairingString")(function* (
  pairingString: string,
) {
  if (!pairingString.startsWith("nostr+walletconnect://")) {
    return yield* new InvalidPairingString({
      reason: "Pairing string must start with nostr+walletconnect://",
    });
  }
  let url: URL;
  try {
    url = new URL(pairingString);
  } catch (cause) {
    return yield* new InvalidPairingString({
      reason: `Malformed pairing URI: ${errorMessage(cause)}`,
    });
  }
  const walletPubkey = url.hostname.toLowerCase();
  const secret = url.searchParams.get("secret");
  const relay = url.searchParams.get("relay");
  const lud16 = url.searchParams.get("lud16");
  if (secret === null) {
    return yield* new InvalidPairingString({
      reason: "Pairing string is missing the secret parameter",
    });
  }
  if (relay === null) {
    return yield* new InvalidPairingString({
      reason: "Pairing string is missing the relay parameter",
    });
  }
  const appPrivkey = secret.toLowerCase();
  const appPubkey = yield* Crypto.getPublicKeyHex(appPrivkey).pipe(
    Effect.mapError(
      () =>
        new InvalidPairingString({
          reason: "secret must be a 32-byte hexadecimal private key",
        }),
    ),
  );
  const candidate = {
    walletPubkey,
    appPrivkey,
    appPubkey,
    relay,
    ...(lud16 === null ? {} : { lud16 }),
  };
  return yield* Schema.decodeUnknownEffect(NwcInfoSchema)(candidate).pipe(
    Effect.mapError(
      (error) =>
        new InvalidPairingString({
          reason: error.message,
        }),
    ),
  );
});

export const encryptionFromInfoEvent = (event: NostrEvent): NwcEncryption => {
  const schemes = event.tags
    .filter((tag) => tag[0] === "encryption")
    .flatMap((tag) => (tag[1] ?? "").split(/\s+/).filter((value) => value.length > 0));
  return schemes.includes("nip44_v2") ? "nip44_v2" : "nip04";
};

export const getWalletInfoEvent = Effect.fn("Nwc.getWalletInfoEvent")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<NostrEvent | undefined, RelayError | RelayTimeout, Relay> {
  const relay = yield* Relay;
  const events = yield* relay.exchange({
    url: info.relay,
    filter: {
      kinds: [13194],
      authors: [info.walletPubkey],
      limit: 1,
    },
    timeoutSeconds: options.timeoutSeconds ?? 3,
    operation: "info",
  });
  return events[0];
});

export const negotiateEncryption = Effect.fn("Nwc.negotiateEncryption")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<NwcEncryption, RelayError, Relay> {
  const event = yield* getWalletInfoEvent(info, options).pipe(
    Effect.catchTag("RelayTimeout", () => Effect.succeed(undefined as NostrEvent | undefined)),
  );
  return event === undefined ? "nip04" : encryptionFromInfoEvent(event);
});

export const connect = Effect.fn("Nwc.connect")(function* (
  pairingString: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<NwcInfo, InvalidPairingString | RelayError, Relay> {
  const info = yield* parseNwcString(pairingString);
  const encryption = options.encryption ?? (yield* negotiateEncryption(info, options));
  return { ...info, encryption };
});

const resolveEncryption = (
  info: NwcInfo,
  options: NwcRequestOptions,
): Effect.Effect<NwcEncryption, RelayError, Relay> => {
  const encryption = options.encryption ?? info.encryption;
  return encryption === undefined ? negotiateEncryption(info, options) : Effect.succeed(encryption);
};

const encryptContent = (
  encryption: NwcEncryption,
  info: NwcInfo,
  plaintext: string,
): Effect.Effect<string, CryptoError> =>
  encryption === "nip44_v2"
    ? Nip44.encryptMessage(info.appPrivkey, info.walletPubkey, plaintext)
    : Crypto.encrypt(info.appPrivkey, info.walletPubkey, plaintext);

const decryptContent = (
  encryption: NwcEncryption,
  info: NwcInfo,
  peerPubkey: string,
  content: string,
): Effect.Effect<string, CryptoError> =>
  encryption === "nip44_v2"
    ? Nip44.decryptMessage(info.appPrivkey, peerPubkey, content)
    : Crypto.decrypt(info.appPrivkey, peerPubkey, content);

const buildRequestEvent = Effect.fn("Nwc.buildRequestEvent")(function* (
  info: NwcInfo,
  method: string,
  params: Record<string, unknown>,
  encryption: NwcEncryption,
) {
  const content = yield* encryptContent(encryption, info, JSON.stringify({ method, params }));
  const draft: EventDraft = {
    kind: 23194,
    content,
    tags: [
      ["encryption", encryption],
      ["p", info.walletPubkey],
    ],
    created_at: Math.floor(Date.now() / 1000),
    pubkey: info.appPubkey,
  };
  return yield* Crypto.signEvent(draft, info.appPrivkey);
});

const hasTagValue = (event: NostrEvent, name: string, value: string): boolean =>
  event.tags.some((tag) => tag[0] === name && tag[1] === value);

const verifyResponseEvent = (
  method: string,
  info: NwcInfo,
  requestEvent: NostrEvent,
  responseEvent: NostrEvent,
): Effect.Effect<void, CryptoError | ResponseDecodeError> =>
  Effect.gen(function* () {
    if (responseEvent.kind !== 23195) {
      return yield* new ResponseDecodeError({
        method,
        reason: `Expected a kind 23195 response event but got kind ${responseEvent.kind}`,
      });
    }
    if (responseEvent.pubkey !== info.walletPubkey) {
      return yield* new ResponseDecodeError({
        method,
        reason: "Response event was not signed by the paired wallet pubkey",
      });
    }
    if (!hasTagValue(responseEvent, "e", requestEvent.id)) {
      return yield* new ResponseDecodeError({
        method,
        reason: "Response event does not reference the request event id",
      });
    }
    if (!hasTagValue(responseEvent, "p", info.appPubkey)) {
      return yield* new ResponseDecodeError({
        method,
        reason: "Response event does not reference the app pubkey",
      });
    }
    yield* Crypto.verifyEvent(responseEvent);
  });

const requestRaw = Effect.fn("Nwc.request")(function* (
  info: NwcInfo,
  method: string,
  params: Record<string, unknown>,
  options: NwcRequestOptions,
) {
  const encryption = yield* resolveEncryption(info, options);
  const event = yield* buildRequestEvent(info, method, params, encryption);
  const relay = yield* Relay;
  const events = yield* relay.exchange({
    url: info.relay,
    filter: {
      kinds: [23195],
      authors: [info.walletPubkey],
      "#e": [event.id],
      "#p": [info.appPubkey],
      limit: 1,
    },
    event,
    timeoutSeconds: options.timeoutSeconds ?? 3,
    operation: method,
  });
  const responseEvent = events[0];
  if (responseEvent === undefined) {
    return yield* new ResponseDecodeError({
      method,
      reason: "Relay returned no response event",
    });
  }
  yield* verifyResponseEvent(method, info, event, responseEvent);
  const plaintext = yield* decryptContent(
    encryption,
    info,
    responseEvent.pubkey,
    responseEvent.content,
  );
  const parsed = yield* Effect.try({
    try: () => JSON.parse(plaintext) as unknown,
    catch: (cause) => new ResponseDecodeError({ method, reason: errorMessage(cause) }),
  });
  const response = yield* decodeResult(NwcResponseSchema, method, parsed);
  if (response.result_type !== method) {
    return yield* new ResponseDecodeError({
      method,
      reason: `Expected result_type ${method} but got ${response.result_type}`,
    });
  }
  if (response.error !== undefined && response.error !== null) {
    return yield* new WalletError({
      method,
      code: response.error.code,
      message: response.error.message,
    });
  }
  return response.result;
});

export const getInfo = Effect.fn("Nwc.getInfo")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<GetInfoResult, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "get_info", {}, options);
  return yield* decodeResult(GetInfoResultSchema, "get_info", result);
});

export const makeInvoice = Effect.fn("Nwc.makeInvoice")(function* (
  info: NwcInfo,
  amountSats: number,
  description?: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const params = {
    amount: amountSats * 1000,
    ...(description === undefined ? {} : { description }),
  };
  const result = yield* requestRaw(info, "make_invoice", params, options);
  return yield* decodeResult(TransactionSchema, "make_invoice", result);
});

export const makeHodlInvoice = Effect.fn("Nwc.makeHodlInvoice")(function* (
  info: NwcInfo,
  amountSats: number,
  details: HodlInvoiceDetails = {},
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const params = {
    amount: amountSats * 1000,
    ...(details.paymentHash === undefined ? {} : { payment_hash: details.paymentHash }),
    ...(details.expiry === undefined ? {} : { expiry: details.expiry }),
    ...(details.description === undefined ? {} : { description: details.description }),
    ...(details.descHash === undefined ? {} : { desc_hash: details.descHash }),
  };
  const result = yield* requestRaw(info, "make_hodl_invoice", params, options);
  return yield* decodeResult(TransactionSchema, "make_hodl_invoice", result);
});

export const settleHodlInvoice = Effect.fn("Nwc.settleHodlInvoice")(function* (
  info: NwcInfo,
  preimage: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "settle_hodl_invoice", { preimage }, options);
  return yield* decodeResult(TransactionSchema, "settle_hodl_invoice", result);
});

export const cancelHodlInvoice = Effect.fn("Nwc.cancelHodlInvoice")(function* (
  info: NwcInfo,
  paymentHash: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const result = yield* requestRaw(
    info,
    "cancel_hodl_invoice",
    { payment_hash: paymentHash },
    options,
  );
  return yield* decodeResult(TransactionSchema, "cancel_hodl_invoice", result);
});

export const checkInvoice = Effect.fn("Nwc.checkInvoice")(function* (
  info: NwcInfo,
  invoice: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "lookup_invoice", { invoice, bolt11: invoice }, options);
  return yield* decodeResult(TransactionSchema, "lookup_invoice", result);
});

export const didPaymentSucceed = Effect.fn("Nwc.didPaymentSucceed")(function* (
  info: NwcInfo,
  invoice: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<string | false, NwcRequestError, Relay> {
  const result = yield* checkInvoice(info, invoice, options);
  return result.preimage ?? false;
});

export const tryToPayInvoice = Effect.fn("Nwc.tryToPayInvoice")(function* (
  info: NwcInfo,
  invoice: string,
  amountMsats?: number,
  options: NwcRequestOptions = {},
): Effect.fn.Return<string, NwcRequestError, Relay> {
  const params = {
    invoice,
    ...(amountMsats === undefined ? {} : { amount: amountMsats }),
  };
  const encryption = yield* resolveEncryption(info, options);
  const event = yield* buildRequestEvent(info, "pay_invoice", params, encryption);
  const relay = yield* Relay;
  yield* relay.publish(info.relay, event);
  return event.id;
});

export const getBalance = Effect.fn("Nwc.getBalance")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<GetBalanceResult, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "get_balance", {}, options);
  return yield* decodeResult(GetBalanceResultSchema, "get_balance", result);
});

export const listTransactions = Effect.fn("Nwc.listTransactions")(function* (
  info: NwcInfo,
  params: ListTransactionsParams = {},
  options: NwcRequestOptions = {},
): Effect.fn.Return<ListTransactionsResult, NwcRequestError, Relay> {
  const requestParams = {
    ...(params.from === undefined ? {} : { from: params.from }),
    ...(params.until === undefined ? {} : { until: params.until }),
    ...(params.limit === undefined ? {} : { limit: params.limit }),
    ...(params.offset === undefined ? {} : { offset: params.offset }),
    ...(params.unpaid === undefined ? {} : { unpaid: params.unpaid }),
    ...(params.type === undefined ? {} : { type: params.type }),
  };
  const result = yield* requestRaw(info, "list_transactions", requestParams, options);
  return yield* decodeResult(ListTransactionsResultSchema, "list_transactions", result);
});
