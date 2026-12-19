import { Effect, Option, Schema, Stream } from "effect";
import * as Crypto from "./codec.js";
import {
  CryptoError,
  InvalidCashuToken,
  InvalidPairingString,
  InvalidPaymentRequest,
  RelayError,
  RelayTimeout,
  ResponseDecodeError,
  WalletError,
  errorMessage,
} from "./errors.js";
import * as Nip44 from "./nip44.js";
import { Relay } from "./relay.js";
import {
  Bip321PayResultSchema,
  Bip321ReceiveResultSchema,
  GetBalanceResultSchema,
  GetBudgetResultSchema,
  GetInfoResultSchema,
  ListTransactionsResultSchema,
  MakeOfferResultSchema,
  NwcInfoSchema,
  NwcNotificationSchema,
  NwcResponseSchema,
  PayInvoiceResultSchema,
  PaymentRecordSchema,
  ReceiveCashuResultSchema,
  PayCashuRequestResultSchema,
  TransactionSchema,
  type Bip321PayResult,
  type Bip321ReceiveResult,
  type EventDraft,
  type GetBalanceResult,
  type GetBudgetResult,
  type GetInfoResult,
  type ListTransactionsResult,
  type MakeOfferResult,
  type NostrEvent,
  type NwcEncryption,
  type NwcInfo,
  type NwcNotification,
  type PayInvoiceResult,
  type PayCashuRequestResult,
  type ReceiveCashuResult,
  type PaymentRecord,
  type Transaction,
  type TlvRecord,
} from "./schema.js";
import { parseCashuToken, parsePaymentRequest } from "./cashu.js";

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

export type CashuRequestError = NwcRequestError | InvalidCashuToken | InvalidPaymentRequest;

export type HoldInvoiceDetails = {
  readonly paymentHash: string;
  readonly description?: string;
  readonly descriptionHash?: string;
  /** @deprecated use descriptionHash */
  readonly descHash?: string;
  readonly expiry?: number;
  readonly minCltvExpiryDelta?: number;
  readonly metadata?: Record<string, unknown>;
};

export type HodlInvoiceDetails = HoldInvoiceDetails;

export type PayKeysendDetails = {
  readonly preimage?: string;
  readonly tlvRecords?: ReadonlyArray<TlvRecord>;
  readonly metadata?: Record<string, unknown>;
};

export type LookupPaymentParams =
  | { readonly transactionId: string }
  | { readonly paymentHash: string; readonly invoice?: string }
  | { readonly invoice: string; readonly paymentHash?: string }
  | { readonly paymentType: string; readonly lookup: Record<string, unknown> };

export type WalletCapabilities = {
  readonly encryption: NwcEncryption;
  readonly methods: ReadonlyArray<string>;
  readonly extensions: ReadonlyArray<string>;
  readonly notifications: ReadonlyArray<string>;
};

export type MakeOfferParams = {
  /** Amount per payment in msats; omit or pass null for a variable-amount offer. */
  readonly amount?: number | null;
  readonly description?: string;
  readonly issuer?: string;
  readonly singleUse?: boolean;
  readonly expiresAt?: number;
  readonly metadata?: Record<string, unknown>;
};

export type Bip321PayParams = {
  /** BIP-321 URI, e.g. bitcoin:?lno=lno1... */
  readonly payment: string;
  /** Required when the selected instruction has no amount. */
  readonly amount?: number;
  readonly maxFee?: number;
  readonly payerNote?: string;
  readonly metadata?: Record<string, unknown>;
};

export type Bip321ReceiveParams = {
  readonly amount?: number | null;
  readonly description?: string;
  readonly metadata?: Record<string, unknown>;
};

export type ListTransactionsParams = {
  readonly from?: number;
  readonly until?: number;
  readonly limit?: number;
  readonly offset?: number;
  readonly unpaid?: boolean;
  readonly type?: "incoming" | "outgoing";
};

export type ReceiveCashuParams = {
  /** Cashu token string, e.g. a `cashuA...` / `cashuB...` serialized token. */
  readonly token: string;
};

export type PayCashuRequestParams = {
  /** NUT-18 payment request string, e.g. a `creqA...` encoded request. */
  readonly paymentRequest: string;
  /** Optional amount override; required when the request has no amount. */
  readonly amount?: number;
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

const tagWords = (event: NostrEvent, tagName: string): ReadonlyArray<string> =>
  event.tags
    .filter((tag) => tag[0] === tagName)
    .flatMap((tag) => (tag[1] ?? "").split(/\s+/).filter((value) => value.length > 0));

export const encryptionFromInfoEvent = (event: NostrEvent): NwcEncryption => {
  const schemes = tagWords(event, "encryption");
  return schemes.includes("nip44_v2") ? "nip44_v2" : "nip04";
};

export const capabilitiesFromInfoEvent = (event: NostrEvent): WalletCapabilities => ({
  encryption: encryptionFromInfoEvent(event),
  methods: event.content.split(/\s+/).filter((value) => value.length > 0),
  extensions: tagWords(event, "extensions"),
  notifications: tagWords(event, "notifications"),
});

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

const notificationKind = (encryption: NwcEncryption): 23196 | 23197 =>
  encryption === "nip44_v2" ? 23197 : 23196;

const decodeNotification = (
  info: NwcInfo,
  encryption: NwcEncryption,
  event: NostrEvent,
): Effect.Effect<NwcNotification, CryptoError | ResponseDecodeError> =>
  Effect.gen(function* () {
    const expectedKind = notificationKind(encryption);
    if (event.kind !== expectedKind) {
      return yield* new ResponseDecodeError({
        method: "notification",
        reason: `Expected a kind ${expectedKind} notification event but got kind ${event.kind}`,
      });
    }
    if (event.pubkey !== info.walletPubkey) {
      return yield* new ResponseDecodeError({
        method: "notification",
        reason: "Notification event was not signed by the paired wallet pubkey",
      });
    }
    if (!hasTagValue(event, "p", info.appPubkey)) {
      return yield* new ResponseDecodeError({
        method: "notification",
        reason: "Notification event does not reference the app pubkey",
      });
    }
    yield* Crypto.verifyEvent(event);
    const plaintext = yield* decryptContent(encryption, info, event.pubkey, event.content);
    const parsed = yield* Effect.try({
      try: () => JSON.parse(plaintext) as unknown,
      catch: (cause) =>
        new ResponseDecodeError({
          method: "notification",
          reason: errorMessage(cause),
        }),
    });
    return yield* decodeResult(NwcNotificationSchema, "notification", parsed);
  });

export const notifications = (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Stream.Stream<NwcNotification, RelayError, Relay> =>
  Stream.unwrap(
    Effect.gen(function* () {
      const encryption = yield* resolveEncryption(info, options);
      const relay = yield* Relay;
      const filter = {
        kinds: [notificationKind(encryption)],
        authors: [info.walletPubkey],
        "#p": [info.appPubkey],
      };
      return relay.subscribe({ url: info.relay, filter }).pipe(
        Stream.mapEffect((event) =>
          decodeNotification(info, encryption, event).pipe(
            Effect.catchTags({
              CryptoError: () => Effect.succeed(undefined),
              ResponseDecodeError: () => Effect.succeed(undefined),
            }),
          ),
        ),
        Stream.filter(
          (notification): notification is NwcNotification => notification !== undefined,
        ),
      );
    }),
  );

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

export const makeHoldInvoice = Effect.fn("Nwc.makeHoldInvoice")(function* (
  info: NwcInfo,
  amountSats: number,
  details: HoldInvoiceDetails,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const descriptionHash = details.descriptionHash ?? details.descHash;
  const params = {
    amount: amountSats * 1000,
    payment_hash: details.paymentHash,
    ...(details.description === undefined ? {} : { description: details.description }),
    ...(descriptionHash === undefined ? {} : { description_hash: descriptionHash }),
    ...(details.expiry === undefined ? {} : { expiry: details.expiry }),
    ...(details.minCltvExpiryDelta === undefined
      ? {}
      : { min_cltv_expiry_delta: details.minCltvExpiryDelta }),
    ...(details.metadata === undefined ? {} : { metadata: details.metadata }),
  };
  const result = yield* requestRaw(info, "make_hold_invoice", params, options);
  return yield* decodeResult(TransactionSchema, "make_hold_invoice", result);
});

export const settleHoldInvoice = Effect.fn("Nwc.settleHoldInvoice")(function* (
  info: NwcInfo,
  preimage: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "settle_hold_invoice", { preimage }, options);
  return yield* decodeResult(TransactionSchema, "settle_hold_invoice", result);
});

export const cancelHoldInvoice = Effect.fn("Nwc.cancelHoldInvoice")(function* (
  info: NwcInfo,
  paymentHash: string,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Transaction, NwcRequestError, Relay> {
  const result = yield* requestRaw(
    info,
    "cancel_hold_invoice",
    { payment_hash: paymentHash },
    options,
  );
  return yield* decodeResult(TransactionSchema, "cancel_hold_invoice", result);
});

export const makeHodlInvoice = makeHoldInvoice;
export const settleHodlInvoice = settleHoldInvoice;
export const cancelHodlInvoice = cancelHoldInvoice;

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

export const payInvoice = Effect.fn("Nwc.payInvoice")(function* (
  info: NwcInfo,
  invoice: string,
  amountMsats?: number,
  options: NwcRequestOptions = {},
): Effect.fn.Return<PayInvoiceResult, NwcRequestError, Relay> {
  const params = {
    invoice,
    ...(amountMsats === undefined ? {} : { amount: amountMsats }),
  };
  const result = yield* requestRaw(info, "pay_invoice", params, options);
  return yield* decodeResult(PayInvoiceResultSchema, "pay_invoice", result);
});

export const payKeysend = Effect.fn("Nwc.payKeysend")(function* (
  info: NwcInfo,
  amountSats: number,
  pubkey: string,
  details: PayKeysendDetails = {},
  options: NwcRequestOptions = {},
): Effect.fn.Return<PayInvoiceResult, NwcRequestError, Relay> {
  const params = {
    amount: amountSats * 1000,
    pubkey,
    ...(details.preimage === undefined ? {} : { preimage: details.preimage }),
    ...(details.tlvRecords === undefined ? {} : { tlv_records: details.tlvRecords }),
    ...(details.metadata === undefined ? {} : { metadata: details.metadata }),
  };
  const result = yield* requestRaw(info, "pay_keysend", params, options);
  return yield* decodeResult(PayInvoiceResultSchema, "pay_keysend", result);
});

export const lookupPayment = Effect.fn("Nwc.lookupPayment")(function* (
  info: NwcInfo,
  params: LookupPaymentParams,
  options: NwcRequestOptions = {},
): Effect.fn.Return<PaymentRecord, NwcRequestError, Relay> {
  const requestParams =
    "transactionId" in params
      ? { transaction_id: params.transactionId }
      : "paymentType" in params
        ? { payment_type: params.paymentType, lookup: params.lookup }
        : {
            ...(params.paymentHash === undefined ? {} : { payment_hash: params.paymentHash }),
            ...(params.invoice === undefined ? {} : { invoice: params.invoice }),
          };
  const result = yield* requestRaw(info, "lookup_payment", requestParams, options);
  return yield* decodeResult(PaymentRecordSchema, "lookup_payment", result);
});

export const makeOffer = Effect.fn("Nwc.makeOffer")(function* (
  info: NwcInfo,
  params: MakeOfferParams = {},
  options: NwcRequestOptions = {},
): Effect.fn.Return<MakeOfferResult, NwcRequestError, Relay> {
  const requestParams = {
    ...(params.amount === undefined ? {} : { amount: params.amount }),
    ...(params.description === undefined ? {} : { description: params.description }),
    ...(params.issuer === undefined ? {} : { issuer: params.issuer }),
    ...(params.singleUse === undefined ? {} : { single_use: params.singleUse }),
    ...(params.expiresAt === undefined ? {} : { expires_at: params.expiresAt }),
    ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
  };
  const result = yield* requestRaw(info, "make_offer", requestParams, options);
  return yield* decodeResult(MakeOfferResultSchema, "make_offer", result);
});

export const getBudget = Effect.fn("Nwc.getBudget")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<GetBudgetResult, NwcRequestError, Relay> {
  const result = yield* requestRaw(info, "get_budget", {}, options);
  return yield* decodeResult(GetBudgetResultSchema, "get_budget", result);
});

export const logout = Effect.fn("Nwc.logout")(function* (
  info: NwcInfo,
  options: NwcRequestOptions = {},
): Effect.fn.Return<void, NwcRequestError, Relay> {
  // NWC-14: UNAUTHORIZED means the connection is already revoked, which is a successful logout.
  const result = yield* requestRaw(info, "logout", {}, options).pipe(
    Effect.matchEffect({
      onFailure: (error) =>
        error._tag === "WalletError" && error.code === "UNAUTHORIZED"
          ? Effect.succeed(Option.none<unknown>())
          : Effect.fail(error),
      onSuccess: (value) => Effect.succeed(Option.some(value)),
    }),
  );
  if (Option.isNone(result)) return;
  yield* decodeResult(Schema.Struct({}), "logout", result.value);
});

export const payBip321 = Effect.fn("Nwc.payBip321")(function* (
  info: NwcInfo,
  params: Bip321PayParams,
  options: NwcRequestOptions = {},
): Effect.fn.Return<Bip321PayResult, NwcRequestError, Relay> {
  const requestParams = {
    payment: params.payment,
    ...(params.amount === undefined ? {} : { amount: params.amount }),
    ...(params.maxFee === undefined ? {} : { max_fee: params.maxFee }),
    ...(params.payerNote === undefined ? {} : { payer_note: params.payerNote }),
    ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
  };
  const result = yield* requestRaw(info, "pay", requestParams, options);
  return yield* decodeResult(Bip321PayResultSchema, "pay", result);
});

export const receiveBip321 = Effect.fn("Nwc.receiveBip321")(function* (
  info: NwcInfo,
  params: Bip321ReceiveParams = {},
  options: NwcRequestOptions = {},
): Effect.fn.Return<Bip321ReceiveResult, NwcRequestError, Relay> {
  const requestParams = {
    ...(params.amount === undefined ? {} : { amount: params.amount }),
    ...(params.description === undefined ? {} : { description: params.description }),
    ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
  };
  const result = yield* requestRaw(info, "receive", requestParams, options);
  return yield* decodeResult(Bip321ReceiveResultSchema, "receive", result);
});

export const pay = payBip321;
export const receive = receiveBip321;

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

export const receiveCashu = Effect.fn("Nwc.receiveCashu")(function* (
  info: NwcInfo,
  params: ReceiveCashuParams,
  options: NwcRequestOptions = {},
): Effect.fn.Return<ReceiveCashuResult, CashuRequestError, Relay> {
  // Validate the token locally before sending the request.
  yield* parseCashuToken(params.token);
  const result = yield* requestRaw(info, "receive_cashu", { token: params.token }, options);
  return yield* decodeResult(ReceiveCashuResultSchema, "receive_cashu", result);
});

export const payCashuRequest = Effect.fn("Nwc.payCashuRequest")(function* (
  info: NwcInfo,
  params: PayCashuRequestParams,
  options: NwcRequestOptions = {},
): Effect.fn.Return<PayCashuRequestResult, CashuRequestError, Relay> {
  // Validate the payment request locally before sending the request.
  yield* parsePaymentRequest(params.paymentRequest);
  const requestParams = {
    payment_request: params.paymentRequest,
    ...(params.amount === undefined ? {} : { amount: params.amount }),
  };
  const result = yield* requestRaw(info, "pay_cashu_request", requestParams, options);
  return yield* decodeResult(PayCashuRequestResultSchema, "pay_cashu_request", result);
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
