import {
  Context,
  Duration,
  Effect,
  Fiber,
  Layer,
  Option,
  Ref,
  Schedule,
  Schema,
  type Scope,
  Stream,
  SubscriptionRef,
} from "effect";
import { Relay, type RelayService } from "./relay.js";
import * as Nwc from "./nwc.js";
import type { NwcRequestError, NwcRequestOptions } from "./nwc.js";
import { Hex64, NwcEncryptionSchema, type NwcInfo, type Transaction } from "./schema.js";
import { InvalidPairingString, RelayError, ResponseDecodeError } from "./errors.js";

export const PaymentStateSchema = Schema.TaggedUnion({
  Idle: {},
  Negotiating: {},
  Ready: {
    walletPubkey: Hex64,
    encryption: Schema.optional(NwcEncryptionSchema),
  },
  CreatingInvoice: {},
  AwaitingPayment: {
    invoice: Schema.String,
  },
  Settled: {
    invoice: Schema.String,
    preimage: Schema.optional(Schema.String),
  },
  Expired: {
    invoice: Schema.String,
  },
  Canceled: {
    invoice: Schema.optional(Schema.String),
  },
  Failed: {
    reason: Schema.String,
  },
});
export type PaymentState = typeof PaymentStateSchema.Type;

export type SessionOptions = {
  /** Delay between invoice status polls. Defaults to 1 second. */
  readonly pollIntervalMillis?: number;
  /** Maximum time to poll an invoice before moving to Expired. Defaults to 120 seconds. */
  readonly paymentTimeoutSeconds?: number;
  /** Default relay timeout for each NWC request. Defaults to the NWC default (3 seconds). */
  readonly requestTimeoutSeconds?: number;
};

export type SessionConnectOptions = SessionOptions & NwcRequestOptions;

export interface PaymentSessionService {
  readonly state: Effect.Effect<PaymentState>;
  readonly changes: Stream.Stream<PaymentState>;
  readonly createInvoice: (
    amountSats: number,
    description?: string,
    options?: NwcRequestOptions,
  ) => Effect.Effect<Transaction, NwcRequestError>;
  readonly payInvoice: (
    invoice: string,
    amountMsats?: number,
    options?: NwcRequestOptions,
  ) => Effect.Effect<string, NwcRequestError>;
  readonly cancel: Effect.Effect<void>;
  readonly reset: Effect.Effect<void>;
}

export class PaymentSession extends Context.Service<PaymentSession, PaymentSessionService>()(
  "nostr-wallet-effect/PaymentSession",
) {}

class PaymentPending extends Error {
  readonly _tag = "PaymentPending";
  constructor() {
    super("Payment is still pending");
  }
}

type FinalPollOutcome =
  | { readonly _tag: "Settled"; readonly preimage: string | undefined }
  | { readonly _tag: "Expired" }
  | { readonly _tag: "Failed"; readonly reason: string };

type PollOutcome = FinalPollOutcome | { readonly _tag: "Pending" };

const readyState = (info: NwcInfo): PaymentState => ({
  _tag: "Ready",
  walletPubkey: info.walletPubkey,
  ...(info.encryption === undefined ? {} : { encryption: info.encryption }),
});

const failureReason = (error: NwcRequestError): string => {
  switch (error._tag) {
    case "CryptoError":
      return error.reason;
    case "ResponseDecodeError":
      return error.reason;
    case "RelayError":
      return error.reason;
    case "RelayTimeout":
      return `Relay timed out during ${error.operation}`;
    case "WalletError":
      return `${error.code}: ${error.message}`;
    case "InvalidCashuToken":
    case "InvalidPaymentRequest":
      return error.reason;
  }
};

const classifyTransaction = (transaction: Transaction): PollOutcome => {
  const preimage =
    transaction.preimage === null || transaction.preimage === undefined
      ? undefined
      : transaction.preimage;
  if (transaction.state === "settled" || (preimage !== undefined && preimage.length > 0)) {
    return { _tag: "Settled", preimage };
  }
  if (transaction.state === "expired") {
    return { _tag: "Expired" };
  }
  if (transaction.state === "failed" || transaction.state === "canceled") {
    return { _tag: "Failed", reason: `Invoice ${transaction.state}` };
  }
  return { _tag: "Pending" };
};

const makeService = (
  info: NwcInfo,
  relay: RelayService,
  stateRef: SubscriptionRef.SubscriptionRef<PaymentState>,
  waiterRef: Ref.Ref<Fiber.Fiber<void, never> | undefined>,
  scope: Scope.Scope,
  options: SessionOptions,
): PaymentSessionService => {
  const pollIntervalMillis = options.pollIntervalMillis ?? 1000;
  const paymentTimeoutSeconds = options.paymentTimeoutSeconds ?? 120;

  const runNwc = <A, E>(effect: Effect.Effect<A, E, Relay>): Effect.Effect<A, E, never> =>
    effect.pipe(Effect.provideService(Relay, relay));

  const requestOptions = (optionsOverride: NwcRequestOptions = {}): NwcRequestOptions => {
    const encryption = optionsOverride.encryption ?? info.encryption;
    const timeoutSeconds = optionsOverride.timeoutSeconds ?? options.requestTimeoutSeconds;
    return {
      ...(encryption === undefined ? {} : { encryption }),
      ...(timeoutSeconds === undefined ? {} : { timeoutSeconds }),
    };
  };

  const setState = (next: PaymentState): Effect.Effect<void> => SubscriptionRef.set(stateRef, next);

  const stopWaiter = (): Effect.Effect<void> =>
    Effect.gen(function* () {
      const fiber = yield* Ref.get(waiterRef);
      if (fiber === undefined) return;
      yield* Ref.set(waiterRef, undefined);
      yield* Fiber.interrupt(fiber);
    });

  const beginWaiting = (
    invoice: string,
    optionsOverride: NwcRequestOptions = {},
  ): Effect.Effect<void, never, never> =>
    Effect.gen(function* () {
      yield* stopWaiter();
      yield* setState({ _tag: "AwaitingPayment", invoice });

      const checkOnce = Effect.gen(function* () {
        const outcome = yield* runNwc(
          Nwc.checkInvoice(info, invoice, requestOptions(optionsOverride)),
        ).pipe(
          Effect.map(classifyTransaction),
          Effect.catchTag("RelayTimeout", () => Effect.succeed({ _tag: "Pending" } as PollOutcome)),
          Effect.catchTag("RelayError", () => Effect.succeed({ _tag: "Pending" } as PollOutcome)),
          Effect.catchTag("WalletError", (error) =>
            Effect.succeed({
              _tag: "Failed",
              reason: `${error.code}: ${error.message}`,
            } satisfies PollOutcome),
          ),
          Effect.catchTag("CryptoError", (error) =>
            Effect.succeed({
              _tag: "Failed",
              reason: error.reason,
            } satisfies PollOutcome),
          ),
          Effect.catchTag("ResponseDecodeError", (error) =>
            Effect.succeed({
              _tag: "Failed",
              reason: error.reason,
            } satisfies PollOutcome),
          ),
          Effect.catchTag("InvalidCashuToken", (error) =>
            Effect.succeed({
              _tag: "Failed",
              reason: error.reason,
            } satisfies PollOutcome),
          ),
          Effect.catchTag("InvalidPaymentRequest", (error) =>
            Effect.succeed({
              _tag: "Failed",
              reason: error.reason,
            } satisfies PollOutcome),
          ),
        );
        if (outcome._tag === "Pending") return yield* Effect.fail(new PaymentPending());
        return outcome;
      });

      const waiter = checkOnce.pipe(
        Effect.retry(Schedule.spaced(Duration.millis(pollIntervalMillis))),
        Effect.timeoutOption(Duration.seconds(paymentTimeoutSeconds)),
        Effect.catchTag("PaymentPending", () => Effect.succeed(Option.none<FinalPollOutcome>())),
        Effect.flatMap((outcome) => {
          if (Option.isNone(outcome)) {
            return setState({ _tag: "Expired", invoice });
          }
          const finalOutcome = outcome.value;
          switch (finalOutcome._tag) {
            case "Settled":
              return setState({
                _tag: "Settled",
                invoice,
                ...(finalOutcome.preimage === undefined ? {} : { preimage: finalOutcome.preimage }),
              });
            case "Expired":
              return setState({ _tag: "Expired", invoice });
            case "Failed":
              return setState({ _tag: "Failed", reason: finalOutcome.reason });
          }
        }),
      );

      const fiber = yield* waiter.pipe(Effect.forkIn(scope));
      yield* Ref.set(waiterRef, fiber);
    });

  const failState = (error: NwcRequestError): Effect.Effect<never, NwcRequestError> =>
    Effect.gen(function* () {
      yield* setState({ _tag: "Failed", reason: failureReason(error) });
      return yield* Effect.fail(error);
    });

  const withFailedState = <A>(
    effect: Effect.Effect<A, NwcRequestError>,
  ): Effect.Effect<A, NwcRequestError> =>
    effect.pipe(
      Effect.catchTags({
        CryptoError: failState,
        RelayError: failState,
        RelayTimeout: failState,
        WalletError: failState,
        ResponseDecodeError: failState,
        InvalidCashuToken: failState,
        InvalidPaymentRequest: failState,
      }),
    );

  const createInvoice = Effect.fn("PaymentSession.createInvoice")(function* (
    amountSats: number,
    description?: string,
    optionsOverride: NwcRequestOptions = {},
  ) {
    yield* stopWaiter();
    yield* setState({ _tag: "CreatingInvoice" });
    const transaction = yield* withFailedState(
      runNwc(Nwc.makeInvoice(info, amountSats, description, requestOptions(optionsOverride))),
    );
    const invoice = transaction.invoice;
    if (invoice === undefined || invoice.length === 0) {
      const error = new ResponseDecodeError({
        method: "make_invoice",
        reason: "Wallet returned an invoice without a bolt11 invoice string",
      });
      yield* setState({ _tag: "Failed", reason: error.reason });
      return yield* error;
    }
    yield* beginWaiting(invoice, optionsOverride);
    return transaction;
  });

  const payInvoice = Effect.fn("PaymentSession.payInvoice")(function* (
    invoice: string,
    amountMsats?: number,
    optionsOverride: NwcRequestOptions = {},
  ) {
    yield* stopWaiter();
    const eventId = yield* withFailedState(
      runNwc(Nwc.tryToPayInvoice(info, invoice, amountMsats, requestOptions(optionsOverride))),
    );
    yield* beginWaiting(invoice, optionsOverride);
    return eventId;
  });

  const cancel = Effect.gen(function* () {
    yield* stopWaiter();
    const current = yield* SubscriptionRef.get(stateRef);
    const invoice = current._tag === "AwaitingPayment" ? current.invoice : undefined;
    yield* setState({
      _tag: "Canceled",
      ...(invoice === undefined ? {} : { invoice }),
    });
  });

  const reset = Effect.gen(function* () {
    yield* stopWaiter();
    yield* setState({ _tag: "Idle" });
  });

  return {
    state: SubscriptionRef.get(stateRef),
    changes: SubscriptionRef.changes(stateRef),
    createInvoice,
    payInvoice,
    cancel,
    reset,
  };
};

export const make = Effect.fn("Session.make")(function* (
  info: NwcInfo,
  options: SessionOptions = {},
) {
  const relay = yield* Relay;
  const scope = yield* Effect.scope;
  const stateRef = yield* SubscriptionRef.make<PaymentState>(readyState(info));
  const waiterRef = yield* Ref.make<Fiber.Fiber<void, never> | undefined>(undefined);
  return makeService(info, relay, stateRef, waiterRef, scope, options);
});

export const connect = Effect.fn("Session.connect")(function* (
  pairingString: string,
  options: SessionConnectOptions = {},
) {
  const relay = yield* Relay;
  const scope = yield* Effect.scope;
  const stateRef = yield* SubscriptionRef.make<PaymentState>({ _tag: "Negotiating" });
  const info = yield* Nwc.connect(pairingString, {
    ...(options.encryption === undefined ? {} : { encryption: options.encryption }),
    ...(options.timeoutSeconds === undefined ? {} : { timeoutSeconds: options.timeoutSeconds }),
  });
  yield* SubscriptionRef.set(stateRef, readyState(info));
  const waiterRef = yield* Ref.make<Fiber.Fiber<void, never> | undefined>(undefined);
  return makeService(info, relay, stateRef, waiterRef, scope, options);
});

export const layer = (
  info: NwcInfo,
  options: SessionOptions = {},
): Layer.Layer<PaymentSession, never, Relay> => Layer.effect(PaymentSession, make(info, options));

export const layerFromPairing = (
  pairingString: string,
  options: SessionConnectOptions = {},
): Layer.Layer<PaymentSession, InvalidPairingString | RelayError, Relay> =>
  Layer.effect(PaymentSession, connect(pairingString, options));
