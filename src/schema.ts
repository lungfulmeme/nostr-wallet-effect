import { Schema } from "effect";

export const Hex64 = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/));
export const RelayUrl = Schema.String.check(Schema.isPattern(/^wss?:\/\/\S+$/));

export const NwcEncryptionSchema = Schema.Literals(["nip44_v2", "nip04"]);
export type NwcEncryption = typeof NwcEncryptionSchema.Type;

export const NwcInfoSchema = Schema.Struct({
  walletPubkey: Hex64,
  appPrivkey: Hex64,
  appPubkey: Hex64,
  relay: RelayUrl,
  lud16: Schema.optional(Schema.String),
  encryption: Schema.optional(NwcEncryptionSchema),
});
export type NwcInfo = typeof NwcInfoSchema.Type;

export const NostrEventSchema = Schema.Struct({
  id: Schema.String,
  pubkey: Schema.String,
  created_at: Schema.Number,
  kind: Schema.Number,
  tags: Schema.Array(Schema.Array(Schema.String)),
  content: Schema.String,
  sig: Schema.String,
});
export type NostrEvent = typeof NostrEventSchema.Type;
export type EventDraft = Omit<NostrEvent, "id" | "sig">;
export type SignedEvent = NostrEvent;

export const NostrFilterSchema = Schema.Struct({
  ids: Schema.optional(Schema.Array(Schema.String)),
  authors: Schema.optional(Schema.Array(Schema.String)),
  kinds: Schema.optional(Schema.Array(Schema.Number)),
  since: Schema.optional(Schema.Number),
  until: Schema.optional(Schema.Number),
  limit: Schema.optional(Schema.Number),
  "#e": Schema.optional(Schema.Array(Schema.String)),
  "#p": Schema.optional(Schema.Array(Schema.String)),
});
export type NostrFilter = typeof NostrFilterSchema.Type;

export const TransactionSchema = Schema.Struct({
  type: Schema.optional(Schema.Literals(["incoming", "outgoing"])),
  state: Schema.optional(Schema.String),
  invoice: Schema.optional(Schema.String),
  description: Schema.optional(Schema.NullOr(Schema.String)),
  description_hash: Schema.optional(Schema.NullOr(Schema.String)),
  preimage: Schema.optional(Schema.NullOr(Schema.String)),
  payment_hash: Schema.optional(Schema.String),
  amount: Schema.optional(Schema.Number),
  fees_paid: Schema.optional(Schema.Number),
  created_at: Schema.optional(Schema.Number),
  expires_at: Schema.optional(Schema.Number),
  settled_at: Schema.optional(Schema.Number),
  settle_deadline: Schema.optional(Schema.Number),
  metadata: Schema.optional(Schema.Unknown),
});
export type Transaction = typeof TransactionSchema.Type;

export const TlvRecordSchema = Schema.Struct({
  type: Schema.Number,
  value: Schema.String,
});
export type TlvRecord = typeof TlvRecordSchema.Type;

export const NwcNotificationSchema = Schema.Struct({
  notification_type: Schema.String,
  notification: TransactionSchema,
});
export type NwcNotification = typeof NwcNotificationSchema.Type;

export const PaymentRecordStateSchema = Schema.Literals([
  "pending",
  "accepted",
  "settled",
  "failed",
  "expired",
  "canceled",
]);
export type PaymentRecordState = typeof PaymentRecordStateSchema.Type;

export const PaymentRecordSchema = Schema.Struct({
  transaction_id: Schema.String,
  type: Schema.Literals(["incoming", "outgoing"]),
  state: Schema.String,
  payment_type: Schema.String,
  amount: Schema.Number,
  fees_paid: Schema.optional(Schema.Number),
  created_at: Schema.Number,
  updated_at: Schema.optional(Schema.Number),
  expires_at: Schema.optional(Schema.Number),
  settled_at: Schema.optional(Schema.Number),
  failure_reason: Schema.optional(Schema.String),
  metadata: Schema.optional(Schema.Unknown),
  details: Schema.Record(Schema.String, Schema.Unknown),
});
export type PaymentRecord = typeof PaymentRecordSchema.Type;

export const GetInfoResultSchema = Schema.Struct({
  alias: Schema.optional(Schema.String),
  color: Schema.optional(Schema.String),
  pubkey: Schema.optional(Schema.String),
  network: Schema.optional(Schema.String),
  block_height: Schema.optional(Schema.Number),
  block_hash: Schema.optional(Schema.String),
  methods: Schema.optional(Schema.Array(Schema.String)),
  notifications: Schema.optional(Schema.Array(Schema.String)),
  extensions: Schema.optional(Schema.Array(Schema.String)),
});
export type GetInfoResult = typeof GetInfoResultSchema.Type;

export const MintBalanceSchema = Schema.Struct({
  mint_url: Schema.String,
  balance: Schema.Number,
  unit: Schema.String,
});
export type MintBalance = typeof MintBalanceSchema.Type;

export const GetBalanceResultSchema = Schema.Struct({
  balance: Schema.Number,
  max_sendable: Schema.optional(Schema.Number),
  mints: Schema.optional(Schema.Array(MintBalanceSchema)),
});
export type GetBalanceResult = typeof GetBalanceResultSchema.Type;

export const ListTransactionsResultSchema = Schema.Struct({
  transactions: Schema.Array(TransactionSchema),
  total_count: Schema.optional(Schema.Number),
});
export type ListTransactionsResult = typeof ListTransactionsResultSchema.Type;

export const PayInvoiceResultSchema = Schema.Struct({
  preimage: Schema.String,
  fees_paid: Schema.optional(Schema.Number),
});
export type PayInvoiceResult = typeof PayInvoiceResultSchema.Type;

export const MakeOfferResultSchema = Schema.Struct({
  offer_id: Schema.String,
  offer: Schema.String,
  amount: Schema.NullOr(Schema.Number),
  description: Schema.optional(Schema.String),
  issuer: Schema.optional(Schema.String),
  single_use: Schema.Boolean,
  created_at: Schema.Number,
  expires_at: Schema.optional(Schema.Number),
});
export type MakeOfferResult = typeof MakeOfferResultSchema.Type;

export const RenewalPeriodSchema = Schema.Literals([
  "daily",
  "weekly",
  "monthly",
  "yearly",
  "never",
]);
export type RenewalPeriod = typeof RenewalPeriodSchema.Type;

/** An empty object means no budget is configured; zero values are real limits. */
export const GetBudgetResultSchema = Schema.Struct({
  used_budget: Schema.optional(Schema.Number),
  total_budget: Schema.optional(Schema.Number),
  renews_at: Schema.optional(Schema.Number),
  renewal_period: Schema.optional(RenewalPeriodSchema),
});
export type GetBudgetResult = typeof GetBudgetResultSchema.Type;

export const Bip321PayResultSchema = Schema.Struct({
  transaction_id: Schema.String,
  state: Schema.Literals(["pending", "settled", "failed"]),
  instruction_type: Schema.Literals(["bolt11", "bolt12"]),
  amount: Schema.Number,
  fees_paid: Schema.optional(Schema.Number),
  payment_hash: Schema.optional(Schema.String),
  preimage: Schema.optional(Schema.String),
  payer_proof: Schema.optional(Schema.String),
  txid: Schema.optional(Schema.String),
  failure_reason: Schema.optional(Schema.String),
  created_at: Schema.Number,
  settled_at: Schema.optional(Schema.Number),
});
export type Bip321PayResult = typeof Bip321PayResultSchema.Type;

export const Bip321ReceiveResultSchema = Schema.Struct({
  bip321: Schema.String,
  transaction_id: Schema.optional(Schema.String),
});
export type Bip321ReceiveResult = typeof Bip321ReceiveResultSchema.Type;

const NwcErrorSchema = Schema.Struct({
  code: Schema.String,
  message: Schema.String,
});

export const NwcResponseSchema = Schema.Struct({
  result_type: Schema.String,
  result: Schema.optional(Schema.Unknown),
  error: Schema.optional(Schema.NullOr(NwcErrorSchema)),
});
export type NwcResponse = typeof NwcResponseSchema.Type;

export const LnurlPayResponseSchema = Schema.Struct({
  callback: Schema.String,
  nostrPubkey: Schema.String,
});
export type LnurlPayResponse = typeof LnurlPayResponseSchema.Type;

export const InvoiceResponseSchema = Schema.Struct({
  pr: Schema.String,
});
export type InvoiceResponse = typeof InvoiceResponseSchema.Type;

// Cashu (CWC) result schemas.

export const ReceiveCashuResultSchema = Schema.Struct({
  amount: Schema.Number,
  mint_url: Schema.String,
});
export type ReceiveCashuResult = typeof ReceiveCashuResultSchema.Type;

export const PayCashuRequestResultSchema = Schema.Struct({
  amount: Schema.Number,
  token: Schema.optional(Schema.String),
});
export type PayCashuRequestResult = typeof PayCashuRequestResultSchema.Type;

// Cashu token wire schemas (NUT-00 serialization). Version A tokens carry a
// base64url-encoded JSON payload; version B tokens carry a base64url-encoded
// CBOR payload. Required proof and keyset fields are validated; excess fields
// are ignored on decode.

const ProofAmountSchema = Schema.Int.check(Schema.isGreaterThan(0));

export const CashuTokenV3ProofSchema = Schema.Struct({
  amount: ProofAmountSchema,
  id: Schema.NonEmptyString,
  secret: Schema.NonEmptyString,
  C: Schema.NonEmptyString,
});
export const CashuTokenV3EntrySchema = Schema.Struct({
  mint: Schema.NonEmptyString,
  proofs: Schema.Array(CashuTokenV3ProofSchema).check(Schema.isMinLength(1)),
});
export const CashuTokenV3JsonSchema = Schema.Struct({
  token: Schema.Array(CashuTokenV3EntrySchema).check(Schema.isMinLength(1)),
  unit: Schema.optional(Schema.String),
  memo: Schema.optional(Schema.String),
});
export type CashuTokenV3Json = typeof CashuTokenV3JsonSchema.Type;

const CashuKeysetIdSchema = Schema.Union([Schema.Uint8Array, Schema.NonEmptyString]);

export const CashuTokenV4ProofSchema = Schema.Struct({
  a: ProofAmountSchema,
  s: Schema.NonEmptyString,
  c: Schema.Uint8Array,
});
export const CashuTokenV4KeysetSchema = Schema.Struct({
  i: CashuKeysetIdSchema,
  p: Schema.Array(CashuTokenV4ProofSchema).check(Schema.isMinLength(1)),
});
export const CashuTokenV4Schema = Schema.Struct({
  m: Schema.NonEmptyString,
  u: Schema.NonEmptyString,
  t: Schema.Array(CashuTokenV4KeysetSchema).check(Schema.isMinLength(1)),
  d: Schema.optional(Schema.String),
});
export type CashuTokenV4 = typeof CashuTokenV4Schema.Type;

// Normalized Cashu token, as produced by the local parser.

export const CashuTokenMintSchema = Schema.Struct({
  mint: Schema.String,
  amount: Schema.Number,
});
export const ParsedCashuTokenSchema = Schema.Struct({
  mints: Schema.Array(CashuTokenMintSchema),
  unit: Schema.optional(Schema.String),
  memo: Schema.optional(Schema.String),
});
export type ParsedCashuToken = typeof ParsedCashuTokenSchema.Type;

// NUT-18 payment request wire schema.

const PaymentRequestTransportTagSchema = Schema.Array(Schema.String).check(Schema.isMinLength(2));
export const PaymentRequestTransportSchema = Schema.Struct({
  t: Schema.String,
  a: Schema.String,
  g: Schema.optional(Schema.Array(PaymentRequestTransportTagSchema)),
});
export const PaymentRequestSupportedMethodSchema = Schema.Struct({
  mn: Schema.String,
  mf: Schema.optional(Schema.Number),
});
export const PaymentRequestSchema = Schema.Struct({
  i: Schema.optional(Schema.String),
  a: Schema.optional(Schema.Number),
  u: Schema.optional(Schema.String),
  s: Schema.optional(Schema.Boolean),
  m: Schema.optional(Schema.Array(Schema.String)),
  mp: Schema.optional(Schema.Boolean),
  sm: Schema.optional(Schema.Array(PaymentRequestSupportedMethodSchema)),
  d: Schema.optional(Schema.String),
  t: Schema.optional(Schema.Array(PaymentRequestTransportSchema)),
});
export type PaymentRequest = typeof PaymentRequestSchema.Type;
