import { Schema } from "effect";

export class InvalidPairingString extends Schema.TaggedError<InvalidPairingString>()(
  "InvalidPairingString",
  {
    reason: Schema.String,
  },
) {}

export class InvalidCashuToken extends Schema.TaggedError<InvalidCashuToken>()(
  "InvalidCashuToken",
  {
    reason: Schema.String,
  },
) {}

export class InvalidPaymentRequest extends Schema.TaggedError<InvalidPaymentRequest>()(
  "InvalidPaymentRequest",
  {
    reason: Schema.String,
  },
) {}

export class CryptoError extends Schema.TaggedError<CryptoError>()("CryptoError", {
  operation: Schema.Literals([
    "hex",
    "base64",
    "sharedKey",
    "sign",
    "encrypt",
    "decrypt",
    "nip44Key",
    "nip44Encrypt",
    "nip44Decrypt",
    "verify",
  ]),
  reason: Schema.String,
}) {}

export class RelayError extends Schema.TaggedError<RelayError>()("RelayError", {
  relay: Schema.String,
  reason: Schema.String,
}) {}

export class RelayTimeout extends Schema.TaggedError<RelayTimeout>()("RelayTimeout", {
  relay: Schema.String,
  operation: Schema.String,
  seconds: Schema.Number,
}) {}

export class WalletError extends Schema.TaggedError<WalletError>()("WalletError", {
  method: Schema.String,
  code: Schema.String,
  message: Schema.String,
}) {}

export class ResponseDecodeError extends Schema.TaggedError<ResponseDecodeError>()(
  "ResponseDecodeError",
  {
    method: Schema.String,
    reason: Schema.String,
  },
) {}

export class LnurlError extends Schema.TaggedError<LnurlError>()("LnurlError", {
  url: Schema.String,
  reason: Schema.String,
}) {}

export const errorMessage = (cause: unknown): string =>
  cause instanceof Error ? cause.message : String(cause);
