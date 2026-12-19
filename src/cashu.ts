import { Effect, Schema } from "effect";
import { decode as cborDecode } from "cbor-x";
import { InvalidCashuToken, InvalidPaymentRequest, errorMessage } from "./errors.js";
import {
  CashuTokenV3JsonSchema,
  CashuTokenV4Schema,
  ParsedCashuTokenSchema,
  PaymentRequestSchema,
  type CashuTokenV3Json,
  type CashuTokenV4,
  type ParsedCashuToken,
} from "./schema.js";

// Local parsers for Cashu token strings (NUT-00 serialization) and NUT-18
// payment request strings.
//
// Tokens are `cashu` + version char + base64url. Version A tokens carry a
// base64url-encoded JSON payload; version B tokens carry a base64url-encoded
// CBOR payload. Payment requests are `creqA` + base64url; the payload is
// either CBOR (the NUT-18 canonical encoding) or JSON.

const BASE64_URL_SAFE = /^[A-Za-z0-9\-_]*={0,2}$/;

const base64UrlToBytes = (input: string): Uint8Array | undefined => {
  if (!BASE64_URL_SAFE.test(input)) return undefined;
  let base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return undefined;
  }
};

const bytesToString = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

const invalidToken = (reason: string): InvalidCashuToken => new InvalidCashuToken({ reason });
const invalidRequest = (reason: string): InvalidPaymentRequest =>
  new InvalidPaymentRequest({ reason });

const decodeTokenValue = <A>(
  schema: Schema.Codec<A, unknown, never, never>,
  value: unknown,
): Effect.Effect<A, InvalidCashuToken> =>
  Schema.decodeUnknownEffect(schema)(value).pipe(
    Effect.mapError((error) => invalidToken(error.message)),
  );

const decodeRequestValue = <A>(
  schema: Schema.Codec<A, unknown, never, never>,
  value: unknown,
): Effect.Effect<A, InvalidPaymentRequest> =>
  Schema.decodeUnknownEffect(schema)(value).pipe(
    Effect.mapError((error) => invalidRequest(error.message)),
  );

type CashuTokenVersion = "A" | "B";

const splitCashuToken = (token: string): { version: CashuTokenVersion; bytes: Uint8Array } => {
  let input = token;
  if (input.startsWith("cashu:")) {
    input = input.slice("cashu:".length);
  }
  if (!input.startsWith("cashu")) {
    throw new Error("Cashu token must start with 'cashu'");
  }
  const version = input.charAt(5);
  if (version !== "A" && version !== "B") {
    throw new Error(`Unsupported Cashu token version: ${version}`);
  }
  const payload = input.slice(6);
  if (payload.length === 0) {
    throw new Error("Cashu token is missing its base64url payload");
  }
  const bytes = base64UrlToBytes(payload);
  if (bytes === undefined) {
    throw new Error("Cashu token payload is not valid base64url");
  }
  return { version, bytes };
};

const decodeCashuTokenWire = (version: CashuTokenVersion, bytes: Uint8Array): unknown => {
  if (version === "A") {
    return JSON.parse(bytesToString(bytes));
  }
  return cborDecode(bytes);
};

const normalizeV3Token = (wire: CashuTokenV3Json): ParsedCashuToken => {
  const amounts = new Map<string, number>();
  const order: Array<string> = [];
  for (const entry of wire.token) {
    let total = amounts.get(entry.mint) ?? 0;
    for (const proof of entry.proofs) {
      total += proof.amount;
    }
    if (!amounts.has(entry.mint)) {
      order.push(entry.mint);
    }
    amounts.set(entry.mint, total);
  }
  return {
    mints: order.map((mint) => ({ mint, amount: amounts.get(mint) ?? 0 })),
    ...(wire.unit === undefined ? {} : { unit: wire.unit }),
    ...(wire.memo === undefined ? {} : { memo: wire.memo }),
  };
};

const normalizeV4Token = (wire: CashuTokenV4): ParsedCashuToken => {
  let total = 0;
  for (const keyset of wire.t) {
    for (const proof of keyset.p ?? []) {
      total += proof.a;
    }
  }
  return {
    mints: [{ mint: wire.m, amount: total }],
    ...(wire.u === undefined ? {} : { unit: wire.u }),
    ...(wire.d === undefined ? {} : { memo: wire.d }),
  };
};

export const parseCashuToken = Effect.fn("Cashu.parseCashuToken")(function* (token: string) {
  let version: CashuTokenVersion | undefined;
  let wire: unknown;
  try {
    const split = splitCashuToken(token);
    version = split.version;
    wire = decodeCashuTokenWire(split.version, split.bytes);
  } catch (cause) {
    return yield* invalidToken(errorMessage(cause));
  }
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) {
    return yield* invalidToken("Cashu token payload must be a JSON or CBOR object");
  }
  let parsed: ParsedCashuToken;
  if (version === "A") {
    const v3 = yield* decodeTokenValue(CashuTokenV3JsonSchema, wire);
    parsed = normalizeV3Token(v3);
  } else {
    const v4 = yield* decodeTokenValue(CashuTokenV4Schema, wire);
    parsed = normalizeV4Token(v4);
  }
  return yield* decodeTokenValue(ParsedCashuTokenSchema, parsed);
});

// --- NUT-18 payment requests ---

const splitPaymentRequest = (request: string): Uint8Array => {
  if (!request.startsWith("creq")) {
    throw new Error("Payment request must start with 'creq'");
  }
  const version = request.charAt(4);
  if (version !== "A") {
    throw new Error(`Unsupported payment request version: ${version}`);
  }
  const payload = request.slice(5);
  if (payload.length === 0) {
    throw new Error("Payment request is missing its base64url payload");
  }
  const bytes = base64UrlToBytes(payload);
  if (bytes === undefined) {
    throw new Error("Payment request payload is not valid base64url");
  }
  return bytes;
};

const decodePaymentRequestWire = (bytes: Uint8Array): unknown => {
  // The NUT-18 canonical encoding is CBOR; the CWC draft also allows a
  // base64url-encoded JSON payload, so try JSON first and fall back to CBOR.
  try {
    return JSON.parse(bytesToString(bytes));
  } catch {
    return cborDecode(bytes);
  }
};

export const parsePaymentRequest = Effect.fn("Cashu.parsePaymentRequest")(function* (
  request: string,
) {
  let wire: unknown;
  try {
    const bytes = splitPaymentRequest(request);
    wire = decodePaymentRequestWire(bytes);
  } catch (cause) {
    return yield* invalidRequest(errorMessage(cause));
  }
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) {
    return yield* invalidRequest("Payment request payload must be a JSON or CBOR object");
  }
  const parsed = yield* decodeRequestValue(PaymentRequestSchema, wire);
  return parsed;
});
