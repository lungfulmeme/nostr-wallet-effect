import { decode as cborDecode } from "cbor-x";
import { Effect, Schema } from "effect";
import { bytesToHex } from "./codec.js";
import { InvalidCashuToken, InvalidPaymentRequest, errorMessage } from "./errors.js";
import {
  CashuTokenV3JsonSchema,
  CashuTokenV4Schema,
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

type ParseSuccess<A> = { readonly ok: true; readonly value: A };
type ParseFailure = { readonly ok: false; readonly reason: string };
type ParseResult<A> = ParseSuccess<A> | ParseFailure;

const ok = <A>(value: A): ParseSuccess<A> => ({ ok: true, value });
const fail = (reason: string): ParseFailure => ({ ok: false, reason });

const invalidToken = (reason: string): InvalidCashuToken => new InvalidCashuToken({ reason });
const invalidRequest = (reason: string): InvalidPaymentRequest =>
  new InvalidPaymentRequest({ reason });

const decodeSchema = <A, E>(
  schema: Schema.Codec<A, unknown, never, never>,
  value: unknown,
  makeError: (reason: string) => E,
): Effect.Effect<A, E> =>
  Schema.decodeUnknownEffect(schema)(value).pipe(
    Effect.mapError((error) => makeError(error.message)),
  );

// Accept both base64url (NUT-00) and standard base64 (the CWC draft's JSON
// payload description), with optional trailing padding.
const BASE64_SAFE = /^[A-Za-z0-9+/_-]*={0,2}$/;

const base64ToBytes = (input: string): Uint8Array | undefined => {
  if (!BASE64_SAFE.test(input)) return undefined;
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

type PrefixSpec = {
  readonly prefix: string;
  readonly versions: ReadonlyArray<string>;
  readonly kind: string;
  readonly uriScheme?: string;
};

const splitPrefixedPayload = (
  input: string,
  spec: PrefixSpec,
): ParseResult<{ version: string; bytes: Uint8Array }> => {
  let value = input;
  if (spec.uriScheme !== undefined && value.startsWith(spec.uriScheme)) {
    value = value.slice(spec.uriScheme.length);
  }
  if (!value.startsWith(spec.prefix)) {
    return fail(`${spec.kind} must start with '${spec.prefix}'`);
  }
  const versionIndex = spec.prefix.length;
  const version = value.charAt(versionIndex);
  if (!spec.versions.includes(version)) {
    return fail(`Unsupported ${spec.kind} version: ${version}`);
  }
  const payload = value.slice(versionIndex + 1);
  if (payload.length === 0) {
    return fail(`${spec.kind} is missing its base64url payload`);
  }
  const bytes = base64ToBytes(payload);
  if (bytes === undefined) {
    return fail(`${spec.kind} payload is not valid base64`);
  }
  return ok({ version, bytes });
};

// --- Strict wire decoding (reject duplicate map keys, NUT-00) ---

type ScannerState = { index: number };

const skipJsonWhitespace = (text: string, state: ScannerState): void => {
  while (state.index < text.length) {
    const ch = text.charAt(state.index);
    if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") return;
    state.index++;
  }
};

const scanJsonString = (text: string, state: ScannerState): ParseResult<string> => {
  const start = state.index;
  if (text.charAt(state.index) !== '"') return fail("Expected a JSON string");
  state.index++;
  while (state.index < text.length) {
    const ch = text.charAt(state.index);
    if (ch === "\\") {
      state.index += 2;
      continue;
    }
    if (ch === '"') {
      state.index++;
      try {
        return ok(JSON.parse(text.slice(start, state.index)) as string);
      } catch (cause) {
        return fail(`Malformed JSON string: ${errorMessage(cause)}`);
      }
    }
    state.index++;
  }
  return fail("Unterminated JSON string");
};

const scanJsonNumber = (text: string, state: ScannerState): string | undefined => {
  const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(state.index));
  if (match === null) return "Malformed JSON number";
  state.index += match[0].length;
  return undefined;
};

const validateJsonObject = (
  text: string,
  state: ScannerState,
  depth: number,
): string | undefined => {
  state.index++;
  skipJsonWhitespace(text, state);
  if (text.charAt(state.index) === "}") {
    state.index++;
    return undefined;
  }
  const keys = new Set<string>();
  while (true) {
    skipJsonWhitespace(text, state);
    const key = scanJsonString(text, state);
    if (!key.ok) return key.reason;
    if (keys.has(key.value)) {
      return `Duplicate key in JSON object: ${JSON.stringify(key.value)}`;
    }
    keys.add(key.value);
    skipJsonWhitespace(text, state);
    if (text.charAt(state.index) !== ":") return "Expected ':' after JSON object key";
    state.index++;
    const valueError = validateJsonValue(text, state, depth);
    if (valueError !== undefined) return valueError;
    skipJsonWhitespace(text, state);
    const next = text.charAt(state.index);
    if (next === ",") {
      state.index++;
      continue;
    }
    if (next === "}") {
      state.index++;
      return undefined;
    }
    return "Expected ',' or '}' in JSON object";
  }
};

const validateJsonArray = (
  text: string,
  state: ScannerState,
  depth: number,
): string | undefined => {
  state.index++;
  skipJsonWhitespace(text, state);
  if (text.charAt(state.index) === "]") {
    state.index++;
    return undefined;
  }
  while (true) {
    const valueError = validateJsonValue(text, state, depth);
    if (valueError !== undefined) return valueError;
    skipJsonWhitespace(text, state);
    const next = text.charAt(state.index);
    if (next === ",") {
      state.index++;
      continue;
    }
    if (next === "]") {
      state.index++;
      return undefined;
    }
    return "Expected ',' or ']' in JSON array";
  }
};

const validateJsonValue = (
  text: string,
  state: ScannerState,
  depth: number,
): string | undefined => {
  if (depth > 64) return "JSON nesting too deep";
  skipJsonWhitespace(text, state);
  const ch = text.charAt(state.index);
  if (ch === "") return "Unexpected end of JSON";
  if (ch === '"') {
    const scanned = scanJsonString(text, state);
    return scanned.ok ? undefined : scanned.reason;
  }
  if (ch === "{") return validateJsonObject(text, state, depth + 1);
  if (ch === "[") return validateJsonArray(text, state, depth + 1);
  if (ch === "-" || (ch >= "0" && ch <= "9")) return scanJsonNumber(text, state);
  for (const literal of ["true", "false", "null"]) {
    if (text.startsWith(literal, state.index)) {
      state.index += literal.length;
      return undefined;
    }
  }
  return "Malformed JSON value";
};

const validateJson = (text: string): string | undefined => {
  const state: ScannerState = { index: 0 };
  const error = validateJsonValue(text, state, 0);
  if (error !== undefined) return error;
  skipJsonWhitespace(text, state);
  if (state.index !== text.length) return "Unexpected trailing characters in JSON";
  return undefined;
};

const decodeJsonPayload = (bytes: Uint8Array): ParseResult<unknown> => {
  const text = bytesToString(bytes);
  const validationError = validateJson(text);
  if (validationError !== undefined) return fail(validationError);
  try {
    return ok(JSON.parse(text) as unknown);
  } catch (cause) {
    return fail(errorMessage(cause));
  }
};

const readCborAdditional = (
  bytes: Uint8Array,
  state: ScannerState,
  additional: number,
): ParseResult<number | "indefinite"> => {
  if (additional < 24) return ok(additional);
  if (additional === 31) return ok("indefinite");
  const width = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : 8;
  if (additional > 27) return fail("Malformed CBOR: reserved additional information");
  if (state.index + width > bytes.length) {
    return fail("Malformed CBOR: unexpected end of data");
  }
  let value = 0;
  for (let i = 0; i < width; i++) {
    const byte = bytes[state.index + i] ?? 0;
    if (value > Math.floor((Number.MAX_SAFE_INTEGER - byte) / 256)) {
      return fail("Malformed CBOR: integer too large");
    }
    value = value * 256 + byte;
  }
  state.index += width;
  return ok(value);
};

const skipCborBytes = (
  bytes: Uint8Array,
  state: ScannerState,
  length: number,
): string | undefined => {
  if (length > bytes.length - state.index) return "Malformed CBOR: unexpected end of data";
  state.index += length;
  return undefined;
};

const validateCborItem = (
  bytes: Uint8Array,
  state: ScannerState,
  depth: number,
): string | undefined => {
  if (depth > 64) return "Malformed CBOR: nesting too deep";
  if (state.index >= bytes.length) return "Malformed CBOR: unexpected end of data";
  const initial = bytes[state.index] ?? 0;
  state.index++;
  const major = initial >> 5;
  const additional = initial & 0x1f;

  if (major === 0 || major === 1) {
    if (additional === 31) return "Malformed CBOR: indefinite integer";
    const read = readCborAdditional(bytes, state, additional);
    return read.ok ? undefined : read.reason;
  }

  if (major === 2 || major === 3) {
    const length = readCborAdditional(bytes, state, additional);
    if (!length.ok) return length.reason;
    if (length.value === "indefinite") {
      while (true) {
        if (state.index >= bytes.length) return "Malformed CBOR: unexpected end of data";
        if (bytes[state.index] === 0xff) {
          state.index++;
          return undefined;
        }
        const chunkInitial = bytes[state.index] ?? 0;
        state.index++;
        if (chunkInitial >> 5 !== major) return "Malformed CBOR: invalid string chunk";
        const chunkLength = readCborAdditional(bytes, state, chunkInitial & 0x1f);
        if (!chunkLength.ok) return chunkLength.reason;
        if (chunkLength.value === "indefinite") {
          return "Malformed CBOR: indefinite string chunk";
        }
        const error = skipCborBytes(bytes, state, chunkLength.value);
        if (error !== undefined) return error;
      }
    }
    return skipCborBytes(bytes, state, length.value);
  }

  if (major === 4) {
    const length = readCborAdditional(bytes, state, additional);
    if (!length.ok) return length.reason;
    if (length.value === "indefinite") {
      while (true) {
        if (state.index >= bytes.length) return "Malformed CBOR: unexpected end of data";
        if (bytes[state.index] === 0xff) {
          state.index++;
          return undefined;
        }
        const error = validateCborItem(bytes, state, depth + 1);
        if (error !== undefined) return error;
      }
    }
    if (length.value > bytes.length - state.index) return "Malformed CBOR: length exceeds data";
    for (let i = 0; i < length.value; i++) {
      const error = validateCborItem(bytes, state, depth + 1);
      if (error !== undefined) return error;
    }
    return undefined;
  }

  if (major === 5) {
    const length = readCborAdditional(bytes, state, additional);
    if (!length.ok) return length.reason;
    const keys = new Set<string>();
    const validatePair = (): string | undefined => {
      const keyStart = state.index;
      const keyError = validateCborItem(bytes, state, depth + 1);
      if (keyError !== undefined) return keyError;
      const key = bytesToHex(bytes.subarray(keyStart, state.index));
      if (keys.has(key)) return "Duplicate key in CBOR map";
      keys.add(key);
      return validateCborItem(bytes, state, depth + 1);
    };
    if (length.value === "indefinite") {
      while (true) {
        if (state.index >= bytes.length) return "Malformed CBOR: unexpected end of data";
        if (bytes[state.index] === 0xff) {
          state.index++;
          return undefined;
        }
        const error = validatePair();
        if (error !== undefined) return error;
      }
    }
    if (length.value > Math.floor((bytes.length - state.index) / 2)) {
      return "Malformed CBOR: length exceeds data";
    }
    for (let i = 0; i < length.value; i++) {
      const error = validatePair();
      if (error !== undefined) return error;
    }
    return undefined;
  }

  if (major === 6) {
    if (additional === 31) return "Malformed CBOR: indefinite tag";
    const tag = readCborAdditional(bytes, state, additional);
    if (!tag.ok) return tag.reason;
    return validateCborItem(bytes, state, depth + 1);
  }

  // major 7: simple values and floats
  if (additional < 24) return undefined;
  if (additional === 24) return skipCborBytes(bytes, state, 1);
  if (additional === 25) return skipCborBytes(bytes, state, 2);
  if (additional === 26) return skipCborBytes(bytes, state, 4);
  if (additional === 27) return skipCborBytes(bytes, state, 8);
  if (additional === 31) return "Malformed CBOR: unexpected break";
  return "Malformed CBOR: reserved additional information";
};

const validateCbor = (bytes: Uint8Array): string | undefined => {
  const state: ScannerState = { index: 0 };
  const error = validateCborItem(bytes, state, 0);
  if (error !== undefined) return error;
  if (state.index !== bytes.length) return "Malformed CBOR: trailing data";
  return undefined;
};

const decodeCborPayload = (bytes: Uint8Array): ParseResult<unknown> => {
  const validationError = validateCbor(bytes);
  if (validationError !== undefined) return fail(validationError);
  try {
    return ok(cborDecode(bytes) as unknown);
  } catch (cause) {
    return fail(errorMessage(cause));
  }
};

const ensureWireObject = (decoded: ParseResult<unknown>, label: string): ParseResult<unknown> => {
  if (!decoded.ok) return decoded;
  if (typeof decoded.value !== "object" || decoded.value === null || Array.isArray(decoded.value)) {
    return fail(`${label} payload must be a JSON or CBOR object`);
  }
  return decoded;
};

const decodeTokenWire = (version: string, bytes: Uint8Array): ParseResult<unknown> => {
  const decoded = version === "A" ? decodeJsonPayload(bytes) : decodeCborPayload(bytes);
  return ensureWireObject(decoded, "Cashu token");
};

const decodePaymentRequestWire = (bytes: Uint8Array): ParseResult<unknown> => {
  const text = bytesToString(bytes).trim();
  const decoded = text.startsWith("{") ? decodeJsonPayload(bytes) : decodeCborPayload(bytes);
  return ensureWireObject(decoded, "Payment request");
};

const normalizeMintUrl = (mint: string): string => mint.replace(/\/+$/, "");

const normalizeV3Token = (wire: CashuTokenV3Json): ParsedCashuToken => {
  const amounts = new Map<string, number>();
  const order: Array<string> = [];
  for (const entry of wire.token) {
    const mint = normalizeMintUrl(entry.mint);
    let total = amounts.get(mint) ?? 0;
    for (const proof of entry.proofs) {
      total += proof.amount;
    }
    if (!amounts.has(mint)) {
      order.push(mint);
    }
    amounts.set(mint, total);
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
    for (const proof of keyset.p) {
      total += proof.a;
    }
  }
  return {
    mints: [{ mint: normalizeMintUrl(wire.m), amount: total }],
    unit: wire.u,
    ...(wire.d === undefined ? {} : { memo: wire.d }),
  };
};

export const parseCashuToken = Effect.fn("Cashu.parseCashuToken")(function* (token: string) {
  const split = splitPrefixedPayload(token, {
    prefix: "cashu",
    versions: ["A", "B"],
    kind: "Cashu token",
    uriScheme: "cashu:",
  });
  if (!split.ok) return yield* invalidToken(split.reason);
  const decoded = decodeTokenWire(split.value.version, split.value.bytes);
  if (!decoded.ok) return yield* invalidToken(decoded.reason);
  if (split.value.version === "A") {
    const v3 = yield* decodeSchema(CashuTokenV3JsonSchema, decoded.value, invalidToken);
    return normalizeV3Token(v3);
  }
  const v4 = yield* decodeSchema(CashuTokenV4Schema, decoded.value, invalidToken);
  return normalizeV4Token(v4);
});

// --- NUT-18 payment requests ---

export const parsePaymentRequest = Effect.fn("Cashu.parsePaymentRequest")(function* (
  request: string,
) {
  const split = splitPrefixedPayload(request, {
    prefix: "creq",
    versions: ["A"],
    kind: "Payment request",
  });
  if (!split.ok) return yield* invalidRequest(split.reason);
  const decoded = decodePaymentRequestWire(split.value.bytes);
  if (!decoded.ok) return yield* invalidRequest(decoded.reason);
  const parsed = yield* decodeSchema(PaymentRequestSchema, decoded.value, invalidRequest);
  if (parsed.u === undefined && (parsed.a !== undefined || parsed.sm !== undefined)) {
    return yield* invalidRequest(
      "Payment request must set unit 'u' when amount 'a' or supported methods 'sm' are present",
    );
  }
  return parsed;
});
