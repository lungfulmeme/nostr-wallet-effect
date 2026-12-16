import { chacha20 } from "@noble/ciphers/chacha.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { expand as hkdfExpand, extract as hkdfExtract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Effect } from "effect";
import { hexToBytes } from "./codec.js";
import { CryptoError, errorMessage } from "./errors.js";

// NIP-44 v2 (https://github.com/nostr-protocol/nips/blob/master/44.md)
// secp256k1 ECDH + HKDF-SHA256 + ChaCha20 + HMAC-SHA256, with versioned base64 payloads.

const VERSION = 2;
const MIN_PLAINTEXT_SIZE = 1;
const MAX_PLAINTEXT_SIZE = 0xffffffff;
const EXTENDED_PREFIX_THRESHOLD = 65536;
const MIN_PAYLOAD_LENGTH = 132;
const MIN_DECODED_LENGTH = 99;
const SALT = new TextEncoder().encode("nip44-v2");
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export type Nip44MessageKeys = {
  readonly chachaKey: Uint8Array;
  readonly chachaNonce: Uint8Array;
  readonly hmacKey: Uint8Array;
};

const concatBytes = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  let length = 0;
  for (const part of parts) length += part.length;
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
};

const bytesToBase64 = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
};

const base64ToBytes = (value: string): Uint8Array => {
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new Error("invalid base64");
  }
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
};

const writeU16BE = (value: number): Uint8Array => {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value, false);
  return bytes;
};

const writeU32BE = (value: number): Uint8Array => {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
};

export const calcPaddedLen = (unpaddedLen: number): number => {
  if (
    !Number.isSafeInteger(unpaddedLen) ||
    unpaddedLen < MIN_PLAINTEXT_SIZE ||
    unpaddedLen > MAX_PLAINTEXT_SIZE
  ) {
    throw new Error("expected a plaintext length between 1 and 4294967295");
  }
  if (unpaddedLen <= 32) return 32;
  let nextPower = 1;
  while (nextPower <= unpaddedLen - 1) nextPower *= 2;
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
};

const pad = (plaintext: string): Uint8Array => {
  const unpadded = utf8Encoder.encode(plaintext);
  const unpaddedLen = unpadded.length;
  if (unpaddedLen < MIN_PLAINTEXT_SIZE || unpaddedLen > MAX_PLAINTEXT_SIZE) {
    throw new Error("invalid plaintext length");
  }
  const prefix =
    unpaddedLen < EXTENDED_PREFIX_THRESHOLD
      ? writeU16BE(unpaddedLen)
      : concatBytes(new Uint8Array([0, 0]), writeU32BE(unpaddedLen));
  const suffix = new Uint8Array(calcPaddedLen(unpaddedLen) - unpaddedLen);
  return concatBytes(prefix, unpadded, suffix);
};

const unpad = (padded: Uint8Array): string => {
  if (padded.length < 2) throw new Error("invalid padding");
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const firstTwo = view.getUint16(0, false);
  let unpaddedLen: number;
  let prefixLen: number;
  if (firstTwo === 0) {
    if (padded.length < 6) throw new Error("invalid padding");
    unpaddedLen = view.getUint32(2, false);
    if (unpaddedLen < EXTENDED_PREFIX_THRESHOLD) throw new Error("invalid padding");
    prefixLen = 6;
  } else {
    unpaddedLen = firstTwo;
    prefixLen = 2;
  }
  if (unpaddedLen < MIN_PLAINTEXT_SIZE || unpaddedLen > MAX_PLAINTEXT_SIZE) {
    throw new Error("invalid padding");
  }
  if (padded.length !== prefixLen + calcPaddedLen(unpaddedLen)) {
    throw new Error("invalid padding");
  }
  const unpadded = padded.subarray(prefixLen, prefixLen + unpaddedLen);
  for (let index = prefixLen + unpaddedLen; index < padded.length; index++) {
    if (padded[index] !== 0) throw new Error("invalid padding");
  }
  return utf8Decoder.decode(unpadded);
};

const equalBytesConstantTime = (left: Uint8Array, right: Uint8Array): boolean => {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
};

const computeMessageKeys = (conversationKey: Uint8Array, nonce: Uint8Array): Nip44MessageKeys => {
  if (conversationKey.length !== 32) throw new Error("conversation key must be 32 bytes");
  if (nonce.length !== 32) throw new Error("nonce must be 32 bytes");
  const keys = hkdfExpand(sha256, conversationKey, nonce, 76);
  return {
    chachaKey: keys.subarray(0, 32),
    chachaNonce: keys.subarray(32, 44),
    hmacKey: keys.subarray(44, 76),
  };
};

const hmacAad = (key: Uint8Array, message: Uint8Array, aad: Uint8Array): Uint8Array => {
  if (aad.length !== 32) throw new Error("AAD must be 32 bytes");
  return hmac(sha256, key, concatBytes(aad, message));
};

const decodePayload = (
  payload: string,
): { readonly nonce: Uint8Array; readonly ciphertext: Uint8Array; readonly mac: Uint8Array } => {
  if (payload.length === 0) throw new Error(`invalid payload length: ${payload.length}`);
  if (payload[0] === "#") throw new Error("unknown encryption version");
  if (payload.length < MIN_PAYLOAD_LENGTH) {
    throw new Error(`invalid payload length: ${payload.length}`);
  }
  let data: Uint8Array;
  try {
    data = base64ToBytes(payload);
  } catch (cause) {
    throw new Error(`invalid base64: ${errorMessage(cause)}`);
  }
  if (data.length < MIN_DECODED_LENGTH) {
    throw new Error(`invalid data length: ${data.length}`);
  }
  const version = data[0];
  if (version !== VERSION) throw new Error(`unknown encryption version ${version}`);
  return {
    nonce: data.subarray(1, 33),
    ciphertext: data.subarray(33, data.length - 32),
    mac: data.subarray(data.length - 32),
  };
};

const attempt = <A>(
  operation: "nip44Key" | "nip44Encrypt" | "nip44Decrypt",
  run: () => A,
): Effect.Effect<A, CryptoError> =>
  Effect.try({
    try: run,
    catch: (cause) => new CryptoError({ operation, reason: errorMessage(cause) }),
  });

export const getConversationKey = Effect.fn("Nip44.getConversationKey")(function* (
  privateKeyHex: string,
  publicKeyHex: string,
) {
  const privateKey = yield* hexToBytes(privateKeyHex);
  const publicKey = yield* hexToBytes(publicKeyHex);
  return yield* attempt("nip44Key", () => {
    if (privateKey.length !== 32 || !secp256k1.utils.isValidSecretKey(privateKey)) {
      throw new Error("invalid private key");
    }
    if (publicKey.length !== 32) throw new Error("public key must be a 32-byte x-only hex string");
    const compressed = new Uint8Array(33);
    compressed[0] = 0x02;
    compressed.set(publicKey, 1);
    if (!secp256k1.utils.isValidPublicKey(compressed)) throw new Error("invalid public key");
    const shared = secp256k1.getSharedSecret(privateKey, compressed, true);
    return hkdfExtract(sha256, shared.subarray(1, 33), SALT);
  });
});

export const getMessageKeys = Effect.fn("Nip44.getMessageKeys")(function* (
  conversationKey: Uint8Array,
  nonce: Uint8Array,
) {
  return yield* attempt("nip44Key", () => computeMessageKeys(conversationKey, nonce));
});

const encryptWithNonce = (
  plaintext: string,
  conversationKey: Uint8Array,
  nonce: Uint8Array,
): string => {
  const { chachaKey, chachaNonce, hmacKey } = computeMessageKeys(conversationKey, nonce);
  const padded = pad(plaintext);
  const ciphertext = chacha20(chachaKey, chachaNonce, padded);
  const mac = hmacAad(hmacKey, ciphertext, nonce);
  return bytesToBase64(concatBytes(new Uint8Array([VERSION]), nonce, ciphertext, mac));
};

const decryptWithConversationKey = (payload: string, conversationKey: Uint8Array): string => {
  if (conversationKey.length !== 32) throw new Error("conversation key must be 32 bytes");
  const { nonce, ciphertext, mac } = decodePayload(payload);
  const { chachaKey, chachaNonce, hmacKey } = computeMessageKeys(conversationKey, nonce);
  const calculatedMac = hmacAad(hmacKey, ciphertext, nonce);
  if (!equalBytesConstantTime(calculatedMac, mac)) throw new Error("invalid MAC");
  const padded = chacha20(chachaKey, chachaNonce, ciphertext);
  return unpad(padded);
};

export const encrypt = Effect.fn("Nip44.encrypt")(function* (
  plaintext: string,
  conversationKey: Uint8Array,
  nonce: Uint8Array = globalThis.crypto.getRandomValues(new Uint8Array(32)),
) {
  return yield* attempt("nip44Encrypt", () => encryptWithNonce(plaintext, conversationKey, nonce));
});

export const decrypt = Effect.fn("Nip44.decrypt")(function* (
  payload: string,
  conversationKey: Uint8Array,
) {
  return yield* attempt("nip44Decrypt", () => decryptWithConversationKey(payload, conversationKey));
});

export const encryptMessage = Effect.fn("Nip44.encryptMessage")(function* (
  privateKeyHex: string,
  publicKeyHex: string,
  plaintext: string,
) {
  const conversationKey = yield* getConversationKey(privateKeyHex, publicKeyHex);
  return yield* encrypt(plaintext, conversationKey);
});

export const decryptMessage = Effect.fn("Nip44.decryptMessage")(function* (
  privateKeyHex: string,
  publicKeyHex: string,
  payload: string,
) {
  const conversationKey = yield* getConversationKey(privateKeyHex, publicKeyHex);
  return yield* decrypt(payload, conversationKey);
});
