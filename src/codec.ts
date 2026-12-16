import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Effect } from "effect";
import { CryptoError, errorMessage } from "./errors.js";
import type { EventDraft, NostrEvent, SignedEvent } from "./schema.js";

export const bytesToHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export const hexToBytes = Effect.fn("Crypto.hexToBytes")(function* (hex: string) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return yield* new CryptoError({
      operation: "hex",
      reason: "Expected an even-length hexadecimal string",
    });
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
});

const bytesToBase64 = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
};

const base64ToBytes = Effect.fn("Crypto.base64ToBytes")(function* (value: string) {
  return yield* Effect.try({
    try: () => {
      const binary = atob(value);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    },
    catch: (cause) =>
      new CryptoError({
        operation: "base64",
        reason: errorMessage(cause),
      }),
  });
});

export const sha256Hex = (input: string | Uint8Array): string => {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return bytesToHex(sha256(bytes));
};

export const getPublicKeyHex = Effect.fn("Crypto.getPublicKeyHex")(function* (
  privateKeyHex: string,
) {
  const privateKey = yield* hexToBytes(privateKeyHex);
  if (privateKey.length !== 32) {
    return yield* new CryptoError({
      operation: "sign",
      reason: "Private key must be 32 bytes",
    });
  }
  return yield* Effect.try({
    try: () => bytesToHex(schnorr.getPublicKey(privateKey)),
    catch: (cause) => new CryptoError({ operation: "sign", reason: errorMessage(cause) }),
  });
});

export const randomPrivateKeyHex = (): string => bytesToHex(schnorr.utils.randomSecretKey());

export const signEvent = Effect.fn("Crypto.signEvent")(function* (
  event: EventDraft,
  privateKeyHex: string,
) {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  const id = sha256Hex(serialized);
  const idBytes = yield* hexToBytes(id);
  const privateKey = yield* hexToBytes(privateKeyHex);
  if (privateKey.length !== 32) {
    return yield* new CryptoError({
      operation: "sign",
      reason: "Private key must be 32 bytes",
    });
  }
  const sig = yield* Effect.try({
    try: () => bytesToHex(schnorr.sign(idBytes, privateKey)),
    catch: (cause) => new CryptoError({ operation: "sign", reason: errorMessage(cause) }),
  });
  return { ...event, id, sig } satisfies SignedEvent;
});

export const verifyEvent = Effect.fn("Crypto.verifyEvent")(function* (event: NostrEvent) {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  const expectedId = sha256Hex(serialized);
  if (event.id !== expectedId) {
    return yield* new CryptoError({
      operation: "verify",
      reason: "Event id does not match its serialized content",
    });
  }
  if (
    !/^[0-9a-f]{64}$/.test(event.pubkey) ||
    !/^[0-9a-f]{64}$/.test(event.id) ||
    !/^[0-9a-f]{128}$/.test(event.sig)
  ) {
    return yield* new CryptoError({
      operation: "verify",
      reason: "Event id, pubkey, and signature must be lowercase hexadecimal",
    });
  }
  const idBytes = yield* hexToBytes(event.id).pipe(
    Effect.mapError(
      () => new CryptoError({ operation: "verify", reason: "Event id is not valid hex" }),
    ),
  );
  const pubkeyBytes = yield* hexToBytes(event.pubkey).pipe(
    Effect.mapError(
      () => new CryptoError({ operation: "verify", reason: "Event pubkey is not valid hex" }),
    ),
  );
  const sigBytes = yield* hexToBytes(event.sig).pipe(
    Effect.mapError(
      () => new CryptoError({ operation: "verify", reason: "Event signature is not valid hex" }),
    ),
  );
  const valid = yield* Effect.try({
    try: () => schnorr.verify(sigBytes, idBytes, pubkeyBytes),
    catch: (cause) => new CryptoError({ operation: "verify", reason: errorMessage(cause) }),
  });
  if (!valid) {
    return yield* new CryptoError({
      operation: "verify",
      reason: "Event signature verification failed",
    });
  }
});

const deriveSharedKey = Effect.fn("Crypto.deriveSharedKey")(function* (
  operation: "sharedKey" | "encrypt" | "decrypt",
  privateKeyHex: string,
  publicKeyHex: string,
) {
  const privateKey = yield* hexToBytes(privateKeyHex);
  const publicKey = yield* hexToBytes(publicKeyHex);
  if (privateKey.length !== 32) {
    return yield* new CryptoError({
      operation,
      reason: "Private key must be 32 bytes",
    });
  }
  if (publicKey.length !== 32) {
    return yield* new CryptoError({
      operation,
      reason: "Public key must be a 32-byte x-only hex string",
    });
  }
  return yield* Effect.try({
    try: () => {
      const compressed = new Uint8Array(33);
      compressed[0] = 0x02;
      compressed.set(publicKey, 1);
      const shared = secp256k1.getSharedSecret(privateKey, compressed, true);
      return new Uint8Array(shared.slice(1));
    },
    catch: (cause) => new CryptoError({ operation, reason: errorMessage(cause) }),
  });
});

export const encrypt = Effect.fn("Crypto.encrypt")(function* (
  privateKeyHex: string,
  publicKeyHex: string,
  plaintext: string,
) {
  const keyRaw = yield* deriveSharedKey("encrypt", privateKeyHex, publicKeyHex);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const message = new TextEncoder().encode(plaintext);
  const ciphertext = yield* Effect.tryPromise({
    try: async () => {
      const key = await globalThis.crypto.subtle.importKey("raw", keyRaw, "AES-CBC", false, [
        "encrypt",
        "decrypt",
      ]);
      const encrypted = await globalThis.crypto.subtle.encrypt(
        { name: "AES-CBC", iv },
        key,
        message,
      );
      return new Uint8Array(encrypted);
    },
    catch: (cause) => new CryptoError({ operation: "encrypt", reason: errorMessage(cause) }),
  });
  return `${bytesToBase64(ciphertext)}?iv=${bytesToBase64(iv)}`;
});

export const decrypt = Effect.fn("Crypto.decrypt")(function* (
  privateKeyHex: string,
  publicKeyHex: string,
  ciphertext: string,
) {
  const separator = ciphertext.indexOf("?iv=");
  if (separator < 0) {
    return yield* new CryptoError({
      operation: "decrypt",
      reason: "Ciphertext is missing its ?iv= section",
    });
  }
  const data = yield* base64ToBytes(ciphertext.slice(0, separator));
  const iv = yield* base64ToBytes(ciphertext.slice(separator + 4));
  const keyRaw = yield* deriveSharedKey("decrypt", privateKeyHex, publicKeyHex);
  return yield* Effect.tryPromise({
    try: async () => {
      const key = await globalThis.crypto.subtle.importKey("raw", keyRaw, "AES-CBC", false, [
        "encrypt",
        "decrypt",
      ]);
      const decrypted = await globalThis.crypto.subtle.decrypt({ name: "AES-CBC", iv }, key, data);
      return new TextDecoder().decode(decrypted);
    },
    catch: (cause) => new CryptoError({ operation: "decrypt", reason: errorMessage(cause) }),
  });
});
