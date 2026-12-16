import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assert, describe, it } from "@effect/vitest";
import { Effect } from "effect";
import * as Crypto from "../src/codec.js";
import { Nwc } from "../src/index.js";

const hex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "hex"));
const toHex = (value: Uint8Array): string => Buffer.from(value).toString("hex");

describe("Crypto", () => {
  it.effect("signs a Nostr event with a verifiable id and signature", () =>
    Effect.gen(function* () {
      const privateKey = "11".repeat(32);
      const pubkey = yield* Crypto.getPublicKeyHex(privateKey);
      const draft = {
        kind: 23194,
        content: "ciphertext",
        tags: [["p", "22".repeat(32)]],
        created_at: 1700000000,
        pubkey,
      };
      const signed = yield* Crypto.signEvent(draft, privateKey);

      const serialized = JSON.stringify([
        0,
        draft.pubkey,
        draft.created_at,
        draft.kind,
        draft.tags,
        draft.content,
      ]);
      const expectedId = toHex(sha256(new TextEncoder().encode(serialized)));
      assert.strictEqual(signed.id, expectedId);
      assert.isTrue(schnorr.verify(hex(signed.sig), hex(signed.id), hex(signed.pubkey)));
    }),
  );

  it.effect("verifies signed events and rejects tampering", () =>
    Effect.gen(function* () {
      const privateKey = "11".repeat(32);
      const pubkey = yield* Crypto.getPublicKeyHex(privateKey);
      const signed = yield* Crypto.signEvent(
        {
          kind: 23195,
          content: "response",
          tags: [["p", "22".repeat(32)]],
          created_at: 1700000000,
          pubkey,
        },
        privateKey,
      );
      yield* Crypto.verifyEvent(signed);

      const tamperedContent = { ...signed, content: "other" };
      const contentError = yield* Crypto.verifyEvent(tamperedContent).pipe(Effect.flip);
      assert.strictEqual(contentError._tag, "CryptoError");
      assert.strictEqual(contentError.operation, "verify");

      const badSignature = { ...signed, sig: "00".repeat(64) };
      const signatureError = yield* Crypto.verifyEvent(badSignature).pipe(Effect.flip);
      assert.strictEqual(signatureError._tag, "CryptoError");
      assert.strictEqual(signatureError.operation, "verify");

      const badHexSignature = { ...signed, sig: "zz".repeat(64) };
      const hexError = yield* Crypto.verifyEvent(badHexSignature).pipe(Effect.flip);
      assert.strictEqual(hexError._tag, "CryptoError");
      assert.strictEqual(hexError.operation, "verify");
    }),
  );

  it.effect("encrypts and decrypts in NIP-04 format with ECDH shared key", () =>
    Effect.gen(function* () {
      const alicePriv = "11".repeat(32);
      const bobPriv = "22".repeat(32);
      const alicePub = yield* Crypto.getPublicKeyHex(alicePriv);
      const bobPub = yield* Crypto.getPublicKeyHex(bobPriv);

      const ciphertext = yield* Crypto.encrypt(alicePriv, bobPub, "hello wallet");
      assert.isTrue(ciphertext.includes("?iv="));
      assert.isFalse(ciphertext.includes("hello wallet"));

      const plaintext = yield* Crypto.decrypt(bobPriv, alicePub, ciphertext);
      assert.strictEqual(plaintext, "hello wallet");

      const wrongKey = yield* Crypto.decrypt("33".repeat(32), alicePub, ciphertext).pipe(
        Effect.flip,
      );
      assert.strictEqual(wrongKey._tag, "CryptoError");
      assert.strictEqual(wrongKey.operation, "decrypt");
    }),
  );
});

describe("pairing strings", () => {
  const example =
    "nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=wss%3A%2F%2Frelay.damus.io&secret=71a8c14c1407c113601079c4302dab36460f0ccd0ad506f1f2dc73b5100e4f3c";

  it.effect("parses a NIP-47 connection URI and derives the app pubkey", () =>
    Effect.gen(function* () {
      const info = yield* Nwc.parseNwcString(example);
      assert.strictEqual(
        info.walletPubkey,
        "b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4",
      );
      assert.strictEqual(
        info.appPrivkey,
        "71a8c14c1407c113601079c4302dab36460f0ccd0ad506f1f2dc73b5100e4f3c",
      );
      assert.strictEqual(info.relay, "wss://relay.damus.io");
      assert.strictEqual(info.appPubkey, toHex(schnorr.getPublicKey(hex(info.appPrivkey))));
    }),
  );

  it.effect("rejects invalid or incomplete pairing strings", () =>
    Effect.gen(function* () {
      const badPrefix = yield* Nwc.parseNwcString(
        example.replace("nostr+walletconnect://", "https://"),
      ).pipe(Effect.flip);
      assert.strictEqual(badPrefix._tag, "InvalidPairingString");

      const missingSecret = yield* Nwc.parseNwcString(
        "nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=wss%3A%2F%2Frelay.damus.io",
      ).pipe(Effect.flip);
      assert.strictEqual(missingSecret._tag, "InvalidPairingString");

      const badSecret = yield* Nwc.parseNwcString(
        "nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=wss%3A%2F%2Frelay.damus.io&secret=not-hex",
      ).pipe(Effect.flip);
      assert.strictEqual(badSecret._tag, "InvalidPairingString");

      const badRelay = yield* Nwc.parseNwcString(
        example.replace("relay=wss%3A%2F%2Frelay.damus.io", "relay=https%3A%2F%2Frelay.damus.io"),
      ).pipe(Effect.flip);
      assert.strictEqual(badRelay._tag, "InvalidPairingString");
    }),
  );
});
