import { readFileSync } from "node:fs";
import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assert, describe, it } from "@effect/vitest";
import { Effect } from "effect";
import { bytesToHex } from "../src/codec.js";
import * as Nip44 from "../src/nip44.js";

type Hex = string;

type Vectors = {
  readonly v2: {
    readonly valid: {
      readonly get_conversation_key: ReadonlyArray<{
        readonly sec1: Hex;
        readonly pub2: Hex;
        readonly conversation_key: Hex;
      }>;
      readonly get_message_keys: {
        readonly conversation_key: Hex;
        readonly keys: ReadonlyArray<{
          readonly nonce: Hex;
          readonly chacha_key: Hex;
          readonly chacha_nonce: Hex;
          readonly hmac_key: Hex;
        }>;
      };
      readonly calc_padded_len: ReadonlyArray<readonly [number, number]>;
      readonly encrypt_decrypt: ReadonlyArray<{
        readonly sec1: Hex;
        readonly sec2: Hex;
        readonly conversation_key: Hex;
        readonly nonce: Hex;
        readonly plaintext: string;
        readonly payload: string;
      }>;
      readonly encrypt_decrypt_long_msg: ReadonlyArray<{
        readonly conversation_key: Hex;
        readonly nonce: Hex;
        readonly pattern: string;
        readonly repeat: number;
        readonly plaintext_sha256: Hex;
        readonly payload_sha256: Hex;
      }>;
    };
    readonly invalid: {
      readonly encrypt_msg_lengths: ReadonlyArray<number>;
      readonly get_conversation_key: ReadonlyArray<{
        readonly sec1: Hex;
        readonly pub2: Hex;
        readonly note: string;
      }>;
      readonly decrypt: ReadonlyArray<{
        readonly conversation_key: Hex;
        readonly nonce: Hex;
        readonly plaintext: string;
        readonly payload: string;
        readonly note: string;
      }>;
    };
  };
};

const vectors = JSON.parse(
  readFileSync(new URL("./fixtures/nip44.vectors.json", import.meta.url), "utf8"),
) as Vectors;
const v2 = vectors.v2;

const hexToBytes = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "hex"));
const sha256Hex = (value: string | Uint8Array): string =>
  bytesToHex(sha256(typeof value === "string" ? new TextEncoder().encode(value) : value));

describe("Nip44", () => {
  it("calculates padded lengths from the official vectors", () => {
    for (const [length, expected] of v2.valid.calc_padded_len) {
      assert.strictEqual(Nip44.calcPaddedLen(length), expected);
    }
    assert.strictEqual(Nip44.calcPaddedLen(65536), 65536);
    assert.strictEqual(Nip44.calcPaddedLen(65537), 81920);
    assert.throws(() => Nip44.calcPaddedLen(0));
    assert.throws(() => Nip44.calcPaddedLen(0x1_0000_0000));
  });

  it.effect("derives conversation keys from the official vectors", () =>
    Effect.gen(function* () {
      for (const vector of v2.valid.get_conversation_key) {
        const key = yield* Nip44.getConversationKey(vector.sec1, vector.pub2);
        assert.strictEqual(bytesToHex(key), vector.conversation_key);
      }
    }),
  );

  it.effect("rejects invalid conversation key inputs", () =>
    Effect.gen(function* () {
      for (const vector of v2.invalid.get_conversation_key) {
        const error = yield* Nip44.getConversationKey(vector.sec1, vector.pub2).pipe(Effect.flip);
        assert.strictEqual(error._tag, "CryptoError");
        assert.strictEqual(error.operation, "nip44Key");
        assert.isTrue(error.reason.length > 0);
      }
    }),
  );

  it.effect("derives message keys from the official vectors", () =>
    Effect.gen(function* () {
      const fixture = v2.valid.get_message_keys;
      const conversationKey = hexToBytes(fixture.conversation_key);
      for (const expected of fixture.keys) {
        const keys = yield* Nip44.getMessageKeys(conversationKey, hexToBytes(expected.nonce));
        assert.strictEqual(bytesToHex(keys.chachaKey), expected.chacha_key);
        assert.strictEqual(bytesToHex(keys.chachaNonce), expected.chacha_nonce);
        assert.strictEqual(bytesToHex(keys.hmacKey), expected.hmac_key);
      }
    }),
  );

  it.effect("encrypts and decrypts the official short payload vectors", () =>
    Effect.gen(function* () {
      for (const vector of v2.valid.encrypt_decrypt) {
        const publicKey2 = bytesToHex(schnorr.getPublicKey(hexToBytes(vector.sec2)));
        const conversationKey = yield* Nip44.getConversationKey(vector.sec1, publicKey2);
        assert.strictEqual(bytesToHex(conversationKey), vector.conversation_key);

        const payload = yield* Nip44.encrypt(
          vector.plaintext,
          conversationKey,
          hexToBytes(vector.nonce),
        );
        assert.strictEqual(payload, vector.payload);

        const plaintext = yield* Nip44.decrypt(vector.payload, conversationKey);
        assert.strictEqual(plaintext, vector.plaintext);
      }
    }),
  );

  it.effect("encrypts and decrypts the official long message vectors", () =>
    Effect.gen(function* () {
      for (const vector of v2.valid.encrypt_decrypt_long_msg) {
        const plaintext = vector.pattern.repeat(vector.repeat);
        assert.strictEqual(sha256Hex(plaintext), vector.plaintext_sha256);
        const conversationKey = hexToBytes(vector.conversation_key);
        const payload = yield* Nip44.encrypt(plaintext, conversationKey, hexToBytes(vector.nonce));
        assert.strictEqual(sha256Hex(payload), vector.payload_sha256);
        const decrypted = yield* Nip44.decrypt(payload, conversationKey);
        assert.strictEqual(decrypted, plaintext);
      }
    }),
  );

  it.effect("handles the extended u16/u32 length prefix boundary", () =>
    Effect.gen(function* () {
      const conversationKey = hexToBytes(
        "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
      );
      const nonce = hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
      const boundaryCases: ReadonlyArray<readonly [number, string, string]> = [
        [
          65535,
          "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42",
          "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
        ],
        [
          65536,
          "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a",
          "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
        ],
        [
          65537,
          "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430",
          "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
        ],
      ];
      for (const [length, expectedPlaintextHash, expectedPayloadHash] of boundaryCases) {
        const plaintext = "a".repeat(length);
        assert.strictEqual(sha256Hex(plaintext), expectedPlaintextHash);
        const payload = yield* Nip44.encrypt(plaintext, conversationKey, nonce);
        assert.strictEqual(sha256Hex(payload), expectedPayloadHash);
        const decrypted = yield* Nip44.decrypt(payload, conversationKey);
        assert.strictEqual(decrypted, plaintext);
      }
    }),
  );

  it.effect("rejects invalid payloads from the official vectors", () =>
    Effect.gen(function* () {
      for (const vector of v2.invalid.decrypt) {
        const error = yield* Nip44.decrypt(
          vector.payload,
          hexToBytes(vector.conversation_key),
        ).pipe(Effect.flip);
        assert.strictEqual(error._tag, "CryptoError");
        assert.strictEqual(error.operation, "nip44Decrypt");
        assert.isTrue(error.reason.length > 0);
      }
    }),
  );

  it.effect("rejects invalid plaintext sizes", () =>
    Effect.gen(function* () {
      const conversationKey = new Uint8Array(32).fill(1);
      // The legacy vector also listed 65536+ as invalid; current NIP-44 defines the extended
      // u32 prefix for those sizes, so only the genuinely out-of-range size 0 remains invalid.
      const invalidSizes = v2.invalid.encrypt_msg_lengths.filter((value) => value === 0);
      for (const length of invalidSizes) {
        const error = yield* Nip44.encrypt(
          "a".repeat(length),
          conversationKey,
          new Uint8Array(32),
        ).pipe(Effect.flip);
        assert.strictEqual(error._tag, "CryptoError");
        assert.strictEqual(error.operation, "nip44Encrypt");
      }
    }),
  );

  it.effect("encrypts messages between two keypairs with random nonces", () =>
    Effect.gen(function* () {
      const alicePrivate = "11".repeat(32);
      const bobPrivate = "22".repeat(32);
      const alicePublic = bytesToHex(schnorr.getPublicKey(hexToBytes(alicePrivate)));
      const bobPublic = bytesToHex(schnorr.getPublicKey(hexToBytes(bobPrivate)));

      const first = yield* Nip44.encryptMessage(alicePrivate, bobPublic, "hello 🦄\n");
      const second = yield* Nip44.encryptMessage(alicePrivate, bobPublic, "hello 🦄\n");
      assert.notStrictEqual(first, second);

      const fromBob = yield* Nip44.decryptMessage(bobPrivate, alicePublic, first);
      assert.strictEqual(fromBob, "hello 🦄\n");

      const wrongKey = yield* Nip44.decryptMessage("33".repeat(32), alicePublic, first).pipe(
        Effect.flip,
      );
      assert.strictEqual(wrongKey._tag, "CryptoError");
      assert.strictEqual(wrongKey.operation, "nip44Decrypt");
    }),
  );
});
