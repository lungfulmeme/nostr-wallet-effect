import { encode as cborEncode } from "cbor-x";
import { assert, describe, it } from "@effect/vitest";
import { Effect } from "effect";
import { Cashu } from "../src/index.js";
import { creq, v3Token, v4Token } from "./fixtures/cashu.js";

const tokenFromJson = (value: unknown): string =>
  `cashuA${Buffer.from(JSON.stringify(value)).toString("base64url")}`;

const requestFromJson = (value: unknown): string =>
  `creqA${Buffer.from(JSON.stringify(value)).toString("base64url")}`;

const tokenFromCbor = (value: unknown): string =>
  `cashuB${Buffer.from(cborEncode(value)).toString("base64url")}`;

const v4WithProof = (proof: Record<string, unknown>, keysetExtras: Record<string, unknown> = {}) =>
  tokenFromCbor({
    m: "https://mint.example.com",
    u: "sat",
    t: [
      {
        i: new Uint8Array([1, 2, 3, 4]),
        ...keysetExtras,
        p: [{ a: 10, s: "secret", c: new Uint8Array([1, 2]), ...proof }],
      },
    ],
  });

const validProof = {
  amount: 10,
  id: "009a1f293253e41e",
  secret: "ab".repeat(32),
  C: "02" + "cd".repeat(32),
};

describe("Cashu parsers", () => {
  it.effect("parseCashuToken parses a version A token", () =>
    Effect.gen(function* () {
      const parsed = yield* Cashu.parseCashuToken(v3Token);
      assert.deepStrictEqual(parsed, {
        mints: [{ mint: "https://8333.space:3338", amount: 10 }],
        unit: "sat",
        memo: "Thank you.",
      });
    }),
  );

  it.effect("parseCashuToken parses a version B token", () =>
    Effect.gen(function* () {
      const parsed = yield* Cashu.parseCashuToken(v4Token);
      assert.deepStrictEqual(parsed, {
        mints: [{ mint: "https://mint.example.com", amount: 750 }],
        unit: "sat",
        memo: "v4 token",
      });
    }),
  );

  it.effect("parseCashuToken accepts the URI form", () =>
    Effect.gen(function* () {
      const parsed = yield* Cashu.parseCashuToken(`cashu:${v3Token}`);
      assert.deepStrictEqual(parsed, {
        mints: [{ mint: "https://8333.space:3338", amount: 10 }],
        unit: "sat",
        memo: "Thank you.",
      });
    }),
  );

  it.effect("parseCashuToken fails on malformed tokens", () =>
    Effect.gen(function* () {
      const error = yield* Cashu.parseCashuToken("not-a-token").pipe(Effect.flip);
      assert.strictEqual(error._tag, "InvalidCashuToken");
      if (error._tag === "InvalidCashuToken") {
        assert.isString(error.reason);
      }

      const versionError = yield* Cashu.parseCashuToken("cashuCfoo").pipe(Effect.flip);
      assert.strictEqual(versionError._tag, "InvalidCashuToken");

      const base64Error = yield* Cashu.parseCashuToken("cashuA!!!").pipe(Effect.flip);
      assert.strictEqual(base64Error._tag, "InvalidCashuToken");

      const jsonError = yield* Cashu.parseCashuToken("cashuAbnVsbA==").pipe(Effect.flip);
      assert.strictEqual(jsonError._tag, "InvalidCashuToken");

      const schemaError = yield* Cashu.parseCashuToken(`cashuA${btoa('{"unit":"sat"}')}`).pipe(
        Effect.flip,
      );
      assert.strictEqual(schemaError._tag, "InvalidCashuToken");
    }),
  );

  it.effect("parsePaymentRequest parses a CBOR payment request", () =>
    Effect.gen(function* () {
      const parsed = yield* Cashu.parsePaymentRequest(creq);
      assert.deepStrictEqual(parsed, {
        i: "b7a90176",
        a: 10,
        u: "sat",
        m: ["https://nofees.testnut.cashu.space"],
        t: [{ t: "nostr", a: "nprofile1example", g: [["n", "17"]] }],
      });
    }),
  );

  it.effect("parsePaymentRequest falls back to a JSON payload", () =>
    Effect.gen(function* () {
      const json = JSON.stringify({
        i: "b7a90176",
        a: 10,
        u: "sat",
        m: ["https://nofees.testnut.cashu.space"],
      });
      const request = `creqA${btoa(json)}`;
      const parsed = yield* Cashu.parsePaymentRequest(request);
      assert.deepStrictEqual(parsed, {
        i: "b7a90176",
        a: 10,
        u: "sat",
        m: ["https://nofees.testnut.cashu.space"],
      });
    }),
  );

  it.effect("parsePaymentRequest fails on malformed requests", () =>
    Effect.gen(function* () {
      const error = yield* Cashu.parsePaymentRequest("nope").pipe(Effect.flip);
      assert.strictEqual(error._tag, "InvalidPaymentRequest");

      const versionError = yield* Cashu.parsePaymentRequest("creqBfoo").pipe(Effect.flip);
      assert.strictEqual(versionError._tag, "InvalidPaymentRequest");

      const payloadError = yield* Cashu.parsePaymentRequest("creqA!!!").pipe(Effect.flip);
      assert.strictEqual(payloadError._tag, "InvalidPaymentRequest");

      const jsonError = yield* Cashu.parsePaymentRequest("creqA" + btoa("garbage")).pipe(
        Effect.flip,
      );
      assert.strictEqual(jsonError._tag, "InvalidPaymentRequest");
    }),
  );

  it.effect("parseCashuToken requires proof and keyset fields and positive integer amounts", () =>
    Effect.gen(function* () {
      const missingSecret = tokenFromJson({
        token: [
          {
            mint: "https://mint.example.com",
            proofs: [{ amount: 1, id: validProof.id, C: validProof.C }],
          },
        ],
      });
      assert.strictEqual(
        (yield* Cashu.parseCashuToken(missingSecret).pipe(Effect.flip))._tag,
        "InvalidCashuToken",
      );

      const negativeAmount = tokenFromJson({
        token: [{ mint: "https://mint.example.com", proofs: [{ ...validProof, amount: -1 }] }],
      });
      assert.strictEqual(
        (yield* Cashu.parseCashuToken(negativeAmount).pipe(Effect.flip))._tag,
        "InvalidCashuToken",
      );

      const fractionalAmount = tokenFromJson({
        token: [{ mint: "https://mint.example.com", proofs: [{ ...validProof, amount: 1.5 }] }],
      });
      assert.strictEqual(
        (yield* Cashu.parseCashuToken(fractionalAmount).pipe(Effect.flip))._tag,
        "InvalidCashuToken",
      );

      const v4MissingKeysetId = v4WithProof({}, { i: undefined });
      assert.strictEqual(
        (yield* Cashu.parseCashuToken(v4MissingKeysetId).pipe(Effect.flip))._tag,
        "InvalidCashuToken",
      );

      const v4WrongSecretType = v4WithProof({ s: new Uint8Array([1]) });
      assert.strictEqual(
        (yield* Cashu.parseCashuToken(v4WrongSecretType).pipe(Effect.flip))._tag,
        "InvalidCashuToken",
      );

      const v4Valid = v4WithProof({});
      const parsed = yield* Cashu.parseCashuToken(v4Valid);
      assert.deepStrictEqual(parsed.mints, [{ mint: "https://mint.example.com", amount: 10 }]);
    }),
  );

  it.effect("parseCashuToken normalizes mint URLs and accepts standard base64", () =>
    Effect.gen(function* () {
      const json = JSON.stringify({
        token: [{ mint: "https://mint.example.com///", proofs: [validProof] }],
        unit: "sat",
      });
      const standardBase64 = Buffer.from(json, "utf8").toString("base64");
      const parsed = yield* Cashu.parseCashuToken(`cashuA${standardBase64}`);
      assert.deepStrictEqual(parsed, {
        mints: [{ mint: "https://mint.example.com", amount: 10 }],
        unit: "sat",
      });
    }),
  );

  it.effect("rejects duplicate keys in JSON and CBOR payloads", () =>
    Effect.gen(function* () {
      const duplicateJsonToken = `cashuA${Buffer.from('{"token":[],"token":[]}').toString("base64url")}`;
      const jsonTokenError = yield* Cashu.parseCashuToken(duplicateJsonToken).pipe(Effect.flip);
      assert.strictEqual(jsonTokenError._tag, "InvalidCashuToken");
      if (jsonTokenError._tag === "InvalidCashuToken") {
        assert.include(jsonTokenError.reason, "Duplicate key");
      }

      const duplicateJsonRequest = `creqA${Buffer.from('{"u":"sat","u":"sat"}').toString("base64url")}`;
      const jsonRequestError = yield* Cashu.parsePaymentRequest(duplicateJsonRequest).pipe(
        Effect.flip,
      );
      assert.strictEqual(jsonRequestError._tag, "InvalidPaymentRequest");
      if (jsonRequestError._tag === "InvalidPaymentRequest") {
        assert.include(jsonRequestError.reason, "Duplicate key");
      }

      // CBOR map with the same text key twice: { "a": 1, "a": 2 }
      const duplicateCbor = Buffer.from([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]);
      const cborTokenError = yield* Cashu.parseCashuToken(
        `cashuB${duplicateCbor.toString("base64url")}`,
      ).pipe(Effect.flip);
      assert.strictEqual(cborTokenError._tag, "InvalidCashuToken");
      if (cborTokenError._tag === "InvalidCashuToken") {
        assert.include(cborTokenError.reason, "Duplicate key");
      }

      const cborRequestError = yield* Cashu.parsePaymentRequest(
        `creqA${duplicateCbor.toString("base64url")}`,
      ).pipe(Effect.flip);
      assert.strictEqual(cborRequestError._tag, "InvalidPaymentRequest");
      if (cborRequestError._tag === "InvalidPaymentRequest") {
        assert.include(cborRequestError.reason, "Duplicate key");
      }
    }),
  );

  it.effect(
    "parsePaymentRequest enforces the unit rule and allows multi-value transport tags",
    () =>
      Effect.gen(function* () {
        const missingUnit = requestFromJson({ i: "id", a: 10 });
        const unitError = yield* Cashu.parsePaymentRequest(missingUnit).pipe(Effect.flip);
        assert.strictEqual(unitError._tag, "InvalidPaymentRequest");
        if (unitError._tag === "InvalidPaymentRequest") {
          assert.include(unitError.reason, "unit");
        }

        const missingUnitForSm = requestFromJson({ sm: [{ mn: "bolt11" }] });
        assert.strictEqual(
          (yield* Cashu.parsePaymentRequest(missingUnitForSm).pipe(Effect.flip))._tag,
          "InvalidPaymentRequest",
        );

        const withUnit = requestFromJson({
          i: "id",
          a: 10,
          u: "sat",
          t: [{ t: "nostr", a: "nprofile1example", g: [["n", "17", "18"]] }],
        });
        const parsed = yield* Cashu.parsePaymentRequest(withUnit);
        assert.deepStrictEqual(parsed.t, [
          { t: "nostr", a: "nprofile1example", g: [["n", "17", "18"]] },
        ]);

        const singleTagValue = requestFromJson({
          i: "id",
          u: "sat",
          t: [{ t: "nostr", a: "nprofile1example", g: [["n"]] }],
        });
        assert.strictEqual(
          (yield* Cashu.parsePaymentRequest(singleTagValue).pipe(Effect.flip))._tag,
          "InvalidPaymentRequest",
        );
      }),
  );

  it.effect("parsePaymentRequest accepts standard base64 JSON payloads", () =>
    Effect.gen(function* () {
      const json = JSON.stringify({ i: "id", a: 10, u: "sat", d: "?\u00ff?" });
      const standardBase64 = Buffer.from(json, "utf8").toString("base64");
      assert.include(standardBase64, "/");
      const parsed = yield* Cashu.parsePaymentRequest(`creqA${standardBase64}`);
      assert.strictEqual(parsed.d, "?\u00ff?");
    }),
  );
});
