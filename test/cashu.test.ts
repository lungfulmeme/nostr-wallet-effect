import { assert, describe, it } from "@effect/vitest";
import { Effect } from "effect";
import { Cashu } from "../src/index.js";
import { creq, v3Token, v4Token } from "./fixtures/cashu.js";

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
});
