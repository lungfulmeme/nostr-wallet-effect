import { assert, describe, it } from "@effect/vitest";
import { Effect, Fiber, Stream } from "effect";
import { TestClock } from "effect/testing";
import * as Crypto from "../src/codec.js";
import { Relay, type RelaySocket, type RelayRequest } from "../src/index.js";

class FakeSocket {
  readonly sent: Array<string> = [];
  readonly listeners = new Map<string, Array<(event: unknown) => void>>();
  closed = false;
  closeCalls = 0;

  constructor(readonly url: string) {}

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const current = this.listeners.get(type);
    if (current === undefined) {
      this.listeners.set(type, [listener]);
    } else {
      current.push(listener);
    }
  }

  send(data: string): void {
    if (this.closed) throw new Error("Socket is closed");
    this.sent.push(data);
  }

  close(): void {
    this.closeCalls += 1;
    if (this.closed) return;
    this.closed = true;
    this.emit("close", {});
  }

  emit(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }

  open(): void {
    this.emit("open", {});
  }

  message(payload: unknown): void {
    this.emit("message", { data: JSON.stringify(payload) });
  }
}

const yieldUntil = (predicate: () => boolean): Effect.Effect<void, never> =>
  Effect.gen(function* () {
    for (let attempt = 0; attempt < 2000; attempt++) {
      if (predicate()) return;
      yield* Effect.yieldNow;
    }
    return yield* Effect.die(new Error("Condition was not met before the yield budget ran out"));
  });

const eventFixture = Effect.gen(function* () {
  const privateKey = "11".repeat(32);
  const pubkey = yield* Crypto.getPublicKeyHex(privateKey);
  const request = yield* Crypto.signEvent(
    {
      kind: 23194,
      content: "request",
      tags: [["p", "22".repeat(32)]],
      created_at: 1700000000,
      pubkey,
    },
    privateKey,
  );
  const response = yield* Crypto.signEvent(
    {
      kind: 23195,
      content: "response",
      tags: [["p", pubkey]],
      created_at: 1700000001,
      pubkey,
    },
    privateKey,
  );
  return { request, response };
});

const parseMessage = (raw: string): ReadonlyArray<unknown> => JSON.parse(raw) as Array<unknown>;

describe("Relay persistent layer", () => {
  it.effect("reuses one WebSocket for sequential exchanges and publishes", () =>
    Effect.gen(function* () {
      const { request, response } = yield* eventFixture;
      const sockets: Array<FakeSocket> = [];
      const layer = Relay.makeLayer({
        createSocket: (url) => {
          const socket = new FakeSocket(url);
          sockets.push(socket);
          return socket as unknown as RelaySocket;
        },
        publishFlushMillis: 0,
      });

      yield* Effect.gen(function* () {
        const relay = yield* Relay;
        const requestFor = (operation: string): RelayRequest => ({
          url: "wss://relay.test",
          filter: { kinds: [23195], limit: 1 },
          event: request,
          timeoutSeconds: 5,
          operation,
        });

        const first = yield* Effect.forkChild(relay.exchange(requestFor("first")));
        yield* yieldUntil(() => sockets.length === 1);
        const socket = sockets[0];
        assert.isDefined(socket);
        if (socket === undefined) return;
        socket.open();
        yield* yieldUntil(() => socket.sent.length >= 2);
        const firstReq = parseMessage(socket.sent[0] ?? "");
        assert.strictEqual(firstReq[0], "REQ");
        assert.strictEqual(parseMessage(socket.sent[1] ?? "")[0], "EVENT");
        socket.message(["EVENT", firstReq[1], response]);
        const firstEvents = yield* Fiber.join(first);
        assert.strictEqual(firstEvents[0]?.id, response.id);
        yield* yieldUntil(() => socket.sent.some((raw) => parseMessage(raw)[0] === "CLOSE"));

        const second = yield* Effect.forkChild(relay.exchange(requestFor("second")));
        yield* yieldUntil(
          () => socket.sent.filter((raw) => parseMessage(raw)[0] === "REQ").length >= 2,
        );
        assert.strictEqual(sockets.length, 1);
        const secondReqRaw = socket.sent.filter((raw) => parseMessage(raw)[0] === "REQ")[1];
        assert.isDefined(secondReqRaw);
        if (secondReqRaw === undefined) return;
        const secondReq = parseMessage(secondReqRaw);
        socket.message(["EVENT", secondReq[1], response]);
        const secondEvents = yield* Fiber.join(second);
        assert.strictEqual(secondEvents[0]?.id, response.id);

        const eventCountBeforePublish = socket.sent.filter(
          (raw) => parseMessage(raw)[0] === "EVENT",
        ).length;
        yield* relay.publish("wss://relay.test", request);
        yield* yieldUntil(
          () =>
            socket.sent.filter((raw) => parseMessage(raw)[0] === "EVENT").length >
            eventCountBeforePublish,
        );
        assert.strictEqual(sockets.length, 1);
        assert.isFalse(socket.closed);
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("reconnects with backoff and resubscribes without republishing", () =>
    Effect.gen(function* () {
      const { request, response } = yield* eventFixture;
      const sockets: Array<FakeSocket> = [];
      const layer = Relay.makeLayer({
        createSocket: (url) => {
          const socket = new FakeSocket(url);
          sockets.push(socket);
          return socket as unknown as RelaySocket;
        },
        reconnectInitialDelayMillis: 100,
        reconnectFactor: 2,
        reconnectMaxDelayMillis: 1000,
        publishFlushMillis: 0,
      });

      yield* Effect.gen(function* () {
        const relay = yield* Relay;
        const exchange = yield* Effect.forkChild(
          relay.exchange({
            url: "wss://relay.test",
            filter: { kinds: [23195], limit: 1 },
            event: request,
            timeoutSeconds: 5,
            operation: "reconnect",
          }),
        );

        yield* yieldUntil(() => sockets.length === 1);
        const firstSocket = sockets[0];
        assert.isDefined(firstSocket);
        if (firstSocket === undefined) return;
        firstSocket.open();
        yield* yieldUntil(() => firstSocket.sent.length >= 2);
        const firstReq = parseMessage(firstSocket.sent[0] ?? "");
        assert.strictEqual(firstReq[0], "REQ");
        assert.strictEqual(typeof firstReq[1], "string");

        firstSocket.close();
        yield* yieldUntil(() => firstSocket.closeCalls >= 2);
        yield* Effect.yieldNow;
        yield* TestClock.adjust("100 millis");
        yield* yieldUntil(() => sockets.length === 2);

        const secondSocket = sockets[1];
        assert.isDefined(secondSocket);
        if (secondSocket === undefined) return;
        secondSocket.open();
        yield* yieldUntil(() => secondSocket.sent.length >= 1);
        const resent = parseMessage(secondSocket.sent[0] ?? "");
        assert.strictEqual(resent[0], "REQ");
        assert.strictEqual(resent[1], firstReq[1]);
        assert.isFalse(secondSocket.sent.some((raw) => parseMessage(raw)[0] === "EVENT"));

        secondSocket.message(["EVENT", resent[1], response]);
        const events = yield* Fiber.join(exchange);
        assert.strictEqual(events[0]?.id, response.id);
        assert.strictEqual(sockets.length, 2);
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("subscribes on the shared socket and unsubscribes when the stream ends", () =>
    Effect.gen(function* () {
      const { response } = yield* eventFixture;
      const sockets: Array<FakeSocket> = [];
      const layer = Relay.makeLayer({
        createSocket: (url) => {
          const socket = new FakeSocket(url);
          sockets.push(socket);
          return socket as unknown as RelaySocket;
        },
        publishFlushMillis: 0,
      });

      yield* Effect.gen(function* () {
        const relay = yield* Relay;
        const event = yield* Effect.forkChild(
          relay
            .subscribe({
              url: "wss://relay.test",
              filter: {
                kinds: [23197],
                authors: ["22".repeat(32)],
                "#p": ["33".repeat(32)],
              },
            })
            .pipe(Stream.runHead),
        );

        yield* yieldUntil(() => sockets.length === 1);
        const socket = sockets[0];
        assert.isDefined(socket);
        if (socket === undefined) return;
        socket.open();
        yield* yieldUntil(() => socket.sent.length >= 1);
        const req = parseMessage(socket.sent[0] ?? "");
        assert.strictEqual(req[0], "REQ");
        assert.strictEqual(typeof req[1], "string");
        assert.deepStrictEqual(req[2], {
          kinds: [23197],
          authors: ["22".repeat(32)],
          "#p": ["33".repeat(32)],
        });

        socket.message(["EVENT", req[1], response]);
        const received = yield* Fiber.join(event);
        assert.isTrue(received._tag === "Some");
        if (received._tag === "Some") {
          assert.strictEqual(received.value.id, response.id);
        }
        yield* yieldUntil(() =>
          socket.sent.some((raw) => {
            const message = parseMessage(raw);
            return message[0] === "CLOSE" && message[1] === req[1];
          }),
        );
        assert.isFalse(socket.closed);
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("resubscribes active notification streams after reconnect", () =>
    Effect.gen(function* () {
      const { response } = yield* eventFixture;
      const sockets: Array<FakeSocket> = [];
      const layer = Relay.makeLayer({
        createSocket: (url) => {
          const socket = new FakeSocket(url);
          sockets.push(socket);
          return socket as unknown as RelaySocket;
        },
        reconnectInitialDelayMillis: 100,
        reconnectFactor: 2,
        reconnectMaxDelayMillis: 1000,
        publishFlushMillis: 0,
      });

      yield* Effect.gen(function* () {
        const relay = yield* Relay;
        const event = yield* Effect.forkChild(
          relay
            .subscribe({
              url: "wss://relay.test",
              filter: { kinds: [23197], "#p": ["33".repeat(32)] },
            })
            .pipe(Stream.runHead),
        );

        yield* yieldUntil(() => sockets.length === 1);
        const firstSocket = sockets[0];
        assert.isDefined(firstSocket);
        if (firstSocket === undefined) return;
        firstSocket.open();
        yield* yieldUntil(() => firstSocket.sent.length >= 1);
        const firstReq = parseMessage(firstSocket.sent[0] ?? "");
        assert.strictEqual(firstReq[0], "REQ");

        firstSocket.close();
        yield* Effect.yieldNow;
        yield* TestClock.adjust("100 millis");
        yield* yieldUntil(() => sockets.length === 2);
        const secondSocket = sockets[1];
        assert.isDefined(secondSocket);
        if (secondSocket === undefined) return;
        secondSocket.open();
        yield* yieldUntil(() => secondSocket.sent.length >= 1);
        const resent = parseMessage(secondSocket.sent[0] ?? "");
        assert.strictEqual(resent[0], "REQ");
        assert.strictEqual(resent[1], firstReq[1]);
        assert.deepStrictEqual(resent[2], firstReq[2]);

        secondSocket.message(["EVENT", resent[1], response]);
        const received = yield* Fiber.join(event);
        assert.isTrue(received._tag === "Some");
        if (received._tag === "Some") {
          assert.strictEqual(received.value.id, response.id);
        }
      }).pipe(Effect.provide(layer));
    }),
  );
});
