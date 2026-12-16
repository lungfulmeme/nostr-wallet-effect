import {
  Context,
  Deferred,
  Duration,
  Effect,
  Fiber,
  Layer,
  Option,
  Queue,
  Schema,
  type Scope,
  Stream,
  SynchronizedRef,
} from "effect";
import { bytesToHex } from "./codec.js";
import { RelayError, RelayTimeout, errorMessage } from "./errors.js";
import { NostrEventSchema, type NostrEvent, type NostrFilter, type SignedEvent } from "./schema.js";

export type RelayRequest = {
  readonly url: string;
  readonly filter: NostrFilter;
  readonly event?: SignedEvent;
  readonly timeoutSeconds: number;
  readonly operation: string;
};

export type RelaySubscribeRequest = {
  readonly url: string;
  readonly filter: NostrFilter;
};

export type RelayService = {
  readonly exchange: (
    request: RelayRequest,
  ) => Effect.Effect<ReadonlyArray<NostrEvent>, RelayError | RelayTimeout, never>;
  readonly publish: (url: string, event: SignedEvent) => Effect.Effect<void, RelayError, never>;
  readonly subscribe: (
    request: RelaySubscribeRequest,
  ) => Stream.Stream<NostrEvent, RelayError, never>;
};

export type RelaySocket = Pick<WebSocket, "addEventListener" | "send" | "close">;

export type RelayLayerOptions = {
  /** Override socket construction, primarily for tests. Defaults to the global WebSocket. */
  readonly createSocket?: (url: string) => RelaySocket;
  /** First reconnect delay after an unexpected disconnect. Defaults to 250ms. */
  readonly reconnectInitialDelayMillis?: number;
  /** Reconnect delay multiplier. Defaults to 2. */
  readonly reconnectFactor?: number;
  /** Maximum reconnect delay. Defaults to 30s. */
  readonly reconnectMaxDelayMillis?: number;
  /** Grace period after a publish before resolving. Defaults to 500ms. */
  readonly publishFlushMillis?: number;
};

const randomSubscriptionId = (): string =>
  bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)));

type PendingExchange = {
  readonly _tag: "Exchange";
  readonly subId: string;
  readonly filter: NostrFilter;
  readonly deferred: Deferred.Deferred<NostrEvent, RelayError>;
  readonly event: SignedEvent | undefined;
  published: boolean;
};

type PendingSubscription = {
  readonly _tag: "Subscription";
  readonly subId: string;
  readonly filter: NostrFilter;
  readonly queue: Queue.Queue<NostrEvent, RelayError>;
};

type PendingEntry = PendingExchange | PendingSubscription;

type PendingPublish = {
  readonly event: SignedEvent;
  readonly deferred: Deferred.Deferred<void, RelayError>;
};

type ConnectionMessage =
  | {
      readonly _tag: "Exchange";
      readonly subId: string;
      readonly request: RelayRequest;
      readonly deferred: Deferred.Deferred<NostrEvent, RelayError>;
    }
  | {
      readonly _tag: "Subscribe";
      readonly subId: string;
      readonly request: RelaySubscribeRequest;
      readonly queue: Queue.Queue<NostrEvent, RelayError>;
    }
  | {
      readonly _tag: "Publish";
      readonly event: SignedEvent;
      readonly deferred: Deferred.Deferred<void, RelayError>;
    }
  | { readonly _tag: "CloseSub"; readonly subId: string }
  | { readonly _tag: "SocketOpen"; readonly socket: RelaySocket }
  | { readonly _tag: "SocketMessage"; readonly socket: RelaySocket; readonly data: unknown }
  | { readonly _tag: "SocketError"; readonly socket: RelaySocket }
  | { readonly _tag: "SocketClose"; readonly socket: RelaySocket }
  | { readonly _tag: "Reconnect" };

const runConnection = (
  url: string,
  queue: Queue.Queue<ConnectionMessage>,
  options: RelayLayerOptions,
  scope: Scope.Scope,
): Effect.Effect<void, never, never> => {
  const createSocket = options.createSocket ?? ((socketUrl: string) => new WebSocket(socketUrl));
  const initialDelay = options.reconnectInitialDelayMillis ?? 250;
  const factor = options.reconnectFactor ?? 2;
  const maxDelay = options.reconnectMaxDelayMillis ?? 30_000;

  return Effect.gen(function* () {
    let socket: RelaySocket | undefined;
    let open = false;
    let attempt = 0;
    let closing = false;
    let reconnectFiber: Fiber.Fiber<void, never> | undefined;
    const pending = new Map<string, PendingEntry>();
    const queuedPublishes: Array<PendingPublish> = [];

    const cancelReconnect = (): Effect.Effect<void> =>
      Effect.suspend(() => {
        const fiber = reconnectFiber;
        reconnectFiber = undefined;
        return fiber === undefined ? Effect.void : Fiber.interrupt(fiber);
      });

    const scheduleReconnect = (): Effect.Effect<void> =>
      Effect.suspend(() => {
        if (closing || reconnectFiber !== undefined) return Effect.void;
        const delay = Math.min(maxDelay, initialDelay * factor ** Math.min(attempt, 12));
        attempt += 1;
        return Effect.sleep(Duration.millis(delay)).pipe(
          Effect.andThen(
            Effect.sync(() => {
              Queue.offerUnsafe(queue, { _tag: "Reconnect" });
            }),
          ),
          Effect.forkIn(scope),
          Effect.tap((fiber) =>
            Effect.sync(() => {
              reconnectFiber = fiber;
            }),
          ),
          Effect.asVoid,
        );
      });

    const dropSocket = (failed: RelaySocket, reason: string): Effect.Effect<void> =>
      Effect.gen(function* () {
        if (socket !== failed) return;
        socket = undefined;
        open = false;
        try {
          failed.close();
        } catch {
          // Ignore socket cleanup failures; the connection is already unusable.
        }
        const waiting = queuedPublishes.splice(0);
        for (const item of waiting) {
          yield* Deferred.fail(item.deferred, new RelayError({ relay: url, reason }));
        }
        yield* scheduleReconnect();
      });

    const sendRaw = (payload: unknown): Effect.Effect<boolean> =>
      Effect.gen(function* () {
        const target = socket;
        if (target === undefined || !open) return false;
        try {
          target.send(JSON.stringify(payload));
          return true;
        } catch (cause) {
          yield* dropSocket(target, `Relay send failed: ${errorMessage(cause)}`);
          return false;
        }
      });

    const connect = (): Effect.Effect<void> =>
      Effect.suspend(() => {
        if (closing || socket !== undefined) return Effect.void;
        let next: RelaySocket;
        try {
          next = createSocket(url);
        } catch {
          return scheduleReconnect();
        }
        socket = next;
        open = false;
        next.addEventListener("open", () => {
          Queue.offerUnsafe(queue, { _tag: "SocketOpen", socket: next });
        });
        next.addEventListener("message", (event) => {
          Queue.offerUnsafe(queue, {
            _tag: "SocketMessage",
            socket: next,
            data: event.data,
          });
        });
        next.addEventListener("error", () => {
          Queue.offerUnsafe(queue, { _tag: "SocketError", socket: next });
        });
        next.addEventListener("close", () => {
          Queue.offerUnsafe(queue, { _tag: "SocketClose", socket: next });
        });
        return Effect.void;
      });

    const startPending = (pendingEntry: PendingEntry): Effect.Effect<boolean> =>
      Effect.gen(function* () {
        const requested = yield* sendRaw(["REQ", pendingEntry.subId, pendingEntry.filter]);
        if (!requested) return false;
        if (
          pendingEntry._tag === "Exchange" &&
          pendingEntry.event !== undefined &&
          !pendingEntry.published
        ) {
          const published = yield* sendRaw(["EVENT", pendingEntry.event]);
          if (!published) return false;
          pendingEntry.published = true;
        }
        return true;
      });

    const handleOpen = (opened: RelaySocket): Effect.Effect<void> =>
      Effect.gen(function* () {
        if (socket !== opened) return;
        open = true;
        attempt = 0;
        yield* cancelReconnect();
        for (const pendingEntry of pending.values()) {
          const ok = yield* startPending(pendingEntry);
          if (!ok) return;
        }
        const waiting = queuedPublishes.splice(0);
        for (const item of waiting) {
          const sent = yield* sendRaw(["EVENT", item.event]);
          if (sent) {
            yield* Deferred.succeed(item.deferred, undefined);
          } else {
            yield* Deferred.fail(
              item.deferred,
              new RelayError({ relay: url, reason: "Relay connection closed before sending" }),
            );
          }
        }
      });

    const handleMessage = (from: RelaySocket, data: unknown): Effect.Effect<void> =>
      Effect.gen(function* () {
        if (from !== socket || !open) return;
        let parsed: unknown;
        try {
          parsed = JSON.parse(typeof data === "string" ? data : String(data)) as unknown;
        } catch {
          return;
        }
        if (!Array.isArray(parsed)) return;
        const messageType = parsed[0];
        const subId = parsed[1];
        if (typeof subId !== "string") return;
        const pendingEntry = pending.get(subId);
        if (pendingEntry === undefined) return;

        if (messageType === "CLOSED") {
          pending.delete(subId);
          const error = new RelayError({
            relay: url,
            reason: `Relay closed subscription: ${String(parsed[2] ?? "unknown reason")}`,
          });
          if (pendingEntry._tag === "Exchange") {
            yield* Deferred.fail(pendingEntry.deferred, error);
          } else {
            yield* Queue.fail(pendingEntry.queue, error);
          }
          return;
        }
        if (messageType !== "EVENT") return;

        let event: NostrEvent;
        try {
          event = Schema.decodeUnknownSync(NostrEventSchema)(parsed[2]);
        } catch (cause) {
          if (pendingEntry._tag === "Exchange") {
            pending.delete(subId);
            yield* Deferred.fail(
              pendingEntry.deferred,
              new RelayError({
                relay: url,
                reason: `Relay sent an invalid event: ${errorMessage(cause)}`,
              }),
            );
            yield* sendRaw(["CLOSE", subId]);
          }
          return;
        }
        if (pendingEntry._tag === "Exchange") {
          pending.delete(subId);
          yield* Deferred.succeed(pendingEntry.deferred, event);
          yield* sendRaw(["CLOSE", subId]);
          return;
        }
        const offered = Queue.offerUnsafe(pendingEntry.queue, event);
        if (!offered) {
          pending.delete(subId);
          yield* sendRaw(["CLOSE", subId]);
        }
      });

    const handleExchange = (
      subId: string,
      request: RelayRequest,
      deferred: Deferred.Deferred<NostrEvent, RelayError>,
    ): Effect.Effect<void> =>
      Effect.gen(function* () {
        const pendingExchange: PendingExchange = {
          _tag: "Exchange",
          subId,
          filter: request.filter,
          deferred,
          event: request.event,
          published: false,
        };
        pending.set(subId, pendingExchange);
        if (socket === undefined) {
          yield* connect();
          return;
        }
        if (open) yield* startPending(pendingExchange);
      });

    const handleSubscribe = (
      subId: string,
      request: RelaySubscribeRequest,
      queue: Queue.Queue<NostrEvent, RelayError>,
    ): Effect.Effect<void> =>
      Effect.gen(function* () {
        const pendingSubscription: PendingSubscription = {
          _tag: "Subscription",
          subId,
          filter: request.filter,
          queue,
        };
        pending.set(subId, pendingSubscription);
        if (socket === undefined) {
          yield* connect();
          return;
        }
        if (open) yield* startPending(pendingSubscription);
      });

    const handlePublish = (
      event: SignedEvent,
      deferred: Deferred.Deferred<void, RelayError>,
    ): Effect.Effect<void> =>
      Effect.gen(function* () {
        if (open) {
          const sent = yield* sendRaw(["EVENT", event]);
          if (sent) {
            yield* Deferred.succeed(deferred, undefined);
          } else {
            yield* Deferred.fail(
              deferred,
              new RelayError({ relay: url, reason: "Relay connection closed before sending" }),
            );
          }
          return;
        }
        queuedPublishes.push({ event, deferred });
        if (socket === undefined) yield* connect();
      });

    const actor = Effect.gen(function* () {
      while (true) {
        const message = yield* Queue.take(queue);
        switch (message._tag) {
          case "Exchange": {
            yield* handleExchange(message.subId, message.request, message.deferred);
            break;
          }
          case "Subscribe": {
            yield* handleSubscribe(message.subId, message.request, message.queue);
            break;
          }
          case "Publish": {
            yield* handlePublish(message.event, message.deferred);
            break;
          }
          case "CloseSub": {
            pending.delete(message.subId);
            if (open) yield* sendRaw(["CLOSE", message.subId]);
            break;
          }
          case "SocketOpen": {
            yield* handleOpen(message.socket);
            break;
          }
          case "SocketMessage": {
            yield* handleMessage(message.socket, message.data);
            break;
          }
          case "SocketError": {
            yield* dropSocket(message.socket, "Relay socket error");
            break;
          }
          case "SocketClose": {
            yield* dropSocket(message.socket, "Relay connection closed before a response arrived");
            break;
          }
          case "Reconnect": {
            reconnectFiber = undefined;
            if (socket === undefined) yield* connect();
            break;
          }
        }
      }
    });

    const cleanup = Effect.gen(function* () {
      closing = true;
      if (reconnectFiber !== undefined) {
        const fiber = reconnectFiber;
        reconnectFiber = undefined;
        yield* Fiber.interrupt(fiber);
      }
      const current = socket;
      socket = undefined;
      open = false;
      if (current !== undefined) {
        try {
          current.close();
        } catch {
          // Ignore cleanup failures during shutdown.
        }
      }
      for (const pendingEntry of pending.values()) {
        const error = new RelayError({
          relay: url,
          reason: "Relay connection manager shut down",
        });
        if (pendingEntry._tag === "Exchange") {
          yield* Deferred.fail(pendingEntry.deferred, error);
        } else {
          yield* Queue.fail(pendingEntry.queue, error);
        }
      }
      pending.clear();
      const waiting = queuedPublishes.splice(0);
      for (const item of waiting) {
        yield* Deferred.fail(
          item.deferred,
          new RelayError({ relay: url, reason: "Relay connection manager shut down" }),
        );
      }
    });

    yield* actor.pipe(Effect.ensuring(cleanup));
  });
};

export class Relay extends Context.Service<Relay, RelayService>()("nostr-wallet-effect/Relay") {
  static readonly makeLayer = (options: RelayLayerOptions = {}): Layer.Layer<Relay> =>
    Layer.effect(
      Relay,
      Effect.gen(function* () {
        const scope = yield* Effect.scope;
        const publishFlushMillis = options.publishFlushMillis ?? 500;
        const connections = yield* SynchronizedRef.make(
          new Map<string, Queue.Queue<ConnectionMessage>>(),
        );

        const getConnection = (url: string): Effect.Effect<Queue.Queue<ConnectionMessage>> =>
          SynchronizedRef.modifyEffect(connections, (current) => {
            const existing = current.get(url);
            if (existing !== undefined) {
              return Effect.succeed([existing, current] as const);
            }
            return Effect.gen(function* () {
              const queue = yield* Queue.unbounded<ConnectionMessage>();
              const next = new Map(current);
              next.set(url, queue);
              yield* runConnection(url, queue, options, scope).pipe(
                Effect.forkIn(scope),
                Effect.asVoid,
              );
              return [queue, next] as const;
            });
          });

        const enqueue = (
          queue: Queue.Queue<ConnectionMessage>,
          message: ConnectionMessage,
        ): Effect.Effect<void> =>
          Effect.sync(() => {
            Queue.offerUnsafe(queue, message);
          });

        const exchange: RelayService["exchange"] = (request) =>
          Effect.gen(function* () {
            const queue = yield* getConnection(request.url);
            const deferred = yield* Deferred.make<NostrEvent, RelayError>();
            const subId = randomSubscriptionId();
            yield* enqueue(queue, {
              _tag: "Exchange",
              subId,
              request,
              deferred,
            });
            const event = yield* Deferred.await(deferred).pipe(
              Effect.timeoutOption(Duration.millis(request.timeoutSeconds * 1000)),
              Effect.flatMap((option) => {
                if (Option.isSome(option)) return Effect.succeed(option.value);
                return Effect.fail(
                  new RelayTimeout({
                    relay: request.url,
                    operation: request.operation,
                    seconds: request.timeoutSeconds,
                  }),
                );
              }),
              Effect.ensuring(
                enqueue(queue, {
                  _tag: "CloseSub",
                  subId,
                }),
              ),
            );
            return [event];
          });

        const publish: RelayService["publish"] = (url, event) =>
          Effect.gen(function* () {
            const queue = yield* getConnection(url);
            const deferred = yield* Deferred.make<void, RelayError>();
            yield* enqueue(queue, { _tag: "Publish", event, deferred });
            yield* Deferred.await(deferred);
            if (publishFlushMillis > 0) {
              yield* Effect.sleep(Duration.millis(publishFlushMillis));
            }
          });

        const subscribe: RelayService["subscribe"] = (request) =>
          Stream.unwrap(
            Effect.gen(function* () {
              const queue = yield* Queue.unbounded<NostrEvent, RelayError>();
              const connectionQueue = yield* getConnection(request.url);
              const subId = randomSubscriptionId();
              yield* enqueue(connectionQueue, {
                _tag: "Subscribe",
                subId,
                request,
                queue,
              });
              return Stream.fromQueue(queue).pipe(
                Stream.ensuring(
                  enqueue(connectionQueue, {
                    _tag: "CloseSub",
                    subId,
                  }),
                ),
              );
            }),
          );

        return Relay.of({ exchange, publish, subscribe });
      }),
    );

  static readonly layer = Relay.makeLayer();
}
