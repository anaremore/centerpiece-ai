/** Presents a `RelayRpcTransport` as the app's `ApiTransport`. */

import type { ApiTransport, TransportResponse } from "../api.ts";
import { ApiError, streamSseChat } from "../apiCore.ts";
import { RelayError, type RelayRpcTransport, type RpcRequest } from "./transport.ts";

async function readAll(body: ReadableStream<Uint8Array>): Promise<string> {
  const decoder = new TextDecoder();
  let text = "";
  for await (const chunk of body) text += decoder.decode(chunk, { stream: true });
  return text + decoder.decode();
}

function apiError(error: unknown): unknown {
  return error instanceof RelayError ? new ApiError(`relay_${error.code}`, error.message) : error;
}

/** Sends one request and wraps the answer; relay failures become `ApiError`s (`relay_<code>`). */
async function call(rpc: RelayRpcTransport, request: RpcRequest): Promise<TransportResponse> {
  try {
    const response = await rpc.request(request);
    let used = false;
    const take = () => {
      if (used) throw new TypeError("The body has already been read.");
      used = true;
      return response.body;
    };
    return {
      status: response.status,
      ok: response.status >= 200 && response.status < 300,
      async json<T>() {
        try {
          return JSON.parse(await readAll(take())) as T;
        } catch (error) {
          throw apiError(error);
        }
      },
      get body() {
        return take();
      },
    };
  } catch (error) {
    throw apiError(error);
  }
}

export function relayApiTransport(rpc: RelayRpcTransport): ApiTransport {
  const transport: ApiTransport = {
    request: (method, path, body, signal) =>
      call(rpc, {
        method,
        path: `/api/v1${path}`,
        body: body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body)),
        signal,
      }),
    streamChat: (request, signal) => streamSseChat(transport, request, signal),
    // The head carries what `fetch` would put in `Content-Type` and `X-Audio-Source`; the body is
    // sent in chunks of at most 48 KiB, and the transport refuses one over the daemon's limit.
    async uploadAudio(path, audio, contentType, source, signal) {
      signal?.throwIfAborted();
      const body = new Uint8Array(await audio.arrayBuffer());
      return call(rpc, {
        method: "POST",
        path: `/api/v1${path}`,
        body,
        contentType,
        audioSource: source,
        signal,
      });
    },
  };
  return transport;
}
