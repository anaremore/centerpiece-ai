/** Presents a `RelayRpcTransport` as the app's `ApiTransport`. */

import { ApiError, type ApiTransport, streamSseChat, type TransportResponse } from "../api";
import { RelayError, type RelayRpcTransport } from "./transport.ts";

async function readAll(body: ReadableStream<Uint8Array>): Promise<string> {
  const decoder = new TextDecoder();
  let text = "";
  for await (const chunk of body) text += decoder.decode(chunk, { stream: true });
  return text + decoder.decode();
}

function apiError(error: unknown): unknown {
  return error instanceof RelayError ? new ApiError(`relay_${error.code}`, error.message) : error;
}

export function relayApiTransport(rpc: RelayRpcTransport): ApiTransport {
  const transport: ApiTransport = {
    async request(method, path, body, signal): Promise<TransportResponse> {
      try {
        const response = await rpc.request({
          method,
          path: `/api/v1${path}`,
          body: body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body)),
          signal,
        });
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
    },
    streamChat: (request, signal) => streamSseChat(transport, request, signal),
  };
  return transport;
}
