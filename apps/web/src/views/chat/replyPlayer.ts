import { api } from "../../api";
import { createReplyPlayer } from "../../micRecorder";

/**
 * Read aloud (Issue #44): one spoken reply at a time for the whole view, fetched over the active
 * transport (loopback or the E2EE relay) and played from an object URL that is always revoked.
 */
export const replyPlayer = createReplyPlayer({
  speak: (text, signal) => api.speakReply(text, signal),
  createUrl: (blob) => URL.createObjectURL(blob),
  revokeUrl: (url) => URL.revokeObjectURL(url),
  createAudio: (url) => new Audio(url),
});
