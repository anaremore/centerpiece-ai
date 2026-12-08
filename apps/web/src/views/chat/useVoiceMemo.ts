import { type Dispatch, type SetStateAction, useState } from "react";
import { api, ApiError } from "../../api";
import { message as errorMessage } from "../../hooks";
import { appendTranscript, micRecorderErrorText } from "../../micRecorder";
import type { MemoState } from "./types";

/**
 * Manages voice memo uploads and RAM-only `.wav` transcription into the composer draft.
 */
export function useVoiceMemo(setDraft: Dispatch<SetStateAction<string>>) {
  const [memo, setMemo] = useState<MemoState>();

  async function transcribeWav(file: File) {
    setMemo({ kind: "uploading", name: file.name });
    try {
      const result = await api.transcribeEphemeral(new Blob([file], { type: "audio/wav" }));
      if (result.text.trim()) {
        setDraft((current) => appendTranscript(current, result.text));
        setMemo(undefined);
      } else {
        setMemo({ kind: "failed", name: file.name, message: `No speech was heard in ${file.name}.` });
      }
    } catch (cause) {
      setMemo({ kind: "failed", name: file.name, message: micRecorderErrorText(cause) });
    }
  }

  async function sendMemo(file: File) {
    setMemo({ kind: "uploading", name: file.name });
    try {
      const result = await api.uploadVoiceMemo(file);
      setMemo({ kind: "done", name: file.name, result });
    } catch (cause) {
      const message =
        cause instanceof ApiError && cause.code === "audio_unavailable"
          ? "Voice memos need a local speech-to-text server (for example, Speaches or whisper.cpp running locally). Open Settings to check voice status."
          : errorMessage(cause);
      setMemo({ kind: "failed", name: file.name, message });
    }
  }

  return { memo, setMemo, transcribeWav, sendMemo };
}
