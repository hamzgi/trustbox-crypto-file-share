"use client";

import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { runEncryptedUpload, type UploadIntegration, type UploadPhase } from "./upload-session";

const wording: Record<UploadPhase, string> = {
  preparing: "\uC5C5\uB85C\uB4DC \uC900\uBE44 \uC911",
  uploading: "\uD30C\uC77C \uC554\uD638\uD654 \uBC0F \uC804\uC1A1 \uC911",
  finalizing: "\uC11C\uBC84\uC5D0\uC11C \uC800\uC7A5 \uD655\uC778 \uC911",
};

export function UploadPanel({ integration }: { integration: UploadIntegration }) {
  const id = useId();
  const active = useRef<AbortController | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [phase, setPhase] = useState<UploadPhase | null>(null);
  const [progress, setProgress] = useState(0);
  const [message, setMessage] = useState("");
  const busy = phase !== null;

  useEffect(() => () => { active.current?.abort(); active.current = null; }, []);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || active.current) return;
    const selected = file;
    const controller = new AbortController();
    active.current = controller;
    setProgress(0);
    setMessage("");
    let finalizing = false;
    try {
      await runEncryptedUpload({
        file: selected, integration, signal: controller.signal,
        onPhase(next) { finalizing = next === "finalizing"; setPhase(next); },
        onProgress(done, total) { setProgress(total ? Math.min(100, Math.round(done / total * 100)) : 100); },
      });
      if (active.current === controller) setMessage("암호화 파일을 저장했어요.");
    } catch {
      if (active.current !== controller) return;
      if (finalizing) setMessage("저장 결과를 확인하지 못했어요. 다시 올리기 전에 파일 목록을 확인해 주세요.");
      else if (controller.signal.aborted) setMessage("업로드를 취소했어요.");
      else setMessage("업로드를 완료하지 못했어요. 다시 시도해 주세요.");
    } finally {
      if (active.current === controller) { active.current = null; setPhase(null); }
    }
  }
  return (
    <form onSubmit={submit} aria-busy={busy}>
      <label htmlFor={id}>공유할 파일</label>
      <input id={id} type="file" disabled={busy} onChange={event => { setFile(event.target.files?.[0] ?? null); setMessage(""); }} />
      <button disabled={!file || busy}>암호화 업로드</button>
      {busy && <button type="button" onClick={() => active.current?.abort()}>취소</button>}
      {phase && <p role="status">{wording[phase]}</p>}
      {phase === "uploading" && <progress aria-label="암호화 파일 전송 진행률" value={progress} max={100} />}
      {!phase && message && <p role="status">{message}</p>}
    </form>
  );
}
