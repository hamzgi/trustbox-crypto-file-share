"use client";

import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { UserPrivateKeys } from "../../../../packages/crypto/key-vault/src/index";
import type { Keyring } from "./keyring";
import { FileService, FILE_PAGE_SIZE, keyFingerprint } from "./file-service";
import { fileErrorMessage } from "./file-errors";
import { FileTrustService, type RememberedPeer } from "./file-trust";

type Props = { token: string; userId: string; keys: UserPrivateKeys; keyring: Keyring;
  apiBase: string; supabaseUrl: string; supabaseKey: string; storageOrigin: string; email: string; onSignOut: () => void };
type FileRow = { fileId: string; ownerId: string; plainSize: number; createdAt: string };

export function FileWorkspace(props: Props) {
  const service = useMemo(() => {
    try { return new FileService({ ...props }); } catch { return null; }
  }, [props.token, props.userId, props.keys, props.keyring, props.apiBase, props.supabaseUrl, props.supabaseKey, props.storageOrigin]);
  const trust = useMemo(() => service ? new FileTrustService(props) : null, [service]);
  const [files, setFiles] = useState<FileRow[]>([]);
  const [view, setView] = useState<"all" | "mine" | "shared">("all");
  const [query, setQuery] = useState("");
  const [action, setAction] = useState<"share" | "download" | "revoke">("download");
  const [page, setPage] = useState(0);
  const [hasNext, setHasNext] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [selected, setSelected] = useState("");
  const [recipient, setRecipient] = useState("");
  const [recipientFingerprint, setRecipientFingerprint] = useState("");
  const [revokeRecipient, setRevokeRecipient] = useState("");
  const [sender, setSender] = useState("");
  const [senderFingerprint, setSenderFingerprint] = useState("");
  const [ownFingerprints, setOwnFingerprints] = useState({ encryption: "", signing: "" });
  const [remembered, setRemembered] = useState<RememberedPeer[]>([]);
  const [trustWarning, setTrustWarning] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const operation = useRef<AbortController | null>(null);

  useEffect(() => {
    setRemembered([]); setTrustWarning("");
    const current = files.find(item => item.fileId === selected);
    if (!current || !trust) return;
    const controller = new AbortController();
    const owned = current.ownerId === props.userId;
    void trust.read(current.fileId, owned, current.ownerId, controller.signal).then(pins => {
      if (controller.signal.aborted) return;
      setRemembered(pins);
      if (!owned && pins.length === 1) {
        setSender(value => value || pins[0].peerId);
        setSenderFingerprint(value => value || pins[0].fingerprint);
      }
    }).catch(() => { if (!controller.signal.aborted) setTrustWarning("저장된 지문을 불러오지 못했습니다. 별도로 확인해 직접 입력해 주세요."); });
    return () => controller.abort();
  }, [selected, files, trust, props.userId]);

  useEffect(() => {
    const controller = new AbortController();
    if (service) void service.listPage(controller.signal).then(result => { setFiles(result.files); setHasNext(result.hasNext); setPage(0); setSelected(""); }).catch(() => { if (!controller.signal.aborted) setMessage("파일 목록을 불러오지 못했습니다."); });
    void Promise.all([keyFingerprint(props.keyring.encryptionPublicKeyJwk), keyFingerprint(props.keyring.signingPublicKeyJwk)])
      .then(([encryption, signing]) => { if (!controller.signal.aborted) setOwnFingerprints({ encryption, signing }); })
      .catch(() => { if (!controller.signal.aborted) setMessage("공개키 지문을 확인하지 못했습니다."); });
    return () => { controller.abort(); const active = operation.current; operation.current = null; active?.abort(); };
  }, [service, props.keyring]);

  async function loadPage(target: number, signal: AbortSignal) {
    if (!service) return;
    const result = await service.listPage(signal, target * FILE_PAGE_SIZE);
    signal.throwIfAborted();
    setFiles(result.files); setHasNext(result.hasNext); setPage(target);
    setSelected(current => result.files.some(item => item.fileId === current) ? current : "");
  }
  async function run(action: (signal: AbortSignal) => Promise<void | string>, success: string, operationKind?: "download" | "upload", refresh = true) {
    if (!service || operation.current) return;
    const controller = new AbortController(); operation.current = controller; setBusy(true); setMessage("");
    try {
      const result = await action(controller.signal); controller.signal.throwIfAborted();
      setMessage(result || success);
      if (refresh) {
        try { await loadPage(page, controller.signal); }
        catch { if (!controller.signal.aborted) setMessage(`${success} 파일 목록을 갱신하지 못했습니다.`); }
      }
    } catch (error) {
      if (controller.signal.aborted && operationKind === "upload" && operation.current === controller) {
        setMessage("업로드 중단을 요청했습니다. 완료 처리 중이었다면 저장됐을 수 있으니 다시 올리기 전에 파일 목록을 확인해 주세요.");
      } else if (!controller.signal.aborted) {
        setMessage(fileErrorMessage(error, operationKind));
      }
    } finally { if (operation.current === controller) { operation.current = null; setBusy(false); setUploading(false); } }
  }
  function upload(event: FormEvent) {
    event.preventDefault();
    if (!service || !file || operation.current) return;
    const selectedFile = file;
    setUploading(true);
    void run(signal => service.upload(selectedFile, signal, (done, total) => setProgress(total ? Math.round(done * 100 / total) : 100)), "암호화하여 업로드했습니다.", "upload");
  }
  function share(event: FormEvent) {
    event.preventDefault(); if (!service) return;
    void run(async signal => {
      const peer = recipient.trim(), fingerprint = recipientFingerprint.trim();
      await service.share(selected, peer, fingerprint, signal);
      try { await trust?.remember(selected, true, peer, fingerprint, signal); }
      catch { return "파일 공유는 완료됐지만 지문을 저장하지 못했습니다. 다음에 다시 확인해 주세요."; }
    }, "지문을 확인하고 파일 공유 권한을 부여했습니다.");
  }
  function rememberExistingRecipient() {
    if (!service || !trust || !recipient.trim() || !recipientFingerprint.trim()) return;
    void run(async signal => {
      await service.verifyRecipientFingerprint(recipient.trim(), recipientFingerprint.trim(), signal);
      await trust.remember(selected, true, recipient.trim(), recipientFingerprint.trim(), signal);
    }, "이 파일에 공유 중인 수신자의 지문을 저장했습니다.");
  }
  function download(event: FormEvent) {
    event.preventDefault(); if (!service) return;
    void run(async signal => {
      const { blob, filename } = await service.download(selected, sender.trim(), senderFingerprint.trim(), signal);
      signal.throwIfAborted();
      const url = URL.createObjectURL(blob);
      try { const link = document.createElement("a"); link.href = url; link.download = filename; link.click(); }
      finally { setTimeout(() => URL.revokeObjectURL(url), 60_000); }
      const item = files.find(entry => entry.fileId === selected);
      if (item && item.ownerId !== props.userId) {
        try { await trust?.remember(selected, false, sender.trim(), senderFingerprint.trim(), signal); }
        catch { return "다운로드는 시작됐지만 지문을 저장하지 못했습니다. 다음에 다시 확인해 주세요."; }
      }
    }, "서명과 무결성을 확인하고 다운로드를 시작했습니다.", "download");
  }
  function revoke(event: FormEvent) {
    event.preventDefault(); if (!service) return;
    void run(signal => service.revoke(selected, revokeRecipient.trim(), signal), "공유 권한을 회수했습니다. 이미 발급된 링크는 만료될 때까지 유효할 수 있습니다.");
  }

  if (!service) return <p role="status">파일 서비스를 사용할 수 없습니다. API 및 저장소 설정을 확인해 주세요.</p>;
  const visible = files.filter(item => (view === "all" || (view === "mine" ? item.ownerId === props.userId : item.ownerId !== props.userId)) && item.fileId.toLowerCase().includes(query.trim().toLowerCase()));
  const chosen = files.find(item => item.fileId === selected);
  const owned = chosen?.ownerId === props.userId;
  const choose = (item: FileRow) => { if (selected !== item.fileId) { setSender(""); setSenderFingerprint(""); setRecipient(""); setRecipientFingerprint(""); setRevokeRecipient(""); } setSelected(item.fileId); setAction(item.ownerId === props.userId ? "share" : "download"); };
  return <div className="drive-shell">
    <header className="drive-header">
      <div className="brand"><span className="brand-mark">◆</span><span>TrustBox</span><small>SECURE FILES</small></div>
      <label className="search"><span aria-hidden="true">⌕</span><input aria-label="현재 페이지에서 파일 ID 검색" placeholder="현재 페이지에서 파일 ID 검색" value={query} onChange={e => setQuery(e.target.value)} /></label>
      <div className="header-account"><span className="secure-indicator">● 보안 연결</span><span className="avatar">{props.email.slice(0, 1).toUpperCase()}</span></div>
    </header>
    <div className="drive-body">
      <aside className="sidebar">
        <form onSubmit={upload} className="upload-form">
          <label className="new-button"><span>＋</span> 파일 선택<input type="file" disabled={busy} onChange={e => { setFile(e.target.files?.[0] ?? null); setProgress(0); }} /></label>
          {file && <><div className="chosen-upload" title={file.name}>{file.name}</div><button className="upload-confirm" disabled={busy}>암호화 업로드</button></>}
          {uploading && <><progress aria-label="업로드 진행률" max={100} value={progress} /><button type="button" className="text-button" onClick={() => operation.current?.abort()}>업로드 취소</button></>}
          <small>최대 64 MiB · 브라우저에서 암호화</small>
        </form>
        <nav aria-label="파일 보기">
          <button type="button" className={view === "all" ? "nav-item active" : "nav-item"} onClick={() => setView("all")}><span>▦</span> 전체 파일</button>
          <button type="button" className={view === "mine" ? "nav-item active" : "nav-item"} onClick={() => setView("mine")}><span>▣</span> 내 파일</button>
          <button type="button" className={view === "shared" ? "nav-item active" : "nav-item"} onClick={() => setView("shared")}><span>♧</span> 공유받은 파일</button>
        </nav>
        <div className="sidebar-foot"><span className="lock-icon">◈</span><div><strong>암호화 보관함</strong><p>파일은 암호화된 상태로 저장됩니다.</p></div></div>
        <div className="sidebar-account"><span className="avatar">{props.email.slice(0,1).toUpperCase()}</span><span className="account-email">{props.email}</span><button type="button" className="text-button" onClick={props.onSignOut}>로그아웃</button></div>
      </aside>
      <main className="file-main">
        <div className="page-intro"><div><p className="eyebrow">YOUR SECURE SPACE</p><h1>{view === "mine" ? "내 파일" : view === "shared" ? "공유받은 파일" : "내 보관함"}</h1><p>파일을 안전하게 보관하고 필요한 사람과 공유하세요.</p></div><span className="intro-lock">◈</span></div>
        <div className="section-heading"><div><h2>파일 목록</h2><p>파일을 선택해 공유하거나 다운로드하세요.</p></div><button type="button" className="secondary-button" disabled={busy} onClick={() => void run(signal => loadPage(page, signal), "파일 목록을 갱신했습니다.", undefined, false)}>↻ 새로고침</button></div>
        {message && <p className="notice-banner" role="status">{message}</p>}
        <div className="file-grid">
          {visible.map(item => <button type="button" key={item.fileId} disabled={busy} onClick={() => choose(item)} aria-pressed={selected === item.fileId} className={selected === item.fileId ? "file-card selected" : "file-card"}>
            <span className="file-card-top"><span className="file-icon">▤</span><span className="file-kind">{item.ownerId === props.userId ? "내 파일" : "공유받음"}</span></span>
            <span className="file-art"><span>◈</span><small>ENCRYPTED FILE</small></span>
            <strong title={item.fileId}>파일 {item.fileId.slice(0, 8)}</strong><span className="file-meta">{item.plainSize.toLocaleString()} 바이트 · {new Date(item.createdAt).toLocaleDateString("ko-KR")}</span>
          </button>)}
        </div>
        {!visible.length && <div className="empty-files"><div className="empty-icon">▤</div><h3>{files.length ? "표시할 파일이 없습니다" : "아직 파일이 없습니다"}</h3><p>{files.length ? "다른 보기나 검색어를 확인해 주세요." : "왼쪽의 파일 선택 버튼으로 첫 파일을 올려보세요."}</p></div>}
        <div className="pagination"><span>현재 페이지에서만 검색 및 분류합니다.</span><div><button type="button" className="text-button" disabled={busy || page === 0} onClick={() => void run(signal => loadPage(page - 1, signal), "이전 페이지를 불러왔습니다.", undefined, false)}>이전</button><span>{page + 1} / 페이지</span><button type="button" className="text-button" disabled={busy || !hasNext} onClick={() => void run(signal => loadPage(page + 1, signal), "다음 페이지를 불러왔습니다.", undefined, false)}>다음</button></div></div>
        <div className="security-note"><span>◈</span><div><strong>파일은 안전하게 보호됩니다</strong><p>AES-GCM 암호화 · RSA 키 전달 · 전자서명 검증</p></div></div>
      </main>
      <aside className="detail-panel" aria-label="파일 상세 정보">
        <div className="detail-heading"><div><p className="eyebrow">FILE DETAILS</p><h2>파일 상세</h2></div><span>ⓘ</span></div>
        {!chosen ? <div className="detail-empty"><div className="detail-illustration"><span>▤</span><i>⌕</i></div><h3>파일을 선택해 주세요</h3><p>목록에서 파일을 선택하면<br />공유와 다운로드를 진행할 수 있습니다.</p></div> : <>
          <div className="selected-file"><span className="file-icon large">▤</span><div><strong>파일 {chosen.fileId.slice(0,8)}</strong><p>{owned ? "내 파일" : "공유받은 파일"} · {chosen.plainSize.toLocaleString()} 바이트</p></div></div>
          <p className="detail-id">파일 ID <code>{chosen.fileId}</code></p>
          <div className="action-tabs">{owned && <button type="button" className={action === "share" ? "active" : ""} onClick={() => setAction("share")}>공유</button>}<button type="button" className={action === "download" ? "active" : ""} onClick={() => setAction("download")}>다운로드</button>{owned && <button type="button" className={action === "revoke" ? "active" : ""} onClick={() => setAction("revoke")}>권한 회수</button>}</div>
          {trustWarning && <p className="notice-banner" role="status">{trustWarning}</p>}
          {action === "share" && owned && <form onSubmit={share} className="detail-form"><h3>파일 공유</h3><p>처음 공유할 때 받는 사람에게 사용자 ID와 암호화 키 지문을 확인하세요.</p>{remembered.length > 0 && <p>확인된 수신자는 권한 회수 탭에서 볼 수 있습니다.</p>}<label>수신자 사용자 ID<input required value={recipient} onChange={e => setRecipient(e.target.value)} /></label><label>수신자 암호화 키 지문<input required value={recipientFingerprint} onChange={e => setRecipientFingerprint(e.target.value)} /></label><button disabled={busy}>지문 확인 후 공유</button><button type="button" className="secondary-button" disabled={busy || !recipient.trim() || !recipientFingerprint.trim()} onClick={rememberExistingRecipient}>이미 공유한 수신자 지문 저장</button></form>}
          {action === "download" && <form onSubmit={download} className="detail-form"><h3>검증 후 다운로드</h3><p>{remembered.length ? "이 파일에서 확인한 발신자 지문을 불러왔습니다." : "처음 받을 때 보낸 사람에게 사용자 ID와 서명 키 지문을 확인하세요."}</p><label>발신자 사용자 ID<input required value={sender} onChange={e => setSender(e.target.value)} /></label><label>발신자 서명 키 지문<input required value={senderFingerprint} onChange={e => setSenderFingerprint(e.target.value)} /></label><button disabled={busy}>검증 후 다운로드</button></form>}
          {action === "revoke" && owned && <form onSubmit={revoke} className="detail-form"><h3>공유 권한 회수</h3><p>회수하면 이 파일의 확인된 지문 기록도 정리됩니다. 이미 발급된 링크는 만료까지 유효할 수 있습니다.</p>{remembered.length > 0 && <label>이 파일에서 확인한 수신자<select defaultValue="" onChange={e => setRevokeRecipient(e.target.value)}><option value="">선택하세요</option>{remembered.map(pin => <option key={pin.peerId} value={pin.peerId}>{pin.peerId}</option>)}</select></label>}<label>회수할 수신자 사용자 ID<input required value={revokeRecipient} onChange={e => setRevokeRecipient(e.target.value)} /></label><button disabled={busy}>공유 권한 회수</button></form>}
        </>}
        <details className="identity"><summary>내 사용자 ID와 공개키 지문</summary><p>공유 전에 상대방과 별도 연락 수단으로 확인하세요.</p><label>사용자 ID<code>{props.userId}</code></label><label>암호화 공개키 지문<code>{ownFingerprints.encryption}</code></label><label>서명 공개키 지문<code>{ownFingerprints.signing}</code></label></details>
      </aside>
    </div>
  </div>;
}
