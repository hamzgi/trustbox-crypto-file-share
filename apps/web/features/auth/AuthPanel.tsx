"use client";

import { createClient, type Session, type SupabaseClient } from "@supabase/supabase-js";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { UserPrivateKeys } from "../../../../packages/crypto/key-vault/src/index";
import { KeyringError, loadKeyring, registerInitialKeyring, unlockKeyring, type Keyring } from "./keyring";
import { FileWorkspace } from "./FileWorkspace";

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
const apiBase = process.env.NEXT_PUBLIC_API_BASE_URL;
const storageOrigin = process.env.NEXT_PUBLIC_R2_ORIGIN;

export function AuthPanel() {
  const client: SupabaseClient | null = useMemo(() =>
    supabaseUrl && supabaseKey ? createClient(supabaseUrl, supabaseKey) : null, []);
  const [session, setSession] = useState<Session | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [keys, setKeys] = useState<UserPrivateKeys | null>(null);
  const [keyring, setKeyring] = useState<Keyring | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [googleEnabled, setGoogleEnabled] = useState(false);
  const [keyStatus, setKeyStatus] = useState<"checking" | "new" | "existing" | "error">("checking");
  const [checkVersion, setCheckVersion] = useState(0);
  const activeUser = useRef<string | null>(null);
  const registration = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!supabaseUrl || !supabaseKey) return;
    const controller = new AbortController();
    void fetch(new URL("/auth/v1/settings", supabaseUrl), {
      headers: { apikey: supabaseKey }, signal: controller.signal,
    }).then(response => response.ok ? response.json() : null)
      .then(settings => { if (!controller.signal.aborted) setGoogleEnabled(settings?.external?.google === true); })
      .catch(() => { if (!controller.signal.aborted) setGoogleEnabled(false); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!client) return;
    const callbackUrl = new URL(window.location.href);
    const callbackHash = new URLSearchParams(callbackUrl.hash.slice(1));
    if (callbackHash.has("error") || callbackUrl.searchParams.has("error")) {
      setMessage("Google 로그인을 완료하지 못했습니다. 다시 시도하거나 관리자에게 문의해 주세요.");
      callbackUrl.hash = "";
      for (const name of ["error", "error_code", "error_description"]) callbackUrl.searchParams.delete(name);
      window.history.replaceState(null, "", callbackUrl.pathname + callbackUrl.search);
    }
    let mounted = true;
    let receivedAuthEvent = false;
    void client.auth.getSession().then(({data}) => {
      if (mounted && !receivedAuthEvent) { activeUser.current = data.session?.user.id ?? null; setSession(data.session); }
    });
    const {data} = client.auth.onAuthStateChange((event, next) => {
      if (!mounted) return;
      receivedAuthEvent = true;
      const nextUser = next?.user.id ?? null;
      if (event === "SIGNED_OUT" || activeUser.current !== nextUser) {
        registration.current?.abort(); registration.current = null;
        setKeys(null); setKeyring(null); setPassphrase(""); setMessage("");
      }
      activeUser.current = nextUser;
      setSession(next);
    });
    return () => { mounted = false; registration.current?.abort(); data.subscription.unsubscribe(); };
  }, [client]);

  useEffect(() => {
    if (!session || !apiBase || keys) return;
    let cancelled = false;
    setKeyStatus("checking");
    setKeyring(null);
    void loadKeyring(apiBase, session.access_token, session.user.id).then(ring => {
      if (!cancelled && activeUser.current === session.user.id) { setKeyring(ring); setKeyStatus("existing"); }
    }).catch(error => {
      if (cancelled || activeUser.current !== session.user.id) return;
      setKeyStatus(error instanceof KeyringError && error.code === "NOT_FOUND" ? "new" : "error");
    });
    return () => { cancelled = true; };
  }, [session?.user.id, session?.access_token, keys, checkVersion]);

  async function authenticate(event: FormEvent<HTMLFormElement>, signup: boolean) {
    event.preventDefault();
    if (!client || busy) return;
    setBusy(true); setMessage("");
    try {
      const {data, error} = signup
        ? await client.auth.signUp({email, password})
        : await client.auth.signInWithPassword({email, password});
      if (error) {
        if (signup && error.code === "email_address_not_authorized") {
          setMessage("현재 테스트 환경에서는 이 주소로 가입 인증 메일을 보낼 수 없습니다. 팀장에게 문의해 주세요.");
          return;
        }
        if (error.status === 429) {
          setMessage("인증 요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.");
          return;
        }
        throw error;
      }
      if (signup && !data.session) setMessage("가입 요청을 보냈습니다. 이메일 인증 후 로그인해 주세요.");
    } catch { setMessage("가입 또는 로그인에 실패했습니다. 입력값과 서비스 설정을 확인해 주세요."); }
    finally { setPassword(""); setBusy(false); }
  }

  async function signInWithGoogle() {
    if (!client || busy || !googleEnabled) return;
    setBusy(true); setMessage("");
    try {
      const { error } = await client.auth.signInWithOAuth({
        provider: "google",
        options: { redirectTo: `${window.location.origin}/` },
      });
      if (error) throw error;
    } catch {
      setMessage("Google 로그인을 시작하지 못했습니다. 잠시 후 다시 시도하거나 관리자에게 문의해 주세요.");
      setBusy(false);
    }
  }

  async function unlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!session || !keyring || keyStatus !== "existing" || busy) return;
    setBusy(true); setMessage("");
    try {
      const unlocked = await unlockKeyring(keyring, passphrase);
      if (activeUser.current !== session.user.id) return;
      setKeys(unlocked);
      setMessage("개인키를 이 브라우저에서 잠금 해제했습니다.");
    } catch (error) {
      if (activeUser.current !== session.user.id) return;
      setKeys(null); setKeyring(null);
      setMessage(error instanceof KeyringError && error.code === "NOT_FOUND"
        ? "등록된 키가 없습니다. 처음 키 만들기를 눌러 주세요."
        : error instanceof KeyringError && error.code === "UNLOCK_FAILED"
          ? "파일 보호 암호가 틀렸거나 키 데이터가 손상되었습니다."
          : "키를 불러오지 못했습니다. 서버 연결을 확인해 주세요.");
    } finally { setPassphrase(""); setBusy(false); }
  }

  async function registerInitial() {
    if (!session || !apiBase || keyStatus !== "new" || busy || !passphrase) return;
    const controller = new AbortController();
    registration.current = controller;
    setBusy(true); setMessage("");
    try {
      const ring = await registerInitialKeyring(apiBase, session.access_token, session.user.id, passphrase, controller.signal);
      const unlocked = await unlockKeyring(ring, passphrase);
      if (activeUser.current !== session.user.id || controller.signal.aborted) return;
      setKeyring(ring); setKeys(unlocked); setMessage("새 개인키를 생성하고 안전하게 등록했습니다.");
    } catch (error) {
      if (activeUser.current !== session.user.id || controller.signal.aborted) return;
      setKeyStatus("error");
      setMessage(error instanceof KeyringError && error.code === "CONFLICT"
        ? "이미 등록된 키가 있습니다. 기존 파일 보호 암호로 잠금 해제해 주세요."
        : "등록 결과를 확인하지 못했습니다. 다시 생성하기 전에 기존 파일 보호 암호로 잠금 해제를 시도해 주세요.");
    } finally { if (registration.current === controller) registration.current = null; setPassphrase(""); setBusy(false); }
  }

  if (!client || !apiBase) return <p role="status">로그인 서비스를 설정하는 중입니다.</p>;
  if (!session) return (
    <section className="auth-card"><p className="eyebrow">SECURE FILE SHARING</p><h1>TrustBox</h1><p className="auth-lead">파일을 안전하게 보관하고 공유하세요.</p><h2>로그인</h2>
      <button className="google-login" type="button" disabled={busy || !googleEnabled} onClick={() => void signInWithGoogle()}>
        <span aria-hidden="true">G</span> {googleEnabled ? "Google로 계속하기" : "Google 로그인 준비 중"}
      </button>
      <p className="auth-divider">또는 이메일로 계속하기</p>
      <form onSubmit={event => void authenticate(event, false)}>
        <label>이메일 <input type="email" required value={email} onChange={event => setEmail(event.target.value)} /></label>
        <label>로그인 비밀번호 <input type="password" required value={password} onChange={event => setPassword(event.target.value)} /></label>
        <button disabled={busy}>로그인</button>
        <button type="button" disabled={busy || !email || !password} onClick={event => void authenticate(event as unknown as FormEvent<HTMLFormElement>, true)}>가입</button>
      </form>{message && <p role="status">{message}</p>}
    </section>
  );
  if (keys && keyring && storageOrigin) return <FileWorkspace token={session.access_token} userId={session.user.id} keys={keys} keyring={keyring}
    apiBase={apiBase} supabaseUrl={supabaseUrl!} supabaseKey={supabaseKey!} storageOrigin={storageOrigin} email={session.user.email ?? "계정"}
    onSignOut={() => { registration.current?.abort(); activeUser.current = null; setKeys(null); setKeyring(null); void client.auth.signOut(); }} />;
  return (
    <section className="auth-card"><p className="eyebrow">SECURE FILE SHARING</p><h1>TrustBox</h1><h2>내 계정</h2><p>{session.user.email}</p>
      {!keys && keyStatus === "checking" && <p role="status">등록된 개인키를 확인하고 있습니다.</p>}
      {!keys && keyStatus === "error" && <div>
        <p>개인키 등록 여부를 확인하지 못했습니다. 연결을 확인한 뒤 다시 시도해 주세요.</p>
        <button type="button" onClick={() => { setMessage(""); setCheckVersion(v => v + 1); }}>다시 확인</button>
      </div>}
      {!keys && (keyStatus === "new" || keyStatus === "existing") && <form onSubmit={event => { event.preventDefault(); if (keyStatus === "new") void registerInitial(); else void unlock(event); }}>
        <p>{keyStatus === "new" ? "파일 보호 암호를 정해 주세요. 개인키는 브라우저에서 자동으로 생성됩니다." : "이 계정에 등록된 개인키가 있습니다. 전에 설정한 파일 보호 암호를 입력해 주세요."}</p>
        <label>파일 보호 암호 <input type="password" required value={passphrase} onChange={event => setPassphrase(event.target.value)} /></label>
        <button disabled={busy || !passphrase}>{keyStatus === "new" ? "개인키 만들고 시작하기" : "개인키 잠금 해제"}</button>
        <p>파일 보호 암호는 자동 생성된 개인키를 잠그는 데 사용됩니다. 로그인에 사용하는 암호와 별도로 관리해 주세요. 이 암호를 잊으면 기존 파일을 열 수 없습니다.</p>
      </form>}
      {keys && <p>개인키 잠금 해제됨 · 키 버전 {keyring?.keyVersion}</p>}
      {keys && !storageOrigin && <p>암호화 저장소 주소 설정이 필요합니다.</p>}
      <button type="button" onClick={() => { registration.current?.abort(); activeUser.current = null; setKeys(null); setKeyring(null); void client.auth.signOut(); }}>로그아웃</button>
      {message && <p role="status">{message}</p>}
    </section>
  );
}
