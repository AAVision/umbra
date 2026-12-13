"use client";

import React, { useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";

/* ---------- types ---------- */
type Finding = { location: string; carrier: string; severity: "High" | "Medium" | "Low" | "Info"; detail: string };
type Report = { target: string; findings: Finding[] };
type View = "howto" | "keys" | "hide" | "reveal" | "scan" | "history";

// Set once the app is unlocked; used to read/append the (encrypted) ID history.
let appPassword = "";

/* ---------- icons ---------- */
const I = {
  eye: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></svg>,
  hide: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /><path d="M4 4l16 16" /></svg>,
  key: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2 20 3m-3 3 2 2" /></svg>,
  search: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="7" /><path d="m21 21-4.3-4.3" /></svg>,
  book: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" /><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z" /></svg>,
  file: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M13 2v7h7" /></svg>,
  folder: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></svg>,
  clock: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg>,
  lock: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg>,
};

/* ---------- toast ---------- */
let pushToast: (m: string, k?: "ok" | "err") => void = () => {};

/* ---------- crash guard ---------- */
class ErrorBoundary extends React.Component<{ children: ReactNode }, { err: string | null }> {
  constructor(p: { children: ReactNode }) { super(p); this.state = { err: null }; }
  static getDerivedStateFromError(e: unknown) { return { err: String(e) }; }
  render() {
    if (this.state.err)
      return <div className="card" style={{ margin: 28 }}><div className="head"><h2>Something went wrong</h2><p>The view hit an error but the app is still running — switch tabs to continue.</p></div><div className="msg err">{this.state.err}</div></div>;
    return this.props.children;
  }
}

export default function App() {
  const [view, setView] = useState<View>("howto");
  const [unlocked, setUnlocked] = useState(false);
  const [toasts, setToasts] = useState<{ id: number; m: string; k: string }[]>([]);
  React.useEffect(() => {
    pushToast = (m, k = "ok") => {
      const id = Date.now() + Math.random();
      setToasts((t) => [...t, { id, m, k }]);
      setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3400);
    };
  }, []);

  if (!unlocked) {
    return (
      <>
        <Lock onUnlock={(pw) => { appPassword = pw; setUnlocked(true); }} />
        <div className="toasts">{toasts.map((t) => <div key={t.id} className={"toast " + t.k}>{t.m}</div>)}</div>
      </>
    );
  }

  const nav: { v: View; label: string; icon: ReactNode }[] = [
    { v: "howto", label: "How to use", icon: I.book },
    { v: "keys", label: "Create keys", icon: I.key },
    { v: "hide", label: "Hide", icon: I.hide },
    { v: "reveal", label: "Reveal", icon: I.eye },
    { v: "scan", label: "Scan", icon: I.search },
    { v: "history", label: "History", icon: I.clock },
  ];

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">
          <div className="mark"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.3" fill="none" stroke="#2bff88" strokeWidth="2.1" /><circle cx="12" cy="12" r="7.7" fill="#041009" /><circle cx="18.4" cy="5.8" r="1.7" fill="#eafff4" /></svg></div>
          <div><h1>umbra</h1><div className="sub">hidden in the gaps</div></div>
        </div>
        {nav.map((n) => <div key={n.v} className={"nav" + (view === n.v ? " on" : "")} onClick={() => setView(n.v)}>{n.icon}{n.label}</div>)}
        <div className="sp" />
        <div className="note"><b>umbra</b> · post-quantum<br />3-holder · multi-carrier<br />research use only</div>
      </aside>

      <main className="main">
        <ErrorBoundary key={view}>
          {view === "howto" && <HowTo go={setView} />}
          {view === "keys" && <Keys />}
          {view === "hide" && <Hide />}
          {view === "reveal" && <Reveal />}
          {view === "scan" && <Scan />}
          {view === "history" && <History />}
        </ErrorBoundary>
      </main>

      <div className="toasts">{toasts.map((t) => <div key={t.id} className={"toast " + t.k}>{t.m}</div>)}</div>
    </div>
  );
}

/* ---------- lock screen ---------- */
const fpIcon = (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
    <path d="M12 11c0 4-1 6-1.5 7.5" /><path d="M8.5 10a3.5 3.5 0 0 1 7 0c0 3.5 0 5-1 7.5" />
    <path d="M5.5 11a6.5 6.5 0 0 1 13 0c0 2-.2 3.5-.6 5" /><path d="M12 11v2c0 2.5-.5 4.5-1 6" />
    <path d="M3.8 8.2a9 9 0 0 1 16.4 0" />
  </svg>
);

function Lock({ onUnlock }: { onUnlock: (pw: string) => void }) {
  const [pw, setPw] = useState("");
  const [exists, setExists] = useState<boolean | null>(null);
  const [bio, setBio] = useState<{ available: boolean; enrolled: boolean }>({ available: false, enrolled: false });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [fails, setFails] = useState(0);
  const [cooldown, setCooldown] = useState(0);

  React.useEffect(() => {
    invoke<boolean>("history_exists").then(setExists).catch(() => setExists(false));
    invoke<{ available: boolean; enrolled: boolean }>("biometric_status").then(setBio).catch(() => {});
  }, []);
  React.useEffect(() => {
    if (cooldown <= 0) return;
    const t = setInterval(() => setCooldown((c) => (c <= 1 ? 0 : c - 1)), 1000);
    return () => clearInterval(t);
  }, [cooldown]);

  const firstRun = exists === false;

  async function go() {
    if (busy || cooldown > 0) return;
    setBusy(true); setErr("");
    try { await invoke("history_unlock", { password: pw }); onUnlock(pw); }
    catch (e) {
      const n = fails + 1; setFails(n);
      if (!firstRun && n >= 3) {
        const cd = Math.min(60, 2 ** (n - 2));   // 2s, 4s, 8s … capped at 60s
        setCooldown(cd); setErr(`${String(e)} — too many attempts, wait ${cd}s`);
      } else setErr(String(e));
      setBusy(false);
    }
  }
  async function touchId() {
    if (busy) return;
    setBusy(true); setErr("");
    try {
      const p = await invoke<string>("biometric_unlock");
      await invoke("history_unlock", { password: p });
      onUnlock(p);
    } catch (e) { setErr(String(e)); setBusy(false); }
  }

  return (
    <div className="lock">
      <div className="box">
        <div className="mark"><svg viewBox="0 0 24 24" fill="none" stroke="#04120a" strokeWidth="2.2"><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg></div>
        <h2>umbra</h2>
        <p>{exists === null ? "…" : firstRun ? "Set an app password. You'll enter it each time to unlock umbra and your ID history." : "Enter your app password to unlock."}</p>
        <input type="password" autoFocus value={pw} placeholder={firstRun ? "create a password (min 6 chars)" : "password"}
          onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") go(); }} disabled={cooldown > 0} />
        <button className="btn" style={{ width: "100%", justifyContent: "center" }} disabled={busy || !pw || cooldown > 0} onClick={go} type="button">
          {busy ? <><span className="spin" />Unlocking…</> : cooldown > 0 ? `locked ${cooldown}s` : firstRun ? "Set password & enter" : "Unlock"}
        </button>
        {!firstRun && bio.enrolled && (
          <button className="fpbtn" type="button" disabled={busy} onClick={touchId}>
            {fpIcon}<span>Unlock with fingerprint</span>
          </button>
        )}
        {err && <div className="err">{err}</div>}
      </div>
    </div>
  );
}

/* ---------- fingerprint setting (shown in History) ---------- */
function FingerprintSetting() {
  const [bio, setBio] = useState<{ available: boolean; enrolled: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  React.useEffect(() => { invoke<{ available: boolean; enrolled: boolean }>("biometric_status").then(setBio).catch(() => setBio({ available: false, enrolled: false })); }, []);
  if (!bio || !bio.available) return null;
  async function enable() {
    setBusy(true);
    try { await invoke("biometric_enable", { password: appPassword }); setBio({ available: true, enrolled: true }); pushToast("Fingerprint unlock on", "ok"); }
    catch (e) { pushToast(String(e), "err"); }
    finally { setBusy(false); }
  }
  async function disable() {
    setBusy(true);
    try { await invoke("biometric_disable"); setBio({ available: true, enrolled: false }); pushToast("Fingerprint unlock off", "ok"); }
    finally { setBusy(false); }
  }
  return (
    <div className="fprow">
      <div>{fpIcon}<b>Fingerprint unlock</b><div className="sub">{bio.enrolled ? "On — unlock with Touch ID instead of typing your password." : "Unlock with Touch ID / Windows Hello instead of typing your password."}</div></div>
      {bio.enrolled
        ? <button className="cp" type="button" disabled={busy} onClick={disable}>Turn off</button>
        : <button className="fpbtn sm" type="button" disabled={busy} onClick={enable}>{busy ? "…" : "Enable"}</button>}
    </div>
  );
}

/* ---------- history ---------- */
function History() {
  const [rows, setRows] = useState<{ id: string; created_at: number }[] | null>(null);
  const [err, setErr] = useState("");
  React.useEffect(() => {
    invoke<{ id: string; created_at: number }[]>("history_list", { password: appPassword })
      .then(setRows).catch((e) => setErr(String(e)));
  }, []);
  return (
    <div className="view">
      <Head title="History" sub="The Umbra IDs you've created (stored encrypted under your app password)." />
      <div className="card">
        {err && <div className="msg err">{err}</div>}
        {rows === null && !err && <div className="empty">loading…</div>}
        {rows && rows.length === 0 && <div className="empty">No hidden files yet. Your Umbra IDs will appear here after you hide something.</div>}
        {rows && rows.length > 0 && (
          <table className="hist">
            <thead><tr><th>Umbra ID</th><th>Created</th><th></th></tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i}>
                  <td><code>{r.id}</code></td>
                  <td className="when">{new Date(r.created_at * 1000).toLocaleString()}</td>
                  <td><button className="cp" type="button" onClick={async () => { if (await copyText(r.id)) pushToast("Copied", "ok"); }}>Copy</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="hint">This list holds only the IDs and when they were made — not your keys or data. Anyone with it still needs your vault + master passphrase to recover anything.</div>
        <FingerprintSetting />
      </div>
    </div>
  );
}

/* ---------- helpers ---------- */
function Head({ title, sub }: { title: string; sub: string }) {
  return <div className="head"><h2>{title}</h2>{sub && <p>{sub}</p>}</div>;
}
function Sect({ n, children }: { n: ReactNode; children: ReactNode }) {
  return <div className="sect"><span className="b">{n}</span>{children}</div>;
}
async function pickPath(kind: "file" | "dir" | "save"): Promise<string | null> {
  try {
    if (kind === "save") return (await saveDialog()) as string | null;
    const r = await openDialog({ directory: kind === "dir", multiple: false });
    return Array.isArray(r) ? r[0] : (r as string | null);
  } catch (e) { pushToast(String(e), "err"); return null; }
}
function PathField({ value, onChange, placeholder, pick }: { value: string; onChange: (v: string) => void; placeholder: string; pick: "file" | "dir" | "save" }) {
  return (
    <div className="ig">
      <input value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      <button className="browse" type="button" onClick={async () => { const p = await pickPath(pick); if (p) onChange(p); }}>
        {pick === "dir" ? I.folder : I.file}{pick === "save" ? "Save as" : pick === "dir" ? "Folder" : "File"}
      </button>
    </div>
  );
}
function VaultFields({ path, setPath, master, setMaster }: { path: string; setPath: (v: string) => void; master: string; setMaster: (v: string) => void }) {
  return (
    <>
      <label>Key vault file</label>
      <PathField value={path} onChange={setPath} placeholder="choose your vault.umbra…" pick="file" />
      <label>Master passphrase</label>
      <input type="password" value={master} onChange={(e) => setMaster(e.target.value)} placeholder="unlocks your 3 keys" />
    </>
  );
}
function GoBtn({ loading, label, busy, onClick }: { loading: boolean; label: string; busy: string; onClick: () => void }) {
  return <button className="btn" disabled={loading} type="button" onClick={onClick}>{loading ? <><span className="spin" />{busy}</> : <>{I.hide}{label}</>}</button>;
}
async function copyText(t: string) { try { await navigator.clipboard.writeText(t); return true; } catch { return false; } }
function deriveMeta(path: string) {
  const base = path.split(/[\\/]/).pop() || "payload";
  const dot = base.lastIndexOf(".");
  return dot > 0 ? { name: base.slice(0, dot), type: base.slice(dot + 1).toLowerCase() } : { name: base, type: "bin" };
}
/* ---------- HOW TO ---------- */
function HowTo({ go }: { go: (v: View) => void }) {
  return (
    <div className="view">
      <Head title="How to use umbra" sub="Three steps. Make a vault once, then hide and reveal." />
      <div className="card">
        <div className="steps">
          <div className="step"><div className="n">1</div><h3>Create your keys</h3><p>Open <b>Create keys</b>, set a master passphrase, and press the button. umbra makes 3 keys and locks them in one <code>vault.umbra</code> file.</p></div>
          <div className="step"><div className="n">2</div><h3>Hide</h3><p>Open <b>Hide</b>, pick a file and folder, choose your vault + master passphrase, press hide. Copy the <code>UMB1-…</code> ID.</p></div>
          <div className="step"><div className="n">3</div><h3>Recover</h3><p>Open <b>Reveal</b>, paste the ID, choose your vault + master passphrase + file type. Done.</p></div>
          <div className="step"><div className="n">!</div><h3>Keep safe</h3><p>You need the <b>vault + master passphrase</b> and the <b>Umbra ID</b> and the <b>file type</b>. Lose any and it&apos;s gone — by design.</p></div>
        </div>
        <button className="cta" type="button" onClick={() => go("keys")}>{I.key} Start — create your keys</button>
      </div>
      <div className="card">
        <Head title="Carriers" sub="Where data hides. Robust = survives copying/emailing the file." />
        <table className="carriers">
          <thead><tr><th>Carrier</th><th>Hides in</th><th>Durability</th></tr></thead>
          <tbody>
            <tr><td><code>unicode</code></td><td>zero-width chars in text</td><td>copy/paste</td></tr>
            <tr><td><code>eof-append</code></td><td>bytes after a file&apos;s end</td><td>robust</td></tr>
            <tr><td><code>png</code></td><td>a private PNG chunk</td><td>robust</td></tr>
            <tr><td><code>zip</code></td><td>the ZIP comment</td><td>robust</td></tr>
            <tr><td><code>pdf</code></td><td>a PDF update object</td><td>robust</td></tr>
            <tr><td><code>xattr / timestamps / ntfs-ads</code></td><td>file metadata</td><td>local only</td></tr>
          </tbody>
        </table>
      </div>
      <div className="card faq">
        <Head title="FAQ" sub="" />
        <details><summary>Why does it take a few seconds?</summary><p>Your master passphrase is hardened with Argon2id (256 MiB × 4) to resist brute force. The window stays responsive and shows how long it took.</p></details>
        <details><summary>Will it damage my files?</summary><p>No — every write is verified and rolled back on any problem. Just don&apos;t delete or edit the carrier afterward.</p></details>
      </div>
    </div>
  );
}

/* ---------- CREATE KEYS (vault) ---------- */
function Keys() {
  const [master, setMaster] = useState("");
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    if (!path.trim()) { pushToast("Choose where to save the vault", "err"); return; }
    if (master.length < 6) { pushToast("Use a master passphrase of at least 6 characters", "err"); return; }
    setLoading(true); setRes(null);
    const t0 = performance.now();
    try {
      const msg = await invoke<string>("vault_create", { path: path.trim(), master });
      setRes({ ok: true, msg: msg + `\n\n✓ in ${((performance.now() - t0) / 1000).toFixed(1)}s` });
      pushToast("Vault created", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Failed to create vault", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Create your keys" sub="One click makes 3 keys and locks them in an encrypted vault. You only remember the master passphrase." />
      <div className="card">
        <Sect n={1}>Master passphrase</Sect>
        <input type="password" value={master} onChange={(e) => setMaster(e.target.value)} placeholder="you'll type this to hide & reveal" />
        <Sect n={2}>Where to save the vault</Sect>
        <PathField value={path} onChange={setPath} placeholder="choose where to save vault.umbra…" pick="save" />
        <GoBtn loading={loading} label="Generate 3 keys + vault" busy="Generating keys…" onClick={run} />
        {res && <div className={"res " + (res.ok ? "ok" : "err")}><div className="lab">Result</div><div className={"msg" + (res.ok ? "" : " err")}>{res.msg}</div></div>}
        <div className="hint">Keep the vault file <b>and</b> its master passphrase safe — together with your Umbra ID they are what recover your data. There is no reset.</div>
      </div>
    </div>
  );
}

/* ---------- HIDE ---------- */
function extOf(p: string) { const b = p.split(/[\\/]/).pop() || ""; const d = b.lastIndexOf("."); return d > 0 ? b.slice(d + 1).toLowerCase() : ""; }
function parentOf(p: string) { const m = p.replace(/[\\/][^\\/]*$/, ""); return m || p; }
function schemeForFile(p: string) { const e = extOf(p); return e === "pdf" ? "pdf" : e === "png" ? "png" : (e === "zip" || e === "jar") ? "zip" : "eof-append"; }

function Hide() {
  const [input, setInput] = useState("");
  const [name, setName] = useState("");
  const [ftype, setFtype] = useState("");
  const [dest, setDest] = useState("");
  const [destKind, setDestKind] = useState<"file" | "folder" | "">("");
  const [vaultPath, setVaultPath] = useState("");
  const [master, setMaster] = useState("");
  const [loading, setLoading] = useState(false);
  const [out, setOut] = useState<{ id: string; secs: string; how: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function onFile(v: string) {
    setInput(v);
    if (v) { const m = deriveMeta(v); setName(m.name); setFtype(m.type); }
  }
  async function pickDest(kind: "file" | "folder") {
    const p = await pickPath(kind === "folder" ? "dir" : "file");
    if (p) { setDest(p); setDestKind(kind); }
  }
  async function run() {
    setLoading(true); setOut(null); setErr(null);
    const t0 = performance.now();
    try {
      // Decide carrier + destination from what the user picked.
      let scheme: string, target: string, host: string | null, how: string;
      if (destKind === "file" && dest) {
        scheme = schemeForFile(dest); host = dest; target = parentOf(dest);
        how = `inside your file (${scheme})`;
      } else {
        let folder = destKind === "folder" && dest ? dest : (await invoke<string | null>("suggested_folder"));
        if (!folder) throw "Pick a folder to hide in.";
        scheme = await invoke<string>("folder_scheme"); host = null; target = folder;
        how = destKind === "folder" ? `scattered across files in the folder (${scheme})` : `scattered across a folder umbra chose: ${folder} (${scheme})`;
      }
      const id = await invoke<string>("vault_hide", {
        input: input.trim(), name: name.trim() || "payload", ftype: ftype.trim() || "bin",
        scheme, target, host, vaultPath: vaultPath.trim(), master,
      });
      setOut({ id, secs: ((performance.now() - t0) / 1000).toFixed(1), how }); pushToast("Hidden", "ok");
      invoke("history_add", { password: appPassword, id }).catch(() => {}); // record in history (best effort)
    } catch (e) { setErr("Error: " + e); pushToast("Hide failed", "err"); }
    finally { setLoading(false); }
  }

  const destHint = destKind === "file"
    ? <>Hides inside this file (its type picks the method). <b>Deleting or re-saving it destroys the hidden data.</b></>
    : destKind === "folder"
      ? <>Scatters encrypted chunks into the <b>images</b> (PNG/JPEG/GIF/BMP/WebP) in this folder — they still open normally and nothing else is touched. <b>Deleting, moving, or re-saving those images destroys the hidden data.</b></>
      : <>Pick a <b>file</b> to hide inside it, or a <b>folder</b> to scatter across its images. Leave empty and umbra picks a folder for you.</>;

  return (
    <div className="view">
      <Head title="Hide a file" sub="Encrypt, split across 3 holders, and tuck it away." />
      <div className="card">
        <Sect n={1}>What to hide</Sect>
        <PathField value={input} onChange={onFile} placeholder="choose the file to hide…" pick="file" />
        <div className="grid2">
          <div><label>Name (auto)</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="secret" /></div>
          <div><label>Type (auto)</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>

        <Sect n={2}>Where to hide it</Sect>
        <div className="ig">
          <input value={dest} readOnly placeholder="pick a file or a folder (optional)…" />
          <button className="browse" type="button" onClick={() => pickDest("file")}>{I.file}File</button>
          <button className="browse" type="button" onClick={() => pickDest("folder")}>{I.folder}Folder</button>
        </div>
        <div className="warn" style={{ marginTop: 12 }}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
          <div className="t">{destHint}</div>
        </div>

        <Sect n={3}>Your vault</Sect>
        <VaultFields path={vaultPath} setPath={setVaultPath} master={master} setMaster={setMaster} />

        <GoBtn loading={loading} label="Hide file" busy="Hiding… (a few seconds)" onClick={run} />
        {out && <div className="res ok">
          <div className="lab">Umbra ID — <b>save this</b> (needed to recover · unrecoverable if lost)</div>
          <div className="idbox"><code>{out.id}</code><button className="copy" type="button" onClick={async () => { if (await copyText(out.id)) pushToast("Copied", "ok"); }}>Copy</button></div>
          <div className="elapsed">✓ hidden {out.how} in {out.secs}s</div>
        </div>}
        {err && <div className="res err"><div className="lab">Result</div><div className="msg err">{err}</div></div>}
      </div>
    </div>
  );
}

/* ---------- REVEAL ---------- */
function Reveal() {
  const [id, setId] = useState("");
  const [out, setOut] = useState("");
  const [ftype, setFtype] = useState("");
  const [vaultPath, setVaultPath] = useState("");
  const [master, setMaster] = useState("");
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    setLoading(true); setRes(null);
    const t0 = performance.now();
    try {
      const msg = await invoke<string>("vault_reveal", { id: id.trim(), out: out.trim(), ftype: ftype.trim(), vaultPath: vaultPath.trim(), master });
      setRes({ ok: true, msg: msg + `\n\n✓ recovered in ${((performance.now() - t0) / 1000).toFixed(1)}s` }); pushToast("Recovered", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Reveal failed", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Reveal a file" sub="Paste the ID, choose your vault + file type, and recover." />
      <div className="card">
        <Sect n={1}>The secret ID</Sect>
        <input value={id} onChange={(e) => setId(e.target.value)} placeholder="UMB1-..." />
        <div className="grid2">
          <div><label>Save recovered file to</label><PathField value={out} onChange={setOut} placeholder="choose where to save…" pick="save" /></div>
          <div><label>File type</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>
        <Sect n={2}>Your vault</Sect>
        <VaultFields path={vaultPath} setPath={setVaultPath} master={master} setMaster={setMaster} />
        <GoBtn loading={loading} label="Recover file" busy="Recovering… (a few seconds)" onClick={run} />
        {res && <div className={"res " + (res.ok ? "ok" : "err")}><div className="lab">Result</div><div className={"msg" + (res.ok ? "" : " err")}>{res.msg}</div></div>}
      </div>
    </div>
  );
}

/* ---------- SCAN ---------- */
function Scan() {
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [rep, setRep] = useState<Report | null>(null);
  const [err, setErr] = useState<string | null>(null);
  async function run() {
    setLoading(true); setRep(null); setErr(null);
    try { setRep(await invoke<Report>("scan", { path: path.trim() })); } catch (e) { setErr("Error: " + e); pushToast("Scan failed", "err"); }
    finally { setLoading(false); }
  }
  const order: Record<string, number> = { High: 3, Medium: 2, Low: 1, Info: 0 };
  return (
    <div className="view">
      <Head title="Scan" sub="Check any file or folder for signs of hidden data." />
      <div className="card">
        <label>File or folder</label>
        <div className="ig">
          <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="choose a file or folder…" />
          <button className="browse" type="button" onClick={async () => { const p = await pickPath("file"); if (p) setPath(p); }}>{I.file}File</button>
          <button className="browse" type="button" onClick={async () => { const p = await pickPath("dir"); if (p) setPath(p); }}>{I.folder}Folder</button>
        </div>
        <GoBtn loading={loading} label="Scan" busy="Scanning…" onClick={run} />
        {err && <div className="res err"><div className="msg err">{err}</div></div>}
        {rep && <div className="res"><div className="lab">Findings</div>
          {rep.findings.length === 0 ? <div className="empty">✓ nothing suspicious found.</div> :
            [...rep.findings].sort((a, b) => order[b.severity] - order[a.severity]).map((f, i) => (
              <div className="finding" key={i}><span className={"sev " + f.severity}>{f.severity.toUpperCase()}</span>
                <div><div className="fcar">{f.carrier}</div><div className="fdet">{f.detail}</div><div className="floc">{f.location}</div></div></div>
            ))}
        </div>}
      </div>
    </div>
  );
}
