export interface VmInfo {
  ok?: boolean;
  rtt?: string;
  ec_ca?: number;
  ec_certs?: number;
  sb_ec_ca?: number;
  sb_ec_certs?: number;
  allowlist?: number;
  patchlist?: number;
  rkp_patch?: number;
  rkp_pass?: number;
  sb_pass?: number;
  hide_sb?: number;
  sign_count?: number;
  rss_kb?: number;
}

export interface KeyboxMeta {
  ok?: boolean;
  certs?: number;
  serial?: string;
  not_before?: string;
  not_after?: string;
  rkp?: boolean;
  certs_issued?: number;
  mfr?: string;
  approval?: string;
  build_date?: number;
  vb_state?: string;
  level?: string;
}

export interface CompatInfo {
  loaded?: boolean;
  available?: boolean;
  helper?: boolean;
  slots?: number;
  sig_bytes?: number;
  d2i_patched?: number;
  ecdsa_ok?: number;
  debug?: number;
  uids?: string;
  window_ms?: number;
  armed_now?: number;
  win_arms?: number;
  win_disarms?: number;
  autoload?: boolean;
  last_result?: string;
  tainted?: number;
}

export interface VteeFlags {
  rkp_passthrough?: boolean;
  sb_passthrough?: boolean;
  hide_strongbox?: boolean;
  security_patch?: string;
}

export interface AutoRenewInfo {
  enabled?: boolean;
  days?: number;
  daemon?: boolean;
  last_check?: number;
  last_ok?: number;
  last_result?: string;
  last_msg?: string;
  sb_guard?: boolean;
  sb_last_check?: number;
  sb_last_result?: string;
  sb_last_msg?: string;
}

export interface VteeStatus {
  today: string;
  fingerprint?: string;
  vm: VmInfo;
  keybox: KeyboxMeta;
  sb_keybox?: KeyboxMeta;
  sb_hw_chain?: KeyboxMeta;
  rkpvb2: CompatInfo;
  flags: VteeFlags;
  auto_renew?: AutoRenewInfo;
}

export interface KeyboxItem {
  name: string;
  path: string;
  active: boolean;
  sb_active?: boolean;
  info?: KeyboxMeta;
}

export interface AppEntry {
  pkg: string;
  uid: number;
  in_rkpvb2?: boolean;
  in_allowlist?: boolean;
  warn?: string;
}

export interface CrlResult {
  ok: boolean;
  revoked?: boolean;
  error?: string;
}

export interface ExecResult {
  errno: number;
  stdout: string;
  stderr: string;
}

declare global {
  interface Window {
    ksu?: {
      exec?: (cmd: string, options: string, callback: string) => void;
    };
    [key: string]: unknown;
  }
}

const CTL = "/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh";
let seq = 0;

function shQuote(s: string): string {
  return "'" + String(s).replace(/'/g, "'\\''") + "'";
}

export function ksuExec(cmd: string): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || !window.ksu || typeof window.ksu.exec !== "function") {
      reject(new Error("请在 KernelSU 管理器内打开"));
      return;
    }
    const cb = `_v_${++seq}_${Date.now()}`;
    window[cb] = (errno: unknown, out: unknown, err: unknown) => {
      delete window[cb];
      resolve({
        errno: Number(errno),
        stdout: String(out || ""),
        stderr: String(err || ""),
      });
    };
    window.ksu.exec(cmd, "{}", cb);
  });
}

export function ctl(args: string[]): Promise<ExecResult> {
  return ksuExec(`${CTL} ${args.map(shQuote).join(" ")}`);
}

export function parseAsn(s?: string): Date | null {
  if (!s || s.length < 12) return null;
  const full = s.length >= 14 && s.startsWith("20");
  const y = full ? +s.slice(0, 4) : 2000 + +s.slice(0, 2);
  const o = full ? 4 : 2;
  const mo = +s.slice(o, o + 2) - 1;
  const d = +s.slice(o + 2, o + 4);
  const h = +s.slice(o + 4, o + 6) || 0;
  const mi = +s.slice(o + 6, o + 8) || 0;
  return new Date(Date.UTC(y, mo, d, h, mi));
}

export function fmtDate(dt: Date | null): string {
  return dt ? dt.toISOString().slice(0, 10) : "—";
}

export function fmtShortDate(dt: Date | null): string {
  return dt ? dt.toISOString().slice(5, 10) : "—";
}

export function fmtBuildDate(n?: number): string {
  const s = String(n || "");
  if (s.length === 8) return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
  return s || "—";
}

export function fmtClock(ms: number): string {
  const d = new Date(ms);
  const p = (v: number) => String(v).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function fmtEpoch(sec?: number): string {
  if (!sec || sec <= 0) return "—";
  const d = new Date(sec * 1000);
  const p = (v: number) => String(v).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function parseDevice(fp?: string): { brand: string; model: string; android: string } {
  if (!fp) return { brand: "Android", model: "本机", android: "" };
  const parts = fp.split("/");
  const brand = parts[0] || "Android";
  const model = parts[1] || "本机";
  const verMatch = (parts[2] || "").match(/:([^:]+)$/);
  return {
    brand,
    model,
    android: verMatch ? `Android ${verMatch[1]}` : "",
  };
}

export function vbText(v?: string): string {
  if (!v) return "出厂";
  if (v === "green") return "已锁定";
  if (v === "orange") return "解锁态";
  if (v === "yellow") return "自签名";
  return v;
}

export function batchText(kb?: KeyboxMeta): string {
  if (!kb || !kb.ok) return "无效";
  if (!kb.rkp) return "出厂";
  if (kb.approval === "APPROVED") return "官方认可";
  if (kb.approval === "NOT_APPROVED") return "标准批次";
  return "在线批次";
}

export function copyPlain(text: string): Promise<boolean> {
  if (!text) return Promise.resolve(false);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard
      .writeText(text)
      .then(() => true)
      .catch(() => fallbackCopy(text));
  }
  return Promise.resolve(fallbackCopy(text));
}

function fallbackCopy(text: string): boolean {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    return true;
  } catch {
    return false;
  }
}
