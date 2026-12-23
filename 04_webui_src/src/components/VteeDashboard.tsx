import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  Check,
  Copy,
  KeyRound,
  Layers,
  LayoutDashboard,
  Menu,
  PanelLeftClose,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Terminal,
  X,
} from "lucide-react";
import AnimatedModal from "./AnimatedModal";
import AnimatedToast from "./AnimatedToast";
import {
  AppEntry,
  CrlResult,
  KeyboxItem,
  VteeStatus,
  batchText,
  copyPlain,
  ctl,
  fmtBuildDate,
  fmtClock,
  fmtDate,
  fmtEpoch,
  fmtShortDate,
  parseAsn,
  parseDevice,
  vbText,
} from "../lib/ksu";

type ThemeKey = "claude-light" | "claude-dark";
type NavTab = "overview" | "credentials" | "apps" | "settings";
type ScopeMode = "r2" | "al";
type FilterKey = "sel" | "det" | "all";

const DET_RE =
  /(detect|check|attest|native|vdinfo|hunter|key|root|integrity|safety|applist|magisk|zygisk)/i;

const THEME_PALETTES: Record<ThemeKey, { label: string; swatch: string }> = {
  "claude-light": { label: "浅色", swatch: "var(--swatch-light)" },
  "claude-dark": { label: "深色", swatch: "var(--swatch-dark)" },
};

const NAV_ITEMS: {
  id: NavTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: "overview", label: "总览", icon: LayoutDashboard },
  { id: "credentials", label: "凭据", icon: KeyRound },
  { id: "apps", label: "应用", icon: Layers },
  { id: "settings", label: "设置", icon: SlidersHorizontal },
];

const fmtNum = (n: number | null | undefined) =>
  n == null ? "—" : Math.round(n).toLocaleString("en-US");

const setKey = (s: Set<string>) => Array.from(s).sort().join(",");

function useAnimatedNumber(target: number | null | undefined, duration = 500): number | null {
  const [display, setDisplay] = useState<number | null>(target ?? null);
  const prevRef = useRef<number | null>(target ?? null);

  useEffect(() => {
    if (target == null) {
      setDisplay(null);
      prevRef.current = null;
      return;
    }
    const startVal = prevRef.current ?? target;
    if (startVal === target) {
      setDisplay(target);
      return;
    }
    let rafId = 0;
    const startTime = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(Math.round(startVal + (target - startVal) * eased));
      if (t < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        prevRef.current = target;
      }
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [target, duration]);

  return display;
}

function ToggleSwitch({
  checked,
  disabled,
  onClick,
  label,
}: {
  checked: boolean;
  disabled?: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={onClick}
      className="relative w-10 h-[22px] rounded-full border shrink-0 cursor-pointer transition-colors duration-200 disabled:opacity-40"
      style={{
        backgroundColor: checked ? "var(--accent)" : "var(--bg-chip)",
        borderColor: checked ? "var(--accent)" : "var(--border-strong)",
      }}
    >
      <span
        className="block w-4 h-4 rounded-full transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)]"
        style={{
          backgroundColor: checked ? "#ffffff" : "var(--bg-panel)",
          boxShadow: "0 1px 2px rgba(20,20,19,0.22)",
          transform: checked ? "translateX(20px)" : "translateX(2px)",
        }}
      />
    </button>
  );
}

const AppRow = memo(function AppRow({
  entry,
  checked,
  mode,
  onToggle,
}: {
  entry: AppEntry;
  checked: boolean;
  mode: ScopeMode;
  onToggle: (pkg: string) => void;
}) {
  const warnText =
    mode === "r2" && entry.warn === "hw_bp_crash"
      ? "不建议勾选"
      : mode === "r2" && entry.warn === "game"
      ? "游戏"
      : "";

  return (
    <div
      className="app-row-cv flex items-center justify-between gap-2.5 px-3.5 py-2 border-b last:border-b-0 row-hover"
      style={{ borderColor: "var(--border-subtle)" }}
    >
      <div className="min-w-0 flex-1">
        <div className="font-code text-xs font-medium break-all leading-tight">
          {entry.pkg}
        </div>
        <div
          className="flex items-center gap-1.5 mt-0.5 text-[10.5px]"
          style={{ color: "var(--ink-muted)" }}
        >
          <span className="font-code">UID {entry.uid}</span>
          {warnText && (
            <span className="font-medium" style={{ color: "var(--down-color)" }}>
              · {warnText}
            </span>
          )}
        </div>
      </div>
      <button
        type="button"
        onClick={() => onToggle(entry.pkg)}
        className="shrink-0 min-w-[48px] px-2.5 py-1 rounded-md border text-[11.5px] font-medium cursor-pointer"
        style={
          checked
            ? {
                backgroundColor: "var(--accent)",
                borderColor: "var(--accent)",
                color: "var(--accent-contrast)",
              }
            : {
                backgroundColor: "var(--bg-subtle)",
                borderColor: "var(--border-main)",
                color: "var(--ink-muted)",
              }
        }
      >
        {checked ? "已选" : "未选"}
      </button>
    </div>
  );
});

export default function VteeDashboard() {
  const [theme, setTheme] = useState<ThemeKey>(() => {
    if (typeof document !== "undefined") {
      const cur = document.documentElement.getAttribute("data-theme");
      if (cur === "claude-dark" || cur === "claude-light") return cur;
    }
    return "claude-light";
  });

  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [status, setStatus] = useState<VteeStatus | null>(null);
  const [lastSyncMs, setLastSyncMs] = useState<number | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [countdown, setCountdown] = useState(15);

  const [crlState, setCrlState] = useState<{
    text: string;
    tone: "neutral" | "ok" | "warn" | "err";
    busy: boolean;
  }>({ text: "未核验", tone: "neutral", busy: false });

  const [sbCrlState, setSbCrlState] = useState<{
    text: string;
    tone: "neutral" | "ok" | "warn" | "err";
    busy: boolean;
  }>({ text: "未核验", tone: "neutral", busy: false });
  const [sbSwitching, setSbSwitching] = useState<string | null>(null);
  const [sbClearing, setSbClearing] = useState(false);
  const [sbCertBusy, setSbCertBusy] = useState(false);
  const [sbCertLog, setSbCertLog] = useState<string | null>(null);
  const [sbPassConfirm, setSbPassConfirm] = useState(false);

  const [certModalOpen, setCertModalOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const [keyboxes, setKeyboxes] = useState<KeyboxItem[] | null>(null);
  const [kbLoading, setKbLoading] = useState(false);
  const [kbSwitching, setKbSwitching] = useState<string | null>(null);
  const [rkpBusy, setRkpBusy] = useState(false);
  const [rkpLog, setRkpLog] = useState<string | null>(null);
  const [arChecking, setArChecking] = useState(false);
  const [sbGuardChecking, setSbGuardChecking] = useState(false);
  const [arLogOpen, setArLogOpen] = useState(false);
  const [arLogText, setArLogText] = useState("");

  const [apps, setApps] = useState<AppEntry[] | null>(null);
  const [appsLoading, setAppsLoading] = useState(false);
  const [scopeMode, setScopeMode] = useState<ScopeMode>("r2");
  const [filterKey, setFilterKey] = useState<FilterKey>("sel");
  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(40);
  const [r2Set, setR2Set] = useState<Set<string>>(() => new Set());
  const [alSet, setAlSet] = useState<Set<string>>(() => new Set());
  const [r2Orig, setR2Orig] = useState("");
  const [alOrig, setAlOrig] = useState("");
  const [savingScope, setSavingScope] = useState(false);

  const [patchInput, setPatchInput] = useState("");
  const [savingPatch, setSavingPatch] = useState(false);
  const [busyToggle, setBusyToggle] = useState<Record<string, boolean>>({});
  const [busyLkm, setBusyLkm] = useState<"load" | "unload" | null>(null);
  const [logOpen, setLogOpen] = useState(false);
  const [logText, setLogText] = useState("");

  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [toastSeq, setToastSeq] = useState(0);
  const toastTimer = useRef<number | null>(null);

  const dismissToast = useCallback(() => {
    if (toastTimer.current) {
      window.clearTimeout(toastTimer.current);
      toastTimer.current = null;
    }
    setToastMsg(null);
  }, []);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    setToastSeq((n) => n + 1);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMsg(null), 2400);
  }, []);

  const switchTheme = useCallback((next: ThemeKey) => {
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("vtee-theme", next);
    } catch {
      /* ignore */
    }
  }, []);

  const fetchStatus = useCallback(
    async (silent = false) => {
      setRefreshing(true);
      try {
        const res = await ctl(["status"]);
        const data = JSON.parse(res.stdout) as VteeStatus;
        setStatus(data);
        setLastSyncMs(Date.now());
        setCountdown(15);
        if (data.flags?.security_patch) {
          setPatchInput((prev) => prev || data.flags.security_patch || "");
        }
      } catch (e) {
        if (!silent) {
          showToast(e instanceof Error ? e.message : "读取失败");
        }
      } finally {
        setRefreshing(false);
      }
    },
    [showToast]
  );

  const loadKeyboxes = useCallback(
    async (force = false) => {
      if (!force && keyboxes !== null) return;
      setKbLoading(true);
      try {
        const res = await ctl(["list-keyboxes"]);
        setKeyboxes(JSON.parse(res.stdout) as KeyboxItem[]);
      } catch (e) {
        showToast("扫描失败：" + (e instanceof Error ? e.message : ""));
      } finally {
        setKbLoading(false);
      }
    },
    [keyboxes, showToast]
  );

  const loadApps = useCallback(
    async (force = false) => {
      if (!force && apps !== null) return;
      setAppsLoading(true);
      try {
        const res = await ctl(["list-apps"]);
        const list = (JSON.parse(res.stdout) as AppEntry[]).sort((a, b) =>
          a.pkg.localeCompare(b.pkg)
        );
        const nextR2 = new Set(list.filter((a) => a.in_rkpvb2).map((a) => a.pkg));
        const nextAl = new Set(list.filter((a) => a.in_allowlist).map((a) => a.pkg));
        setApps(list);
        setR2Set(nextR2);
        setAlSet(nextAl);
        setR2Orig(setKey(nextR2));
        setAlOrig(setKey(nextAl));
        setFilterKey((scopeMode === "r2" ? nextR2.size : nextAl.size) > 0 ? "sel" : "det");
        setLimit(40);
      } catch (e) {
        showToast("读取应用失败：" + (e instanceof Error ? e.message : ""));
      } finally {
        setAppsLoading(false);
      }
    },
    [apps, scopeMode, showToast]
  );

  useEffect(() => {
    if (status?.flags?.security_patch) {
      setPatchInput(status.flags.security_patch);
    }
  }, [status?.flags?.security_patch]);

  useEffect(() => {
    fetchStatus(false);
  }, [fetchStatus]);

  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState !== "visible" || activeTab !== "overview") return;
      setCountdown((prev) => {
        if (prev <= 1) {
          fetchStatus(true);
          return 15;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [activeTab, fetchStatus]);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setQuery(queryInput.trim().toLowerCase());
      setLimit(40);
    }, 90);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const selectTab = useCallback(
    (tab: NavTab) => {
      setActiveTab(tab);
      setMobileMenuOpen(false);
      window.scrollTo(0, 0);
      if (tab === "credentials" && keyboxes === null) loadKeyboxes(false);
      if (tab === "apps" && apps === null) loadApps(false);
    },
    [apps, keyboxes, loadApps, loadKeyboxes]
  );

  const vm = status?.vm;
  const kb = status?.keybox;
  const r2 = status?.rkpvb2;
  const flags = status?.flags;
  const ar = status?.auto_renew;
  const device = useMemo(() => parseDevice(status?.fingerprint), [status?.fingerprint]);

  const startDt = useMemo(() => (kb?.ok ? parseAsn(kb.not_before) : null), [kb]);
  const expDt = useMemo(() => (kb?.ok ? parseAsn(kb.not_after) : null), [kb]);

  const daysLeft = useMemo(() => {
    if (!expDt || !status?.today) return null;
    const todayMs = new Date(`${status.today}T00:00:00Z`).getTime();
    return Math.ceil((expDt.getTime() - todayMs) / 86400000);
  }, [expDt, status?.today]);

  const lifePct = useMemo(() => {
    if (!startDt || !expDt || expDt <= startDt) return null;
    const elapsed = Math.max(0, Date.now() - startDt.getTime());
    return Math.min(100, Math.max(0, (elapsed / (expDt.getTime() - startDt.getTime())) * 100));
  }, [startDt, expDt]);

  const patchValid = useMemo(() => {
    const sp = flags?.security_patch;
    if (!sp || !status?.today) return true;
    const diff = Math.floor(
      (new Date(`${status.today}T00:00:00Z`).getTime() - new Date(`${sp}T00:00:00Z`).getTime()) /
        86400000
    );
    return diff <= 365;
  }, [flags?.security_patch, status?.today]);

  const compatCount = useMemo(() => {
    if (vm?.patchlist != null) return vm.patchlist;
    if (!r2?.uids) return 0;
    return r2.uids.split(",").filter(Boolean).length;
  }, [r2?.uids, vm?.patchlist]);

  const animDays = useAnimatedNumber(daysLeft);
  const animSigns = useAnimatedNumber(vm?.sign_count ?? null);
  const animEc = useAnimatedNumber(r2?.ecdsa_ok ?? null);

  const handleReloadVm = useCallback(async () => {
    const r = await ctl(["reprovision"]);
    showToast(r.errno === 0 ? "已重载配置" : `失败：${r.stderr || r.stdout}`);
    if (r.errno === 0) fetchStatus(true);
  }, [fetchStatus, showToast]);

  const handleCheckCrl = useCallback(async () => {
    setCrlState({ text: "核验中…", tone: "neutral", busy: true });
    try {
      const r = await ctl(["crl-check"]);
      const j = JSON.parse(r.stdout) as CrlResult;
      if (!j.ok) {
        setCrlState({ text: "核验失败", tone: "warn", busy: false });
      } else if (j.revoked) {
        setCrlState({ text: "已吊销", tone: "err", busy: false });
      } else {
        setCrlState({ text: "未吊销", tone: "ok", busy: false });
      }
    } catch {
      setCrlState({ text: "网络异常", tone: "warn", busy: false });
    }
  }, []);

  const handleCheckSbCrl = useCallback(async () => {
    setSbCrlState({ text: "核验中…", tone: "neutral", busy: true });
    try {
      const r = await ctl(["crl-check", "strongbox"]);
      const j = JSON.parse(r.stdout) as CrlResult;
      if (!j.ok) {
        setSbCrlState({ text: "核验失败", tone: "warn", busy: false });
      } else if (j.revoked) {
        setSbCrlState({ text: "已吊销", tone: "err", busy: false });
      } else {
        setSbCrlState({ text: "未吊销", tone: "ok", busy: false });
      }
    } catch {
      setSbCrlState({ text: "网络异常", tone: "warn", busy: false });
    }
  }, []);

  const handleCopySerial = useCallback(async () => {
    if (!kb?.serial) return;
    const ok = await copyPlain(kb.serial);
    if (ok) {
      setCopied(true);
      showToast("已复制序列号");
      window.setTimeout(() => setCopied(false), 1600);
    }
  }, [kb?.serial, showToast]);

  const handleToggle = useCallback(
    async (key: string, next: boolean, args: string[], okOn: string, okOff: string) => {
      setBusyToggle((p) => ({ ...p, [key]: true }));
      try {
        const r = await ctl(args);
        if (r.errno !== 0) {
          showToast(`设置失败：${r.stderr || r.stdout}`);
        } else {
          showToast(next ? okOn : okOff);
          await fetchStatus(true);
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : "操作异常");
      } finally {
        setBusyToggle((p) => ({ ...p, [key]: false }));
      }
    },
    [fetchStatus, showToast]
  );

  const handleRunRkp = useCallback(
    async (useGoogle: boolean) => {
      setRkpBusy(true);
      setRkpLog(useGoogle ? "正在经 Google 节点签发…" : "正在签发新凭据…");
      try {
        const r = await ctl([useGoogle ? "rkp-renew" : "rkp-sign"]);
        setRkpLog(`${r.stdout}${r.stderr ? `\n${r.stderr}` : ""}`.trim() || "完成");
        showToast(r.errno === 0 ? "已签发并热更新" : "签发失败");
        if (r.errno === 0) {
          setCrlState({ text: "未核验", tone: "neutral", busy: false });
          fetchStatus(true);
          loadKeyboxes(true);
        }
      } finally {
        setRkpBusy(false);
      }
    },
    [fetchStatus, loadKeyboxes, showToast]
  );

  const handleSetAutoRenew = useCallback(
    async (enabled: boolean, days: number) => {
      setBusyToggle((p) => ({ ...p, ar: true }));
      try {
        const r = await ctl(["set-auto-renew", enabled ? "1" : "0", String(days)]);
        if (r.errno !== 0) {
          showToast(`设置失败：${r.stderr || r.stdout}`);
        } else {
          showToast(enabled ? `自动签发已开启（提前 ${days} 天）` : "自动签发已关闭");
          await fetchStatus(true);
        }
      } finally {
        setBusyToggle((p) => ({ ...p, ar: false }));
      }
    },
    [fetchStatus, showToast]
  );

  const handleCheckAutoRenew = useCallback(async () => {
    setArChecking(true);
    try {
      const r = await ctl(["auto-renew-check", "manual"]);
      await fetchStatus(true);
      const out = (r.stdout || "").trim();
      if (out.includes("RENEWED_OK")) {
        showToast("已触发签发并更新");
        loadKeyboxes(true);
      } else if (out.includes("no action")) {
        showToast("仍在有效期内，无需签发");
      } else {
        showToast(out || "检查完成");
      }
    } finally {
      setArChecking(false);
    }
  }, [fetchStatus, loadKeyboxes, showToast]);

  const handleToggleArLog = useCallback(async () => {
    if (arLogOpen) {
      setArLogOpen(false);
      return;
    }
    setArLogOpen(true);
    setArLogText("读取中…");
    const r = await ctl(["auto-renew-log"]);
    setArLogText((r.stdout || "").trim() || "暂无记录");
  }, [arLogOpen]);

  const handleToggleSbGuard = useCallback(
    async (next: boolean) => {
      setBusyToggle((p) => ({ ...p, sbg: true }));
      try {
        const r = await ctl(["set-sb-guard", next ? "1" : "0"]);
        if (r.errno !== 0) {
          showToast(`设置失败：${r.stderr || r.stdout}`);
        } else {
          showToast(next ? "已开启 StrongBox 自动巡检与降级" : "已关闭 StrongBox 自动巡检");
          await fetchStatus(true);
        }
      } finally {
        setBusyToggle((p) => ({ ...p, sbg: false }));
      }
    },
    [fetchStatus, showToast]
  );

  const handleRunSbHealthCheck = useCallback(async () => {
    setSbGuardChecking(true);
    try {
      const r = await ctl(["sb-health-check", "manual"]);
      await fetchStatus(true);
      const out = (r.stdout || "").trim();
      if (out.includes("SB_FAILOVER") || out.includes("SB_FALLBACK_TEE")) {
        await loadKeyboxes(true);
        setSbCrlState({ text: "未核验", tone: "neutral", busy: false });
      }
      const msg = out.replace(/^SB_[A-Z_]+:\s*/, "");
      showToast(msg || "StrongBox 巡检完成");
    } finally {
      setSbGuardChecking(false);
    }
  }, [fetchStatus, loadKeyboxes, showToast]);

  const handleUseKeybox = useCallback(
    async (item: KeyboxItem) => {
      setKbSwitching(item.path);
      try {
        const r = await ctl(["use-keybox", item.path]);
        if (r.errno === 0) {
          showToast(`TEE 已切换至 ${item.name}`);
          setCrlState({ text: "未核验", tone: "neutral", busy: false });
          await fetchStatus(true);
          await loadKeyboxes(true);
        } else {
          showToast(`切换失败：${r.stderr || r.stdout}`);
        }
      } finally {
        setKbSwitching(null);
      }
    },
    [fetchStatus, loadKeyboxes, showToast]
  );

  const handleUseSbKeybox = useCallback(
    async (item: KeyboxItem) => {
      setSbSwitching(item.path);
      try {
        const r = await ctl(["use-sb-keybox", item.path]);
        if (r.errno === 0) {
          showToast(`StrongBox 已切换至 ${item.name}`);
          setSbCrlState({ text: "未核验", tone: "neutral", busy: false });
          await fetchStatus(true);
          await loadKeyboxes(true);
        } else {
          showToast(`切换失败：${r.stderr || r.stdout}`);
        }
      } finally {
        setSbSwitching(null);
      }
    },
    [fetchStatus, loadKeyboxes, showToast]
  );

  const handleClearSbKeybox = useCallback(async () => {
    setSbClearing(true);
    try {
      const r = await ctl(["clear-sb-keybox"]);
      if (r.errno === 0) {
        showToast("已清空 StrongBox 槽位");
        setSbCrlState({ text: "未核验", tone: "neutral", busy: false });
        await fetchStatus(true);
        await loadKeyboxes(true);
      } else {
        showToast(`清空失败：${r.stderr || r.stdout}`);
      }
    } finally {
      setSbClearing(false);
    }
  }, [fetchStatus, loadKeyboxes, showToast]);

  const handleRunSbRkpCertify = useCallback(async () => {
    setSbCertBusy(true);
    setSbCertLog("正在临时放行 RKP 通道并调用本机 StrongBox 安全芯片向 Google 签发证书链…");
    try {
      const r = await ctl(["sb-rkp-certify"]);
      const out = `${r.stdout}${r.stderr ? `\n${r.stderr}` : ""}`.trim() || "完成";
      setSbCertLog(out);
      showToast(r.errno === 0 ? "已签发本机硬件 StrongBox 链" : "硬件签发失败");
      if (r.errno === 0) {
        await fetchStatus(true);
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : "操作异常";
      setSbCertLog(msg);
      showToast(msg);
    } finally {
      setSbCertBusy(false);
    }
  }, [fetchStatus, showToast]);

  const handleToggleSbPassthrough = useCallback(
    async (next: boolean) => {
      setSbPassConfirm(false);
      await handleToggle(
        "sbpass",
        next,
        ["set-sb-pass", next ? "1" : "0"],
        "已开启 StrongBox 真硬件直通（注意可能掉 STRONG）",
        "已关闭 StrongBox 硬件直通，恢复本地托管"
      );
    },
    [handleToggle]
  );

  const handleToggleApp = useCallback(
    (pkg: string) => {
      if (scopeMode === "r2") {
        setR2Set((prev) => {
          const next = new Set(prev);
          if (next.has(pkg)) next.delete(pkg);
          else next.add(pkg);
          return next;
        });
      } else {
        setAlSet((prev) => {
          const next = new Set(prev);
          if (next.has(pkg)) next.delete(pkg);
          else next.add(pkg);
          return next;
        });
      }
    },
    [scopeMode]
  );

  const handleSaveScope = useCallback(
    async (clearAll = false) => {
      setSavingScope(true);
      try {
        if (scopeMode === "r2") {
          const r = await ctl(["rkpvb2-set-apps", Array.from(r2Set).join(",")]);
          if (r.errno === 0) {
            setR2Orig(setKey(r2Set));
            showToast("已保存名单");
            fetchStatus(true);
          } else {
            showToast(`保存失败：${r.stderr || r.stdout}`);
          }
        } else {
          const r = await ctl([
            "set-allowlist",
            clearAll ? "ALL" : Array.from(alSet).join(","),
          ]);
          if (r.errno === 0) {
            if (clearAll) {
              setAlSet(new Set());
              setAlOrig("");
            } else {
              setAlOrig(setKey(alSet));
            }
            showToast(clearAll ? "已恢复全部应用" : "已保存范围");
            fetchStatus(true);
          } else {
            showToast(`保存失败：${r.stderr || r.stdout}`);
          }
        }
      } finally {
        setSavingScope(false);
      }
    },
    [alSet, fetchStatus, r2Set, scopeMode, showToast]
  );

  const handleSavePatch = useCallback(async () => {
    const val = patchInput.trim();
    if (!val) return;
    setSavingPatch(true);
    try {
      const r = await ctl(["set-patch", val]);
      showToast(r.errno === 0 ? `已更新为 ${val}` : `失败：${r.stdout || r.stderr}`);
      if (r.errno === 0) fetchStatus(true);
    } finally {
      setSavingPatch(false);
    }
  }, [fetchStatus, patchInput, showToast]);

  const handleToggleLog = useCallback(async () => {
    if (logOpen) {
      setLogOpen(false);
      return;
    }
    setLogOpen(true);
    setLogText("读取中…");
    const r = await ctl(["rkpvb2-log"]);
    setLogText((r.stdout || "").trim() || "暂无日志");
  }, [logOpen]);

  const handleLkmAction = useCallback(
    async (op: "load" | "unload") => {
      const wasLoaded = !!status?.rkpvb2?.loaded;
      setBusyLkm(op);
      try {
        const r = await ctl([op === "load" ? "rkpvb2-load" : "rkpvb2-unload"]);
        if (r.errno !== 0) {
          const lines = `${r.stdout}\n${r.stderr}`
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean);
          showToast(lines[lines.length - 1] || "操作失败");
        } else {
          showToast(
            op === "unload"
              ? "已卸载内核模块"
              : wasLoaded
                ? "已重载内核模块"
                : "已加载内核模块"
          );
          await fetchStatus(true);
        }
        if (logOpen) {
          const lr = await ctl(["rkpvb2-log"]);
          setLogText((lr.stdout || "").trim() || "暂无日志");
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : "操作异常");
      } finally {
        setBusyLkm(null);
      }
    },
    [fetchStatus, logOpen, showToast, status?.rkpvb2?.loaded]
  );

  const activeSet = scopeMode === "r2" ? r2Set : alSet;
  const scopeDirty =
    scopeMode === "r2" ? setKey(r2Set) !== r2Orig : setKey(alSet) !== alOrig;

  const filteredApps = useMemo(() => {
    if (!apps) return [];
    const list = apps.filter((a) => {
      if (query) {
        return a.pkg.toLowerCase().includes(query) || String(a.uid).includes(query);
      }
      if (filterKey === "sel") return activeSet.has(a.pkg);
      if (filterKey === "det") return activeSet.has(a.pkg) || DET_RE.test(a.pkg);
      return true;
    });
    list.sort(
      (a, b) =>
        Number(activeSet.has(b.pkg)) - Number(activeSet.has(a.pkg)) ||
        a.pkg.localeCompare(b.pkg)
    );
    return list;
  }, [apps, activeSet, filterKey, query]);

  const visibleApps = useMemo(() => filteredApps.slice(0, limit), [filteredApps, limit]);
  const pal = THEME_PALETTES[theme];
  const activeNavIdx = Math.max(
    0,
    NAV_ITEMS.findIndex((n) => n.id === activeTab)
  );

  const rttParts = useMemo(() => {
    const raw = vm?.rtt || "";
    const m = raw.match(/^([\d.]+)\s*(.*)$/);
    return m ? { val: m[1], unit: m[2] || "ms" } : { val: raw || "—", unit: "" };
  }, [vm?.rtt]);

  const serialShort = kb?.serial
    ? `${kb.serial.slice(0, 8)}…${kb.serial.slice(-6)}`
    : "—";

  const toneStyle = (tone: "neutral" | "ok" | "warn" | "err") => {
    if (tone === "ok") return { backgroundColor: "var(--up-soft)", color: "var(--up-color)" };
    if (tone === "warn") return { backgroundColor: "var(--warn-soft)", color: "var(--warn-color)" };
    if (tone === "err") return { backgroundColor: "var(--down-soft)", color: "var(--down-color)" };
    return { backgroundColor: "var(--bg-chip)", color: "var(--ink-secondary)" };
  };

  return (
    <div className="min-h-screen flex" style={{ backgroundColor: "var(--bg-canvas)" }}>
      {/* Certificate Chain Inspector Modal */}
      <AnimatedModal
        open={certModalOpen}
        onClose={() => setCertModalOpen(false)}
        panelClass="w-full max-w-md"
      >
        <div
          className="px-4 py-3 border-b flex items-center justify-between gap-2"
          style={{ borderColor: "var(--border-main)" }}
        >
          <div className="flex items-center gap-2">
            <span
              className="w-1 h-3.5 rounded-full"
              style={{ backgroundColor: "var(--accent)" }}
            />
            <span className="font-semibold text-sm">证书链详情</span>
          </div>
          <button
            type="button"
            onClick={() => setCertModalOpen(false)}
            className="p-1 rounded-md border cursor-pointer active:scale-90"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-main)",
              color: "var(--ink-muted)",
            }}
            aria-label="关闭"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-3 max-h-[78vh] overflow-y-auto">
          <div className="space-y-0">
            {[
              {
                show: (kb?.certs ?? 0) >= 1,
                dot: "var(--up-color)",
                fill: true,
                title: "根证书",
                sub: "Google",
              },
              {
                show: (kb?.certs ?? 0) >= 4,
                dot: "var(--accent)",
                fill: false,
                title: "批次证书",
                sub: `${batchText(kb)}${kb?.certs_issued ? ` · ${kb.certs_issued} 枚` : ""}`,
              },
              {
                show: (kb?.certs ?? 0) >= 3,
                dot: "var(--accent)",
                fill: false,
                title: "设备证书",
                sub: `${kb?.mfr || "—"} · ${fmtBuildDate(kb?.build_date)}`,
              },
              {
                show: (kb?.certs ?? 0) >= 2,
                dot: "var(--accent)",
                fill: true,
                title: "终端证书",
                sub: `${vbText(kb?.vb_state)} · ${crlState.text}`,
              },
            ]
              .filter((n) => n.show)
              .map((node, i, arr) => (
                <div
                  key={node.title}
                  className="relative flex gap-2.5 pb-3 last:pb-0 animate-slide-right"
                  style={{ ["--delay" as string]: `${i * 45}ms` }}
                >
                  {i < arr.length - 1 && (
                    <span
                      className="absolute left-[6px] top-3.5 bottom-0 w-px"
                      style={{ backgroundColor: "var(--border-strong)" }}
                    />
                  )}
                  <span
                    className="w-3 h-3 rounded-full mt-0.5 shrink-0 relative z-10 border-2"
                    style={{
                      borderColor: node.dot,
                      backgroundColor: node.fill ? node.dot : "var(--bg-panel)",
                    }}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold leading-tight">{node.title}</div>
                    <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                      {node.sub}
                    </div>
                  </div>
                </div>
              ))}
          </div>

          {lifePct !== null && (
            <div
              className="p-2.5 rounded-lg border space-y-1.5"
              style={{
                backgroundColor: "var(--bg-subtle)",
                borderColor: "var(--border-main)",
              }}
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-tech" style={{ color: "var(--ink-secondary)" }}>
                  {fmtDate(startDt)} ~ {fmtDate(expDt)}
                </span>
                <span className="font-tech font-semibold" style={{ color: "var(--accent)" }}>
                  {lifePct.toFixed(1)}%
                </span>
              </div>
              <div
                className="h-1.5 w-full rounded-full overflow-hidden"
                style={{ backgroundColor: "var(--bg-chip)" }}
              >
                <div
                  className="h-full rounded-full animate-bar-grow"
                  style={{ width: `${lifePct.toFixed(1)}%`, backgroundColor: "var(--accent)" }}
                />
              </div>
            </div>
          )}

          <div
            className="rounded-lg border divide-y"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-main)",
            }}
          >
            <div
              className="px-3 py-2 flex items-center justify-between gap-2"
              style={{ borderColor: "var(--border-main)" }}
            >
              <div className="min-w-0">
                <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                  序列号
                </div>
                <div className="font-code text-[11.5px] break-all mt-0.5">
                  {kb?.serial || "—"}
                </div>
              </div>
              <button
                type="button"
                onClick={handleCopySerial}
                className="inline-flex items-center gap-1 px-2 py-1 rounded-md border text-xs font-medium shrink-0 cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-main)",
                  color: "var(--ink-secondary)",
                }}
              >
                {copied ? (
                  <Check className="w-3.5 h-3.5 animate-pop" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copied ? "已复制" : "复制"}</span>
              </button>
            </div>
            <div className="px-3 py-2 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs" style={{ color: "var(--ink-muted)" }}>
                  吊销状态
                </span>
                <span
                  className="px-2 py-0.5 rounded text-[11px] font-medium"
                  style={toneStyle(crlState.tone)}
                >
                  {crlState.text}
                </span>
              </div>
              <button
                type="button"
                disabled={crlState.busy}
                onClick={handleCheckCrl}
                className="px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                style={{
                  backgroundColor: "var(--accent-soft)",
                  borderColor: "var(--accent-border)",
                  color: "var(--accent)",
                }}
              >
                {crlState.busy ? "核验中…" : "核验"}
              </button>
            </div>
          </div>
        </div>
      </AnimatedModal>

      {/* MOBILE DRAWER BACKDROP */}
      <div
        onClick={() => setMobileMenuOpen(false)}
        className={`fixed inset-0 z-40 bg-black/40 lg:hidden transition-opacity duration-300 ease-out ${
          mobileMenuOpen ? "opacity-100 pointer-events-auto" : "opacity-0 pointer-events-none"
        }`}
      />

      {/* COLLAPSIBLE LEFT SIDEBAR (Exact PJSK Animations + Compact Sizing) */}
      <aside
        className={`sidebar-transition overflow-hidden fixed lg:sticky top-0 left-0 z-50 h-[100dvh] shrink-0 border-r flex flex-col justify-between ${
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        } ${sidebarCollapsed ? "lg:w-[64px] w-[206px]" : "w-[206px]"}`}
        style={{
          backgroundColor: "var(--bg-panel)",
          borderColor: "var(--border-main)",
        }}
      >
        <div className="flex flex-col flex-1 min-h-0">
          <div
            className={`h-[46px] border-b flex items-center shrink-0 overflow-hidden transition-[padding] duration-200 ${
              sidebarCollapsed && !mobileMenuOpen
                ? "lg:justify-center lg:px-0 px-3.5 justify-between"
                : "px-3.5 justify-between"
            }`}
            style={{ borderColor: "var(--border-main)" }}
          >
            <span
              className={`font-hud font-bold text-sm tracking-wide whitespace-nowrap overflow-hidden transition-[max-width,opacity,transform] duration-300 ease-out ${
                sidebarCollapsed && !mobileMenuOpen
                  ? "lg:max-w-0 lg:opacity-0 lg:-translate-x-2"
                  : "max-w-[140px] opacity-100 translate-x-0"
              }`}
            >
              Gunyah
            </span>
            <button
              type="button"
              onClick={() => setSidebarCollapsed((v) => !v)}
              className="hidden lg:inline-flex p-1.5 rounded-md transition-all duration-200 active:scale-90 cursor-pointer shrink-0"
              style={{ color: "var(--ink-muted)" }}
              title={sidebarCollapsed ? "展开侧边栏" : "收起侧边栏"}
            >
              <PanelLeftClose
                className={`w-4 h-4 transition-transform duration-300 ease-out ${
                  sidebarCollapsed ? "rotate-180" : "rotate-0"
                }`}
              />
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="lg:hidden p-1.5 rounded-md transition-transform duration-200 active:scale-90 cursor-pointer"
              style={{ color: "var(--ink-muted)" }}
              aria-label="关闭菜单"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Nav Links with Exact PJSK Sliding Active Pill (h-9 + gap-1 = 40px stride) */}
          <nav className="relative p-2 flex-1 overflow-y-auto overflow-x-hidden">
            <div
              aria-hidden="true"
              className="pointer-events-none absolute left-2 right-2 top-2 h-9 rounded-md transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)]"
              style={{
                backgroundColor: "var(--accent-soft)",
                transform: `translateY(${activeNavIdx * 40}px)`,
              }}
            >
              <span
                className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r-full transition-colors duration-200"
                style={{ backgroundColor: "var(--accent)" }}
              />
            </div>

            <div className="relative z-10 flex flex-col gap-1">
              {NAV_ITEMS.map((item, idx) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    type="button"
                    key={item.id}
                    onClick={() => selectTab(item.id)}
                    title={sidebarCollapsed ? item.label : undefined}
                    className={`w-full h-9 flex items-center rounded-lg text-[13px] font-medium transition-all duration-200 active:scale-[0.96] cursor-pointer animate-slide-right ${
                      sidebarCollapsed && !mobileMenuOpen
                        ? "lg:justify-center lg:px-0 lg:gap-0 px-3.5 gap-2.5"
                        : "px-3.5 gap-2.5"
                    } ${!active ? "nav-item-hover" : ""}`}
                    style={{
                      color: active ? "var(--accent)" : "var(--ink-secondary)",
                      ["--delay" as string]: `${idx * 36}ms`,
                    }}
                  >
                    <Icon
                      className={`w-4 h-4 shrink-0 transition-transform duration-200 ${
                        active ? "scale-110" : ""
                      }`}
                    />
                    <span
                      className={`whitespace-nowrap overflow-hidden transition-[max-width,opacity,transform] duration-300 ease-out ${
                        sidebarCollapsed && !mobileMenuOpen
                          ? "lg:max-w-0 lg:opacity-0 lg:-translate-x-2"
                          : "max-w-[130px] opacity-100 translate-x-0"
                      }`}
                    >
                      {item.label}
                    </span>
                  </button>
                );
              })}
            </div>
          </nav>
        </div>

        {/* Sidebar Bottom */}
        <div
          className="p-2.5 pb-[calc(0.65rem+env(safe-area-inset-bottom))] border-t shrink-0 overflow-hidden"
          style={{ borderColor: "var(--border-main)" }}
        >
          <div
            className={`overflow-hidden transition-[max-height,opacity,margin] duration-300 ease-out ${
              sidebarCollapsed && !mobileMenuOpen
                ? "lg:max-h-0 lg:opacity-0 lg:mb-0 mb-2"
                : "max-h-24 opacity-100 mb-2"
            }`}
          >
            <button
              type="button"
              onClick={() => {
                setMobileMenuOpen(false);
                setCertModalOpen(true);
              }}
              className="w-full text-left px-2.5 py-1.5 rounded-md border text-xs whitespace-nowrap transition-colors cursor-pointer row-hover"
              style={{
                backgroundColor: "var(--bg-subtle)",
                borderColor: vm?.ok ? "var(--accent-border)" : "var(--border-main)",
              }}
            >
              <div className="font-semibold truncate flex items-center justify-between gap-1">
                <span className="truncate">{device.model}</span>
                <span
                  className="font-tech text-[10px] shrink-0"
                  style={{ color: "var(--accent)" }}
                >
                  {kb?.rkp ? "RKP" : "出厂"}
                </span>
              </div>
              <div className="flex items-center gap-1.5 mt-0.5 text-[10px]">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    vm?.ok ? "status-dot-live" : ""
                  }`}
                  style={{
                    backgroundColor: vm?.ok ? "var(--up-color)" : "var(--down-color)",
                  }}
                />
                <span className="truncate" style={{ color: "var(--ink-secondary)" }}>
                  {vm?.ok
                    ? lastSyncMs
                      ? `已同步 · ${fmtClock(lastSyncMs).slice(0, 5)}`
                      : "运行中"
                    : "未连接"}
                </span>
              </div>
              <div
                className="font-code text-[10px] mt-0.5 truncate"
                style={{ color: "var(--ink-faint)" }}
              >
                {serialShort}
              </div>
            </button>
          </div>

          <div
            className={`flex items-center p-0.5 rounded-md border transition-all duration-300 ${
              sidebarCollapsed ? "lg:flex-col lg:gap-1" : "justify-between"
            }`}
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-main)",
            }}
          >
            {(Object.keys(THEME_PALETTES) as ThemeKey[]).map((k) => {
              const item = THEME_PALETTES[k];
              const active = theme === k;
              return (
                <button
                  type="button"
                  key={k}
                  onClick={() => switchTheme(k)}
                  title={item.label}
                  className={`flex items-center justify-center gap-1.5 py-1 rounded text-[11px] font-medium transition-all duration-200 active:scale-95 cursor-pointer ${
                    sidebarCollapsed ? "lg:w-full lg:px-0 px-2 flex-1" : "flex-1 px-1.5"
                  }`}
                  style={
                    active
                      ? {
                          backgroundColor: "var(--bg-panel)",
                          color: "var(--ink-primary)",
                          boxShadow: "0 1px 2px rgba(20,20,19,0.08)",
                        }
                      : { color: "var(--ink-muted)" }
                  }
                >
                  <span
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{
                      backgroundColor: item.swatch,
                      boxShadow: "0 0 0 1px rgba(128,128,128,0.28)",
                    }}
                  />
                  <span
                    className={`whitespace-nowrap overflow-hidden transition-[max-width,opacity] duration-300 ${
                      sidebarCollapsed && !mobileMenuOpen
                        ? "lg:max-w-0 lg:opacity-0"
                        : "max-w-[48px] opacity-100"
                    }`}
                  >
                    {item.label}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </aside>

      {/* RIGHT MAIN AREA */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header
          className="sticky top-0 z-30 border-b"
          style={{
            backgroundColor: "var(--bg-topbar)",
            borderColor: "var(--border-main)",
            paddingTop: "env(safe-area-inset-top)",
          }}
        >
          <div className="max-w-[1280px] mx-auto px-3 sm:px-5 h-[46px] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="lg:hidden p-1.5 rounded-md border cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-main)",
                  color: "var(--ink-secondary)",
                }}
                aria-label="打开菜单"
              >
                <Menu className="w-4 h-4" />
              </button>
              <span className="font-semibold text-sm truncate">
                {NAV_ITEMS.find((n) => n.id === activeTab)?.label || "总览"}
              </span>
            </div>

            <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
              <button
                type="button"
                onClick={() =>
                  switchTheme(theme === "claude-dark" ? "claude-light" : "claude-dark")
                }
                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md border text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-main)",
                  color: "var(--ink-secondary)",
                }}
              >
                <span
                  className="w-2.5 h-2.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: pal.swatch,
                    boxShadow: "0 0 0 1px rgba(128,128,128,0.28)",
                  }}
                />
                <span>{pal.label}</span>
              </button>

              <button
                type="button"
                onClick={() => setCertModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md border text-xs font-medium cursor-pointer"
                style={
                  vm?.ok
                    ? {
                        backgroundColor: "var(--accent-soft)",
                        borderColor: "var(--accent-border)",
                        color: "var(--accent)",
                      }
                    : {
                        backgroundColor: "var(--down-soft)",
                        borderColor: "var(--down-color)",
                        color: "var(--down-color)",
                      }
                }
              >
                <KeyRound className="w-3.5 h-3.5 shrink-0" />
                <span>
                  {vm?.ok
                    ? daysLeft != null
                      ? `${device.model} · ${daysLeft}天`
                      : device.model
                    : "未连接"}
                </span>
              </button>

              <button
                type="button"
                disabled={refreshing}
                onClick={() => fetchStatus(false)}
                className="flex items-center gap-1 px-2 py-1 rounded-md border text-xs font-tech cursor-pointer disabled:opacity-50"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-main)",
                  color: "var(--ink-muted)",
                }}
                title="每 15 秒自动刷新"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`}
                  style={refreshing ? { color: "var(--accent)" } : undefined}
                />
                <span className="hidden sm:inline">{String(countdown).padStart(2, "0")}s</span>
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 max-w-[1280px] w-full mx-auto px-3 sm:px-5 py-3.5 pb-[calc(1rem+env(safe-area-inset-bottom))]">
          {/* ==================== TAB 1: OVERVIEW ==================== */}
          {activeTab === "overview" && (
            <div key="overview" className="space-y-3 animate-view-enter">
              <section className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
                {/* Left 7 cols: Compact Hero Card */}
                <div
                  className="xl:col-span-7 sekai-surface overflow-hidden flex flex-col justify-between animate-slide-up"
                  style={{ ["--delay" as string]: "0ms" }}
                >
                  <svg
                    viewBox="0 0 220 220"
                    fill="none"
                    aria-hidden="true"
                    className="hidden sm:block absolute -right-4 top-1/2 -translate-y-1/2 w-[186px] h-[186px] pointer-events-none select-none animate-art-in"
                  >
                    <circle
                      cx="110"
                      cy="110"
                      r="92"
                      stroke="var(--border-strong)"
                      strokeWidth="1"
                      strokeDasharray="4 6"
                    />
                    <circle
                      cx="110"
                      cy="110"
                      r="66"
                      stroke="var(--accent-border)"
                      strokeWidth="1.2"
                    />
                    <polygon
                      points="110,48 164,79 164,141 110,172 56,141 56,79"
                      stroke="var(--accent-border)"
                      strokeWidth="1.2"
                      fill="var(--accent-soft)"
                    />
                    <circle cx="110" cy="48" r="3.5" fill="var(--up-color)" />
                    <circle cx="110" cy="172" r="3.5" fill="var(--accent)" />
                  </svg>
                  <div
                    className="absolute inset-0 pointer-events-none"
                    style={{ background: "var(--hero-mask)" }}
                  />

                  <div className="relative z-10 p-4 sm:p-5 flex flex-col justify-between flex-1 gap-3.5">
                    <div className="flex items-start justify-between gap-2.5">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-hud text-xl sm:text-2xl font-bold tracking-tight leading-none">
                            {device.brand} {device.model}
                          </span>
                          <span
                            className="px-1.5 py-0.5 rounded font-hud text-[11px] font-semibold animate-pop"
                            style={{
                              backgroundColor: "var(--accent-soft)",
                              color: "var(--accent)",
                              border: "1px solid var(--accent-border)",
                            }}
                          >
                            {kb?.ok ? (kb.rkp ? "RKP" : "出厂") : "缺失"}
                          </span>
                          {device.android && (
                            <span
                              className="px-1.5 py-0.5 rounded font-tech text-[10.5px]"
                              style={{
                                backgroundColor: "var(--bg-chip)",
                                color: "var(--ink-secondary)",
                              }}
                            >
                              {device.android}
                            </span>
                          )}
                        </div>
                        <div
                          className="flex flex-wrap items-center gap-1.5 text-[11.5px]"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          <span className="font-tech" style={{ color: "var(--accent)" }}>
                            {startDt && expDt
                              ? `${fmtDate(startDt)} ~ ${fmtDate(expDt)}`
                              : kb?.ok
                              ? "长期有效"
                              : "未载入凭据"}
                          </span>
                          <span>·</span>
                          <span style={{ color: "var(--ink-primary)" }}>
                            {kb?.mfr || "—"} {kb?.certs ? `${kb.certs} 级链` : ""}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={handleReloadVm}
                        className="px-2.5 py-1 rounded-md border text-xs font-medium shrink-0 cursor-pointer"
                        style={{
                          backgroundColor: "var(--bg-panel)",
                          borderColor: "var(--border-main)",
                          color: "var(--ink-secondary)",
                        }}
                      >
                        重载
                      </button>
                    </div>

                    {/* Side-by-side even on phones for compact height */}
                    <div
                      className="grid grid-cols-2 gap-3.5 pt-3 border-t"
                      style={{ borderColor: "var(--border-main)" }}
                    >
                      <div className="flex flex-col justify-between min-w-0">
                        <div className="flex items-center justify-between gap-1.5 mb-0.5">
                          <span
                            className="text-[11.5px] font-medium"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            剩余天数
                          </span>
                          <span
                            className="font-tech text-[10px] font-semibold px-1.5 py-0.5 rounded truncate"
                            style={
                              daysLeft != null && daysLeft <= 3
                                ? {
                                    backgroundColor: "var(--warn-soft)",
                                    color: "var(--warn-color)",
                                  }
                                : {
                                    backgroundColor: "var(--accent-soft)",
                                    color: "var(--accent)",
                                  }
                            }
                          >
                            {crlState.text === "未核验" ? batchText(kb) : crlState.text}
                          </span>
                        </div>
                        <div className="flex items-baseline gap-1 my-0.5">
                          {animDays != null ? (
                            <>
                              <span className="font-hud text-3xl sm:text-[40px] font-bold tracking-tight leading-none">
                                {animDays}
                              </span>
                              <span
                                className="text-xs font-medium"
                                style={{ color: "var(--ink-muted)" }}
                              >
                                天
                              </span>
                            </>
                          ) : (
                            <span
                              className="font-hud text-2xl"
                              style={{ color: "var(--ink-faint)" }}
                            >
                              {kb?.ok ? "长期" : "—"}
                            </span>
                          )}
                        </div>
                        <div
                          className="flex flex-wrap items-center gap-1.5 font-tech text-[10.5px] mt-0.5"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          <span>{fmtShortDate(startDt)}</span>
                          <span style={{ color: "var(--border-strong)" }}>~</span>
                          <span>{fmtShortDate(expDt)}</span>
                        </div>
                      </div>

                      <div
                        className="border-l pl-3.5 flex flex-col justify-between min-w-0"
                        style={{ borderColor: "var(--border-main)" }}
                      >
                        <div className="flex items-center justify-between gap-1.5 mb-0.5">
                          <span
                            className="text-[11.5px] font-medium"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            累计签发
                          </span>
                          <span
                            className="font-tech text-[10px] px-1.5 py-0.5 rounded border truncate"
                            style={{
                              backgroundColor: "var(--bg-panel)",
                              borderColor: "var(--border-main)",
                              color: "var(--ink-secondary)",
                            }}
                          >
                            {vm?.allowlist && vm.allowlist > 0
                              ? `指定 ${vm.allowlist}`
                              : "全量"}
                          </span>
                        </div>
                        <div className="flex items-baseline gap-1 my-0.5">
                          <span className="font-hud text-3xl sm:text-[38px] font-bold tracking-tight leading-none">
                            {fmtNum(animSigns)}
                          </span>
                          <span
                            className="font-hud text-sm font-bold"
                            style={{ color: "var(--accent)" }}
                          >
                            次
                          </span>
                        </div>
                        <div
                          className="font-tech text-[10.5px] flex items-center justify-between gap-1.5 mt-0.5"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          <span className="truncate">
                            {lastSyncMs ? `${fmtClock(lastSyncMs).slice(0, 5)} 更新` : "等待"}
                          </span>
                          {lifePct !== null && (
                            <span
                              className="font-medium shrink-0"
                              style={{ color: "var(--ink-secondary)" }}
                            >
                              {lifePct.toFixed(0)}%
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  {lifePct !== null && (
                    <div
                      className="relative z-10 h-1 w-full"
                      style={{ backgroundColor: "var(--border-subtle)" }}
                    >
                      <div
                        className="h-full animate-bar-grow"
                        style={{
                          width: `${lifePct.toFixed(1)}%`,
                          backgroundColor: "var(--accent)",
                          ["--delay" as string]: "80ms",
                        }}
                      />
                    </div>
                  )}
                </div>

                {/* Right 5 cols: Compact 2x2 gap-px Metric Grid */}
                <div
                  className="xl:col-span-5 sekai-surface overflow-hidden grid grid-cols-2 gap-px animate-slide-up"
                  style={{
                    backgroundColor: "var(--border-main)",
                    ["--delay" as string]: "80ms",
                  }}
                >
                  <div
                    className="p-3 sm:p-3.5 flex flex-col justify-between transition-colors duration-200 hover:bg-[var(--bg-subtle)]"
                    style={{ backgroundColor: "var(--bg-panel)" }}
                  >
                    <div className="text-[11.5px] font-medium" style={{ color: "var(--ink-muted)" }}>
                      通信耗时
                    </div>
                    <div className="my-1.5">
                      <div className="flex items-baseline gap-1">
                        <span
                          className="font-hud text-xl sm:text-2xl font-bold leading-none"
                          style={{ color: "var(--accent)" }}
                        >
                          {rttParts.val}
                        </span>
                        {rttParts.unit && (
                          <span
                            className="font-tech text-[11px]"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            {rttParts.unit}
                          </span>
                        )}
                      </div>
                    </div>
                    <div
                      className="pt-2 border-t flex items-center justify-between text-[11px]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--ink-muted)" }}>内存</span>
                      <span className="font-tech font-medium">
                        {vm?.rss_kb ? `${(vm.rss_kb / 1024).toFixed(1)} MB` : "—"}
                      </span>
                    </div>
                  </div>

                  <div
                    className="p-3 sm:p-3.5 flex flex-col justify-between transition-colors duration-200 hover:bg-[var(--bg-subtle)]"
                    style={{ backgroundColor: "var(--bg-panel)" }}
                  >
                    <div className="text-[11.5px] font-medium" style={{ color: "var(--ink-muted)" }}>
                      放行次数
                    </div>
                    <div className="my-1.5">
                      <div className="flex items-baseline gap-1">
                        <span className="font-hud text-xl sm:text-2xl font-bold leading-none">
                          {fmtNum(animEc)}
                        </span>
                        <span
                          className="font-tech text-[11px]"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          次
                        </span>
                      </div>
                    </div>
                    <div
                      className="pt-2 border-t flex items-center justify-between text-[11px]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--ink-muted)" }}>触发</span>
                      <span
                        className="font-tech font-medium"
                        style={{ color: "var(--accent)" }}
                      >
                        {fmtNum(r2?.win_arms ?? 0)} 次
                      </span>
                    </div>
                  </div>

                  <div
                    className="p-3 sm:p-3.5 flex flex-col justify-between transition-colors duration-200 hover:bg-[var(--bg-subtle)]"
                    style={{ backgroundColor: "var(--bg-panel)" }}
                  >
                    <div className="text-[11.5px] font-medium" style={{ color: "var(--ink-muted)" }}>
                      兼容名单
                    </div>
                    <div className="my-1.5">
                      <div className="flex items-baseline gap-1">
                        <span className="font-hud text-xl sm:text-2xl font-bold leading-none">
                          {compatCount}
                        </span>
                        <span
                          className="font-tech text-[11px]"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          款
                        </span>
                      </div>
                    </div>
                    <div
                      className="pt-2 border-t flex items-center justify-between text-[11px]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--ink-muted)" }}>窗口</span>
                      <span className="font-tech font-medium">
                        {(r2?.window_ms ?? 2000) > 0 ? "2 秒" : "常驻"}
                      </span>
                    </div>
                  </div>

                  <div
                    className="p-3 sm:p-3.5 flex flex-col justify-between transition-colors duration-200 hover:bg-[var(--bg-subtle)]"
                    style={{ backgroundColor: "var(--bg-panel)" }}
                  >
                    <div className="text-[11.5px] font-medium" style={{ color: "var(--ink-muted)" }}>
                      补丁日期
                    </div>
                    <div className="my-1.5">
                      <div className="font-hud text-xl sm:text-2xl font-bold leading-none">
                        {flags?.security_patch ? flags.security_patch.slice(0, 7) : "—"}
                      </div>
                    </div>
                    <div
                      className="pt-2 border-t flex items-center justify-between text-[11px]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--ink-muted)" }}>状态</span>
                      <span
                        className="font-tech font-medium"
                        style={{
                          color: patchValid ? "var(--up-color)" : "var(--down-color)",
                        }}
                      >
                        {patchValid ? "有效" : "已过期"}
                      </span>
                    </div>
                  </div>
                </div>
              </section>

              {/* Compact 2x2 / 4x1 Strategy Cards with PJSK grid-in + hover-lift */}
              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "140ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">状态概览</h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => setCertModalOpen(true)}
                    className="inline-flex items-center gap-1 text-xs font-medium cursor-pointer"
                    style={{ color: "var(--accent)" }}
                  >
                    <span>证书链详情</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="p-3 grid grid-cols-2 xl:grid-cols-4 gap-2.5">
                  {[
                    {
                      title: "凭据",
                      tag: kb?.ok ? (kb.rkp ? "RKP" : "出厂") : "缺失",
                      l1: kb?.ok ? `${kb.mfr || "—"} · ${kb.certs} 级` : "未载入",
                      l2: `${vbText(kb?.vb_state)} · ${crlState.text}`,
                      tab: "credentials" as NavTab,
                      active: true,
                    },
                    {
                      title: "名单",
                      tag: r2?.loaded ? "已启用" : "关闭",
                      l1: `兼容 ${compatCount} 款`,
                      l2: `${(r2?.window_ms ?? 2000) > 0 ? "2 秒窗口" : "常驻"} · ${
                        r2?.autoload ? "自启" : "手动"
                      }`,
                      tab: "apps" as NavTab,
                      active: false,
                    },
                    {
                      title: "自动签发",
                      tag: ar?.enabled ? `提前 ${ar.days ?? 2} 天` : "关闭",
                      l1: ar?.enabled
                        ? ar.last_msg || "每 6 小时检查"
                        : vm?.rkp_pass
                        ? "直连硬件"
                        : "手动签发",
                      l2: ar?.enabled && ar.last_check ? `检查 ${fmtEpoch(ar.last_check)}` : "签发与切换",
                      tab: "credentials" as NavTab,
                      active: false,
                    },
                    {
                      title: "系统选项",
                      tag: flags?.sb_passthrough
                        ? "SB 直通"
                        : flags?.hide_strongbox
                        ? "隐藏 SB"
                        : "默认",
                      l1: flags?.security_patch || "—",
                      l2: `StrongBox ${
                        flags?.sb_passthrough
                          ? "真硬件直通"
                          : flags?.hide_strongbox
                          ? "已隐藏"
                          : "显示"
                      }`,
                      tab: "settings" as NavTab,
                      active: false,
                    },
                  ].map((c, idx) => (
                    <button
                      key={c.title}
                      type="button"
                      onClick={() => selectTab(c.tab)}
                      className="text-left p-3 rounded-lg border cursor-pointer hover-lift animate-grid-in"
                      style={{
                        backgroundColor: c.active ? "var(--bg-panel)" : "var(--bg-subtle)",
                        borderColor: c.active ? "var(--accent)" : "var(--border-main)",
                        ["--delay" as string]: `${160 + idx * 45}ms`,
                      }}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="font-semibold text-[13px]">{c.title}</span>
                        <span
                          className="font-tech text-[10.5px] shrink-0"
                          style={{ color: c.active ? "var(--accent)" : "var(--ink-muted)" }}
                        >
                          {c.tag}
                        </span>
                      </div>
                      <div
                        className="text-xs mt-1 truncate"
                        style={{ color: "var(--ink-secondary)" }}
                      >
                        {c.l1}
                      </div>
                      <div
                        className="text-[10.5px] mt-0.5 truncate"
                        style={{ color: "var(--ink-muted)" }}
                      >
                        {c.l2}
                      </div>
                    </button>
                  ))}
                </div>

                <div
                  className="px-4 py-2 border-t flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px]"
                  style={{
                    borderColor: "var(--border-subtle)",
                    color: "var(--ink-muted)",
                  }}
                >
                  <span>
                    {device.brand} {device.model}
                  </span>
                  {flags?.security_patch && <span>补丁 {flags.security_patch}</span>}
                  <span className="font-code">{serialShort}</span>
                </div>
              </section>
            </div>
          )}

          {/* ==================== TAB 2: CREDENTIALS ==================== */}
          {activeTab === "credentials" && (
            <div key="credentials" className="space-y-3 animate-view-enter">
              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "0ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">当前凭据</h2>
                  </div>
                  <span
                    className="px-2 py-0.5 rounded text-[11px] font-medium"
                    style={
                      kb?.ok
                        ? kb.approval === "APPROVED" || !kb.rkp
                          ? { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                          : { backgroundColor: "var(--accent-soft)", color: "var(--accent)" }
                        : { backgroundColor: "var(--down-soft)", color: "var(--down-color)" }
                    }
                  >
                    {batchText(kb)}
                  </span>
                </div>

                <div
                  className="grid grid-cols-2 sm:grid-cols-4 gap-px border-b"
                  style={{
                    backgroundColor: "var(--border-subtle)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  <div className="p-3" style={{ backgroundColor: "var(--bg-panel)" }}>
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      厂商与链长
                    </div>
                    <div className="text-[13px] font-semibold mt-0.5">
                      {kb?.ok ? `${kb.mfr || "—"} · ${kb.certs} 级` : "—"}
                    </div>
                  </div>
                  <div className="p-3" style={{ backgroundColor: "var(--bg-panel)" }}>
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      启动态
                    </div>
                    <div className="text-[13px] font-semibold mt-0.5">
                      {vbText(kb?.vb_state)}
                    </div>
                  </div>
                  <div className="p-3" style={{ backgroundColor: "var(--bg-panel)" }}>
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      到期时间
                    </div>
                    <div className="font-tech text-[13px] font-semibold mt-0.5">
                      {expDt
                        ? `${fmtDate(expDt)}${daysLeft != null ? ` (${daysLeft}天)` : ""}`
                        : kb?.ok
                        ? "长期"
                        : "—"}
                    </div>
                  </div>
                  <div className="p-3" style={{ backgroundColor: "var(--bg-panel)" }}>
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      吊销状态
                    </div>
                    <div className="text-[13px] font-semibold mt-0.5">{crlState.text}</div>
                  </div>
                </div>

                <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
                  <div className="min-w-0">
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      序列号
                    </div>
                    <div className="font-code text-xs break-all mt-0.5">
                      {kb?.serial || "—"}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={handleCopySerial}
                      className="px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer"
                      style={{
                        backgroundColor: "var(--bg-panel)",
                        borderColor: "var(--border-main)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      {copied ? "已复制" : "复制"}
                    </button>
                    <button
                      type="button"
                      disabled={crlState.busy}
                      onClick={handleCheckCrl}
                      className="px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                      style={{
                        backgroundColor: "var(--accent-soft)",
                        borderColor: "var(--accent-border)",
                        color: "var(--accent)",
                      }}
                    >
                      {crlState.busy ? "核验中…" : "核验吊销"}
                    </button>
                  </div>
                </div>
              </section>

              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "60ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">签发新凭据</h2>
                  </div>
                  <span
                    className="px-2 py-0.5 rounded text-[11px] font-medium"
                    style={
                      vm?.rkp_pass
                        ? { backgroundColor: "var(--warn-soft)", color: "var(--warn-color)" }
                        : { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                    }
                  >
                    {vm?.rkp_pass ? "直连硬件" : "本地签发"}
                  </span>
                </div>

                <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                  {/* Auto-renew toggle + threshold */}
                  <div className="px-4 py-2.5 space-y-2" style={{ borderColor: "var(--border-subtle)" }}>
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium">到期自动签发</div>
                        <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                          剩余不足 {ar?.days ?? 2} 天时自动签发并热更新，12 小时冷却防频繁请求
                        </div>
                      </div>
                      <ToggleSwitch
                        checked={!!ar?.enabled}
                        disabled={!!busyToggle.ar}
                        label="到期自动签发"
                        onClick={() => handleSetAutoRenew(!ar?.enabled, ar?.days ?? 2)}
                      />
                    </div>

                    <div className="accordion-content" data-open={ar?.enabled ? "true" : "false"}>
                      <div className="accordion-inner">
                        <div
                          className="pt-2 border-t space-y-2"
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                                提前
                              </span>
                              {[1, 2, 3, 5].map((d) => {
                                const on = (ar?.days ?? 2) === d;
                                return (
                                  <button
                                    key={d}
                                    type="button"
                                    disabled={!!busyToggle.ar}
                                    onClick={() => handleSetAutoRenew(true, d)}
                                    className="px-2 py-0.5 rounded border text-[11px] font-tech font-medium cursor-pointer disabled:opacity-50"
                                    style={
                                      on
                                        ? {
                                            backgroundColor: "var(--accent-soft)",
                                            borderColor: "var(--accent-border)",
                                            color: "var(--accent)",
                                          }
                                        : {
                                            backgroundColor: "var(--bg-subtle)",
                                            borderColor: "var(--border-main)",
                                            color: "var(--ink-muted)",
                                          }
                                    }
                                  >
                                    {d} 天
                                  </button>
                                );
                              })}
                            </div>

                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={arChecking}
                                onClick={handleCheckAutoRenew}
                                className="px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                style={{
                                  backgroundColor: "var(--bg-panel)",
                                  borderColor: "var(--border-main)",
                                  color: "var(--ink-secondary)",
                                }}
                              >
                                {arChecking ? "检查中…" : "立即检查"}
                              </button>
                              <button
                                type="button"
                                onClick={handleToggleArLog}
                                className="px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer"
                                style={{
                                  backgroundColor: "var(--bg-panel)",
                                  borderColor: "var(--border-main)",
                                  color: "var(--ink-muted)",
                                }}
                              >
                                {arLogOpen ? "收起" : "记录"}
                              </button>
                            </div>
                          </div>

                          <div
                            className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            <span>
                              {ar?.last_msg || (ar?.daemon ? "后台待命" : "等待启动")}
                            </span>
                            <span className="font-tech">
                              {ar?.last_check ? `检查 ${fmtEpoch(ar.last_check)}` : ""}
                              {ar?.last_ok ? ` · 续签 ${fmtEpoch(ar.last_ok)}` : ""}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Direct passthrough toggle */}
                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium">直连硬件通道</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        跳过本地代理，直接经硬件请求签发
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={!!flags?.rkp_passthrough}
                      disabled={!!busyToggle.pass}
                      label="直连硬件通道"
                      onClick={() => {
                        const next = !flags?.rkp_passthrough;
                        handleToggle(
                          "pass",
                          next,
                          ["set-rkp-pass", next ? "1" : "0"],
                          "已开启硬件直连",
                          "已切回本地签发"
                        );
                      }}
                    />
                  </div>
                </div>

                <div
                  className="px-4 py-2.5 border-t flex flex-wrap gap-2"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  <button
                    type="button"
                    disabled={rkpBusy}
                    onClick={() => handleRunRkp(false)}
                    className="px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--accent)",
                      color: "var(--accent-contrast)",
                    }}
                  >
                    {rkpBusy ? "签发中…" : "立即签发"}
                  </button>
                  <button
                    type="button"
                    disabled={rkpBusy}
                    onClick={() => handleRunRkp(true)}
                    className="px-3 py-1.5 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--bg-panel)",
                      borderColor: "var(--border-main)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    Google 节点签发
                  </button>
                </div>

                <div className="accordion-content" data-open={arLogOpen ? "true" : "false"}>
                  <div className="accordion-inner">
                    <pre
                      className="m-0 px-4 py-2.5 border-t text-[11px] leading-relaxed whitespace-pre-wrap break-all max-h-40 overflow-auto"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-subtle)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      {arLogText}
                    </pre>
                  </div>
                </div>

                <div className="accordion-content" data-open={rkpLog !== null ? "true" : "false"}>
                  <div className="accordion-inner">
                    {rkpLog !== null && (
                      <pre
                        className="m-0 px-4 py-2.5 border-t text-[11px] leading-relaxed whitespace-pre-wrap break-all max-h-48 overflow-auto"
                        style={{
                          backgroundColor: "var(--bg-subtle)",
                          borderColor: "var(--border-subtle)",
                          color: "var(--ink-secondary)",
                        }}
                      >
                        {rkpLog}
                      </pre>
                    )}
                  </div>
                </div>
              </section>

              {(() => {
                const sbKb = status?.sb_keybox;
                const sbOk = Boolean(sbKb?.ok);
                const sbHw = status?.sb_hw_chain;
                const sbHwOk = Boolean(sbHw?.ok);
                const sbHwExpDt = parseAsn(sbHw?.not_after);
                const sbHwDays = sbHwExpDt
                  ? Math.max(0, Math.ceil((sbHwExpDt.getTime() - Date.now()) / 86400000))
                  : null;
                const sbExpDt = parseAsn(sbKb?.not_after);
                const sbDays = sbExpDt
                  ? Math.max(0, Math.ceil((sbExpDt.getTime() - Date.now()) / 86400000))
                  : null;
                const sbToneStyle =
                  sbCrlState.tone === "ok"
                    ? { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                    : sbCrlState.tone === "err"
                    ? { backgroundColor: "var(--down-soft)", color: "var(--down-color)" }
                    : sbCrlState.tone === "warn"
                    ? { backgroundColor: "var(--warn-soft)", color: "var(--warn-color)" }
                    : { backgroundColor: "var(--bg-chip)", color: "var(--ink-muted)" };
                return (
                  <section
                    className="sekai-surface overflow-hidden animate-slide-up"
                    style={{ ["--delay" as string]: "90ms" }}
                  >
                    <div
                      className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-1 h-3.5 rounded-full shrink-0"
                          style={{ backgroundColor: "var(--secondary)" }}
                        />
                        <h2 className="text-[13px] font-semibold">StrongBox 独立凭据</h2>
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                          style={
                            flags?.sb_passthrough
                              ? { backgroundColor: "var(--warn-soft)", color: "var(--warn-color)" }
                              : sbOk && vm?.sb_ec_ca
                              ? { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                              : flags?.hide_strongbox
                              ? { backgroundColor: "var(--bg-chip)", color: "var(--ink-secondary)" }
                              : { backgroundColor: "var(--bg-chip)", color: "var(--ink-muted)" }
                          }
                        >
                          {flags?.sb_passthrough
                            ? "真硬件直通"
                            : sbOk && vm?.sb_ec_ca
                            ? "已加载"
                            : flags?.hide_strongbox
                            ? "已回落纯 TEE"
                            : "未配置"}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {sbOk && (
                          <>
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                              style={sbToneStyle}
                            >
                              {sbCrlState.text}
                            </span>
                            <button
                              type="button"
                              disabled={sbCrlState.busy}
                              onClick={handleCheckSbCrl}
                              className="px-2 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                              style={{
                                backgroundColor: "var(--bg-panel)",
                                borderColor: "var(--border-main)",
                                color: "var(--ink-secondary)",
                              }}
                            >
                              {sbCrlState.busy ? "核验中…" : "核验吊销"}
                            </button>
                            <button
                              type="button"
                              disabled={sbClearing}
                              onClick={handleClearSbKeybox}
                              className="px-2 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                              style={{
                                backgroundColor: "var(--bg-panel)",
                                borderColor: "var(--border-main)",
                                color: "var(--down-color)",
                              }}
                            >
                              {sbClearing ? "清空中…" : "清空"}
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="px-4 py-2.5 text-xs">
                      {sbOk ? (
                        <div className="space-y-1">
                          <div
                            className="flex flex-wrap items-center gap-x-2 gap-y-0.5"
                            style={{ color: "var(--ink-primary)" }}
                          >
                            <span className="font-semibold">
                              {sbKb?.rkp ? sbKb.mfr || "在线" : "出厂凭据"}
                            </span>
                            <span style={{ color: "var(--ink-muted)" }}>·</span>
                            <span>{batchText(sbKb)}</span>
                            <span style={{ color: "var(--ink-muted)" }}>·</span>
                            <span>{vbText(sbKb?.vb_state)}</span>
                            {sbDays !== null && (
                              <>
                                <span style={{ color: "var(--ink-muted)" }}>·</span>
                                <span
                                  className="font-tech font-semibold"
                                  style={{
                                    color:
                                      sbDays <= 2
                                        ? "var(--down-color)"
                                        : sbDays <= 5
                                        ? "var(--warn-color)"
                                        : "var(--up-color)",
                                  }}
                                >
                                  剩 {sbDays} 天
                                </span>
                                <span style={{ color: "var(--ink-muted)" }}>
                                  （至 {fmtDate(sbExpDt)}）
                                </span>
                              </>
                            )}
                          </div>
                          <div
                            className="font-code text-[11px] break-all"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            {sbKb?.serial || "—"}
                            {sbKb?.build_date ? ` · 编译 ${fmtBuildDate(sbKb.build_date)}` : ""}
                          </div>
                          {flags?.sb_passthrough && (
                            <div
                              className="text-[11px] pt-0.5"
                              style={{ color: "var(--warn-color)" }}
                            >
                              当前已开启真硬件直通，本地 StrongBox 凭据已暂停（关闭直通即自动恢复）
                            </div>
                          )}
                          {flags?.hide_strongbox && (
                            <div
                              className="text-[11px] pt-0.5"
                              style={{ color: "var(--warn-color)" }}
                            >
                              当前已开启隐藏 StrongBox，停用并重启后应用层可见
                            </div>
                          )}
                        </div>
                      ) : (
                        <div style={{ color: "var(--ink-muted)" }}>
                          {flags?.hide_strongbox
                            ? "已启用 StrongBox 隐藏保护并回落纯 TEE 模式（重启后四项完全隐藏）；如导入新凭据点「设为 SB」可自动恢复。"
                            : "未加载独立 StrongBox 凭据；可从下方本地文件点「设为 SB」一键指定。"}
                        </div>
                      )}
                    </div>

                    <div
                      className="px-4 py-2.5 border-t flex items-center justify-between gap-3"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-subtle)",
                      }}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium">到期与吊销自动降级</div>
                        <div
                          className="text-[11px] mt-0.5 break-words"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          {ar?.sb_last_msg
                            ? `${ar.sb_last_msg}${
                                ar.sb_last_check ? ` · ${fmtEpoch(ar.sb_last_check)}` : ""
                              }`
                            : "每 6 小时查到期与 CRL：失效自动切备份，无备份时自动隐藏回落纯 TEE"}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={sbGuardChecking}
                          onClick={handleRunSbHealthCheck}
                          className="px-2 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                          style={{
                            backgroundColor: "var(--bg-panel)",
                            borderColor: "var(--border-main)",
                            color: "var(--ink-secondary)",
                          }}
                        >
                          {sbGuardChecking ? "巡检中…" : "立即巡检"}
                        </button>
                        <ToggleSwitch
                          checked={ar?.sb_guard !== false}
                          disabled={!!busyToggle.sbg}
                          label="StrongBox 到期与吊销自动降级"
                          onClick={() => handleToggleSbGuard(!(ar?.sb_guard !== false))}
                        />
                      </div>
                    </div>

                    {/* Hardware StrongBox RKP Issuance & Passthrough (Caution Panel) */}
                    <div
                      className="border-t divide-y"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <div
                        className="px-4 py-2.5"
                        style={{
                          backgroundColor: "var(--warn-soft)",
                          borderLeft: "3px solid var(--warn-color)",
                        }}
                      >
                        <div
                          className="text-[11.5px] font-semibold"
                          style={{ color: "var(--warn-color)" }}
                        >
                          本机硬件 StrongBox（谨慎使用 · 可能导致掉 STRONG）
                        </div>
                        <div
                          className="text-[11px] mt-0.5 leading-relaxed"
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          本机安全芯片生成的 StrongBox 私钥锁在硬件内，无法导出为 keybox.xml；签发仅输出只读证书链。若开启下方「StrongBox 真硬件直通」，应用将直接验证本机真实解锁态（orange），极易导致 Play Integrity 掉 STRONG，日常请保持关闭。
                        </div>
                      </div>

                      <div
                        className="px-4 py-2.5 flex items-center justify-between gap-3"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-medium">本机硬件签发 StrongBox 链</div>
                          {sbHwOk ? (
                            <div className="space-y-0.5 mt-0.5">
                              <div
                                className="text-[11px] flex flex-wrap items-center gap-x-1.5"
                                style={{ color: "var(--ink-secondary)" }}
                              >
                                <span>{sbHw?.mfr || "本机硬件"}</span>
                                <span>·</span>
                                <span>{batchText(sbHw)}</span>
                                <span>·</span>
                                <span>{vbText(sbHw?.vb_state)}</span>
                                {sbHwDays !== null && (
                                  <>
                                    <span>·</span>
                                    <span className="font-tech">
                                      剩 {sbHwDays} 天（至 {fmtDate(sbHwExpDt)}）
                                    </span>
                                  </>
                                )}
                              </div>
                              <div
                                className="font-code text-[10.5px] break-all"
                                style={{ color: "var(--ink-muted)" }}
                              >
                                {sbHw?.serial || "—"} · 已导出 Download/vtee_strongbox_hw_chain.pem
                              </div>
                            </div>
                          ) : (
                            <div
                              className="text-[11px] mt-0.5"
                              style={{ color: "var(--ink-muted)" }}
                            >
                              临时放行通道向 Google 签发本机芯片链并导出 PEM（不改动当前凭据，不影响 STRONG）
                            </div>
                          )}
                        </div>
                        <button
                          type="button"
                          disabled={sbCertBusy || !!flags?.hide_strongbox}
                          onClick={handleRunSbRkpCertify}
                          className="px-2.5 py-1 rounded-md border text-[11px] font-medium shrink-0 cursor-pointer disabled:opacity-50"
                          style={{
                            backgroundColor: "var(--bg-panel)",
                            borderColor: "var(--border-main)",
                            color: "var(--ink-secondary)",
                          }}
                        >
                          {sbCertBusy ? "签发中…" : "签发硬件链"}
                        </button>
                      </div>

                      <div
                        className="px-4 py-2.5 space-y-2"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <div className="flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <div className="text-xs font-medium">StrongBox 真硬件直通</div>
                            <div
                              className="text-[11px] mt-0.5"
                              style={{
                                color: flags?.sb_passthrough
                                  ? "var(--warn-color)"
                                  : "var(--ink-muted)",
                              }}
                            >
                              {flags?.sb_passthrough
                                ? "已开启：StrongBox 签名直通本机芯片（解锁态 orange，可能掉 STRONG；首次升级需重启一次）"
                                : "跳过本地托管凭据，由本机安全芯片直接响应 StrongBox 签名（与隐藏互斥）"}
                            </div>
                          </div>
                          <ToggleSwitch
                            checked={!!flags?.sb_passthrough}
                            disabled={!!busyToggle.sbpass}
                            label="StrongBox 真硬件直通"
                            onClick={() => {
                              if (flags?.sb_passthrough) {
                                handleToggleSbPassthrough(false);
                              } else {
                                setSbPassConfirm((v) => !v);
                              }
                            }}
                          />
                        </div>

                        <div
                          className="accordion-content"
                          data-open={sbPassConfirm && !flags?.sb_passthrough ? "true" : "false"}
                        >
                          <div className="accordion-inner">
                            <div
                              className="mt-1 p-2.5 rounded-md border space-y-2"
                              style={{
                                backgroundColor: "var(--warn-soft)",
                                borderColor: "var(--warn-color)",
                              }}
                            >
                              <div
                                className="text-[11.5px] font-medium leading-snug"
                                style={{ color: "var(--warn-color)" }}
                              >
                                开启后应用将直接收到本机芯片的真实解锁态（orange）证书链，可能导致 Play Integrity 掉 STRONG。确定继续？
                              </div>
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  disabled={!!busyToggle.sbpass}
                                  onClick={() => handleToggleSbPassthrough(true)}
                                  className="px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                  style={{
                                    backgroundColor: "var(--warn-color)",
                                    color: "#ffffff",
                                  }}
                                >
                                  确认开启（可能掉 STRONG）
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setSbPassConfirm(false)}
                                  className="px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer"
                                  style={{
                                    backgroundColor: "var(--bg-panel)",
                                    borderColor: "var(--border-main)",
                                    color: "var(--ink-secondary)",
                                  }}
                                >
                                  取消
                                </button>
                              </div>
                            </div>
                          </div>
                        </div>
                      </div>

                      <div
                        className="accordion-content"
                        data-open={sbCertLog !== null ? "true" : "false"}
                      >
                        <div className="accordion-inner">
                          {sbCertLog !== null && (
                            <pre
                              className="m-0 px-4 py-2.5 text-[11px] leading-relaxed whitespace-pre-wrap break-all max-h-48 overflow-auto"
                              style={{
                                backgroundColor: "var(--bg-subtle)",
                                color: "var(--ink-secondary)",
                              }}
                            >
                              {sbCertLog}
                            </pre>
                          )}
                        </div>
                      </div>
                    </div>
                  </section>
                );
              })()}

              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "140ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">本地文件</h2>
                  </div>
                  <button
                    type="button"
                    disabled={kbLoading}
                    onClick={() => loadKeyboxes(true)}
                    className="px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--bg-panel)",
                      borderColor: "var(--border-main)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    {kbLoading ? "扫描中…" : "重新扫描"}
                  </button>
                </div>

                <div>
                  {kbLoading && keyboxes === null ? (
                    <div className="p-4 space-y-2">
                      <div className="h-9 rounded-md claude-skeleton" />
                      <div className="h-9 rounded-md claude-skeleton" />
                    </div>
                  ) : !keyboxes || keyboxes.length === 0 ? (
                    <div
                      className="px-4 py-5 text-xs text-center"
                      style={{ color: "var(--ink-muted)" }}
                    >
                      未发现可用凭据文件
                    </div>
                  ) : (
                    keyboxes.map((item) => {
                      const info = item.info;
                      const exp = fmtDate(parseAsn(info?.not_after));
                      const isTee = Boolean(item.active);
                      const isSb = Boolean(item.sb_active);
                      const rowBg = isTee
                        ? "var(--up-soft)"
                        : isSb
                        ? "rgba(106, 155, 204, 0.12)"
                        : undefined;
                      const rowBorder = isTee
                        ? "3px solid var(--up-color)"
                        : isSb
                        ? "3px solid var(--secondary)"
                        : undefined;
                      return (
                        <div
                          key={item.path}
                          className="px-4 py-2.5 border-b last:border-b-0 flex items-start justify-between gap-2.5 row-hover"
                          style={{
                            borderColor: "var(--border-subtle)",
                            backgroundColor: rowBg,
                            borderLeft: rowBorder,
                          }}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-code text-xs font-semibold break-all">
                                {item.name}
                              </span>
                              {info?.level && (
                                <span
                                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                                  style={
                                    info.level === "StrongBox"
                                      ? {
                                          backgroundColor: "rgba(106, 155, 204, 0.14)",
                                          color: "var(--secondary)",
                                        }
                                      : {
                                          backgroundColor: "var(--bg-chip)",
                                          color: "var(--ink-secondary)",
                                        }
                                  }
                                >
                                  {info.level}
                                </span>
                              )}
                              {isTee && (
                                <span
                                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                                  style={{
                                    backgroundColor: "var(--bg-panel)",
                                    color: "var(--up-color)",
                                  }}
                                >
                                  TEE 使用中
                                </span>
                              )}
                              {isSb && (
                                <span
                                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                                  style={{
                                    backgroundColor: "var(--bg-panel)",
                                    color: "var(--secondary)",
                                  }}
                                >
                                  SB 使用中
                                </span>
                              )}
                            </div>
                            <div
                              className="text-[11.5px] mt-0.5"
                              style={{ color: "var(--ink-secondary)" }}
                            >
                              {info?.rkp
                                ? `${info.mfr || "在线"} · ${batchText(info)} · ${vbText(
                                    info.vb_state
                                  )} · 至 ${exp}`
                                : `出厂凭据 · 至 ${exp}`}
                            </div>
                            <div
                              className="font-code text-[10.5px] mt-0.5 break-all"
                              style={{ color: "var(--ink-faint)" }}
                            >
                              {item.path}
                            </div>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {!isTee && info?.level !== "StrongBox" && (
                              <button
                                type="button"
                                disabled={kbSwitching === item.path}
                                onClick={() => handleUseKeybox(item)}
                                className="px-2 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                style={{
                                  backgroundColor: "var(--accent)",
                                  color: "var(--accent-contrast)",
                                }}
                              >
                                {kbSwitching === item.path ? "…" : "设为 TEE"}
                              </button>
                            )}
                            {!isSb && info?.level !== "TEE" && (
                              <button
                                type="button"
                                disabled={sbSwitching === item.path}
                                onClick={() => handleUseSbKeybox(item)}
                                className="px-2 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                style={{
                                  backgroundColor: "var(--bg-panel)",
                                  borderColor: "var(--border-main)",
                                  color: "var(--secondary)",
                                }}
                              >
                                {sbSwitching === item.path ? "…" : "设为 SB"}
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </section>
            </div>
          )}

          {/* ==================== TAB 3: APPS ==================== */}
          {activeTab === "apps" && (
            <div key="apps" className="space-y-3 animate-view-enter">
              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "0ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">应用名单</h2>
                  </div>
                  <button
                    type="button"
                    disabled={appsLoading}
                    onClick={() => loadApps(true)}
                    className="px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--bg-panel)",
                      borderColor: "var(--border-main)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    {appsLoading ? "加载中…" : "刷新"}
                  </button>
                </div>

                <div className="p-3.5 space-y-2.5">
                  <div
                    className="grid grid-cols-2 p-0.5 rounded-lg border gap-1"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      borderColor: "var(--border-main)",
                    }}
                  >
                    {(
                      [
                        { id: "r2", label: "兼容名单" },
                        { id: "al", label: "接管范围" },
                      ] as { id: ScopeMode; label: string }[]
                    ).map((m) => {
                      const on = scopeMode === m.id;
                      return (
                        <button
                          type="button"
                          key={m.id}
                          onClick={() => {
                            setScopeMode(m.id);
                            const nextSet = m.id === "r2" ? r2Set : alSet;
                            if (filterKey === "sel" && nextSet.size === 0) setFilterKey("det");
                            setLimit(40);
                          }}
                          className="py-1.5 rounded-md text-xs font-medium cursor-pointer"
                          style={
                            on
                              ? {
                                  backgroundColor: "var(--accent)",
                                  color: "var(--accent-contrast)",
                                }
                              : { color: "var(--ink-muted)" }
                          }
                        >
                          {m.label}
                        </button>
                      );
                    })}
                  </div>

                  <div
                    className="px-2.5 py-1.5 rounded-md border text-[11.5px] leading-snug"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      borderColor: "var(--border-subtle)",
                      color: "var(--ink-muted)",
                    }}
                  >
                    {scopeMode === "r2"
                      ? "仅勾选需要本地验签兼容的应用，保存即生效。避开银行与游戏。"
                      : "留空时覆盖全部应用；勾选后仅所选应用使用自定义凭据。"}
                  </div>

                  <div className="relative">
                    <Search
                      className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                      style={{ color: "var(--ink-faint)" }}
                    />
                    <input
                      type="text"
                      value={queryInput}
                      onChange={(e) => setQueryInput(e.target.value)}
                      placeholder="搜索包名或 UID…"
                      className="w-full pl-8 pr-3 py-1.5 rounded-md border text-xs font-code"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-main)",
                        color: "var(--ink-primary)",
                      }}
                    />
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {(
                      [
                        { id: "sel", label: `已选 (${activeSet.size})` },
                        { id: "det", label: "检测工具" },
                        { id: "all", label: `全部 (${apps?.length ?? 0})` },
                      ] as { id: FilterKey; label: string }[]
                    ).map((c) => {
                      const on = filterKey === c.id && !query;
                      return (
                        <button
                          type="button"
                          key={c.id}
                          onClick={() => {
                            setQueryInput("");
                            setQuery("");
                            setFilterKey(c.id);
                            setLimit(40);
                          }}
                          className="px-2.5 py-1 rounded-md border text-[11.5px] font-medium cursor-pointer"
                          style={
                            on
                              ? {
                                  backgroundColor: "var(--accent-soft)",
                                  borderColor: "var(--accent-border)",
                                  color: "var(--accent)",
                                }
                              : {
                                  backgroundColor: "var(--bg-subtle)",
                                  borderColor: "var(--border-main)",
                                  color: "var(--ink-muted)",
                                }
                          }
                        >
                          {c.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div
                  className="px-3.5 py-2.5 border-t flex flex-wrap items-center gap-2"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  <button
                    type="button"
                    disabled={savingScope}
                    onClick={() => handleSaveScope(false)}
                    className="px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--accent)",
                      color: "var(--accent-contrast)",
                    }}
                  >
                    {savingScope ? "保存中…" : scopeDirty ? "保存更改 *" : "保存更改"}
                  </button>
                  {scopeMode === "al" && (
                    <button
                      type="button"
                      disabled={savingScope}
                      onClick={() => handleSaveScope(true)}
                      className="px-2.5 py-1.5 rounded-md border text-xs font-medium cursor-pointer disabled:opacity-50"
                      style={{
                        backgroundColor: "var(--bg-panel)",
                        borderColor: "var(--border-main)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      恢复全量
                    </button>
                  )}
                </div>
              </section>

              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "60ms" }}
              >
                <div
                  className="px-3.5 py-2 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="text-xs font-semibold">应用列表</span>
                  <span
                    className="font-code text-[11px]"
                    style={{ color: "var(--ink-muted)" }}
                  >
                    {visibleApps.length} / {filteredApps.length}
                  </span>
                </div>

                <div>
                  {appsLoading && apps === null ? (
                    <div className="p-3.5 space-y-2">
                      <div className="h-8 rounded-md claude-skeleton" />
                      <div className="h-8 rounded-md claude-skeleton" />
                      <div className="h-8 rounded-md claude-skeleton" />
                    </div>
                  ) : visibleApps.length === 0 ? (
                    <div
                      className="px-4 py-6 text-xs text-center"
                      style={{ color: "var(--ink-muted)" }}
                    >
                      没有匹配的应用
                    </div>
                  ) : (
                    visibleApps.map((entry) => (
                      <AppRow
                        key={entry.pkg}
                        entry={entry}
                        checked={activeSet.has(entry.pkg)}
                        mode={scopeMode}
                        onToggle={handleToggleApp}
                      />
                    ))
                  )}
                </div>

                {filteredApps.length > visibleApps.length && (
                  <div
                    className="p-2.5 border-t"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      borderColor: "var(--border-subtle)",
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => setLimit((n) => n + 60)}
                      className="w-full py-1.5 rounded-md border text-xs font-medium cursor-pointer"
                      style={{
                        backgroundColor: "var(--bg-panel)",
                        borderColor: "var(--border-main)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      加载更多（剩余 {filteredApps.length - visibleApps.length}）
                    </button>
                  </div>
                )}
              </section>
            </div>
          )}

          {/* ==================== TAB 4: SETTINGS ==================== */}
          {activeTab === "settings" && (
            <div key="settings" className="space-y-3 animate-view-enter">
              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "0ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">补丁日期</h2>
                  </div>
                  <span
                    className="px-2 py-0.5 rounded text-[11px] font-medium"
                    style={
                      patchValid
                        ? { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                        : { backgroundColor: "var(--down-soft)", color: "var(--down-color)" }
                    }
                  >
                    {patchValid ? "有效" : "已过期"}
                  </span>
                </div>

                <div className="p-3.5 space-y-2">
                  <div className="text-[11.5px]" style={{ color: "var(--ink-muted)" }}>
                    需在 12 个月内；请勿低于系统当前补丁日期。
                  </div>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={patchInput}
                      onChange={(e) => setPatchInput(e.target.value)}
                      placeholder="YYYY-MM-DD"
                      className="flex-1 px-3 py-1.5 rounded-md border text-xs font-code"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-main)",
                        color: "var(--ink-primary)",
                      }}
                    />
                    <button
                      type="button"
                      disabled={savingPatch}
                      onClick={handleSavePatch}
                      className="px-3.5 py-1.5 rounded-md text-xs font-medium shrink-0 cursor-pointer disabled:opacity-50"
                      style={{
                        backgroundColor: "var(--accent)",
                        color: "var(--accent-contrast)",
                      }}
                    >
                      {savingPatch ? "保存中…" : "保存"}
                    </button>
                  </div>
                </div>
              </section>

              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "60ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-1 h-3.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                    <h2 className="text-[13px] font-semibold">运行选项</h2>
                  </div>
                  <span
                    className="px-2 py-0.5 rounded text-[11px] font-medium"
                    style={
                      r2?.loaded
                        ? { backgroundColor: "var(--up-soft)", color: "var(--up-color)" }
                        : { backgroundColor: "var(--warn-soft)", color: "var(--warn-color)" }
                    }
                  >
                    {r2?.loaded ? "已启用" : "未启用"}
                  </span>
                </div>

                <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div>
                      <div className="text-[13px] font-medium">隐藏 StrongBox</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        隐藏项需重启生效
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={!!flags?.hide_strongbox}
                      disabled={!!busyToggle.sb}
                      label="隐藏 StrongBox"
                      onClick={() => {
                        const next = !flags?.hide_strongbox;
                        handleToggle(
                          "sb",
                          next,
                          ["set-hide-sb", next ? "1" : "0"],
                          "已隐藏 StrongBox",
                          "已恢复 StrongBox"
                        );
                      }}
                    />
                  </div>

                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium">内核模块 (rkpvb2)</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        {r2?.loaded
                          ? r2?.helper
                            ? "运行中 · 卸载时自动清空校验名单"
                            : "运行中 · 首次使用需重启激活后台助手"
                          : r2?.available === false
                            ? "当前未安装 rkpvb2.ko"
                            : r2?.helper
                              ? "已卸载 · 可随时重新加载"
                              : "未加载 · 首次使用需重启激活后台助手"}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {r2?.loaded ? (
                        <>
                          {r2?.available !== false && (
                            <button
                              type="button"
                              disabled={busyLkm !== null}
                              onClick={() => handleLkmAction("load")}
                              className="px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                              style={{
                                backgroundColor: "var(--bg-panel)",
                                borderColor: "var(--border-main)",
                                color: "var(--ink-secondary)",
                              }}
                            >
                              {busyLkm === "load" ? "重载中…" : "重载"}
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={busyLkm !== null}
                            onClick={() => handleLkmAction("unload")}
                            className="px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-50"
                            style={{
                              backgroundColor: "var(--bg-panel)",
                              borderColor: "var(--border-main)",
                              color: "var(--down-color)",
                            }}
                          >
                            {busyLkm === "unload" ? "卸载中…" : "卸载"}
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          disabled={busyLkm !== null || r2?.available === false}
                          onClick={() => handleLkmAction("load")}
                          className="px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                          style={{
                            backgroundColor: "var(--accent)",
                            color: "var(--accent-contrast)",
                          }}
                        >
                          {busyLkm === "load" ? "加载中…" : "加载"}
                        </button>
                      )}
                    </div>
                  </div>

                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div>
                      <div className="text-[13px] font-medium">按需激活</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        {(r2?.window_ms ?? 2000) > 0
                          ? "仅在校验时生效，2 秒后自动退出"
                          : "当前为常驻模式"}
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={(r2?.window_ms ?? 2000) > 0}
                      disabled={!!busyToggle.win}
                      label="按需激活"
                      onClick={() => {
                        const next = !((r2?.window_ms ?? 2000) > 0);
                        handleToggle(
                          "win",
                          next,
                          ["rkpvb2-set-window", next ? "2000" : "0"],
                          "已开启 2 秒按需激活",
                          "已切为常驻模式"
                        );
                      }}
                    />
                  </div>

                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div>
                      <div className="text-[13px] font-medium">开机自启</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        重启后自动恢复运行
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={!!r2?.autoload}
                      disabled={!!busyToggle.auto}
                      label="开机自启"
                      onClick={() => {
                        const next = !r2?.autoload;
                        handleToggle(
                          "auto",
                          next,
                          ["rkpvb2-set-autoload", next ? "1" : "0"],
                          "已开启开机自启",
                          "已关闭开机自启"
                        );
                      }}
                    />
                  </div>

                  <div
                    className="px-4 py-2.5 flex items-center justify-between gap-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div>
                      <div className="text-[13px] font-medium">详细日志</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--ink-muted)" }}>
                        用于排查异常
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={!!r2?.debug}
                      disabled={!r2?.loaded || !!busyToggle.dbg}
                      label="详细日志"
                      onClick={() => {
                        const next = !r2?.debug;
                        handleToggle(
                          "dbg",
                          next,
                          ["rkpvb2-set-debug", next ? "1" : "0"],
                          "已开启详细日志",
                          "已关闭详细日志"
                        );
                      }}
                    />
                  </div>
                </div>

                <div
                  className="px-4 py-2.5 border-t"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  <button
                    type="button"
                    onClick={handleToggleLog}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-xs font-medium cursor-pointer"
                    style={{
                      backgroundColor: "var(--bg-panel)",
                      borderColor: "var(--border-main)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    <Terminal className="w-3.5 h-3.5" />
                    <span>{logOpen ? "收起日志" : "查看日志"}</span>
                  </button>
                </div>

                <div className="accordion-content" data-open={logOpen ? "true" : "false"}>
                  <div className="accordion-inner">
                    <pre
                      className="m-0 px-4 py-2.5 border-t text-[11px] leading-relaxed whitespace-pre-wrap break-all max-h-48 overflow-auto"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-subtle)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      {logText}
                    </pre>
                  </div>
                </div>
              </section>

              <section
                className="sekai-surface overflow-hidden animate-slide-up"
                style={{ ["--delay" as string]: "120ms" }}
              >
                <div
                  className="px-4 py-2.5 border-b flex items-center gap-2"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span
                    className="w-1 h-3.5 rounded-full"
                    style={{ backgroundColor: "var(--accent)" }}
                  />
                  <h2 className="text-[13px] font-semibold">本机信息</h2>
                </div>
                <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                  <div className="px-4 py-2.5" style={{ borderColor: "var(--border-subtle)" }}>
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      型号
                    </div>
                    <div className="text-xs font-medium mt-0.5">
                      {device.brand} {device.model}{" "}
                      {device.android ? `· ${device.android}` : ""}
                    </div>
                  </div>
                  <div className="px-4 py-2.5">
                    <div className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                      指纹
                    </div>
                    <div
                      className="font-code text-[11.5px] break-all mt-0.5"
                      style={{ color: "var(--ink-secondary)" }}
                    >
                      {status?.fingerprint || "—"}
                    </div>
                  </div>
                </div>
              </section>
            </div>
          )}
        </main>
      </div>

      {/* Smooth bottom-aligned animated toast */}
      <AnimatedToast
        message={toastMsg}
        seq={toastSeq}
        sidebarOffsetClass={sidebarCollapsed ? "lg:pl-[64px]" : "lg:pl-[206px]"}
        onDismiss={dismissToast}
      />
    </div>
  );
}
