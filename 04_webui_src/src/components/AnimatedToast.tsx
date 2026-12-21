import { useEffect, useState } from "react";
import { createPortal } from "react-dom";

interface AnimatedToastProps {
  message: string | null;
  seq?: number;
  sidebarOffsetClass?: string;
  onDismiss?: () => void;
}

const EXIT_MS = 220;

function pickDotColor(msg: string): string {
  if (/失败|错误|无效|异常/.test(msg)) return "var(--down-color)";
  if (/已开启|已保存|已更新|已切换|已重载|已恢复|已复制|正常/.test(msg)) {
    return "var(--up-color)";
  }
  return "var(--accent)";
}

export default function AnimatedToast({
  message,
  seq = 0,
  sidebarOffsetClass = "",
  onDismiss,
}: AnimatedToastProps) {
  const open = Boolean(message);
  const [mounted, setMounted] = useState(open);
  const [visible, setVisible] = useState(false);
  const [renderedMsg, setRenderedMsg] = useState(message ?? "");

  useEffect(() => {
    if (message) {
      setRenderedMsg(message);
    }
  }, [message]);

  useEffect(() => {
    if (open) {
      setMounted(true);
      let raf2 = 0;
      const raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => setVisible(true));
      });
      return () => {
        cancelAnimationFrame(raf1);
        cancelAnimationFrame(raf2);
      };
    } else {
      setVisible(false);
      const timer = window.setTimeout(() => setMounted(false), EXIT_MS);
      return () => window.clearTimeout(timer);
    }
  }, [open]);

  if (!mounted || typeof document === "undefined") return null;

  return createPortal(
    <div
      className={`fixed inset-x-0 bottom-[calc(1rem+env(safe-area-inset-bottom))] z-[70] pointer-events-none flex justify-center px-4 transition-[padding] duration-[340ms] ease-[cubic-bezier(0.22,1,0.36,1)] ${sidebarOffsetClass}`}
      role="status"
      aria-live="polite"
    >
      <div
        onClick={onDismiss}
        className={`pointer-events-auto inline-flex items-center justify-center gap-2 max-w-[min(92vw,24rem)] px-4 py-2.5 rounded-xl border text-[13px] font-medium leading-snug tracking-[0.005em] text-center shadow-lg cursor-pointer select-none will-change-transform transition-[opacity,transform] duration-[260ms] ease-[cubic-bezier(0.22,1,0.36,1)] ${
          visible
            ? "opacity-100 translate-y-0 scale-100"
            : "opacity-0 translate-y-3 scale-[0.96]"
        }`}
        style={{
          backgroundColor: "var(--ink-primary)",
          color: "var(--bg-panel)",
          borderColor: "var(--border-strong)",
        }}
      >
        <span
          className="w-1.5 h-1.5 rounded-full shrink-0"
          style={{ backgroundColor: pickDotColor(renderedMsg) }}
        />
        <span key={seq} className="animate-toast-swap">
          {renderedMsg}
        </span>
      </div>
    </div>,
    document.body
  );
}
