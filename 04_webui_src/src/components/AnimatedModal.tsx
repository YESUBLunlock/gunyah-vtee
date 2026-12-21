import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";

interface AnimatedModalProps {
  open: boolean;
  onClose: () => void;
  zIndexClass?: string;
  backdropClass?: string;
  panelClass?: string;
  disableEscape?: boolean;
  children: React.ReactNode;
}

const EXIT_MS = 220;
let openModalCount = 0;

export default function AnimatedModal({
  open,
  onClose,
  zIndexClass = "z-50",
  backdropClass = "bg-black/60",
  panelClass = "max-w-md w-full",
  disableEscape = false,
  children,
}: AnimatedModalProps) {
  const [mounted, setMounted] = useState(open);
  const [visible, setVisible] = useState(false);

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
      const timer = setTimeout(() => setMounted(false), EXIT_MS);
      return () => clearTimeout(timer);
    }
  }, [open]);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    openModalCount += 1;
    if (openModalCount === 1) {
      document.body.style.overflow = "hidden";
    }
    return () => {
      openModalCount = Math.max(0, openModalCount - 1);
      if (openModalCount === 0) {
        document.body.style.overflow = "";
      }
    };
  }, [open]);

  useEffect(() => {
    if (!open || disableEscape) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, disableEscape, onClose]);

  if (!mounted || typeof document === "undefined") return null;

  return createPortal(
    <div
      className={`fixed inset-0 ${zIndexClass} flex items-center justify-center p-3 sm:p-4 ${backdropClass} transition-opacity duration-200 ease-out ${
        visible ? "opacity-100" : "opacity-0 pointer-events-none"
      }`}
      onClick={onClose}
    >
      <div
        className={`sekai-surface overflow-hidden shadow-2xl transition-all duration-[220ms] ease-[cubic-bezier(0.22,1,0.36,1)] ${panelClass} ${
          visible ? "opacity-100" : "opacity-0 translate-y-3 scale-[0.975]"
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        {children}
      </div>
    </div>,
    document.body
  );
}
