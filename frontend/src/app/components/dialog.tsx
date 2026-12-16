"use client";

import { useEffect, useRef, type ReactNode } from "react";

// Native modal focus containment, Escape handling and restoration on close.
export function Dialog({ children, label, onClose, className = "", locked = false }: {
  children: ReactNode;
  label: string;
  onClose: () => void;
  className?: string;
  locked?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const backdrop = useRef(false);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    dialog.showModal();
    dialog.querySelector<HTMLElement>("[data-initial-focus]")?.focus();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={label}
      className={"console-dialog " + className}
      onCancel={(event) => { event.preventDefault(); if (!locked) onClose(); }}
      onPointerDown={(event) => { backdrop.current = event.target === event.currentTarget; }}
      onClick={(event) => {
        if (backdrop.current && event.target === event.currentTarget && !locked) onClose();
        backdrop.current = false;
      }}
    >
      {children}
    </dialog>
  );
}
