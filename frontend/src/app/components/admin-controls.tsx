"use client";

import type { FormEvent, ReactNode } from "react";
import { AlertCircle, ArrowDownToLine, LoaderCircle, RefreshCcw, Search, X } from "lucide-react";
import { Dialog } from "./dialog";
import { buttonClass, inputBase } from "./ui-kit";

export function Editor({ title, intro, save, onSubmit, onClose, busy, error, destructive, hideSubmit, children }: {
  title: string;
  intro?: ReactNode;
  save: string;
  onSubmit: () => void | Promise<void>;
  onClose: () => void;
  busy: boolean;
  error: string;
  destructive?: boolean;
  hideSubmit?: boolean;
  children?: ReactNode;
}) {
  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!busy && !hideSubmit) void onSubmit();
  };
  return (
    <Dialog label={title} className="edit-dialog" locked={busy} onClose={onClose}>
      <form onSubmit={handleSubmit}>
        <header className="dialog-header">
          <h2>{title}</h2>
          <button type="button" aria-label="关闭" className="icon-control" disabled={busy} onClick={onClose}><X aria-hidden /></button>
        </header>
        <fieldset className="edit-fields" disabled={busy}>
          {intro && <p className="edit-intro">{intro}</p>}
          {children}
        </fieldset>
        {error && <p role="alert" className="notice is-error"><AlertCircle aria-hidden />{error}</p>}
        <footer className="dialog-actions">
          <button disabled={busy} type="button" className={buttonClass()} onClick={onClose}>{hideSubmit ? "完成" : "取消"}</button>
          {!hideSubmit && <button disabled={busy} type="submit" className={buttonClass(destructive ? "danger" : "primary")}>
            {busy && <LoaderCircle className="animate-spin" aria-hidden />}{busy ? "正在提交…" : save}
          </button>}
        </footer>
      </form>
    </Dialog>
  );
}

export function SearchField({ value, onChange, placeholder }: {
  value: string;
  onChange: (text: string) => void;
  placeholder: string;
}) {
  return <label className="search-field">
    <Search aria-hidden />
    <input type="search" className={inputBase} value={value} placeholder={placeholder} aria-label={placeholder}
      onChange={(event) => onChange(event.target.value)} />
  </label>;
}

export function Refresh({ busy, onClick }: { busy: boolean; onClick: () => void }) {
  return <button type="button" title="刷新列表" aria-label="刷新列表" disabled={busy} className="icon-control" onClick={onClick}>
    <RefreshCcw aria-hidden className={busy ? "animate-spin" : ""} />
  </button>;
}

export function RecordsState({ busy, error, empty, retry }: {
  busy: boolean;
  error?: string;
  empty: string;
  retry: () => void;
}) {
  return <div className="state-message record-state" role={error ? "alert" : "status"}>
    {busy ? <LoaderCircle aria-hidden className="animate-spin" /> : error ? <AlertCircle aria-hidden /> : <ArrowDownToLine aria-hidden />}
    {busy ? "正在加载…" : error || empty}
    {error && !busy && <button type="button" className="text-action" onClick={retry}>重新加载</button>}
  </div>;
}

export function Scope({ org, editable }: { org: number | null; editable: boolean }) {
  return <span className="scope-label">{org == null ? "平台共享" : "组织 " + org}{!editable && " · 只读"}</span>;
}
