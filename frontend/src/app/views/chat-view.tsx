"use client";

import { useEffect, useRef } from "react";
import { ArrowUp, Copy, Plus, Settings, ShieldCheck, Square } from "lucide-react";
import { BrandMark } from "../components/brand";
import { GlassSelect } from "../components/glass-select";
import { Switch } from "../components/page-widgets";
import { buttonClass } from "../components/ui-kit";
import type { CopyText } from "../components/intercept-log-card";
import type { useChat } from "../hooks/use-chat";
import type { ViewKey } from "../types";

const examples = [
  ["整理周报", "帮我把下面的工作记录整理成周报，分为进展、问题和下周计划。\n"],
  ["解释概念", "用一个具体例子解释 HTTP 缓存的工作原理。"],
  ["润色文字", "请帮我把下面这段文字改得更简洁自然，保留原意。\n"],
];

export function ChatView({ chat, navigateTo, copyText }: {
  chat: ReturnType<typeof useChat>;
  navigateTo: (view: ViewKey) => void;
  copyText: CopyText;
}) {
  const {
    model, setModel, options, input, setInput, messages, loading, error, stop, submit, reset,
    stream, setStream, partial, hasGatewayAccess,
  } = chat;
  const viewport = useRef<HTMLDivElement>(null);
  const composer = useRef<HTMLTextAreaElement>(null);
  const pinned = useRef(true);
  const composing = useRef(false);
  useEffect(() => {
    const box = viewport.current;
    if (box && pinned.current) box.scrollTop = box.scrollHeight;
  }, [messages, partial, loading]);
  useEffect(() => {
    const field = composer.current;
    if (field) {
      field.style.height = "auto";
      field.style.height = Math.min(field.scrollHeight, 160) + "px";
    }
  }, [input]);

  return (
    <section className="chat-workspace surface-panel">
      <div className="chat-tools">
        <GlassSelect value={model} onChange={setModel} options={options} ariaLabel="选择对话模型" className="chat-picker" />
        <button type="button" className={buttonClass("ghost")} disabled={loading || (!messages.length && !input)} onClick={() => {
          reset();
          pinned.current = true;
          composer.current?.focus();
        }}><Plus aria-hidden />新建对话</button>
        <button type="button" className="icon-control" aria-label="配置连接" title="配置连接" onClick={() => navigateTo("settings")}><Settings aria-hidden /></button>
      </div>
      <div className="chat-viewport" ref={viewport} onScroll={(event) => {
        const el = event.currentTarget;
        pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
      }}>
        {!messages.length ? (
          <div className="chat-welcome">
            <div className="welcome-mark"><BrandMark /></div>
            <h2>{hasGatewayAccess ? "今天想聊什么？" : "连接网关后开始对话"}</h2>
            <p>{hasGatewayAccess ? "消息将先经过网关检查，再发送给所选模型。" : "请登录账号或配置 Client / Gateway 密钥。演示数据不会发给模型。"}</p>
            {hasGatewayAccess ? <div className="chat-prompts">
              {examples.map(([label, prompt]) => <button key={label} type="button" disabled={!!input} title={prompt}
                onClick={() => { setInput(prompt); composer.current?.focus(); }}>{label}<ArrowUp aria-hidden /></button>)}
            </div> : <button type="button" className={buttonClass()} onClick={() => navigateTo("settings")}>配置连接</button>}
          </div>
        ) : (
          <div className="conversation" role="log" aria-label="对话记录" aria-live="polite" aria-relevant="additions">
            {messages.map((message) => (
              <article key={message.id} className={"chat-message " + message.role}>
                <header>{message.role === "user" ? "你" : <><BrandMark />{model}</>}
                  {message.incomplete && <span>未完成</span>}
                  <button type="button" className="icon-control" onClick={() => void copyText(message.content, "已复制消息")} aria-label="复制消息"><Copy aria-hidden /></button>
                </header>
                <p>{message.content}</p>
              </article>
            ))}
            {loading && (
              <article className="chat-message assistant">
                <header><BrandMark />{model}</header>
                {partial ? <p className="streaming-text">{partial}</p> : <div className="typing" role="status">
                  正在等待模型回复<span className="chat-dot" /><span className="chat-dot" /><span className="chat-dot" />
                </div>}
              </article>
            )}
          </div>
        )}
      </div>
      <div className="chat-footer">
        {error && <p className="notice is-error" role="alert">{error}</p>}
        <form className="composer" onSubmit={(event) => { pinned.current = true; void submit(event); }}>
          <textarea
            aria-label="输入消息" rows={2} placeholder="输入你想咨询的问题" value={input} ref={composer}
            onChange={(event) => setInput(event.target.value)} readOnly={loading} disabled={!hasGatewayAccess}
            onCompositionStart={() => { composing.current = true; }} onCompositionEnd={() => { composing.current = false; }}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing && !composing.current
                && event.nativeEvent.keyCode !== 229 && !window.matchMedia("(pointer: coarse)").matches) {
                event.preventDefault();
                if (!loading) event.currentTarget.form?.requestSubmit();
              }
            }} />
          <div className="composer-controls">
            <span className="stream-toggle"><Switch label="流式回复" checked={stream} onChange={setStream}
              disabled={loading || !hasGatewayAccess} /> 流式回复</span>
            <span className="enter-hint">Enter 发送，Shift + Enter 换行</span>
            {loading ? <button type="button" className={buttonClass()} onClick={stop}><Square aria-hidden />停止</button>
              : <button type="submit" className={buttonClass("primary")} disabled={!input.trim() || !hasGatewayAccess}><ArrowUp aria-hidden />发送</button>}
          </div>
        </form>
        <div className="chat-note"><ShieldCheck aria-hidden />{hasGatewayAccess ? "对话仅保留在当前页面，网关可能记录审计事件。" : "尚未连接模型"}</div>
      </div>
    </section>
  );
}
