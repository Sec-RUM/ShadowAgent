"use client";

import { useState } from "react";
import { ArrowRight, ChevronDown, Eye, EyeOff, Globe, PanelsTopLeft, RefreshCcw } from "lucide-react";
import { ThemeButton, Wordmark } from "../components/brand";
import { GatewayIllustration } from "../components/gateway-illustration";
import { buttonClass, inputBase } from "../components/ui-kit";
import { registrationHint } from "../auth-logic";
import type { AuthForm, useAuth } from "../hooks/use-auth";

export function AuthView({ auth, apiBaseUrl, theme, toggleTheme, enterDemo }: {
  auth: ReturnType<typeof useAuth>;
  apiBaseUrl: string;
  theme: "light" | "dark";
  toggleTheme: () => void;
  enterDemo: () => void;
}) {
  const [visible, setVisible] = useState(false);
  const {
    authMode, setAuthMode, authForm, setAuthForm, authBusy, authError, setAuthError,
    bootstrapStatus, bootstrapUnreachable, handleAuth, ssoSlug, setSsoSlug, startSsoLogin, ssoBusy, ssoHint,
  } = auth;
  const login = authMode === "login";
  const notice = bootstrapUnreachable || !login ? registrationHint(bootstrapStatus, bootstrapUnreachable, apiBaseUrl) : null;
  const field = (name: keyof AuthForm) => ({
    id: "auth-" + name, name, value: authForm[name], className: inputBase,
    onChange: (event: React.ChangeEvent<HTMLInputElement>) => {
      const value = event.target.value;
      setAuthForm((prev) => ({ ...prev, [name]: value }));
    },
  });
  return (
    <main className="auth-shell">
      <section className="auth-visual">
        <Wordmark />
        <GatewayIllustration />
        <div className="auth-story">
          <div className="art-kicker">RUNTIME SECURITY GATEWAY</div>
          <h1>看清 Agent 的每一次调用</h1>
          <p>在请求到达模型之前识别风险，让每一次工具授权都有迹可循。</p>
        </div>
      </section>
      <section className="auth-access">
        <div className="auth-top"><Wordmark /><ThemeButton theme={theme} onToggle={toggleTheme} /></div>
        <div className="auth-form">
          <h2>{login ? "登录控制台" : "创建账号"}</h2>
          <p>{login ? "使用你的 ShadowAgent 账号继续" : "填写以下信息，完成账号注册"}</p>
          <div className="auth-tabs">
            {(["login", "register"] as const).map((mode) =>
              <button type="button" key={mode} aria-pressed={authMode === mode} disabled={authBusy}
                onClick={() => { setAuthMode(mode); setAuthError(""); setVisible(false); }}>
                {mode === "login" ? "登录" : "注册"}
              </button>
            )}
          </div>
          {notice && <p className={"auth-notice " + (notice.tone === "danger" ? "is-error" : "")}>{notice.message}</p>}
          <form onSubmit={handleAuth}>
            {!login && <label>姓名<input {...field("name")} required autoComplete="name" placeholder="你的姓名" /></label>}
            <label>邮箱<input {...field("email")} type="email" autoComplete="email" placeholder="name@example.com" required /></label>
            <div>
              <label htmlFor="auth-password">密码</label>
              <div className="password-field">
                <input {...field("password")} type={visible ? "text" : "password"} required minLength={login ? undefined : 6}
                  autoComplete={login ? "current-password" : "new-password"} placeholder={login ? "请输入密码" : "至少 6 位"} />
                <button type="button" className="icon-control" aria-label={visible ? "隐藏密码" : "显示密码"} onClick={() => setVisible(!visible)}>
                  {visible ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
                </button>
              </div>
            </div>
            {!login && <label>确认密码<input {...field("confirmPassword")} required type="password" autoComplete="new-password" placeholder="再次输入密码" /></label>}
            {!login && (bootstrapStatus?.bootstrap_required
              ? <label>Bootstrap Token（首次管理员初始化）<input {...field("bootstrapToken")} type="password" autoComplete="off" /></label>
              : bootstrapStatus?.invite_token_configured && <label>邀请码（由管理员提供）<input {...field("inviteToken")} type="password" autoComplete="off" /></label>)}
            {authError && <p role="alert" className="auth-notice is-error">{authError}</p>}
            <button type="submit" disabled={authBusy} aria-busy={authBusy} className={buttonClass("primary")}>
              {authBusy ? "提交中…" : login ? "进入控制台" : "创建账号并进入"}
              {authBusy ? <RefreshCcw className="animate-spin" aria-hidden /> : <ArrowRight aria-hidden />}
            </button>
          </form>
          {login && <details className="sso-option">
            <summary><Globe aria-hidden />组织单点登录（SSO）<ChevronDown aria-hidden /></summary>
            <form onSubmit={(event) => { event.preventDefault(); if (!ssoBusy) void startSsoLogin(); }}>
              <input className={inputBase} value={ssoSlug} onChange={(event) => setSsoSlug(event.target.value)}
                placeholder="组织标识，如 acme" aria-label="组织标识（slug）" autoComplete="off" />
              <button type="submit" className={buttonClass()} disabled={ssoBusy}>{ssoBusy ? "跳转中…" : "SSO 登录"}</button>
            </form>
            {ssoHint && <p className="auth-notice is-error" role="alert">{ssoHint}</p>}
          </details>}
          <button type="button" className="demo-entry" onClick={enterDemo} disabled={authBusy}>
            <PanelsTopLeft aria-hidden />使用本地验证数据进入<ArrowRight aria-hidden />
          </button>
        </div>
      </section>
    </main>
  );
}
