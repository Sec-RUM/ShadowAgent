import type { Metadata } from "next";
import "./globals.css";
import "./shell.css";
import "./orbit.css";
import "./auth.css";
import "./monitoring.css";
import "./hero.css";
import "./chat.css";
import "./live.css";
import "./manage.css";
import "./preferences.css";
import "./gateway.css";
import "./runtime.css";
import "./guide.css";

export const metadata: Metadata = {
  title: "ShadowAgent · 安全控制台",
  description: "检查模型请求、审计风险事件并管理工具审批的 Agent 运行时安全网关。",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN" className="h-full antialiased" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `(() => {
          let theme;
          try { theme = JSON.parse(localStorage.getItem("shadow-agent-settings") || "{}").themeMode; } catch {}
          document.documentElement.dataset.theme = theme === "light" || theme === "dark"
            ? theme : matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
        })();` }} />
      </head>
      <body className="min-h-full bg-background text-foreground">{children}</body>
    </html>
  );
}
