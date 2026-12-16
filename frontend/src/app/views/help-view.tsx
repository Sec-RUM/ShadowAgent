"use client";

import { useState } from "react";
import { ArrowUpRight, CheckCircle2, ChevronRight, Copy, KeyRound, Network, RefreshCcw, Terminal } from "lucide-react";
import { buttonClass } from "../components/ui-kit";
import type { CopyText } from "../components/intercept-log-card";
import type { ViewItem } from "../navigation";
import type { HealthState, ViewKey } from "../types";

const examples = {
  Python: [
    "import os",
    "from shadowagent import ShadowAgentClient",
    "",
    "with ShadowAgentClient(",
    '    os.environ["SHADOW_AGENT_URL"],',
    '    api_key=os.environ["SHADOW_AGENT_CLIENT_API_KEY"],',
    ") as gateway:",
    '    result = gateway.analyze("请概括今天的会议记录")',
    '    print(result["decision"], result["risk_score"])',
  ],
  "Node.js": [
    "const { SHADOW_AGENT_URL, SHADOW_AGENT_CLIENT_API_KEY } = process.env;",
    "const response = await fetch(SHADOW_AGENT_URL + '/api/v1/analyze', {",
    "  method: 'POST',",
    "  headers: {",
    "    'Content-Type': 'application/json',",
    "    Authorization: 'Bearer ' + SHADOW_AGENT_CLIENT_API_KEY,",
    "  },",
    "  body: JSON.stringify({ prompt: '请概括今天的会议记录' }),",
    "});",
    "if (!response.ok) throw new Error('HTTP ' + response.status);",
    "console.log(await response.json());",
  ],
  cURL: [
    'curl -fsS "$SHADOW_AGENT_URL/api/v1/analyze" \\',
    '  -H "Authorization: Bearer $SHADOW_AGENT_CLIENT_API_KEY" \\',
    '  -H "Content-Type: application/json" \\',
    "  -d '{\"prompt\":\"请概括今天的会议记录\"}'",
  ],
};

const questions = [
  ["如何在没有模型密钥时试用？", "在登录页选择本地验证数据即可浏览示例事件。想完整体验审批和对话，可在新目录运行 python backend/tools/init_local.py，再运行 docker compose up -d --build --wait。模拟响应只用于本地体验。"],
  ["第一个管理员怎样注册？", "在登录页切到注册，按提示填写 .env 中的 SHADOW_AGENT_CONSOLE_BOOTSTRAP_TOKEN。后续注册是否需要邀请码由管理员配置。切勿用应用密钥替代初始化令牌。"],
  ["如何接入现有对话客户端？", "把客户端的 Base URL 设为网关根地址加 /api/v1。使用客户端密钥读取 GET /models 返回的模型 ID，再调用 POST /chat/completions。使用 ShadowAgent Python SDK 时直接传网关根地址。"],
  ["预检通过就能执行工具吗？", "预检只反映当前输入的检测结果。执行器还需在实际调用之前提交 POST /api/v1/tools/authorize。仅在 HTTP 200 且明确授权后执行。202 表示等待审批，审批通过后使用同一申请和原参数再次核验。已消费的授权不能重用。"],
  ["为什么看不到管理菜单？", "控制台按当前身份显示入口。普通成员可对话，管理员可查日志和管理策略。切换组织后，按新组织中的权限重新加载数据。浏览器示例不提供管理权限。"],
  ["HTTP 403 一定是安全事件吗？", "权限不足和策略拦截都可能返回 403。检查响应里的错误标识和请求 ID，再到拦截日志查询。网关进程统计和所选时段的安全事件统计采用不同口径。"],
];

export function HelpView({ checkHealth, navigateTo, views, base, health, copyText }: {
  checkHealth: () => Promise<void>;
  navigateTo: (view: ViewKey) => void;
  views: ViewItem[];
  base: string;
  health: HealthState;
  copyText: CopyText;
}) {
  const [lang, setLang] = useState<keyof typeof examples>("Python");
  const snippet = examples[lang].join("\n");
  const links = views.filter((item) => ["keys", "settings", "gateway", "logs", "chat"].includes(item.id));
  const address = new URL(base, window.location.href).href.replace(/\/$/, "");
  return <div className="manage-screen guide">
    <div className="guide-top">
      <section className="surface-panel">
        <div className="manage-intro">
          <span className="admin-symbol"><Terminal aria-hidden /></span>
          <div><h2>第一次接入</h2><p>先预检一条普通请求。只运行网关检查，无需上游模型。</p></div>
        </div>
        <ol className="guide-steps">
          <li><Network aria-hidden /><div><h3>设置网关根地址</h3>
            <p>在应用环境中将 SHADOW_AGENT_URL 设为下方地址。容器内访问时请使用应用可达的服务地址。</p>
            <button type="button" onClick={() => copyText(address, "网关根地址已复制")} title="复制网关根地址"><code>{address}</code><Copy aria-hidden /></button></div>
          </li>
          <li><KeyRound aria-hidden /><div><h3>准备应用凭据</h3>
            <p>请管理员签发 Client 密钥，放入应用服务端的 SHADOW_AGENT_CLIENT_API_KEY 环境变量。不要把密钥写进网页或提交到仓库。</p></div>
          </li>
          <li><CheckCircle2 aria-hidden /><div><h3>运行示例</h3>
            <p>{lang === "Python" ? "在项目根目录运行 python -m pip install ./sdk/python。" : lang === "Node.js" ? "保存为 check.mjs，在支持 fetch 的 Node.js 环境中运行。" : "在 Bash 或兼容终端中运行。"}查看返回的 decision 和 risk_score。</p></div>
          </li>
        </ol>
      </section>
      <div className="guide-aside">
        <section className="surface-panel">
          <div className="panel-heading"><h2>网关连接</h2><span className="status-dot" data-health={health.status} /></div>
          <div className="guide-health"><p>{health.message}</p>
            <button type="button" className={buttonClass()} disabled={health.status === "checking"} onClick={() => checkHealth()}><RefreshCcw aria-hidden />检测连接</button>
          </div>
        </section>
        <section className="surface-panel">
          <div className="panel-heading"><h2>常用入口</h2></div>
          {links.map(({ label, id, icon: Icon }) => <button key={id} type="button" className="guide-link" onClick={() => navigateTo(id)}>
            <Icon aria-hidden />{label}<ArrowUpRight aria-hidden />
          </button>)}
        </section>
      </div>
    </div>
    <section className="guide-sample" aria-label="预检代码">
      <div className="panel-heading">
        <div role="group" aria-label="示例语言">
          {(Object.keys(examples) as (keyof typeof examples)[]).map((key) => <button type="button" key={key} aria-pressed={key === lang} onClick={() => setLang(key)}>{key}</button>)}
        </div>
        <button className="text-action" onClick={() => copyText(snippet, "代码已复制")}><Copy aria-hidden />复制代码</button>
      </div>
      <pre tabIndex={0}><code>{snippet}</code></pre>
    </section>
    <section className="surface-panel guide-questions">
      <div className="panel-heading"><h2>常见问题</h2></div>
      {questions.map(([question, answer]) => <details key={question}>
        <summary>{question}<ChevronRight aria-hidden /></summary><p>{answer}</p>
      </details>)}
    </section>
  </div>;
}
