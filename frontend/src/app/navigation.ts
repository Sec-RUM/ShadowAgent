import {
  Activity, BarChart3, Building2, ClipboardCheck, FileText, HelpCircle, KeyRound, LayoutDashboard,
  MessageSquare, Play, Settings, ShieldAlert, SlidersHorizontal, Tags, Wallet,
} from "lucide-react";
import type { IconComponent } from "./components/ui-kit";
import type { ViewKey } from "./types";

export type ViewItem = {
  id: ViewKey;
  label: string;
  title: string;
  icon: IconComponent;
  group: string;
  audience: "all" | "admin" | "preview";
  keywords: string;
};

export const VIEW_ITEMS: ViewItem[] = [
  { id: "overview", label: "总览", title: "安全总览", group: "监控", icon: LayoutDashboard, audience: "preview", keywords: "overview 首页 态势" },
  { id: "logs", label: "拦截日志", title: "拦截日志", group: "监控", icon: FileText, audience: "preview", keywords: "logs 事件 审计 监测" },
  { id: "approvals", label: "审批中心", title: "审批中心", group: "监控", icon: ClipboardCheck, audience: "admin", keywords: "approvals 工具 审核" },
  { id: "greyband", label: "灰带标注", title: "灰带标注队列", group: "监控", icon: Tags, audience: "admin", keywords: "greyband 灰带 标注 monitored 数据飞轮" },
  { id: "metrics", label: "运行状态", title: "运行状态", group: "监控", icon: Activity, audience: "admin", keywords: "metrics 指标 延迟 prometheus" },
  { id: "policies", label: "策略配置", title: "策略配置", group: "安全管理", icon: SlidersHorizontal, audience: "admin", keywords: "policies 权限" },
  { id: "rules", label: "自定义规则", title: "自定义检测规则", group: "安全管理", icon: ShieldAlert, audience: "admin", keywords: "rules 正则 关键词 dlp" },
  { id: "keys", label: "密钥中心", title: "密钥中心", group: "安全管理", icon: KeyRound, audience: "admin", keywords: "keys api key 签发" },
  { id: "orgs", label: "组织管理", title: "组织与 SSO", group: "安全管理", icon: Building2, audience: "admin", keywords: "orgs 团队 成员 oidc sso" },
  { id: "usage", label: "用量与成本", title: "用量与成本", group: "成本治理", icon: BarChart3, audience: "admin", keywords: "usage cost 用量 成本 计费 csv 导出 token" },
  { id: "budgets", label: "预算与配额", title: "预算与配额", group: "成本治理", icon: Wallet, audience: "admin", keywords: "budgets 预算 配额 限额 quota" },
  { id: "chat", label: "模型对话", title: "模型对话", group: "工作台", icon: MessageSquare, audience: "all", keywords: "chat 聊天" },
  { id: "gateway", label: "网关测试", title: "网关测试", group: "工作台", icon: Play, audience: "admin", keywords: "gateway 验证 场景" },
  { id: "settings", label: "设置", title: "控制台设置", group: "偏好", icon: Settings, audience: "all", keywords: "settings 主题 连接" },
  { id: "help", label: "帮助", title: "运行参考", group: "偏好", icon: HelpCircle, audience: "all", keywords: "help 参考 文档" },
];

export function availableViews(admin: boolean, preview: boolean) {
  return VIEW_ITEMS.filter(({ audience }) => admin || audience === "all" || (preview && audience === "preview"));
}

export function findViews(items: ViewItem[], text: string) {
  const term = text.trim().toLowerCase();
  return items.filter((item) => [item.label, item.title, item.group, item.keywords].join(" ").toLowerCase().includes(term));
}
