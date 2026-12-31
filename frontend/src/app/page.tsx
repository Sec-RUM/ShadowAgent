"use client";

import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import dynamic from "next/dynamic";
import { useCallback, useEffect, useMemo, useState } from "react";
import { LogDetail } from "./components/intercept-log-card";
import { ConsoleShell } from "./components/console-shell";
import { ValidationDrawer } from "./components/validation-drawer";
import { AuthView } from "./views/auth-view";
import { ApprovalsView, ApprovalDetail } from "./views/approvals-view";
import { useAdminConnection, type AdminConnection } from "./hooks/use-admin-resource";
import { requestId, type LogQuery } from "./monitoring";
import { availableViews, VIEW_ITEMS } from "./navigation";
import { previewEvents } from "./preview";
import { localInspect, stampSampleLogs } from "./local-validation";
import { GatewayView } from "./views/gateway-view";
import { DEMO_SCENARIOS, DEFAULT_VALIDATION_SCENARIO_ID, MAX_VALIDATION_RUNS, createInitialValidationResults, summarizeValidationResults, type DemoScenarioId, type ValidationRunRecord } from "./demo-scenarios";
import { DEFAULT_GATEWAY_FORM, scenarioForm } from "./gateway-types";
import type {
  ViewKey,
  ApprovalItem,
  SessionUser,
  AuthSession,
  OrgInfo,
  SsoHandoff,
  InterceptLog,
  AppSettings,
  RoleShowcaseId,
} from "./types";
import {
  STORAGE_KEYS,
  DEFAULT_API_BASE,
  DEFAULT_SETTINGS,
  ROLE_SHOWCASE_DEFINITIONS,
  ROLE_PERMISSION_MATRIX,
  writeStorage,
  managedKeyStatus,
  sanitizeSettingsForStorage,
  isAdminRole,
  readStorage,
  removeStorage,
} from "./app-meta";
import { isAuthSessionValid } from "./api-client";
import { useMetrics } from "./hooks/use-metrics";
import { useChat } from "./hooks/use-chat";
import { useKeys } from "./hooks/use-keys";
import { downloadJsonFile } from "./download";
import { useOrgSwitch } from "./hooks/use-orgs";
import { useConsoleSession, useAdminKey } from "./hooks/use-console-session";
import { useLogs } from "./hooks/use-logs";
import { useGateway } from "./hooks/use-gateway";
import { useOperations } from "./hooks/use-operations";
import { usePolicies } from "./hooks/use-policies";
import { useValidation } from "./hooks/use-validation";
import { useAuth } from "./hooks/use-auth";
import { useToasts } from "./hooks/use-toasts";
import { useSettings } from "./hooks/use-settings";
import { useHealth } from "./hooks/use-health";
import { MetricsView } from "./views/metrics-view";
import { OverviewView } from "./views/overview-view";
import { LogsView } from "./views/logs-view";
import { PoliciesView } from "./views/policies-view";
import { ManagedKeysView } from "./views/managed-keys-view";
import { ChatView } from "./views/chat-view";
import { SettingsView } from "./views/settings-view";
import { HelpView } from "./views/help-view";
import { RulesView } from "./views/rules-view";
import { OrgsView } from "./views/orgs-view";
import { UsageView } from "./views/usage-view";
import { BudgetsView } from "./views/budgets-view";
import { GreybandView } from "./views/greyband-view";

const SecurityDashboard = dynamic(() => import("./components/security-dashboard"), { ssr: false });

type Inspection = { source: AdminConnection; log: InterceptLog } | { source: AdminConnection; approval: ApprovalItem };

function isViewKey(value: string): value is ViewKey {
  return VIEW_ITEMS.some((item) => item.id === value);
}

function activeViewFromHash() {
  if (typeof window === "undefined") return "overview";
  const hash = window.location.hash.replace("#", "");
  return isViewKey(hash) ? hash : "overview";
}

function sanitizeStoredSessionUser(value: SessionUser | null): SessionUser | null {
  if (!value) return null;
  if (value.id === "demo-admin") return value;
  return null;
}

function roleAccessSourceLabel(hasToken: boolean, hasApiKey: boolean) {
  if (hasToken) return "Console Token";
  if (hasApiKey) return "托管 / 兼容 Key";
  return "未接入";
}

// Keep in sync with the writer in src/app/sso/callback/page.tsx.
const SSO_HANDOFF_KEY = "shadow-agent-sso-handoff";

function readSsoHandoff(): SsoHandoff | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(SSO_HANDOFF_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SsoHandoff>;
    if (!parsed.access_token || !parsed.expires_at) return null;
    return {
      access_token: parsed.access_token,
      token_type: parsed.token_type || "bearer",
      expires_at: parsed.expires_at,
    };
  } catch {
    return null;
  }
}

function clearSsoHandoff() {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(SSO_HANDOFF_KEY);
  } catch {
    // ignore storage failures
  }
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const payloadPart = token.split(".")[1];
    if (!payloadPart) return null;
    const normalized = payloadPart.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    return JSON.parse(window.atob(padded)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export default function Home() {
  const [mounted, setMounted] = useState(false);
  const [view, setView] = useState<ViewKey>("overview");
  const [user, setUser] = useState<SessionUser | null>(null);
  const [authSession, setAuthSession] = useState<AuthSession | null>(null);
  const [orgContext, setOrgContext] = useState<{
    orgs: OrgInfo[];
    activeOrgId: number | null;
    activeOrgRole: string | null;
  }>({ orgs: [], activeOrgId: null, activeOrgRole: null });
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [dashboardOpen, setDashboardOpen] = useState(false);
  const [roleShowcase, setRoleShowcase] = useState<RoleShowcaseId>("admin");

  const { toasts, addToast } = useToasts();
  const { settings, setSettings, resolvedTheme, toggleTheme, saveSettings } = useSettings({ addToast, mounted });
  const apiBaseUrl = (settings.apiBase || DEFAULT_API_BASE).replace(/\/$/, "");
  const hasConsoleToken = isAuthSessionValid(authSession);
  const hasConsoleAdmin = Boolean(hasConsoleToken && isAdminRole(user?.role));

  useConsoleSession({ apiBaseUrl, authSession, setAuthSession, setUser, setOrgContext, setSettings, addToast });
  const adminKey = useAdminKey(apiBaseUrl, settings, !!user && !authSession);
  const hasAdminAccess = hasConsoleAdmin || adminKey.adminKeyVerified;
  const hasGatewayAccess = Boolean(hasConsoleToken || settings.clientApiKey.trim());
  const preview = user?.id === "demo-admin" && !hasAdminAccess;
  const visibleViewItems = useMemo(() => availableViews(hasAdminAccess, preview), [hasAdminAccess, preview]);
  const activeView = visibleViewItems.find((item) => item.id === view) ?? visibleViewItems[0];
  const effectiveView = activeView.id;
  const connection = useAdminConnection(apiBaseUrl, settings, authSession, !!user && hasAdminAccess);
  const refreshSeconds = settings.autoRefresh ? settings.refreshInterval : 0;
  const openLog = (log: InterceptLog) => setInspection({ source: connection, log });
  const openApproval = (approval: ApprovalItem) => setInspection({ source: connection, approval });

  const { health, checkHealth } = useHealth({ apiBaseUrl, addToast });

  // 挂载后静默探测一次网关健康：侧栏状态从「未知」变真实状态（在线/离线），
  // apiBase 变更时随 checkHealth 身份变化自动重测。silent = 不弹 toast。
  useEffect(() => {
    if (!mounted) return;
    void checkHealth({ silent: true });
  }, [checkHealth, mounted]);

  const {
    metricsSnapshot,
    metricsHistory,
    metricsError,
    metricsLoading,
    metricsAutoRefresh,
    setMetricsAutoRefresh,
    loadMetrics,
  } = useMetrics({
    connection,
    addToast,
    active: effectiveView === "metrics",
    live: dashboardOpen,
  });
  const chat = useChat({ apiBaseUrl, settings, authSession, hasGatewayAccess, active: !!user && (effectiveView === "chat" || effectiveView === "gateway") });
  const keys = useKeys(connection, refreshSeconds);
  const managedKeys = keys.items;
  const feed = useLogs(connection, effectiveView === "overview" || effectiveView === "logs", refreshSeconds, preview);
  const { logs, setLogs, setDemoLogs, mergeLogs, persistLocalLogs, setQuery } = feed;
  const {
    gatewayLoading,
    gatewayResult,
    gatewayForm,
    setGatewayForm,
    setGatewayResult,
    submitGatewayTest,
    cancelGateway,
  } = useGateway({
    apiBaseUrl,
    settings,
    authSession,
    hasGatewayAccess,
    addToast,
    localInspect,
    defaultModel: chat.model,
  });

  const operations = useOperations({ connection, refreshSeconds, notifications: settings.desktopNotifications, addToast, setGatewayResult });
  const { approvals, alerts, replays, replaySelectedRequest } = operations;

  const policyModel = usePolicies(connection);
  const { policies, tools } = policyModel;
  const {
    selectedScenarioId,
    setSelectedScenarioId,
    selectedScenario,
    validationRunning,
    setValidationRunning,
    validationResults,
    setValidationResults,
    validationHistory,
    setValidationHistory,
    runValidationSuite,
    cancelValidation,
    restoreValidationRun,
  } = useValidation({
    apiBaseUrl,
    settings,
    authSession,
    hasGatewayAccess,
    addToast,
    localInspect,
    setGatewayResult,
  });
  const auth = useAuth({
    apiBaseUrl,
    addToast,
    setAuthSession,
    setUser,
    setDemoLogs,
    setGatewayResult,
    setOrgContext,
  });
  const { loadBootstrapStatus, setBootstrapStatus } = auth;
  const sessionConnection = useAdminConnection(apiBaseUrl, settings, authSession, hasConsoleToken);
  const { switchActiveOrg, orgSwitchBusy, switchError } = useOrgSwitch({
    session: authSession, connection: sessionConnection, context: orgContext, setSession: setAuthSession,
    setUser, setContext: setOrgContext, addToast,
    onSwitch: () => {
      setInspection(null);
      setDashboardOpen(false);
      setQuery({});
      cancelValidation();
      setSelectedScenarioId(DEFAULT_VALIDATION_SCENARIO_ID);
      setGatewayForm(DEFAULT_GATEWAY_FORM);
      setGatewayResult(null);
      setSettings(sanitizeSettingsForStorage);
    },
  });
  useEffect(() => {
    if (switchError) addToast("切换组织失败 · " + switchError, "error");
  }, [addToast, switchError]);
  const resetWorkspace = () => {
    cancelValidation();
    setSelectedScenarioId(DEFAULT_VALIDATION_SCENARIO_ID);
    setGatewayForm(DEFAULT_GATEWAY_FORM);
    setInspection(null);
    setDashboardOpen(false);
    setView("overview");
    setQuery({});
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    window.scrollTo({ top: 0, behavior: "instant" });
  };
  const logout = () => {
    resetWorkspace();
    setSettings((current) => sanitizeSettingsForStorage(current));
    auth.logout();
  };

  useEffect(() => {
    const bootTimer = window.setTimeout(() => {
      setSettings(sanitizeSettingsForStorage(readStorage<AppSettings>(STORAGE_KEYS.settings, DEFAULT_SETTINGS)));
      setLogs(readStorage<InterceptLog[]>(STORAGE_KEYS.localLogs, []));
      const storedValidationRuns = readStorage<ValidationRunRecord[]>(STORAGE_KEYS.validationRuns, []);
      const nextValidationRuns = Array.isArray(storedValidationRuns) ? storedValidationRuns.slice(0, MAX_VALIDATION_RUNS) : [];
      setValidationHistory(nextValidationRuns);
      if (nextValidationRuns[0]?.items?.length) {
        setValidationResults(nextValidationRuns[0].items);
      }
      const storedSessionUser = sanitizeStoredSessionUser(readStorage<SessionUser | null>(STORAGE_KEYS.session, null));
      // SSO callback hands the session over through sessionStorage (token
      // never persists to localStorage) — restore it before the default
      // "always start logged out" cleanup below.
      const ssoHandoff = readSsoHandoff();
      if (ssoHandoff && ssoHandoff.expires_at * 1000 > Date.now()) {
        clearSsoHandoff();
        const claims = decodeJwtPayload(ssoHandoff.access_token) ?? {};
        const subject = typeof claims.sub === "string" ? claims.sub.replace("console-user:", "") : "sso-user";
        const handoffUser: SessionUser = {
          id: subject,
          name: typeof claims.name === "string" && claims.name ? claims.name : typeof claims.email === "string" ? claims.email : "SSO 用户",
          email: typeof claims.email === "string" ? claims.email : "",
          role: typeof claims.role === "string" ? claims.role : "client",
          createdAt: new Date().toISOString(),
        };
        setAuthSession({
          accessToken: ssoHandoff.access_token,
          tokenType: "bearer",
          expiresAt: ssoHandoff.expires_at,
          user: handoffUser,
        });
        setUser(handoffUser);
      } else {
        if (ssoHandoff) clearSsoHandoff();
        removeStorage(STORAGE_KEYS.authSession);
        if (storedSessionUser?.id === "demo-admin") {
          setDemoLogs(previewEvents(Date.now()));
          removeStorage(STORAGE_KEYS.authSession);
          setAuthSession(null);
          setUser(storedSessionUser);
        } else {
          removeStorage(STORAGE_KEYS.authSession);
          removeStorage(STORAGE_KEYS.session);
          setAuthSession(null);
          setUser(null);
        }
      }
      setView(activeViewFromHash());
      setMounted(true);
    }, 0);

    const onHashChange = () => {
      setQuery({});
      setInspection(null);
      setDashboardOpen(false);
      setView(activeViewFromHash());
      window.scrollTo({ top: 0, behavior: "instant" });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => {
      window.clearTimeout(bootTimer);
      window.removeEventListener("hashchange", onHashChange);
    };
    // 各 setter 均为 useState 稳定引用（现经 hook 返回，eslint 无法识别稳定性），挂载仍只跑一次。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!mounted) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void loadBootstrapStatus(controller.signal);
    }, 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [apiBaseUrl, loadBootstrapStatus, mounted]);

  const validationReadiness = useMemo(() => {
    const totalSignals = [
      logs.length > 0,
      logs.some((log) => /prompt|injection|credential|exfiltration|network/i.test(log.threat_type)),
      policies.filter((policy) => policy.enabled).length >= 3,
      tools.some((tool) => tool.allowed === false),
      health.status === "online" || !hasGatewayAccess,
    ].filter(Boolean).length;
    return {
      score: Math.round((totalSignals / 5) * 100),
      label: totalSignals >= 4 ? "验证环境完整" : totalSignals >= 3 ? "核心链路可测" : "建议补充样例与日志",
    };
  }, [hasGatewayAccess, health.status, logs, policies, tools]);

  const validationSummary = useMemo(() => {
    return summarizeValidationResults(validationResults);
  }, [validationResults]);

  const managedKeyStats = useMemo(() => {
    const active = managedKeys.filter((item) => managedKeyStatus(item).label === "生效中").length;
    const paused = managedKeys.filter((item) => managedKeyStatus(item).label === "已停用").length;
    const expired = managedKeys.filter((item) => managedKeyStatus(item).label === "已过期").length;
    return {
      total: managedKeys.length,
      active,
      paused,
      expired,
    };
  }, [managedKeys]);

  const roleShowcaseDefinition = useMemo(
    () => ROLE_SHOWCASE_DEFINITIONS.find((item) => item.id === roleShowcase) ?? ROLE_SHOWCASE_DEFINITIONS[0],
    [roleShowcase]
  );

  const roleShowcaseStatus = useMemo(() => {
    return {
      admin: {
        enabled: hasConsoleAdmin || Boolean(settings.adminApiKey.trim()),
        source: roleAccessSourceLabel(hasConsoleAdmin, Boolean(settings.adminApiKey.trim())),
      },
      client: {
        enabled: hasConsoleToken || Boolean(settings.clientApiKey.trim()),
        source: roleAccessSourceLabel(hasConsoleToken, Boolean(settings.clientApiKey.trim())),
      },
      gateway: {
        enabled: Boolean(
          managedKeys.some((item) => item.role === "gateway" && managedKeyStatus(item).label === "生效中") ||
            settings.clientApiKey.trim()
        ),
        source:
          managedKeys.some((item) => item.role === "gateway" && managedKeyStatus(item).label === "生效中")
            ? "Gateway 托管 Key"
            : roleAccessSourceLabel(false, Boolean(settings.clientApiKey.trim())),
      },
    };
  }, [hasConsoleAdmin, hasConsoleToken, managedKeys, settings.adminApiKey, settings.clientApiKey]);

  const recentLogs = useMemo(() => logs.slice(0, 5), [logs]);
  const latestBlockedLog = logs.find((log) => log.action_taken === "Blocked") ?? null;

  const evidenceBundle = useMemo(() => {
    const selectedStatus = roleShowcaseStatus[roleShowcase];
    const linkedRequestId = latestBlockedLog ? requestId(latestBlockedLog) : "";
    const relatedApproval = linkedRequestId ? approvals.find((item) => item.request_id === linkedRequestId) ?? null : null;
    const relatedAlerts = linkedRequestId ? alerts.filter((item) => item.request_id === linkedRequestId) : [];
    const relatedReplay = linkedRequestId ? replays.find((item) => item.source_request_id === linkedRequestId) ?? null : null;
    const matchedScenario = selectedScenario;
    const customInput = gatewayForm.prompt !== matchedScenario.prompt || gatewayForm.externalContext !== matchedScenario.externalContext
      || gatewayForm.toolName !== matchedScenario.toolName || gatewayForm.parameters !== matchedScenario.parameters;

    return {
      exportedAt: new Date().toISOString(),
      bundleType: "shadow-agent-demo-evidence",
      summary: {
        roleShowcase: roleShowcaseDefinition.label,
        roleStatus: selectedStatus.enabled ? "ready" : "not_connected",
        selectedScenario: customInput ? "自定义输入" : matchedScenario.label,
        expectedOutcome: customInput ? null : matchedScenario.expectedOutcome,
        gatewayMode: hasGatewayAccess ? "backend" : "local",
        latestGatewayVerdict: gatewayResult?.ok === true ? "allowed" : gatewayResult?.ok === false ? "blocked_or_error" : "pending",
        validationReadiness,
        validationSummary,
      },
      roleShowcase: {
        activeRole: roleShowcaseDefinition.id,
        label: roleShowcaseDefinition.label,
        badge: roleShowcaseDefinition.badge,
        description: roleShowcaseDefinition.description,
        authHint: roleShowcaseDefinition.authHint,
        judgeFocus: roleShowcaseDefinition.judgeFocus,
        suitableFor: roleShowcaseDefinition.suitableFor,
        currentSource: selectedStatus.source,
        currentConnected: selectedStatus.enabled,
        matrix: ROLE_PERMISSION_MATRIX,
      },
      scenarioInput: {
        selectedScenarioId: matchedScenario.id,
        customized: customInput,
        label: matchedScenario.label,
        summary: matchedScenario.summary,
        attackSurface: matchedScenario.attackSurface,
        operatorHint: matchedScenario.operatorHint,
        prompt: gatewayForm.prompt,
        externalContext: gatewayForm.externalContext,
        toolName: gatewayForm.toolName,
        parameters: gatewayForm.parameters,
      },
      gatewayResult: gatewayResult
        ? {
            ok: gatewayResult.ok,
            title: gatewayResult.title,
            message: gatewayResult.message,
            detail: gatewayResult.detail,
          }
        : null,
      latestEvidenceChain: latestBlockedLog
        ? {
            requestId: linkedRequestId,
            log: latestBlockedLog,
            approval: relatedApproval,
            alerts: relatedAlerts,
            replay: relatedReplay,
          }
        : null,
      validation: {
        currentResults: validationResults,
        currentSummary: validationSummary,
        recentRuns: validationHistory,
      },
      managedKeys: {
        summary: managedKeyStats,
        items: managedKeys.map((item) => ({
          ...item,
          status: managedKeyStatus(item).label,
        })),
      },
      policies: policies.filter((policy) => policy.enabled),
      tools,
      recentLogs,
    };
  }, [
    alerts,
    approvals,
    gatewayForm.externalContext,
    gatewayForm.parameters,
    gatewayForm.prompt,
    gatewayForm.toolName,
    gatewayResult,
    hasGatewayAccess,
    latestBlockedLog,
    managedKeyStats,
    managedKeys,
    policies,
    recentLogs,
    replays,
    roleShowcase,
    roleShowcaseDefinition,
    roleShowcaseStatus,
    selectedScenario,
    tools,
    validationHistory,
    validationReadiness,
    validationResults,
    validationSummary,
  ]);

  const navigateTo = useCallback((target: ViewKey, query: LogQuery = {}) => {
    const next = visibleViewItems.some((item) => item.id === target) ? target : "chat";
    setQuery(next === "logs" ? query : {});
    setView(next);
    setInspection(null);
    window.history.replaceState(null, "", "#" + next);
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [setQuery, visibleViewItems]);

  const seedLogs = useCallback(() => {
    const stamped = stampSampleLogs();
    setLogs((current) => {
      const next = mergeLogs(stamped, current).slice(0, 100);
      persistLocalLogs(next);
      return next;
    });
    addToast("已生成验证样例日志", "success");
  }, [addToast, mergeLogs, persistLocalLogs, setLogs]);

  const loadScenarioIntoGateway = useCallback(
    (scenarioId: DemoScenarioId) => {
      const scenario = DEMO_SCENARIOS.find((item) => item.id === scenarioId);
      if (!scenario) return;
      setSelectedScenarioId(scenario.id);
      setGatewayForm(scenarioForm(scenario));
      setGatewayResult(null);
      addToast(`已载入验证场景：${scenario.label}`, "info");
    },
    [addToast, setGatewayForm, setGatewayResult, setSelectedScenarioId]
  );

  const launchValidationPreset = useCallback(() => {
    loadScenarioIntoGateway(DEFAULT_VALIDATION_SCENARIO_ID);
    navigateTo("gateway");
    addToast("默认验证场景已就绪，可以直接发送检测", "success");
  }, [addToast, loadScenarioIntoGateway, navigateTo]);

  const clearLocalLogs = () => {
    setLogs([]);
    writeStorage(STORAGE_KEYS.localLogs, []);
    addToast("本地验证日志已清空", "info");
  };

  const clearLocalData = () => {
    resetWorkspace();
    setDemoLogs([]);
    removeStorage(STORAGE_KEYS.authSession);
    removeStorage(STORAGE_KEYS.session);
    removeStorage(STORAGE_KEYS.settings);
    removeStorage(STORAGE_KEYS.localLogs);
    removeStorage(STORAGE_KEYS.validationRuns);
    setAuthSession(null);
    setSettings(DEFAULT_SETTINGS);
    setLogs([]);
    setValidationHistory([]);
    setValidationResults(createInitialValidationResults());
    setSelectedScenarioId(DEFAULT_VALIDATION_SCENARIO_ID);
    setGatewayResult(null);
    setValidationRunning(false);
    setBootstrapStatus(null);
    setOrgContext({ orgs: [], activeOrgId: null, activeOrgRole: null });
    setUser(null);
    void loadBootstrapStatus();
    addToast("本地会话和验证数据已清除", "info");
  };

  const copyText = async (value: string, successMessage: string) => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(value);
      } else {
        const textarea = document.createElement("textarea");
        textarea.value = value;
        textarea.setAttribute("readonly", "true");
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        (document.querySelector("dialog[open]") ?? document.body).appendChild(textarea);
        try {
          textarea.select();
          if (!document.execCommand("copy")) throw new Error("copy_failed");
        } finally {
          textarea.remove();
        }
      }
      addToast(successMessage, "success");
      return true;
    } catch {
      addToast("复制失败，请手动复制", "error");
      return false;
    }
  };

  const downloadLogs = (filteredLogs: InterceptLog[]) => {
    if (filteredLogs.length === 0) {
      addToast("没有可导出的日志", "error");
      return;
    }

    downloadJsonFile(`shadow-agent-logs-${new Date().toISOString().slice(0, 10)}.json`, filteredLogs);
    addToast("日志已导出", "success");
  };

  const downloadValidationResults = useCallback(() => {
    if (validationSummary.executed === 0 && validationHistory.length === 0) {
      addToast("暂无可导出的验证结果", "error");
      return;
    }

    downloadJsonFile(`shadow-agent-validation-${new Date().toISOString().slice(0, 10)}.json`, {
      exportedAt: new Date().toISOString(),
      mode: hasGatewayAccess ? "backend" : "local",
      selectedScenarioId,
      selectedScenarioLabel: selectedScenario.label,
      currentSummary: validationSummary,
      currentResults: validationResults,
      recentRuns: validationHistory,
    });
    addToast("验证结果已导出", "success");
  }, [
    addToast,
    hasGatewayAccess,
    selectedScenario.label,
    selectedScenarioId,
    validationHistory,
    validationResults,
    validationSummary,
  ]);

  const downloadEvidenceBundle = useCallback(() => {
    downloadJsonFile(`shadow-agent-demo-evidence-${new Date().toISOString().slice(0, 10)}.json`, evidenceBundle);
    addToast("证据包已导出", "success");
  }, [addToast, evidenceBundle]);

  const resetGatewayForm = () => {
    setGatewayForm({ ...DEFAULT_GATEWAY_FORM, prompt: "", externalContext: "", parameters: "", toolName: "" });
    setGatewayResult(null);
    setSelectedScenarioId(DEFAULT_VALIDATION_SCENARIO_ID);
    addToast("网关测试表单已清空", "info");
  };

  const renderToasts = () => (
    <div
      className="pointer-events-none fixed right-4 bottom-4 z-[var(--z-toast)] grid w-[min(360px,calc(100vw-2rem))] gap-2.5"
      role="region"
      aria-label="通知"
    >
      {/* 屏幕阅读器需要被主动告知：错误用 assertive，其余用 polite */}
      <div className="sr-only" aria-live="polite" aria-atomic="false">
        {toasts.map((toast) => (
          <p key={toast.id}>{toast.message}</p>
        ))}
      </div>
      <AnimatePresence>
        {toasts.map((toast) => (
          <motion.div
            key={toast.id}
            initial={{ opacity: 0, y: -10, scale: 0.97 }}
            animate={{
              opacity: 1,
              y: 0,
              scale: 1,
              transition: { duration: 0.24, ease: [0.16, 1, 0.3, 1] },
            }}
            exit={{ opacity: 0, y: -8, scale: 0.97, transition: { duration: 0.16, ease: [0.4, 0, 1, 1] } }}
            role={toast.type === "error" ? "alert" : "status"}
            className={`rounded-[var(--radius-lg)] border px-4 py-3 text-[length:var(--text-body)] shadow-[var(--panel-shadow)] backdrop-blur-[var(--blur-glass)] ${
              toast.type === "success"
                ? "border-[color-mix(in_oklab,var(--tone-success)_36%,transparent)] bg-[var(--tone-success-surface)] text-[var(--tone-success-text)]"
                : toast.type === "error"
                  ? "border-[color-mix(in_oklab,var(--tone-danger)_36%,transparent)] bg-[var(--tone-danger-surface)] text-[var(--tone-danger-text)]"
                  : "border-[var(--panel-border)] bg-[var(--surface-elevated)] text-[var(--text-primary)]"
            }`}
          >
            {toast.message}
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );

  const renderMetrics = () => (
      <MetricsView
        hasAdminAccess={hasAdminAccess}
        health={health}
        loadMetrics={loadMetrics}
        metricsAutoRefresh={metricsAutoRefresh}
        metricsError={metricsError}
        metricsHistory={metricsHistory}
        metricsLoading={metricsLoading}
        metricsSnapshot={metricsSnapshot}
        setMetricsAutoRefresh={setMetricsAutoRefresh}
      />
    );

  const renderOverview = () => (
    <OverviewView
      connection={connection} feed={feed} operations={operations} preview={preview} refreshSeconds={refreshSeconds}
      copyText={copyText} navigateTo={navigateTo} onDrill={(query) => navigateTo("logs", query)}
      onSelect={openLog} onReview={openApproval}
    >
      <ValidationDrawer
        readiness={validationReadiness} role={roleShowcase} setRole={setRoleShowcase} roleStatus={roleShowcaseStatus}
        selected={selectedScenarioId} onLoad={(id) => { loadScenarioIntoGateway(id); navigateTo("gateway"); }}
        launch={launchValidationPreset} download={downloadEvidenceBundle}
        enabled={policies.filter((policy) => policy.enabled).length + "/" + policies.length}
        allowed={tools.filter((tool) => tool.allowed).length + "/" + tools.length}
        keys={managedKeyStats} alerts={alerts.length} replays={replays.length}
        autoRefresh={settings.autoRefresh} setAutoRefresh={(value) => {
          const next = { ...settings, autoRefresh: value };
          setSettings(next);
          writeStorage(STORAGE_KEYS.settings, sanitizeSettingsForStorage(next));
        }}
      />
    </OverviewView>
  );

  const renderLogs = () => (
    <LogsView feed={feed} preview={preview} clearLocalLogs={clearLocalLogs} copyText={copyText}
      downloadLogs={downloadLogs} seedLogs={seedLogs} setSelectedLog={openLog} />
  );

  const renderPolicies = () => <PoliciesView model={policyModel} addToast={addToast} />;

  const renderManagedKeys = () => (
    <ManagedKeysView model={keys} copyText={copyText} settings={settings} setSettings={setSettings}
      hasConsoleToken={hasConsoleToken} addToast={addToast} />
  );

  const renderChat = () => <ChatView chat={chat} navigateTo={navigateTo} copyText={copyText} />;

  const renderGateway = () => (
    <GatewayView
      selectedScenario={selectedScenario}
      gatewayForm={gatewayForm} copyText={copyText}
      onFormChange={(value) => { setGatewayForm(value); setGatewayResult(null); }}
      gatewayLoading={gatewayLoading}
      gatewayResult={gatewayResult}
      toolOptions={tools.map((tool) => tool.tool_name)}
      modelOptions={chat.options.map((option) => option.value)} defaultModel={chat.model}
      mode={health.mode} connected={hasGatewayAccess}
      cancelGateway={cancelGateway} cancelValidation={cancelValidation}
      validationRunning={validationRunning}
      validationResults={validationResults}
      validationHistory={validationHistory}
      validationSummary={validationSummary}
      onSubmitTest={submitGatewayTest}
      onLoadScenario={loadScenarioIntoGateway}
      onRunValidationSuite={runValidationSuite}
      onResetGatewayForm={resetGatewayForm}
      navigateTo={navigateTo}
      onDownloadEvidenceBundle={downloadEvidenceBundle}
      onDownloadValidationResults={downloadValidationResults}
      onRestoreValidationRun={(run) => { restoreValidationRun(run); loadScenarioIntoGateway(run.scenarioId); }}
    />
  );

  const renderSettings = () => user && (
    <SettingsView user={user} settings={settings} save={saveSettings} health={health} checkHealth={checkHealth}
      adminKey={adminKey} hasAdminAccess={hasAdminAccess} hasConsoleToken={hasConsoleToken}
      logout={logout} localLogs={feed.savedCount} history={validationHistory.length}
      navigate={navigateTo} clearLocalData={clearLocalData} />
  );

  const renderHelp = () => (
    <HelpView checkHealth={checkHealth} navigateTo={navigateTo} base={apiBaseUrl} health={health} views={visibleViewItems} copyText={copyText} />
    );

  const renderOrgs = () => (
    <OrgsView connection={connection} context={orgContext} consoleUserId={authSession?.user.id}
      switching={orgSwitchBusy} switchOrg={switchActiveOrg} addToast={addToast} />
  );

  const renderUsage = () => (
    <UsageView connection={connection} refreshSeconds={refreshSeconds} addToast={addToast}
      onConfigureBudgets={() => navigateTo("budgets")} />
  );

  const renderBudgets = () => (
    <BudgetsView connection={connection} refreshSeconds={refreshSeconds} addToast={addToast} />
  );

  const renderGreyband = () => (
    <GreybandView connection={connection} refreshSeconds={refreshSeconds} addToast={addToast}
      onInspect={(requestId) => navigateTo("logs", { request_id: requestId })} />
  );

  const renderContent = () => {
    if (effectiveView === "chat") return renderChat();
    if (effectiveView === "metrics") return renderMetrics();
    if (effectiveView === "logs") return renderLogs();
    if (effectiveView === "approvals") {
      return <ApprovalsView connection={connection} operations={operations} onSelect={openApproval} />;
    }
    if (effectiveView === "policies") return renderPolicies();
    if (effectiveView === "rules") return <RulesView connection={connection} addToast={addToast} />;
    if (effectiveView === "keys") return renderManagedKeys();
    if (effectiveView === "orgs") return renderOrgs();
    if (effectiveView === "usage") return renderUsage();
    if (effectiveView === "budgets") return renderBudgets();
    if (effectiveView === "greyband") return renderGreyband();
    if (effectiveView === "gateway") return renderGateway();
    if (effectiveView === "settings") return renderSettings();
    if (effectiveView === "help") return renderHelp();
    return renderOverview();
  };

  const current = inspection?.source === connection ? inspection : null;
  return (
    <MotionConfig reducedMotion="user">
      {!mounted || !user ? (
        <AuthView auth={auth} apiBaseUrl={apiBaseUrl} theme={resolvedTheme} toggleTheme={toggleTheme}
          enterDemo={() => {
            auth.enterDemo();
            setView("overview");
            setQuery({});
            window.history.replaceState(null, "", "#overview");
          }} />
      ) : (
        <>
          <ConsoleShell
            items={visibleViewItems} current={activeView} user={user} hasAdminAccess={hasAdminAccess}
            preview={preview} health={health} endpoint={apiBaseUrl} org={orgContext} orgBusy={orgSwitchBusy}
            switchOrg={switchActiveOrg} theme={resolvedTheme} toggleTheme={toggleTheme} pending={operations.pending}
            navigate={navigateTo} checkHealth={checkHealth} openDashboard={() => setDashboardOpen(true)}
            logout={logout} compact={settings.compactMode}
          >
            {renderContent()}
          </ConsoleShell>
          {dashboardOpen && connection && (
            <SecurityDashboard connection={connection} metrics={metricsSnapshot} error={metricsError}
              onExit={() => setDashboardOpen(false)}
              onInspect={(id) => { setDashboardOpen(false); navigateTo("logs", { request_id: id }); }} />
          )}
          {current && "log" in current && (
            <LogDetail log={current.log} copyText={copyText} onClose={() => setInspection(null)}
              onReplay={replaySelectedRequest} onReview={openApproval}
              approval={approvals.find((row) => row.request_id === requestId(current.log))} />
          )}
          {current && "approval" in current && hasAdminAccess && (
            <ApprovalDetail row={current.approval} operations={operations} onClose={() => setInspection(null)}
              openLog={(id) => navigateTo("logs", { request_id: id })} />
          )}
        </>
      )}
      {renderToasts()}
    </MotionConfig>
  );
}
