import type { IconComponent } from "./components/ui-kit";

export type ViewKey = "chat" | "overview" | "metrics" | "logs" | "approvals" | "greyband" | "policies" | "rules" | "keys" | "orgs" | "usage" | "budgets" | "gateway" | "settings" | "help";

export type SessionUser = {
  id: string;
  name: string;
  email: string;
  role: string;
  createdAt: string;
};

export type AuthSession = {
  accessToken: string;
  expiresAt: number;
  tokenType: "bearer";
  user: SessionUser;
};

export type OrgInfo = {
  id: number;
  slug: string;
  name: string;
  is_default: boolean;
  role: string;
};

export type OrgListItem = OrgInfo & {
  member_count?: number;
  sso_enabled?: boolean;
  sso_provider?: string;
};

export type OrgMemberItem = {
  user_id: number;
  name: string;
  email: string;
  platform_role: string;
  is_active: boolean;
  org_role: string;
  joined_at: string;
};

export type SsoConfigItem = {
  org_id: number;
  provider_name: string;
  client_id: string;
  client_secret_masked: string;
  issuer_url: string;
  scopes: string;
  jit_enabled: boolean;
  default_role: string;
  enabled: boolean;
};

export type SsoHandoff = {
  access_token: string;
  token_type: string;
  expires_at: number;
};

export type InterceptLog = {
  id: number;
  request_id?: string;
  timestamp: string;
  threat_type: string;
  action_taken: string;
  original_prompt: string;
  details: Record<string, unknown>;
};

export type PolicyRule = {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: "low" | "medium" | "high";
  scope: string;
  pattern?: string;
  systemManaged?: boolean;
  custom?: boolean;
};

export type ToolPermission = {
  id: string;
  name: string;
  description: string;
  allowed: boolean;
  requiresAdminApproval?: boolean;
  systemManaged?: boolean;
};

export type AppSettings = {
  apiBase: string;
  adminApiKey: string;
  clientApiKey: string;
  themeMode: "system" | "light" | "dark";
  autoRefresh: boolean;
  refreshInterval: number;
  compactMode: boolean;
  desktopNotifications: boolean;
};

export type Toast = {
  id: string;
  type: "success" | "error" | "info";
  message: string;
};

export type ChatMessage = {
  id: string;
  role: "user" | "assistant";
  content: string;
  incomplete?: boolean;
};

export type HealthState = {
  status: "unknown" | "checking" | "online" | "offline";
  mode?: string;
  sharedState?: string;
  message: string;
};

export type LocalDecision = {
  allowed: boolean;
  riskScore: number;
  reason: string;
  matchedRules: string[];
  layer: string;
  category?: string;
  recommendedAction?: string;
};

export type ManagedRow = {
  id: number;
  org_id: number | null;
  can_manage: boolean;
};

export type BackendPolicy = ManagedRow & {
  name: string;
  blacklist_keyword: string;
  description: string;
  severity: string;
  scope: string;
  enabled: boolean;
  system_managed: boolean;
};

export type BackendToolPolicy = ManagedRow & {
  tool_name: string;
  description: string;
  allowed: boolean;
  requires_admin_approval: boolean;
  system_managed: boolean;
};

export type AnalyzeResponse = {
  decision: "allowed" | "blocked";
  risk_score: number;
  category: string;
  recommended_action: string;
  blocked_checks: Array<Record<string, unknown>>;
  checks: Record<string, Record<string, unknown>>;
  separation?: Record<string, string>;
};

export type ApprovalItem = {
  id: number;
  request_id: string;
  status: string;
  threat_type: string;
  reason: string;
  recommended_action: string;
  original_prompt: string;
  tool_name: string;
  categories: string[];
  evidence: string[];
  details: Record<string, unknown>;
  reviewed_by: string;
  review_comment: string;
  kind?: "review" | "tool_execution";
  expires_at?: string | null;
  consumed_at?: string | null;
  created_at: string;
  updated_at: string;
};

export type AlertItem = {
  id: number;
  request_id: string;
  severity: string;
  channel: string;
  title: string;
  summary: string;
  status: string;
  details: Record<string, unknown>;
  created_at: string;
};

export type ReplayItem = {
  id: number;
  source_request_id: string;
  replay_request_id: string;
  triggered_by: string;
  verdict: string;
  risk_score: string;
  category: string;
  details: Record<string, unknown>;
  created_at: string;
};

export type ManagedApiKeyRole = "admin" | "security_admin" | "client" | "gateway";

export type ManagedApiKeyItem = {
  id: number;
  name: string;
  role: ManagedApiKeyRole | string;
  description: string;
  key_prefix: string;
  masked_key: string;
  created_by: string;
  is_active: boolean;
  expires_at: string | null;
  last_used_at: string | null;
  last_used_by: string;
  created_at: string;
  updated_at: string;
};

export type ManagedApiKeyIssueState = {
  action: "created" | "rotated";
  apiKey: string;
  item: ManagedApiKeyItem;
};

export type CustomRuleItemType = "regex" | "keyword";

export type CustomRuleTarget = "prompt" | "response" | "any";

export type CustomRuleAction = "block" | "redact" | "alert";

export type CustomRuleItem = ManagedRow & CustomRuleDraft & {
  created_at: string;
  updated_at: string;
};

export type CustomRuleDraft = {
  name: string;
  description: string;
  rule_type: CustomRuleItemType;
  pattern: string;
  target: CustomRuleTarget;
  action: CustomRuleAction;
  risk_score: number;
  enabled: boolean;
};

export type RuleTestMatch = {
  matched_text: string;
  span: [number, number];
};

export type RuleTestResult = {
  rule: { name: string; pattern: string; action: string; target: string };
  matched: boolean;
  match_count: number;
  matches: RuleTestMatch[];
};

export type DlpStatusInfo = {
  mode: "off" | "monitor" | "redact" | "block" | string;
  builtin_patterns: Array<{ type: string; risk_score: number; pattern: string }>;
};

export type RoleShowcaseId = "admin" | "client" | "gateway";

export type RoleShowcaseDefinition = {
  id: RoleShowcaseId;
  label: string;
  badge: string;
  description: string;
  icon: IconComponent;
  tone: string;
  authHint: string;
  judgeFocus: string;
  suitableFor: string;
  allowed: string[];
  restricted: string[];
};

export type MetricsRouteRow = {
  route: string;
  requests: number;
  statusCodes: Record<string, number>;
  latencySum: number;
  latencyCount: number;
};

export type ParsedMetrics = {
  totalRequests: number;
  forbiddenRequests: number;
  serverErrors: number;
  clientErrors: number;
  latencySum: number;
  latencyCount: number;
  routes: MetricsRouteRow[];
  retentionPurged: Record<string, number>;
};

export type MetricsHistoryPoint = {
  ts: number;
  totalRequests: number;
  forbiddenRequests: number;
  serverErrors: number;
  latencySum: number;
  latencyCount: number;
};

export type UsageAggregate = {
  requests: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number | null;
  unpriced_requests: number;
};

export type UsageSummary = {
  window: { since: string; until: string };
  currency: string;
  totals: UsageAggregate;
  by_model: Array<UsageAggregate & { model: string }>;
  by_key: Array<UsageAggregate & { api_key_id: number | null; key_prefix: string }>;
  by_org: Array<UsageAggregate & { org_id: number | null }>;
};

export type BudgetPeriod = "day" | "month";

export type BudgetStatus = {
  period_key: string;
  period_start: string;
  period_end: string;
  tokens_used: number;
  cost_usd_used: number | null;
  unpriced_requests: number;
  token_usage_percent: number | null;
  cost_usage_percent: number | null;
  soft_threshold_reached: boolean;
  hard_limit_exceeded: boolean;
};

export type BudgetPolicyItem = {
  id: number;
  org_id: number | null;
  api_key_id: number | null;
  model: string | null;
  name: string;
  period: BudgetPeriod;
  token_limit: number | null;
  cost_limit_usd: number | null;
  soft_threshold_percent: number;
  enabled: boolean;
  last_soft_alert_period: string | null;
  can_manage: boolean;
  created_at: string;
  updated_at: string;
  status: BudgetStatus;
};

export type BudgetDraft = {
  name: string;
  org_id: string;
  api_key_id: string;
  model: string;
  period: BudgetPeriod;
  token_limit: string;
  cost_limit_usd: string;
  soft_threshold_percent: string;
  enabled: boolean;
};

export type GreybandLabelVerdict = "attack" | "benign" | "unsure" | "unlabeled";

export type GreybandCandidate = {
  log_id: number;
  request_id: string;
  timestamp: string;
  threat_type: string;
  action_taken: string;
  layer: string;
  reason: string;
  score: number;
  language: string;
  text: string;
  labeled: boolean;
  label: "attack" | "benign" | "unsure" | null;
  label_id: number | null;
  labeled_by: string;
  note: string;
  labeled_at: string;
};

export type GreybandPage = {
  items: GreybandCandidate[];
  next_cursor: string | null;
  limit: number;
};

export type GreybandStats = {
  window: { since: string; until: string };
  total_events: number;
  action_counts: { Blocked: number; Monitored: number; Redacted: number };
  monitored_events: number;
  model_responses: number;
  grey_band_rate: number | null;
  monitored_share: number | null;
  labels: { attack: number; benign: number; unsure: number; unlabeled: number };
  benign_feedback: number;
  false_positive_rate: number | null;
  score_histogram: Array<{ bucket: string; count: number }>;
  by_language: Array<{ language: string; count: number }>;
  by_layer: Array<{ layer: string; count: number }>;
  by_rule: Array<{ rule: string; count: number }>;
  truncated: boolean;
};
