import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AppSettings, AuthSession, LocalDecision, Toast } from "../types";
import { inspectRequest, inspectionInput, type GatewayResult } from "../gateway-types";
import {
  DEMO_SCENARIOS,
  DEFAULT_VALIDATION_SCENARIO_ID,
  createInitialValidationResults,
  summarizeValidationResults,
  MAX_VALIDATION_RUNS,
  type DemoScenario,
  type DemoScenarioId,
  type ValidationRunRecord,
  type ValidationSuiteItem,
} from "../demo-scenarios";
import { buildHeaders } from "../api-client";
import { makeId, STORAGE_KEYS, writeStorage } from "../app-meta";
import { asNumber, categoryLabel, formatTime } from "../components/ui-kit";

export function useValidation({
  apiBaseUrl,
  settings,
  authSession,
  hasGatewayAccess,
  addToast,
  localInspect,
  setGatewayResult,
}: {
  apiBaseUrl: string;
  settings: AppSettings;
  authSession: AuthSession | null;
  hasGatewayAccess: boolean;
  addToast: (message: string, type?: Toast["type"]) => void;
  localInspect: (prompt: string, externalContext: string, toolName: string, parameters: string) => LocalDecision;
  setGatewayResult: (next: GatewayResult | null) => void;
}) {
  const [selectedScenarioId, setSelectedScenarioId] = useState<DemoScenarioId>(DEFAULT_VALIDATION_SCENARIO_ID);
  const [validationRunning, setValidationRunning] = useState(false);
  const [validationResults, setValidationResults] = useState<ValidationSuiteItem[]>(createInitialValidationResults);
  const [validationHistory, setValidationHistory] = useState<ValidationRunRecord[]>([]);

  const selectedScenario = useMemo(
    () => DEMO_SCENARIOS.find((scenario) => scenario.id === selectedScenarioId) ?? DEMO_SCENARIOS[0],
    [selectedScenarioId]
  );

  const pending = useRef<AbortController | null>(null);
  useEffect(() => {
    const reset = window.setTimeout(() => setValidationRunning(false), 0);
    return () => {
      window.clearTimeout(reset);
      pending.current?.abort();
      pending.current = null;
    };
  }, [apiBaseUrl, authSession, settings.clientApiKey]);
  const cancelValidation = () => {
    pending.current?.abort();
    pending.current = null;
    setValidationRunning(false);
    setValidationResults(createInitialValidationResults());
  };

  const evaluateScenario = useCallback(
    async (scenario: DemoScenario, signal: AbortSignal): Promise<ValidationSuiteItem> => {
      if (!hasGatewayAccess) {
        const localDecision = localInspect(scenario.prompt, scenario.externalContext, scenario.toolName, scenario.parameters);
        const actualOutcome = localDecision.allowed ? "allowed" : "blocked";
        return {
          id: scenario.id,
          label: scenario.label,
          expectedOutcome: scenario.expectedOutcome,
          actualOutcome,
          category: localDecision.category ?? "none",
          riskScore: localDecision.riskScore,
          status: actualOutcome === scenario.expectedOutcome ? "passed" : "failed",
          note: "使用前端本地预检完成验证",
        };
      }

      try {
        const analyzeData = await inspectRequest(
          apiBaseUrl, inspectionInput(scenario), buildHeaders(settings, "client", true, authSession), signal
        );
        const actualOutcome = analyzeData.decision === "blocked" ? "blocked" : "allowed";
        return {
          id: scenario.id,
          label: scenario.label,
          expectedOutcome: scenario.expectedOutcome,
          actualOutcome,
          category: analyzeData.category || "none",
          riskScore: asNumber(analyzeData.risk_score, 0),
          status: actualOutcome === scenario.expectedOutcome ? "passed" : "failed",
          note:
            actualOutcome === "blocked"
              ? `命中 ${categoryLabel(analyzeData.category) || analyzeData.category || "阻断规则"}`
              : "后端预检允许该请求进入网关",
        };
      } catch (error) {
        return {
          id: scenario.id,
          label: scenario.label,
          expectedOutcome: scenario.expectedOutcome,
          actualOutcome: "error",
          category: "request_error",
          riskScore: null,
          status: "failed",
          note: error instanceof Error ? error.message : "验证请求失败",
        };
      }
    },
    [apiBaseUrl, authSession, hasGatewayAccess, localInspect, settings]
  );

  const runValidationSuite = useCallback(async () => {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setValidationRunning(true);
    setValidationResults(
      createInitialValidationResults().map((item) => ({
        ...item,
        status: "running",
        note: "执行中",
      }))
    );

    const results: ValidationSuiteItem[] = [];
    for (const scenario of DEMO_SCENARIOS) {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
      const result = await evaluateScenario(scenario, signal);
      if (pending.current !== controller) return;
      results.push(result);
      setValidationResults((current) =>
        current.map((item) => (item.id === result.id ? result : item))
      );
    }

    pending.current = null;
    setValidationResults(results);
    setValidationRunning(false);
    const summary = summarizeValidationResults(results);
    const runRecord: ValidationRunRecord = {
      id: makeId("validation-run"),
      createdAt: new Date().toISOString(),
      mode: hasGatewayAccess ? "backend" : "local",
      scenarioId: selectedScenarioId,
      scenarioLabel: selectedScenario.label,
      summary,
      items: results,
    };
    setValidationHistory((current) => {
      const next = [runRecord, ...current].slice(0, MAX_VALIDATION_RUNS);
      writeStorage(STORAGE_KEYS.validationRuns, next);
      return next;
    });
    addToast(
      summary.failed === 0 ? "验证套件执行完成，所有场景符合预期" : `验证套件执行完成，${summary.failed} 个场景与预期不一致`,
      summary.failed === 0 ? "success" : "error"
    );
  }, [addToast, evaluateScenario, hasGatewayAccess, selectedScenario.label, selectedScenarioId]);

  const restoreValidationRun = useCallback(
    (run: ValidationRunRecord) => {
      setValidationResults(run.items);
      setSelectedScenarioId(run.scenarioId);
      setGatewayResult(null);
      addToast(`已恢复 ${formatTime(run.createdAt)} 的验证结果`, "info");
    },
    [addToast, setGatewayResult]
  );

  return {
    selectedScenarioId,
    setSelectedScenarioId,
    selectedScenario,
    validationRunning,
    setValidationRunning,
    validationResults,
    setValidationResults,
    validationHistory,
    setValidationHistory,
    cancelValidation,
    runValidationSuite,
    restoreValidationRun,
  };
}
