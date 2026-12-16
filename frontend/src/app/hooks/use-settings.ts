import { useEffect, useState } from "react";
import type { AppSettings, Toast } from "../types";
import { DEFAULT_SETTINGS, sanitizeSettingsForStorage, STORAGE_KEYS, writeStorage } from "../app-meta";

export function useSettings({ addToast, mounted }: {
  addToast: (message: string, type?: Toast["type"]) => void;
  mounted: boolean;
}) {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [resolvedTheme, setResolvedTheme] = useState<"light" | "dark">("light");

  useEffect(() => {
    if (!mounted) return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const applyTheme = () => {
      const next = settings.themeMode === "system" ? (media.matches ? "dark" : "light") : settings.themeMode;
      document.documentElement.dataset.theme = next;
      setResolvedTheme(next);
    };
    applyTheme();
    media.addEventListener("change", applyTheme);
    return () => media.removeEventListener("change", applyTheme);
  }, [mounted, settings.themeMode]);

  const saveSettings = (next: AppSettings, notify = false) => {
    const clean = sanitizeSettingsForStorage(next);
    setSettings({ ...clean, adminApiKey: next.adminApiKey.trim(), clientApiKey: next.clientApiKey.trim() });
    if (!writeStorage(STORAGE_KEYS.settings, clean)) {
      addToast("浏览器未允许存储，设置只在本页生效", "info");
    } else if (notify) {
      addToast("设置已保存", "success");
    }
  };
  const toggleTheme = () => saveSettings({ ...settings, themeMode: resolvedTheme === "dark" ? "light" : "dark" });

  return { settings, setSettings, resolvedTheme, toggleTheme, saveSettings };
}
