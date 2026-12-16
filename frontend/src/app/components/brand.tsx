import { Moon, Sun } from "lucide-react";

export function BrandMark({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 44" fill="currentColor" aria-hidden className={"brand-mark " + className}>
      <path d="M20 1 38 11.3 31.5 15 20 8.5 8.5 15v5.5L20 27l5-2.8 6.5 3.8L20 34.5 2 24.2V11.3Z" />
      <path d="M20 43 2 32.7 8.5 29 20 35.5 31.5 29v-5.5L20 17l-5 2.8L8.5 16 20 9.5l18 10.3v12.9Z" />
    </svg>
  );
}

export function Wordmark() {
  return <span className="wordmark"><BrandMark />Shadow<span>Agent</span></span>;
}

export function ThemeButton({ theme, onToggle }: { theme: "light" | "dark"; onToggle: () => void }) {
  const dark = theme === "dark";
  const Icon = dark ? Sun : Moon;
  const name = dark ? "切换浅色主题" : "切换深色主题";
  return <button type="button" className="icon-control theme-control" onClick={onToggle} aria-label={name} title={name}>
    <Icon key={theme} aria-hidden />
  </button>;
}
