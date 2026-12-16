export function Switch({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-pressed={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition duration-[var(--dur-fast)] focus:outline-none focus:ring-2 focus:ring-[var(--tone-accent)] disabled:cursor-not-allowed disabled:opacity-50 ${
        checked
          ? "border-[color-mix(in_oklab,var(--tone-accent)_28%,transparent)] bg-[var(--accent-solid)] shadow-[var(--panel-shadow-hover)]"
          : "border-[var(--panel-border)] bg-[var(--surface-raised)]"
      }`}
    >
      <span
        aria-hidden
        className={`h-5 w-5 rounded-full shadow-[var(--panel-shadow-soft)] transition-transform duration-[var(--dur-fast)] ease-[var(--ease-out-quart)] ${
          checked ? "bg-[var(--accent-on-solid)] translate-x-5" : "bg-[var(--text-primary)] translate-x-0.5"
        }`}
      />
    </button>
  );
}
