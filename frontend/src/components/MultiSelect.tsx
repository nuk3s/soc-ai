import { ChevronDown } from 'lucide-react';
import { useState } from 'react';

interface MultiSelectProps {
  label: string;
  icon?: React.ReactNode;
  options: Array<{ value: string; label: string }>;
  value: string[];
  onChange: (v: string[]) => void;
}

export function MultiSelect({ label, icon, options, value, onChange }: MultiSelectProps) {
  const [open, setOpen] = useState(false);

  const toggle = (optValue: string) => {
    if (value.includes(optValue)) {
      onChange(value.filter((v) => v !== optValue));
    } else {
      onChange([...value, optValue]);
    }
  };

  const count = value.length;
  const active = count > 0;

  // One height in a filter row: 32 px and weight 500, as the Button of size
  // md. The trigger was 36 px and weight 600 beside 28 px time segments, with
  // hex colors outside the tokens (walk 3, 2026-12-06, shell-x3). An active
  // filter is a selection, so it takes the accent.
  const tone = active
    ? 'border-accent/50 bg-accent/[0.08] text-text'
    : 'border-border-2 bg-surface-1 text-dim hover:border-border-strong';

  return (
    <div
      className="relative"
      onKeyDown={(e) => {
        if (e.key !== 'Escape' || !open) return;
        // The open menu takes this Escape. The bulk bar reads the mark and
        // keeps the selection: one Escape closed the menu and cleared the
        // selection too (review of the bar 2026-12-19, finding 4).
        e.preventDefault();
        setOpen(false);
      }}
    >
      {/* trigger */}
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        data-testid="multiselect-trigger"
        className={`relative flex h-8 items-center gap-1.5 rounded-control border pl-3 pr-7 text-body font-medium transition-colors duration-120 ease-out ${tone}`}
      >
        {icon}
        <span>{active ? `${label} · ${count}` : label}</span>
        <span className="pointer-events-none absolute right-2">
          <ChevronDown size={12} />
        </span>
      </button>

      {open && (
        <>
          {/* backdrop to close on outside click */}
          <div
            className="fixed inset-0 z-[39]"
            onClick={() => setOpen(false)}
          />
          {/* popover */}
          <div className="absolute left-0 top-[calc(100%+6px)] z-40 min-w-[160px] animate-fadeUp rounded-panel border border-border-2 bg-surface-1 p-1.5 shadow-dropdown">
            {options.map((opt) => {
              const checked = value.includes(opt.value);
              return (
                <label
                  key={opt.value}
                  className="flex cursor-pointer items-center gap-2 rounded-chip px-2.5 py-1.5 text-body hover:bg-surface-hover"
                >
                  <input
                    type="checkbox"
                    className="accent-accent"
                    checked={checked}
                    onChange={() => toggle(opt.value)}
                  />
                  <span className={checked ? 'text-text' : 'text-dim'}>{opt.label}</span>
                </label>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
