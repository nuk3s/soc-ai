// What we KNOW about a host — and one honest line about what we don't.
//
// The old page gave all twelve schema fields a card each, empty or not, so the
// common case (one fact) was sixteen boxes of absence. This file renders only
// resolved facts as rows — value, provenance in words, relative freshness —
// and collapses every unknown into a single line that says why each gap is a
// gap. The machinery (rung names, confidence floats, wall-clock stamps, the
// suppressed lane under an override) lives behind each row's "Why?" drawer:
// available to whoever asks "says who?", ambient for nobody.

import { Check, Pencil } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import {
  clearDossierOverride,
  setDossierOverride,
  type DossierOverrideInput,
} from '../lib/api';
import { cn } from '../lib/cn';
import { criticalityAccent } from '../lib/hostColors';
import {
  activityProfileView,
  confidencePhrase,
  factsCounter,
  fieldLabel,
  plainEvidence,
  isJsonField,
  isWithheldGuess,
  partitionFields,
  removeOutcome,
  valueText,
  withheldFacts,
  withheldGuess,
  withheldPhrase,
  portString,
  portsView,
  provenancePhrase,
  relativeAge,
  ROLE_VOCABULARY,
  unresolvedPhrase,
  roleLabel,
  sweepWindowWords,
} from '../lib/hostDossier';
import { timeTitle, utcStamp, utcTimesInText } from '../lib/timeRange';
import { UtcTime } from './UtcTime';
import type { Dossier, DossierField, DossierFieldName } from '../lib/types';
import { useDossierWrite } from '../lib/useDossierWrite';
import { Button } from './ui/Button';
import { FIXED_WINDOW_SENTENCE } from './FixedWindowNote';
import { Panel, PanelHeader } from './Panel';
import { RoleChoice } from './RoleChoice';
import { TimeText } from './TimeText';
import { PressError } from './PressError';

/** The two why-care fields the briefing strip carries. They lead the page up
 *  there; a second row down here would state the same fact twice on one
 *  screen — the duplication the dogfood pass counted six deep on conflicts. */
export const BRIEFING_FIELDS: ReadonlySet<DossierFieldName> = new Set([
  'criticality',
  'policy_notes',
]);

/** Small mono chip, the vocabulary the alert rows already use. */
function Chip({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className="rounded-chip border border-border-input bg-surface-3 px-1.5 py-px font-mono text-micro text-text-2"
    >
      {children}
    </span>
  );
}

// ---- the declare / edit form ------------------------------------------------

export interface DeclareEditorProps {
  f: DossierField;
  busy: boolean;
  onSave: (body: DossierOverrideInput) => void;
  onCancel: () => void;
  /** Validation problems are the parent's error line, beside the control. */
  onInvalid: (msg: string) => void;
  /** Set when the field carries a declaration the operator may remove. The
   *  Edit form had no way out of a declaration; the button states the real
   *  outcome (lib/hostDossier `removeOutcome`). */
  onRemove?: () => void;
  /** The role list, from the summary wire (see lib/hostDossier
   *  `roleVocabulary`). Omitted, it falls back to the frontend's
   *  ROLE_VOCABULARY, so the declare form and the host filter offer the same
   *  vocabulary (the F10 finding). */
  roleVocabulary?: readonly string[];
}

/**
 * The one form that writes a declaration, shared by fact rows, the why-care
 * strip and the unknown line so the three cannot drift. A role declaration
 * uses the RoleChoice list of the Hosts bulk bar, because a typed
 * "Hypervisor" would be disputed against the canonical `hypervisor` forever.
 *
 * Here the list adds Other with a text box: this declares one host the
 * operator has looked at, and a novel role costs one row. The bulk bar has no
 * Other. Bulk writes the same value to every selected host, where a typo
 * becomes a bucket in the ROLES distribution, and the server refuses it.
 */
export function DeclareEditor({
  f,
  busy,
  onSave,
  onCancel,
  onInvalid,
  roleVocabulary,
  onRemove,
}: DeclareEditorProps) {
  const jsonField = isJsonField(f.field);
  const label = fieldLabel(f.field);
  const [draft, setDraft] = useState(() =>
    jsonField
      ? JSON.stringify(f.value_json ?? f.inferred_value_json ?? null, null, 2)
      : (f.value ?? f.inferred_value ?? ''),
  );
  const [note, setNote] = useState(f.operator_note ?? '');

  const save = () => {
    const trimmedNote = note.trim();
    const base = { field: f.field, ...(trimmedNote ? { note: trimmedNote } : {}) };
    if (jsonField) {
      const raw = draft.trim();
      if (!raw) return onInvalid('A declaration needs a value.');
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return onInvalid(`That is not valid JSON. soc-ai stores ${label} as a structured value.`);
      }
      // `null` parses fine and would post a declaration that resolves to
      // nothing — the same thing the server's empty_override rule refuses.
      if (parsed == null) return onInvalid('A declaration needs a value.');
      onSave({ ...base, value_json: parsed });
    } else {
      const value = draft.trim();
      if (!value) return onInvalid('A declaration needs a value.');
      onSave({ ...base, value });
    }
  };

  return (
    <div className="mt-2 flex flex-col gap-2 rounded-panel border border-border-input bg-surface-2 px-3 py-2.5">
      <label className="text-meta font-semibold text-dim" htmlFor={`declare-${f.field}`}>
        Value{jsonField ? ' (JSON)' : ''}
      </label>
      {jsonField ? (
        <textarea
          id={`declare-${f.field}`}
          aria-label={`Value for ${label}`}
          value={draft}
          rows={6}
          onChange={(e) => setDraft(e.target.value)}
          className="w-full rounded-control border border-border-input bg-bg px-3 py-2 font-mono text-meta text-text outline-none focus:border-accent"
        />
      ) : f.field === 'role' ? (
        // The role list the Hosts bulk bar uses, plus Other for a role the
        // classifier does not know (dogfood 2026-10-19, R4-D20).
        <RoleChoice
          id={`declare-${f.field}`}
          label={`Value for ${label}`}
          value={draft}
          onChange={setDraft}
          vocabulary={roleVocabulary ?? ROLE_VOCABULARY}
          variant="form"
        />
      ) : (
        <input
          id={`declare-${f.field}`}
          aria-label={`Value for ${label}`}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
        />
      )}
      {/* The Operator note fact is a note. A second Note box under its value
          read as a duplicate (dogfood 2026-10-06), so that form has one box. */}
      {f.field !== 'policy_notes' && (
        <>
          <label className="text-meta font-semibold text-dim" htmlFor={`declare-note-${f.field}`}>
            Note <span className="font-normal text-faint">· optional · recorded with your name</span>
          </label>
          <input
            id={`declare-note-${f.field}`}
            aria-label={`Note for ${label}`}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Optional. How you know this."
            className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
          />
        </>
      )}
      <div className="flex items-center gap-2">
        <Button variant="primary" loading={busy} onClick={save} icon={<Check size={12} aria-hidden />}>
          Save
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
      {onRemove && (
        <div>
          <Button variant="quiet" data-testid={`declare-remove-${f.field}`} disabled={busy} onClick={onRemove}>
            {removeOutcome(f)}
          </Button>
        </div>
      )}
    </div>
  );
}

// ---- payload rows -----------------------------------------------------------

/** A structured payload as readable rows. The drawer printed
 *  `[{"port":389,…}]` and `{"hour_of_day":…}` verbatim.
 *
 *  `windowDays` is the sweep window. The connection counts cover it, and the
 *  time filter of the host page does not change them, so the rows say
 *  which days they cover. */
function PayloadRows({
  field,
  payload,
  windowDays,
}: {
  field: DossierFieldName;
  payload: unknown;
  windowDays?: number | null;
}) {
  if (field === 'activity_profile') {
    const view = activityProfileView(payload);
    if (view) {
      const active = view.hours.filter((v) => v > 0).length;
      return (
        <ul data-testid="why-payload" className="ml-1 flex flex-col gap-0.5 text-meta text-dim">
          <li>· active in {active} of 24 hours of the day</li>
          {view.lines.map((line) => (
            <li key={line}>· {line}</li>
          ))}
        </ul>
      );
    }
  }
  const entries = Array.isArray(payload) ? payload : portsView(payload)?.ports ?? null;
  if (entries) {
    const counted = entries.some(
      (entry) =>
        !!entry && typeof entry === 'object' && typeof (entry as Record<string, unknown>).count === 'number',
    );
    return (
      <ul data-testid="why-payload" className="ml-1 flex flex-col gap-0.5 text-meta text-dim">
        {counted && (
          <li data-testid="why-payload-window" className="text-faint">
            The connection counts cover the {sweepWindowWords(windowDays)}. {FIXED_WINDOW_SENTENCE}
          </li>
        )}
        {entries.map((entry, i) => {
          const rec = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : null;
          const count = rec && typeof rec.count === 'number' ? rec.count : null;
          const svc = rec && typeof rec.service === 'string' ? rec.service : null;
          return (
            <li key={i}>
              · {portString(entry)}
              {svc ? ` · ${svc}` : ''}
              {count != null ? ` · ${count.toLocaleString()} connections` : ''}
            </li>
          );
        })}
      </ul>
    );
  }
  if (payload && typeof payload === 'object') {
    return (
      <ul data-testid="why-payload" className="ml-1 flex flex-col gap-0.5 text-meta text-dim">
        {Object.entries(payload as Record<string, unknown>).map(([key, value]) => (
          <li key={key}>
            · {key.replace(/_/g, ' ')}:{' '}
            {value != null && typeof value === 'object' ? 'a structured value' : String(value)}
          </li>
        ))}
      </ul>
    );
  }
  return null;
}

// ---- value rendering --------------------------------------------------------

/** The hour-of-day histogram as 24 bars. The one field that wants a chart was
 *  the one field shipped as `{"0":120,...}` — F8. */
function HourBars({ hours }: { hours: number[] }) {
  const peak = hours.reduce((max, v) => Math.max(max, v), 0) || 1;
  return (
    <svg
      viewBox="0 0 240 36"
      className="mt-1.5 h-9 w-[240px] max-w-full text-mono-green"
      role="img"
      aria-label="events by hour of day (UTC)"
    >
      {hours.map((v, h) => {
        const barHeight = v > 0 ? Math.max(2, (v / peak) * 32) : 1;
        return (
          <rect
            key={h}
            x={h * 10}
            y={36 - barHeight}
            width={7}
            height={barHeight}
            fill="currentColor"
            opacity={v > 0 ? 0.9 : 0.25}
          />
        );
      })}
    </svg>
  );
}

/** A port payload as chips — one chip per port, never a comma-string split
 *  apart, with the connection count in the hover. */
function PortChips({ payload }: { payload: unknown[] }) {
  if (payload.length === 0) return <span className="text-body text-faint">none seen</span>;
  return (
    <span className="flex flex-wrap gap-1.5">
      {payload.map((entry, i) => {
        const rec = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : null;
        const count = rec && typeof rec.count === 'number' ? rec.count : null;
        const svc = rec && typeof rec.service === 'string' ? rec.service : null;
        return (
          <Chip key={i} title={count != null ? `${count.toLocaleString()} connections` : undefined}>
            {portString(entry)}
            {svc ? ` · ${svc}` : ''}
          </Chip>
        );
      })}
    </span>
  );
}

/** One fact's value, rendered per field so the reader gets the fact and not
 *  the payload's shape. Falls back to the scalar (the exact string the
 *  investigation prompt prints) for anything unrecognised. */
function FactValue({ f }: { f: DossierField }) {
  if (f.field === 'activity_profile') {
    const view = activityProfileView(f.value_json, f.value);
    return (
      <div className="min-w-0">
        {f.value && <div className="text-body text-text">{f.value}</div>}
        {view && (
          <>
            <HourBars hours={view.hours} />
            {view.lines.length > 0 && (
              <div className="mt-1 text-meta leading-[1.5] text-dim">
                {view.lines.join(' · ')}
              </div>
            )}
          </>
        )}
        {!view && f.value_json != null && (
          <div className="break-words font-mono text-meta text-dim">
            {JSON.stringify(f.value_json)}
          </div>
        )}
      </div>
    );
  }
  if (f.field === 'management_plane') {
    // The wire's own yes/no first: {"answers": false, ...} rendered as raw
    // JSON reads like an exposure to a skimming eye (the 2026-08-09 dogfood
    // caught the true case dumped verbatim on the flagship host).
    const view = portsView(f.value_json);
    if (view) {
      const denied = view.answers === false || (f.value ?? '').trim().toLowerCase() === 'no';
      if (denied || view.ports.length === 0) {
        return <span className="text-body text-dim">no admin interface answers</span>;
      }
      return (
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="text-body text-text">answers on</span>
          <PortChips payload={view.ports} />
        </span>
      );
    }
  }
  if (f.field === 'services_offered') {
    // The builder's rich entry list keeps its per-port counts; the dict
    // family ({ports: [...]}) flattens to plain port chips.
    if (Array.isArray(f.value_json)) return <PortChips payload={f.value_json} />;
    const view = portsView(f.value_json);
    if (view) return <PortChips payload={view.ports} />;
  }
  if (f.field === 'is_static_addressed') {
    const v = (f.value ?? '').trim().toLowerCase();
    if (v === 'yes') return <span className="text-body text-text">static</span>;
    if (v === 'no') return <span className="text-body text-text">DHCP</span>;
  }
  if (f.field === 'criticality' && f.value) {
    // The one value on the page whose whole job is to be seen first.
    return (
      <span
        title="How much this machine matters"
        className={cn(
          'inline-flex rounded-chip border px-2.5 py-1 font-mono text-meta font-semibold',
          criticalityAccent(f.value),
        )}
      >
        {f.value}
      </span>
    );
  }
  if (f.value != null && f.value.trim() !== '') {
    // A role reads as its label. The declared role printed the slug
    // "domain_controller" one row from "domain controller".
    return (
      <span className="break-words text-body text-text" title={f.field === 'role' ? f.value : undefined}>
        {f.field === 'role' ? roleLabel(f.value) : f.value}
      </span>
    );
  }
  if (f.value_json != null) {
    return (
      <span className="break-words font-mono text-meta text-text-2">
        {JSON.stringify(f.value_json)}
      </span>
    );
  }
  return <span className="text-faint">—</span>;
}

// ---- the evidence drawer ----------------------------------------------------

/** Everything a reader gets when they ask "says who?": the evidence strings
 *  with their "(from …)" attribution, the rung, the stored confidence and
 *  strength, wall-clock stamps — and, under a declaration, the sweep's own
 *  suppressed reading plus the way out of the declaration. This is the ONE
 *  place the machinery vocabulary is allowed on this page. */
function WhyDrawer({
  f,
  canDeclare,
  busy,
  onRemove,
  windowDays,
}: {
  f: DossierField;
  canDeclare: boolean;
  busy: boolean;
  onRemove: () => void;
  windowDays?: number | null;
}) {
  const sources = Object.entries(f.evidence ?? {});
  if (sources.length === 0 && !f.overridden) return null;

  const sweeps = valueText(f.field, f.inferred_value, f.inferred_value_json);

  return (
    <details className="mt-1.5">
      <summary className="cursor-pointer select-none text-meta text-faint hover:text-dim">
        Why?{sources.length > 0 ? ` · ${sources.length} source${sources.length === 1 ? '' : 's'}` : ''}
      </summary>
      <div className="mt-2 flex flex-col gap-2.5 rounded-panel border border-border bg-surface-2 px-3 py-2.5">
        {f.overridden && (
          <div className="flex flex-col gap-1 text-meta text-dim">
            <div>
              Declared by{' '}
              <span className="font-semibold text-text-2">{f.operator_actor ?? 'an operator'}</span>
              {f.operator_set_at ? (
                <span className="text-faint"> · <UtcTime iso={f.operator_set_at} /></span>
              ) : null}
            </div>
            <div>
              The sweep's own reading:{' '}
              {sweeps != null ? (
                <>
                  <span className="text-text-2">{sweeps}</span>
                  <span className="text-faint">
                    {f.inferred_confidence != null ? ` · ${f.inferred_confidence.toFixed(2)}` : ''}
                    {f.inferred_source ? ` · ${f.inferred_source}` : ''}
                  </span>
                </>
              ) : (
                <span className="text-faint">nothing. The sweep does not infer this field</span>
              )}
            </div>
          </div>
        )}

        {sources.map(([source, raw]) => {
          const entry =
            raw && typeof raw === 'object'
              ? (raw as Record<string, unknown>)
              : ({} as Record<string, unknown>);
          const strings = Array.isArray(entry.strings) ? (entry.strings as unknown[]) : [];
          const conf = typeof entry.confidence === 'number' ? entry.confidence.toFixed(2) : null;
          return (
            <div key={source}>
              <div className="mb-1 flex flex-wrap items-center gap-2">
                <Chip>{source}</Chip>
                {entry.value != null && (
                  <span className="text-meta text-text-2">
                    {f.field === 'role' ? roleLabel(String(entry.value)) : String(entry.value)}
                  </span>
                )}
                {typeof entry.strength === 'string' && (
                  <span className="text-micro text-faint">{entry.strength}</span>
                )}
                {conf && <span className="font-mono text-micro text-faint">{conf}</span>}
                {typeof entry.last_seen === 'string' && (
                  <UtcTime className="font-mono text-micro text-faint" iso={entry.last_seen} />
                )}
              </div>
              {strings.length > 0 && (
                <ul className="ml-1 flex flex-col gap-0.5">
                  {strings.map((line, i) => (
                    <li key={i} className="text-meta leading-[1.5] text-dim" title={utcTimesInText(String(line))}>
                      · <TimeText text={plainEvidence(String(line))} />
                    </li>
                  ))}
                </ul>
              )}
              {typeof entry.conflict === 'string' && (
                <div className="mt-1 text-meta text-warn">sources disagree: {entry.conflict}</div>
              )}
            </div>
          );
        })}

        {(f.observed_at || f.last_run_at) && (
          <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-micro text-faint">
            {f.observed_at && <span>evidence <UtcTime className="font-mono" iso={f.observed_at} /></span>}
            {f.last_run_at && <span>checked <UtcTime className="font-mono" iso={f.last_run_at} /></span>}
          </div>
        )}

        {/* The structured payload, as rows. Raw JSON is no answer to "says
            who?" (F8, and the 2026-10-01 dogfood). */}
        {isJsonField(f.field) && f.value_json != null && (
          <PayloadRows field={f.field} payload={f.value_json} windowDays={windowDays} />
        )}

        {/* The way OUT of a declaration, labelled with its consequence. The old
            "Hand back to the builder" offered, on fields the sweep never works
            out, to trade a value for nothing — without saying so (F5). An open
            disagreement moves this decision to the why-care strip instead. */}
        {canDeclare && f.overridden && !f.conflict && (
          <div>
            <Button variant="quiet" disabled={busy} onClick={onRemove}>
              {removeOutcome(f)}
            </Button>
          </div>
        )}
      </div>
    </details>
  );
}

// ---- one fact row -----------------------------------------------------------

/** The value of a fact row keeps room for a MAC address on one line. The text
 *  beside it goes to the next line when both do not fit. */
const ROW_VALUE_BASIS = 'basis-[130px] sm:basis-[150px]';

export interface FactRowProps {
  ip: string;
  f: DossierField;
  canDeclare: boolean;
  highlight: boolean;
  onApplied: (next: Dossier) => void;
  /** 'strip' renders the value with why-care weight (the briefing card);
   *  'row' is the compact what-we-know line. Same machinery either way. */
  variant?: 'row' | 'strip';
  /** Passed to the declare editor's role datalist; see DeclareEditorProps. */
  roleVocabulary?: readonly string[];
  /** The days of events each sweep counts. The Why drawer states it beside
   *  the connection counts. */
  windowDays?: number | null;
}

export function FactRow({
  ip,
  f,
  canDeclare,
  highlight,
  onApplied,
  variant = 'row',
  roleVocabulary,
  windowDays,
}: FactRowProps) {
  const { busy, err, setErr, run } = useDossierWrite(onApplied);
  const [editing, setEditing] = useState(false);
  const label = fieldLabel(f.field);
  const phrase = provenancePhrase(f);
  // Freshness: when it was last confirmed for an inferred fact, when it was
  // said for a declared one. Relative either way; the wall clock rides in the
  // hover and the drawer.
  // The tooltip names the time that the text states (round 3 part 2, P1).
  const freshnessAt = f.overridden ? f.operator_set_at : f.observed_at;
  const freshness = f.overridden
    ? f.operator_set_at
      ? relativeAge(f.operator_set_at)
      : null
    : f.observed_at
      ? `confirmed ${relativeAge(f.observed_at)}`
      : null;

  const meta = [phrase, freshness].filter(Boolean).join(' · ');

  return (
    <div
      data-testid={`field-${f.field}`}
      data-field={f.field}
      data-highlight={highlight ? 'true' : 'false'}
      id={`field-${f.field}`}
      className={cn(
        variant === 'row' && 'border-b border-border-faint px-4 py-2.5 last:border-0',
        variant === 'strip' && 'px-4 py-2.5',
        highlight && 'border-l-2 border-l-accent bg-accent/[0.04]',
      )}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="w-[130px] flex-none text-meta text-dim">
          {label}
        </span>
        <div className={cn('min-w-0 flex-1', variant === 'strip' ? 'basis-[280px]' : ROW_VALUE_BASIS)}>
          <FactValue f={f} />
        </div>
        {/* The source and its Edit button go to the next line together. */}
        {(meta || (canDeclare && !editing)) && (
          <div className="flex max-w-full flex-none items-baseline gap-x-3">
            {meta && (
              <span
                data-testid={`fact-source-${f.field}`}
                className="min-w-0 text-meta text-faint"
                title={freshnessAt ? timeTitle(freshnessAt) : undefined}
              >
                {meta}
              </span>
            )}
            {canDeclare && !editing && (
              <Button
                variant="quiet"
                className="flex-none"
                icon={<Pencil size={11} aria-hidden />}
                onClick={() => {
                  setErr(null);
                  setEditing(true);
                }}
                aria-label={`Edit ${label}`}
              >
                Edit
              </Button>
            )}
          </div>
        )}
      </div>

      {/* The note travels with the fact, verbatim — it is usually the whole
          reason the declaration exists. */}
      {f.overridden && f.operator_note && f.field !== 'policy_notes' && (
        <div className="mt-1 text-meta italic leading-[1.5] text-dim">"{f.operator_note}"</div>
      )}

      <WhyDrawer
        f={f}
        canDeclare={canDeclare}
        busy={busy}
        onRemove={() => run(() => clearDossierOverride(ip, f.field))}
        windowDays={windowDays}
      />

      {editing && (
        <DeclareEditor
          f={f}
          busy={busy}
          roleVocabulary={roleVocabulary}
          onInvalid={setErr}
          onCancel={() => {
            setEditing(false);
            setErr(null);
          }}
          onSave={(body) => run(() => setDossierOverride(ip, body), () => setEditing(false))}
          onRemove={
            f.overridden && !f.conflict
              ? () => run(() => clearDossierOverride(ip, f.field), () => setEditing(false))
              : undefined
          }
        />
      )}

      {err && (
        <PressError text={err} className="mt-2 rounded-control border border-danger/35 bg-danger/[0.07] px-3 py-2 text-meta text-danger" />
      )}
    </div>
  );
}

// ---- a role the resolver withheld -------------------------------------------

/**
 * The role a host is left with, when the sweep has a guess and the resolver
 * will not assert it.
 *
 * The guess is the whole content of the ROLES bar's "low confidence" bucket
 * and the reason a role-scoped analytic skips the host, and it used to live in
 * the collapsed unknown line where no reader met it.
 */
export function withheldRole(fields: DossierField[]): DossierField | null {
  const f = fields.find((row) => row.field === 'role');
  // isWithheldGuess also refuses the classifier's "unknown": "possibly
  // unknown · confidence 0.00" named no guess at all.
  if (!f || !isWithheldGuess(f)) return null;
  return f;
}

/**
 * Every guess the resolver withheld, in field order: old evidence or weak
 * evidence. The facts header counted 8 such facts and the panel showed the
 * role alone, with the other 7 under "Unknown" (dogfood 2026-10-19, R4-D11).
 * The panel now states each one, marked stale or low confidence.
 */
export function withheldFields(fields: DossierField[]): DossierField[] {
  return fields.filter((f) => !BRIEFING_FIELDS.has(f.field) && isWithheldGuess(f));
}

/** The one UTC day of the last check of each withheld fact, when they are
 *  two or more, each stale, and all from one day. Each of the 8 rows of
 *  sr-dc01 read "stale since 2026-10-02" under a head that counted them
 *  (walk 4, objects-y7). The head then states the day once. */
function sharedStaleDay(fields: DossierField[]): string | null {
  const withheld = withheldFacts(fields);
  if (withheld.length < 2) return null;
  const days = new Set<string>();
  for (const f of withheld) {
    if (withheldGuess(f)?.state !== 'stale' || !f.last_run_at) return null;
    days.add(utcStamp(f.last_run_at).slice(0, 10));
  }
  return days.size === 1 ? [...days][0] : null;
}

/** A withheld guess in reading form: a role label, a port list or the stored text. */
function guessText(f: DossierField, value: string): string {
  if (f.field === 'role') return roleLabel(value);
  // A port list reads from the JSON, which holds every port. Any other guess
  // reads its stored sentence. The traffic pattern read "a traffic pattern"
  // over "Busiest hours 11:00, 20:00, 02:00 UTC" (dogfood round 2, V2-2).
  const ports = portsView(f.inferred_value_json);
  if (ports && ports.ports.length > 0) return ports.ports.join(', ');
  return valueText(f.field, value, f.inferred_value_json) ?? value;
}

/** The withheld guess as a fact row: the value, the state that withheld it,
 *  and the same declare control every other row carries. */
function WithheldRow({
  ip,
  f,
  canDeclare,
  highlight,
  onApplied,
  roleVocabulary,
  dayInHead = false,
}: {
  ip: string;
  f: DossierField;
  canDeclare: boolean;
  highlight: boolean;
  onApplied: (next: Dossier) => void;
  roleVocabulary?: readonly string[];
  /** The head of the panel states the stale day of each row. */
  dayInHead?: boolean;
}) {
  const { busy, err, setErr, run } = useDossierWrite(onApplied);
  const [editing, setEditing] = useState(false);
  const label = fieldLabel(f.field);
  const found = withheldGuess(f);
  // A stale guess states the day of its last check in UTC. "stale 2mo ago"
  // sat under a header chip that said "stale 65d" (walk 2026-12-06,
  // objects-w9). The age stays in the hover.
  const guess =
    found && found.state === 'stale' && f.last_run_at
      ? { ...found, age: `since ${utcStamp(f.last_run_at).slice(0, 10)}` }
      : found;
  // A high confidence is no news: each row of a quiet machine said
  // "confidence 0.90 of 1.00, high" (walk 2026-12-06, objects-w13). The row
  // states a confidence that is not high, and the hover keeps the number.
  const confidence = f.inferred_confidence;
  const confidenceShown = confidence != null && confidence < 0.85;
  return (
    <div
      data-testid={`field-${f.field}`}
      data-field={f.field}
      data-highlight={highlight ? 'true' : 'false'}
      id={`field-${f.field}`}
      className={cn(
        'border-b border-border-faint px-4 py-2.5 last:border-0',
        highlight && 'border-l-2 border-l-accent bg-accent/[0.04]',
      )}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="w-[130px] flex-none text-meta text-dim">
          {label}
        </span>
        <div className={cn('min-w-0 flex-1', ROW_VALUE_BASIS)}>
          <span
            className="inline-flex items-baseline gap-1.5"
            title={
              [
                found?.state === 'stale'
                  ? `The sweep last checked this fact ${found.age ?? 'long ago'}. The value is too old to use. Declare the value to settle it.`
                  : 'The sweep inferred this value below the confidence gate. Declare the value to settle it.',
                confidence != null && !confidenceShown ? confidencePhrase(confidence) : '',
              ]
                .filter(Boolean)
                .join(' ')
            }
          >
            {/* No amber dot: a stale or a withheld fact waits on nobody,
                and the dim phrase states the state (review 2026-12-06,
                objects-f6 and shell-f10). */}
            <span data-testid={`withheld-${f.field}`} className="break-words text-body text-dim">
              <TimeText
                text={
                  guess && !(dayInHead && guess.state === 'stale')
                    ? withheldPhrase(guess, (v) => guessText(f, v))
                    : guessText(f, guess?.value ?? f.inferred_value ?? '')
                }
              />
            </span>
          </span>
        </div>
        {/* The confidence and its Edit button go to the next line together. */}
        {((confidence != null && confidenceShown) || (canDeclare && !editing)) && (
          <div className="flex max-w-full flex-none items-baseline gap-x-3">
            {confidence != null && confidenceShown && (
              <span
                data-testid="withheld-confidence"
                className="min-w-0 font-mono text-meta text-faint"
                title="The confidence of the sweep in its guess, from 0.00 to 1.00. Below the gate the page does not assert the guess."
              >
                {confidencePhrase(confidence)}
              </span>
            )}
            {canDeclare && !editing && (
              <Button
                variant="quiet"
                className="flex-none"
                icon={<Pencil size={11} aria-hidden />}
                onClick={() => {
                  setErr(null);
                  setEditing(true);
                }}
                aria-label={`Edit ${label}`}
              >
                Edit
              </Button>
            )}
          </div>
        )}
      </div>

      <WhyDrawer f={f} canDeclare={canDeclare} busy={busy} onRemove={() => {}} />

      {editing && (
        <DeclareEditor
          f={f}
          busy={busy}
          roleVocabulary={roleVocabulary}
          onInvalid={setErr}
          onCancel={() => {
            setEditing(false);
            setErr(null);
          }}
          onSave={(body) => run(() => setDossierOverride(ip, body), () => setEditing(false))}
        />
      )}

      {err && (
        <PressError text={err} className="mt-2 rounded-control border border-danger/35 bg-danger/[0.07] px-3 py-2 text-meta text-danger" />
      )}
    </div>
  );
}

// ---- the known panel --------------------------------------------------------

export interface HostFactsProps {
  dossier: Dossier;
  canDeclare: boolean;
  onApplied: (next: Dossier) => void;
  focusField: string | null;
  /** The classifier's role vocabulary from the summary wire, threaded down to
   *  the declare editor's datalist. Omitted, the editor falls back to the
   *  frontend's ROLE_VOCABULARY. */
  roleVocabulary?: readonly string[];
  /** On a machine page: the primary address these facts describe. The panel
   *  names it, because the machine holds other addresses with facts of their
   *  own. */
  address?: string;
}

export function HostFacts({
  dossier,
  canDeclare,
  onApplied,
  focusField,
  roleVocabulary,
  address,
}: HostFactsProps) {
  const { known } = partitionFields(dossier.fields);
  const rows = known.filter((f) => !BRIEFING_FIELDS.has(f.field));
  // The withheld guesses ride with the facts rather than in the collapsed
  // unknown line, each marked stale or low confidence. The header counts
  // them as facts from old or weak evidence.
  const guesses = withheldFields(dossier.fields);
  const staleDay = sharedStaleDay(dossier.fields);
  return (
    <div data-testid="host-facts" data-tour="host-facts" className="mb-3">
      <Panel>
        <PanelHeader
          title="Facts"
          right={
            <span className="text-meta text-faint">
              {address && (
                <span data-testid="host-facts-address" title="The facts of the primary address. Each address in the Addresses panel holds its own facts.">
                  primary address <span className="font-mono">{address}</span>
                  {' · '}
                </span>
              )}
              <span data-testid="host-facts-count"><TimeText text={factsCounter(dossier.fields, staleDay)} /></span>
            </span>
          }
        />
        {rows.length === 0 && guesses.length === 0 ? (
          <div className="px-4 py-3 text-body text-dim">
            Nothing confirmed about this machine yet.
          </div>
        ) : (
          <>
            {guesses.map((guess) => (
              <WithheldRow
                key={guess.field}
                ip={dossier.ip}
                f={guess}
                canDeclare={canDeclare}
                highlight={focusField === guess.field}
                onApplied={onApplied}
                roleVocabulary={roleVocabulary}
                dayInHead={staleDay !== null}
              />
            ))}
            {rows.map((f) => (
              <FactRow
                key={f.field}
                ip={dossier.ip}
                f={f}
                canDeclare={canDeclare}
                highlight={focusField === f.field}
                onApplied={onApplied}
                roleVocabulary={roleVocabulary}
                windowDays={dossier.lookback_days}
              />
            ))}
          </>
        )}
      </Panel>
    </div>
  );
}

// ---- the unknown line -------------------------------------------------------

/** One unknown field: what it would be called, why there is no answer, and a
 *  declare control for the operator who knows. */
function UnknownEntry({
  ip,
  f,
  canDeclare,
  highlight,
  onApplied,
  roleVocabulary,
}: {
  ip: string;
  f: DossierField;
  canDeclare: boolean;
  highlight: boolean;
  onApplied: (next: Dossier) => void;
  roleVocabulary?: readonly string[];
}) {
  const { busy, err, setErr, run } = useDossierWrite(onApplied);
  const [editing, setEditing] = useState(false);
  return (
    <div
      data-testid={`field-${f.field}`}
      data-field={f.field}
      data-highlight={highlight ? 'true' : 'false'}
      id={`field-${f.field}`}
      className={cn(
        'border-b border-border-faint px-4 py-2 last:border-0',
        highlight && 'border-l-2 border-l-accent bg-accent/[0.04]',
      )}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="w-[130px] flex-none text-meta text-dim">
          {fieldLabel(f.field)}
        </span>
        <span className="min-w-0 flex-1 text-meta text-dim">{unresolvedPhrase(f)}</span>
        {canDeclare && !editing && (
          <Button
            variant="quiet"
            className="flex-none"
            icon={<Pencil size={11} aria-hidden />}
            onClick={() => {
              setErr(null);
              setEditing(true);
            }}
          >
            Declare a value
          </Button>
        )}
      </div>
      {editing && (
        <DeclareEditor
          f={f}
          busy={busy}
          roleVocabulary={roleVocabulary}
          onInvalid={setErr}
          onCancel={() => {
            setEditing(false);
            setErr(null);
          }}
          onSave={(body) => run(() => setDossierOverride(ip, body), () => setEditing(false))}
        />
      )}
      {err && (
        <PressError text={err} className="mt-2 rounded-control border border-danger/35 bg-danger/[0.07] px-3 py-2 text-meta text-danger" />
      )}
    </div>
  );
}

export function HostUnknowns({
  dossier,
  canDeclare,
  onApplied,
  focusField,
  roleVocabulary,
}: HostFactsProps) {
  // A withheld guess is stated in the facts panel above, so it does not also
  // appear here. One answer, one place on the page. The briefing strip owns
  // its two fields.
  const guesses = new Set(withheldFields(dossier.fields));
  const unknown = partitionFields(dossier.fields).unknown.filter((f) => !guesses.has(f));
  const names = unknown.map((f) => f.field).join(',');

  // Collapsed by default: these are the gaps, not the content. A deep link
  // (?field=) that targets a gap opens the line so the link lands somewhere.
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (focusField && names.split(',').indexOf(focusField) >= 0) setOpen(true);
  }, [focusField, names]);

  if (unknown.length === 0) return null;

  // Each name, and the line wraps. The line read "Domain, Addressing,
  // Criticality, +1 more", a cut label (walk 3, objects-x14). The list holds
  // a few names at most.
  const shown = unknown.map((f) => fieldLabel(f.field)).join(', ');

  return (
    <div data-testid="host-unknowns" className="mb-3">
      <details open={open} className="rounded-panel border border-border bg-surface-1">
        {/* Explicit toggle: jsdom does not run the native summary behaviour,
            and the entries below only render when open — so the state, not the
            platform, is the source of truth. */}
        <summary
          onClick={(e) => {
            e.preventDefault();
            setOpen((v) => !v);
          }}
          className="cursor-pointer select-none px-4 py-2.5 text-body text-dim hover:text-text"
        >
          Unknown: {shown}
        </summary>
        {open && (
          <div className="border-t border-border">
            {unknown.map((f) => (
              <UnknownEntry
                key={f.field}
                ip={dossier.ip}
                f={f}
                canDeclare={canDeclare}
                highlight={focusField === f.field}
                onApplied={onApplied}
                roleVocabulary={roleVocabulary}
              />
            ))}
          </div>
        )}
      </details>
    </div>
  );
}

/**
 * The declare form of the role, opened from the role control of the header
 * (review 2026-12-05, objects-15). The form of the role lived at the foot of
 * the page, behind the fold of the unknown fields. This is the same editor and
 * the same write, under the header. The Undo line of the page follows a save.
 */
export function RoleDeclare({
  dossier,
  onApplied,
  onClose,
  roleVocabulary,
  hostLabel,
}: {
  dossier: Dossier;
  onApplied: (next: Dossier) => void;
  onClose: () => void;
  roleVocabulary?: readonly string[];
  /** The name of the host in the title, else its address. */
  hostLabel?: string | null;
}) {
  const { busy, err, setErr, run } = useDossierWrite(onApplied);
  const f = dossier.fields.find((x) => x.field === 'role');
  if (!f) return null;
  return (
    <section data-testid="host-role-declare" aria-label="Declare the role" className="mb-3">
      {/* The form opened under the brief with the labels Value and Note and
          no title (walk 3, objects-x10). The title names the write. */}
      <h2 data-testid="host-role-declare-title" className="mb-2 break-words text-body font-semibold text-text">
        Declare the role of {hostLabel || dossier.ip}
      </h2>
      <DeclareEditor
        f={f}
        busy={busy}
        roleVocabulary={roleVocabulary}
        onInvalid={setErr}
        onCancel={() => {
          setErr(null);
          onClose();
        }}
        onSave={(body) => run(() => setDossierOverride(dossier.ip, body), onClose)}
      />
      {err && (
        <PressError alert text={err} className="mt-2 break-words text-meta text-danger" />
      )}
    </section>
  );
}
