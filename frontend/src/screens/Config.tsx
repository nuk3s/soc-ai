import { ChevronRight, Copy, Key, Users } from 'lucide-react';
import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import type { ReactNode } from 'react';
import { ApplyBadge, RoleChip, SourceBadge } from '../components/Badges';
import { NumberField, Select, Toggle } from '../components/Controls';
import { ManagedList } from '../components/ManagedList';
import { SectionTitle } from '../components/Panel';
import { DemoDisabledState } from '../components/DemoDisabledState';
import { ErrorState, LoadingInline, LoadingState, Spinner } from '../components/States';
import { DoctorList, type DoctorFilter, gradeWord, type SettingTarget, statusCounts } from '../components/DoctorList';
import { QualityLastRun } from '../components/QualityLastRun';
import { HelpText, sectionIdsFromLayout } from '../components/HelpText';
import { ChangePasswordModal } from '../shell/ChangePasswordModal';
import { AgentToolsPanel } from './AgentToolsPanel';
import { ApiKeysPanel } from './ApiKeysPanel';
import { DataSourcesPanel } from './DataSourcesPanel';
import { TlsPanel } from './TlsPanel';
import { EgressPolicyPanel } from './EgressPolicyPanel';
import { NotificationsPanel } from './NotificationsPanel';
import { RedactionPreviewPanel } from './RedactionPreviewPanel';
import { DetectionTuningPanel } from './DetectionTuningPanel';
import { AboutPanel } from './AboutPanel';
import { MaintenancePanel } from './MaintenancePanel';
import { RunbooksPanel } from './RunbooksPanel';
import { Button } from '../components/ui/Button';
import { StateChip } from '../components/ui/Chip';
import { PageHeader } from '../components/ui/PageHeader';
import { pageFrame } from '../components/ui/PageFrame';
import { addInternalIdentifier, clearSetting, createUser, dismissIdentifier, getAgentTools, getApiKeys, getConfig, getDataSources, getDiscoveryScan, getGatewayModels, getInternalIdentifiers, getMe, getModelBattery, getModelFitness, listDangerSettings, listUsers, mintToken, reembedRunbooks, removeIdentifier, resetUserPassword, revokeToken, saveDangerSetting, setIdentifierActive, setSetting, setUserRole, startModelBattery, startDiscoveryScan, testConnection, toggleUserDisabled, verifyAuditChain } from '../lib/api';
import { AUDIT_VERIFY_DAYS, ApiError, isRequestTimeout } from '../lib/api';
import type { BatteryRecommendation, ModelBatteryStatus } from '../lib/api';
import type { IdentifierKind, InternalIdentifiers, ModelFitness, RagReembedResult } from '../lib/api';
import { demoBlocked, useDemo } from '../lib/demo';
import { adminRead } from '../lib/adminRead';
import { plural } from '../lib/plural';
import { SHOWN_ERRORS, sweepErrorList } from '../lib/sweepErrors';
import { useAsync } from '../lib/useAsync';
import { UtcTime } from '../components/UtcTime';
import { useToast } from '../lib/toast';
import type { AdminUser, AuditChainVerifyResult, ConnTestResult, DangerSetting, Me, Setting, SettingGroup } from '../lib/types';
import { ConfigNav, ConfigNavSelect } from './ConfigNav';
import {
  type ConfigParent,
  PANELS,
  SUB_ANCHOR_HOSTS,
  buildConfigLayout,
  keyToDay1,
  keyToSectionId,
  keyToSectionTitle,
  parentTitle,
} from '../lib/configLayout';
import { utcTimesInText } from '../lib/timeRange';
import { jumpTo, pageScrollKey, scrollBoxOf, usePageScroll } from '../lib/pageScroll';
import { PressError } from '../components/PressError';
import { hasFocus } from '../lib/useInlineConfirmFocus';

/** Nearest scrollable ancestor (the AppShell's overflow-y-auto content pane). */
function scrollContainerOf(el: HTMLElement): HTMLElement | null {
  for (let p = el.parentElement; p; p = p.parentElement) {
    const oy = getComputedStyle(p).overflowY;
    if (oy === 'auto' || oy === 'scroll') return p;
  }
  return null;
}

// The Config-page information architecture (PARENT_ORDER, PANELS, the layout
// builder) lives in lib/configLayout so the command palette derives the SAME
// section ids this page renders.

// The Retrieval (RAG) model settings — rendered as gateway-fed dropdowns (same
// list as the analyst model) instead of free text. Empty string = tier off.
const RAG_MODEL_KEYS = new Set(['rag_embed_model', 'rag_rerank_model']);
// Sentinel for the dropdowns' "Other…" escape hatch (reveals a free-text input
// for a custom model id the gateway doesn't list). Never a real model id.
const OTHER_MODEL_OPTION = '__other__';

const USER_ROLES = ['analyst', 'admin'];

/**
 * Collapsible section shell — the same chevron + toggle header the settings-group
 * map uses, factored out so every standalone section on the Config page folds the
 * same way. `title` doubles as the stable key into the parent `collapsed` map.
 */
function CollapsibleConfigSection({
  id,
  title,
  right,
  collapsed,
  onToggle,
  className,
  children,
}: {
  id: string;
  title: ReactNode;
  right?: ReactNode;
  collapsed: boolean;
  onToggle: () => void;
  className?: string;
  children: ReactNode;
}) {
  // The toggle is one button: the chevron and the title, as on a settings group.
  // Any interactive `right` content (a Scan-now / Mint-token button) sits OUTSIDE
  // the toggle button so we never nest a <button> inside a <button> (invalid HTML).
  return (
    <div id={id} className={className ?? 'mb-6 scroll-mt-16'}>
      <SectionTitle right={right}>
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={!collapsed}
          className="group inline-flex items-center gap-2 text-left"
        >
          <ChevronRight
            size={15}
            aria-hidden
            className="flex-none text-faint transition-transform group-hover:text-text-2"
            style={{ transform: collapsed ? 'none' : 'rotate(90deg)' }}
          />
          {title}
        </button>
      </SectionTitle>
      {!collapsed && children}
    </div>
  );
}

// Grade chip + "Check fitness" button shown beside the analyst-model control.
// green=pass / amber=degraded or a lone fail / red=alarm. Fail-soft: with no
// grade yet (or after a probe error) it shows only the button, never an error —
// the check is advisory and NEVER blocks Apply.
const _FITNESS_STYLE: Record<string, { bg: string; fg: string; label: string }> = {
  pass: { bg: 'rgb(var(--success) / 0.13)', fg: 'rgb(var(--success))', label: 'fit' },
  degraded: { bg: 'rgb(var(--sev-high) / 0.13)', fg: 'rgb(var(--sev-high))', label: 'degraded' },
  fail: { bg: 'rgb(var(--danger) / 0.13)', fg: 'rgb(var(--danger))', label: 'unfit' },
};

/** Host out of a served_backend api_base ("https://gw.lan:4000/v1" → "gw.lan:4000").
 * The operator needs to know WHICH backend was measured; the scheme and path are
 * spam in a line this narrow. */
function _backendHost(base: string | null | undefined): string {
  if (!base) return '';
  try {
    return new URL(base).host;
  } catch {
    // Not an absolute URL (a bare host:port, say) — strip any scheme and path by
    // hand rather than falling back to printing the whole string.
    return base.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0];
  }
}

/** `_batteryAge` for a timestamp that may carry its own zone.
 *
 * It assumes the naive UTC the fitness/battery cache writes and appends the Z
 * itself — but `last_pass_at` is a passthrough of the AUDIT index timestamp,
 * which is whatever the indexing writer wrote ("…+00:00" as readily as "…Z").
 * Appending Z to that yields an unparseable date and a blank age, which the
 * sentence below would report as "no pass in window" over a window that had one. */
function _isoAge(iso: string | null | undefined): string {
  if (!iso) return '';
  if (!/(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso)) return _batteryAge(iso);
  const t = new Date(iso).getTime();
  return Number.isFinite(t) ? _batteryAge(new Date(t).toISOString()) : '';
}

/** The n-of-m sentence under the grade ("2 of last 5 checks failed, last pass 3h
 * ago"), or '' when the server sent no history — an older build, or an audit
 * index this one could not read, in which case the chip keeps its single-sample
 * wording rather than claiming a record it never saw. */
function _fitnessHistory(f: ModelFitness): string {
  const checks = f.recent_checks;
  const fails = f.recent_fails;
  if (typeof checks !== 'number' || typeof fails !== 'number' || checks <= 0) return '';
  const noun = checks === 1 ? 'check' : 'checks';
  if (fails <= 0) return `last ${checks} ${noun} passed`;
  const age = _isoAge(f.last_pass_at);
  return `${fails} of last ${checks} ${noun} failed${age ? `, last pass ${age}` : ', no pass in window'}`;
}

type FitnessView = {
  label: string;
  /** Undefined = the quiet, colourless state (nothing was measured). */
  colors?: { background: string; color: string };
  detail: string;
  /** "unfit — last verdict, 3h ago" when a not-measured response still carries
   * the previous cached verdict; '' otherwise. */
  stale: string;
  /** Cache age on its own; '' unless this IS a measured-then-cached verdict. */
  age: string;
  title: string;
};

/** Fold a fitness response into what the chip shows. Null = show nothing (an
 * unknown grade with nothing to say), which is what this chip did before any of
 * the history fields existed. */
function _fitnessView(f: ModelFitness): FitnessView | null {
  const graded = _FITNESS_STYLE[f.grade];
  // Each leg's detail carries its own elapsed-vs-budget line ("timed out after
  // 27.4s (budget 30s)"). Keep them in the tooltip: the visible line is one
  // truncated sentence, and a bare "timed out" is the unfalsifiable verdict that
  // made this chip untrustworthy in the first place.
  const title = [f.detail, ...(f.legs ?? []).map((l) => `${l.name}: ${l.detail}`)]
    .filter(Boolean)
    .join('\n');

  if (f.measured === false) {
    // The self-load guard declined to probe. This is neither a verdict nor an
    // error: soc-ai's own eval saturating the gateway once graded the live model
    // UNFIT while that same eval scored it 5/5. Say so quietly, and if a cached
    // verdict rides along, label it as the OLD one instead of dressing it fresh.
    const reason = (f.note ?? f.detail ?? '').replace(/^not measured:\s*/i, '');
    const age = _isoAge(f.checked_at);
    return {
      label: 'not measured',
      detail: reason,
      stale: graded ? `last ${graded.label} verdict${age ? `, ${age}` : ''}` : '',
      age: '',
      title: f.note || title,
    };
  }
  if (!graded) return null;

  // RED KEYS ON `alarm`, not on the grade: the backend now decides the red state
  // from the last N checks (two consecutive fails), because one adverse sample
  // beside four good ones is a measurement, not a verdict. A lone fail still
  // says "unfit" — it just wears the caution colours.
  const alarm = f.alarm ?? f.grade === 'fail';
  const colors = f.grade === 'fail' && !alarm ? _FITNESS_STYLE.degraded : graded;
  const host = _backendHost(f.served_backend?.api_base);
  const detail = [_fitnessHistory(f) || f.detail, host ? `via ${host}` : '']
    .filter(Boolean)
    .join(' · ');
  return {
    label: graded.label,
    colors: { background: colors.bg, color: colors.fg },
    detail,
    stale: '',
    age: f.cached ? _isoAge(f.checked_at) : '',
    title,
  };
}

function ModelFitnessChip({
  fitness,
  loading,
  staged,
  error = '',
  onCheck,
}: {
  fitness: ModelFitness | null;
  loading: boolean;
  /** true = the selected model is a pending edit the server is not running yet. */
  staged: boolean;
  /** Why the last check did not finish ('' = it did). The previous grade stays
   *  on screen beside it: an aborted check measured nothing new. */
  error?: string;
  onCheck: () => void;
}) {
  const view = fitness ? _fitnessView(fitness) : null;
  // The fitness line reads from the left under the model select: chip,
  // sentence, button. A right-aligned stack broke apart at 1100 px, with the
  // sentence in a narrow block between the chip and the button (review
  // 2026-12-06, shell-w4).
  return (
    <div data-testid="fitness-line" className="flex flex-col items-start gap-0.5">
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      {loading && !view && <span className="text-micro text-faint"><LoadingInline size={10}>Checking fitness</LoadingInline></span>}
      {!loading && staged && (
        <span
          data-testid="fitness-staged"
          className="text-micro text-faint"
          title="The fitness check grades the investigation model that is running. Apply the model change first. Then check fitness."
        >
          Apply the change to check fitness
        </span>
      )}
      {view && (
        <span
          data-testid="fitness-chip"
          className={`rounded-chip px-1.5 py-0.5 text-micro font-semibold${
            view.colors ? '' : ' bg-surface-3 text-dim'
          }`}
          style={view.colors}
          title={view.title}
        >
          {view.label}
        </span>
      )}
      {loading && view && (
        <span data-testid="fitness-checking" className="text-micro text-faint">
          checking
        </span>
      )}
      {!loading && view && view.detail && (
        <span
          data-testid="fitness-detail"
          className="max-w-[60ch] break-words text-meta text-dim"
          title={view.title}
        >
          {view.detail}
        </span>
      )}
      {!loading && view && view.stale && (
        <span
          data-testid="fitness-stale"
          className="text-micro text-faint"
          title="This is the last measured verdict. No probe ran this time."
        >
          {view.stale}
        </span>
      )}
      {!loading && view && view.age && (
        <span className="text-micro text-faint" title="This fitness result comes from the daily cache. Select Check fitness to measure the model again.">
          {view.age}
        </span>
      )}
      <Button onClick={onCheck} disabled={loading || staged}>
        Check fitness
      </Button>
    </div>
      {!loading && error && (
        <span data-testid="fitness-error" role="status" className="max-w-[420px] text-micro text-danger">
          The fitness check did not finish. {error}
        </span>
      )}
    </div>
  );
}

/** The button of each connection test, with the names of Status. */
const CONN_TEST_LABEL = { es: 'Test Elasticsearch', llm: 'Test the model gateway' } as const;

/** The connection settings each Test can try before a save (H1-I2). The
 *  server holds the same map and refuses a key of another target. */
const CONN_TEST_TARGET: Record<string, 'es' | 'llm'> = {
  litellm_base_url: 'llm',
  litellm_api_key: 'llm',
  litellm_verify_ssl: 'llm',
  es_hosts: 'es',
  es_username: 'es',
  es_password: 'es',
  es_verify_ssl: 'es',
};

/** Search words for a setting whose help does not name a control in its row.
 *  The model battery and the fitness check sit in the Investigation model row. */
const SETTING_KEYWORDS: Record<string, string> = {
  analyst_model: 'model battery fitness check investigation analyst',
};

/** The settings whose key holds the retired word for the network. The page does
 *  not print these keys (SS-09 of the 1.6.2 dogfood). The search still finds a
 *  row by its key. docs/HUNTING.md names the keys for an edit of .env. */
const UNPRINTED_KEYS = new Set([
  'profile_estate_rare_hosts',
  'profile_estate_common_share',
  'estate_model_enabled',
]);

/** A setting whose control is a block of several lines, or whose value is too
 *  long for a field at the right. Its control takes the whole width of the row
 *  under the help. The default alerts query needs 240 px, and a field at the
 *  right has 174 px for text (SS-10 of the 1.6.2 dogfood). */
const WIDE_CONTROL_KEYS = new Set(['analyst_model', 'webui_alerts_query']);

/** Whether the row says "Saved in the console." An older server sends no base
 *  value, and such a row keeps its badge. */
const savedInConsole = (s: Setting) => s.source === 'db' && !!s.base_source;

/** A setting value in a sentence: on/off for a switch, "empty" for "". */
function showValue(v: boolean | number | string | null | undefined): string {
  if (typeof v === 'boolean') return v ? 'on' : 'off';
  if (v === null || v === undefined || v === '') return 'empty';
  return String(v);
}

/** The edits that wait for Apply, kept for the tab. A visit to another page
 *  closed Settings, and the edits went with no word (obs-3 of the 1.6.2
 *  dogfood). The record names its user, so another user gets no edit of the
 *  first one. It holds the settings rows only. A Connections field can hold a
 *  secret, so its value never comes here. */
const DRAFT_KEY = 'soc-ai:config:draft';

function loadDraft(user: string): Record<string, string> {
  try {
    const kept = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null') as {
      user?: string;
      staged?: Record<string, string>;
    } | null;
    return (kept?.user === user && kept.staged) || {};
  } catch {
    return {}; // storage is off, or the record is damaged
  }
}

function saveDraft(user: string, staged: Record<string, string>): void {
  try {
    if (Object.keys(staged).length) sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ user, staged }));
    else sessionStorage.removeItem(DRAFT_KEY);
  } catch {
    /* storage is off: the edits last as long as the page */
  }
}

/** What the server said to one Apply: the edits that it got, the values that it
 *  had before, the keys that it saved, and the reason of each refusal. */
interface ApplyAnswer {
  sent: Record<string, string>;
  before: Record<string, string>;
  savedKeys: string[];
  errors: Record<string, string>;
  restartRequired: boolean;
}

/** The edits that still wait after an answer. An edit that a person changed
 *  during the Apply stays, because the server got the earlier value. A return to
 *  the value of before the Apply is such an edit when the server saved the key.
 *  When it refused the key, that value is still the value of the server. */
const stillUnsaved = (edits: Record<string, string>, { sent, before, savedKeys }: ApplyAnswer) =>
  Object.fromEntries(
    Object.entries(edits).filter(([key, value]) => {
      if (!(key in sent)) return true;
      return value !== (savedKeys.includes(key) ? sent[key] : before[key]);
    }),
  );

/** The values that the server holds after an answer, by key. */
const savedValues = ({ sent, savedKeys }: ApplyAnswer) =>
  Object.fromEntries(savedKeys.map((key) => [key, sent[key]]));

/** Change the kept edits of `user` when no page can do it. A record of another
 *  user stays as it is. */
function trimDraft(user: string | null, keep: (edits: Record<string, string>) => Record<string, string>): void {
  const kept = user === null ? {} : loadDraft(user);
  if (user !== null && Object.keys(kept).length) saveDraft(user, keep(kept));
}

/** The Apply that waits for its answer. It outlives the page: a person can leave
 *  Settings and come back before the answer, and the page that is open then
 *  takes it. Without it that page called a saved value unsaved. */
let openApply: { user: string | null; sent: Record<string, string>; answer: Promise<ApplyAnswer> } | null = null;

async function sendEdits(
  user: string | null,
  sent: Record<string, string>,
  before: Record<string, string>,
): Promise<ApplyAnswer> {
  const entries = Object.entries(sent);
  const answer: ApplyAnswer = { sent, before, savedKeys: [], errors: {}, restartRequired: false };
  const results = await Promise.allSettled(entries.map(([key, value]) => setSetting(key, value)));
  results.forEach((r, i) => {
    const key = entries[i][0];
    if (r.status === 'fulfilled') {
      answer.savedKeys.push(key);
      if (r.value.restart_required) answer.restartRequired = true;
    } else {
      answer.errors[key] = r.reason instanceof Error ? r.reason.message : String(r.reason);
    }
  });
  // Settings can be closed now, and then no render stores the rest.
  trimDraft(user, (kept) => stillUnsaved(kept, answer));
  return answer;
}

/** The Diagnostics header chips, FAIL first. Each has the wash of its
 *  StateChip tone and no border. A pressed chip adds a ring. Whole literal
 *  strings, because Tailwind reads this file to build its CSS. */
const DOCTOR_CHIPS: { grade: 'FAIL' | 'WARN' | 'INFO'; tone: string; title: string }[] = [
  { grade: 'FAIL', tone: 'bg-danger/[0.08] text-danger', title: 'Show the failing checks only.' },
  { grade: 'WARN', tone: 'bg-warn/[0.12] text-warn', title: 'Show the warning checks only.' },
  { grade: 'INFO', tone: 'bg-dim/[0.12] text-text-2', title: 'Show the info checks only.' },
];

/** How long an "Applied N changes." notice stays on the sticky bar. */
const APPLY_NOTICE_MS = 8000;

/** Days since a stored battery result; null when unknown. */
function _batteryAgeDays(iso: string | null): number | null {
  if (!iso) return null;
  const ms = Date.now() - new Date(iso + (iso.endsWith('Z') ? '' : 'Z')).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  return ms / 86_400_000;
}

/** Calls per configuration in a battery run (model_probe.run_battery n=2). */
const BATTERY_CALLS_PER_CONFIG = 2;

/** A battery result older than this reads amber: the model behind the
 *  gateway may have changed since it was measured. */
const BATTERY_STALE_DAYS = 30;

/** Age string for a stored battery result ("2h ago"); empty when unknown. */
function _batteryAge(iso: string | null): string {
  if (!iso) return '';
  const ms = Date.now() - new Date(iso + (iso.endsWith('Z') ? '' : 'Z')).getTime();
  if (!Number.isFinite(ms) || ms < 0) return '';
  const h = ms / 3_600_000;
  if (h < 1) return `${Math.max(1, Math.round(ms / 60_000))}m ago`;
  if (h < 48) return `${Math.round(h)}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

/** The on-demand second tier of the fitness feature: probe the model under
 * every structured-output configuration, show per-config results, and offer
 * the deterministic recommendation as a one-click stage (never auto-apply). */
function ModelBatteryPanel({
  battery,
  running,
  startError,
  demo,
  staged,
  onRun,
  onRunAll,
  onApply,
  recApplied,
}: {
  battery: ModelBatteryStatus | null;
  running: boolean;
  /** Why the last start request was refused ('' = it was not). */
  startError: string;
  demo: boolean;
  /** true = a different model is staged and not yet applied. The battery
      probes the RUNNING model, so a run now would grade one model under
      another's name, the same defect the fitness chip refuses. */
  staged: boolean;
  onRun: () => void;
  onRunAll: () => void;
  onApply: (rec: BatteryRecommendation) => void;
  /** 'live' = the running values match the recommendation. 'staged' = only
   *  the pending edits match it, and Apply changes has not saved them yet. */
  recApplied: 'live' | 'staged' | 'none';
}) {
  const result = battery?.result ?? null;
  const ageDays = _batteryAgeDays(battery?.stored_at ?? null);
  const age = battery?.stored_at ? _batteryAge(battery.stored_at) : '';
  const oldResult = ageDays != null && ageDays > BATTERY_STALE_DAYS;
  // A battery costs minutes of model calls and has no cancel, so a start asks
  // first (dogfood 2026-10-19, R5-I9).
  const [confirm, setConfirm] = useState<'battery' | 'all' | null>(null);
  const configs = battery?.total ?? 4;
  const calls = configs * BATTERY_CALLS_PER_CONFIG;
  return (
    <div className="flex flex-col items-start gap-1">
      {confirm && (
        <div
          role="group"
          aria-label="Confirm the model battery"
          data-testid="battery-confirm"
          onKeyDown={(e) => { if (e.key === 'Escape') setConfirm(null); }}
          className="flex max-w-[420px] flex-wrap items-center gap-2 rounded-chip border border-border bg-surface-2 px-2 py-1.5"
        >
          <span className="text-micro leading-[1.45] text-text-2">
            The model battery makes {calls} calls to the model: {configs} configurations, {BATTERY_CALLS_PER_CONFIG}{' '}
            calls each. It takes minutes on a slow backend. A battery has no cancel.
          </span>
          <Button
            variant="primary"
            autoFocus
            onClick={() => {
              const which = confirm;
              setConfirm(null);
              if (which === 'all') onRunAll();
              else onRun();
            }}
          >
            Start the battery
          </Button>
          <Button variant="quiet" onClick={() => setConfirm(null)}>
            Cancel
          </Button>
        </div>
      )}
      {/* The two battery starts have the border of the other buttons. The
          quiet form of 2026-12-05 read as a bold sentence (D-37 of the 1.6.2
          dogfood). Check fitness stays first, on the line above them. The
          state of a battery follows the buttons. */}
      <div data-testid="battery-actions" className="flex flex-wrap items-center gap-2">
        <Button
          onClick={() => setConfirm('battery')}
          disabled={running || demo || staged || confirm !== null}
          title={
            demo
              ? 'The demo blocks this action. The demo has no model egress.'
              : staged
                ? 'Apply the model change first. The model battery probes the model that is running.'
                : 'The model battery probes this model under every structured output configuration. The configurations are tool, native, prompted and tool+required. The model battery takes minutes on a slow backend.'
          }
        >
          Run the model battery
        </Button>
        <Button
          onClick={() => setConfirm('all')}
          disabled={running || demo || staged || confirm !== null}
          title={
            demo
              ? 'The demo blocks this action. The demo has no model egress.'
              : staged
                ? 'Apply the model change first. Both checks probe the model that is running.'
                : 'This button measures fitness again and runs the model battery.'
          }
        >
          Check fitness and run the battery
        </Button>
        {running && (
          <span className="text-micro text-faint">
            Model battery: {battery?.current_config ?? 'starting'} · {(battery?.completed ?? 0) + 1} of{' '}
            {battery?.total ?? 4}
          </span>
        )}
        {!running && result?.configs && battery?.stored_at && (
          <span className="text-micro text-faint">{_batteryAge(battery.stored_at)}</span>
        )}
      </div>
      {!running && result?.configs && (
        <table className="text-micro text-dim">
          <tbody>
            {result.configs.map((c) => {
              const label = c.tool_choice_required ? `${c.output_mode}+required` : c.output_mode;
              // Why a call failed. "tool 0/2 13.1s" said nothing while the
              // API held "Connection error." (dogfood 2026-10-19, H1-D7).
              const reasons = [...new Set((c.failures ?? []).filter(Boolean))];
              return (
                <tr key={label}>
                  <td className="pr-3 align-top font-mono">{label}</td>
                  <td className="pr-3 text-right align-top">
                    {c.ok}/{c.n}
                  </td>
                  <td className="pr-3 text-right align-top">{c.elapsed_s.toFixed(1)}s</td>
                  <td
                    data-testid={`battery-failure-${label}`}
                    className="max-w-[220px] break-words align-top text-danger"
                    title={reasons.join('\n')}
                  >
                    {c.ok < c.n && reasons.length > 0 ? reasons[0] : ''}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {!running && result?.recommendation && recApplied === 'live' && (
        <span
          data-testid="battery-match"
          className={`text-micro ${oldResult ? '' : 'text-success'}`}
          style={oldResult ? { color: 'rgb(var(--warn))' } : undefined}
          title={result.recommendation.reason}
        >
          {oldResult ? '' : '✓ '}The current settings match the {result.recommendation.config} recommendation
          {age ? ` of ${age}` : ''}.
          {oldResult ? ' The result is older than 30 days. Run the model battery again.' : ''}
        </span>
      )}
      {!running && result?.recommendation && recApplied === 'staged' && (
        <span data-testid="battery-match" className="text-micro text-faint" title={result.recommendation.reason}>
          The {result.recommendation.config} recommendation is staged. It is not saved yet. Select Apply changes below to save it.
        </span>
      )}
      {!running && result?.recommendation && recApplied === 'none' && (
        <div className="flex items-center gap-2 rounded-chip border border-border bg-surface-2 px-2 py-1">
          <span className="max-w-[260px] text-micro text-text" title={result.recommendation.reason}>
            {result.recommendation.reason}
          </span>
          <Button
            onClick={() => onApply(result.recommendation!)}
            title="Apply stages these values into the pending config edits. Select Apply changes below to save them."
          >
            Apply
          </Button>
        </div>
      )}
      {!running && battery?.error && (
        <span className="max-w-[280px] break-words text-micro text-danger" title={battery.error}>
          The model battery failed: {battery.error}
        </span>
      )}
      {!running && startError && (
        <span className="max-w-[280px] break-words text-micro text-danger" title={startError}>
          The model battery could not start: {startError}
        </span>
      )}
    </div>
  );
}

export function Config() {
  const demo = useDemo(); // read-only demo: config writes show a note, never POST
  const [nonce, setNonce] = useState(0);
  const location = useLocation();
  const navigate = useNavigate();
  // Collapsed config sections — persisted so a fold survives leaving the page
  // (the dogfood walkthrough found collapse state silently reset every visit).
  // Deep-links and nav clicks auto-expand their target.
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem('soc-ai:config:collapsed') || '{}') as Record<
        string,
        boolean
      >;
    } catch {
      return {};
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem('soc-ai:config:collapsed', JSON.stringify(collapsed));
    } catch {
      /* private mode — folds just won't persist */
    }
  }, [collapsed]);
  const toggleSection = (title: string) =>
    setCollapsed((c) => ({ ...c, [title]: !c[title] }));
  // The doctor rows per grade, and the grade the list shows (null = all).
  const [doctorCounts, setDoctorCounts] = useState<Record<string, number>>({});
  const [doctorFilter, setDoctorFilter] = useState<DoctorFilter>(null);
  // The toggle takes the CURRENT EFFECTIVE value as an explicit argument and
  // flips exactly that. The default of the fold is in one place only:
  // advCollapsed in renderGroup below.
  const toggleAdvanced = (key: string, currentlyCollapsed: boolean) =>
    setCollapsed((c) => ({ ...c, [key]: !currentlyCollapsed }));
  const { data, loading, error } = useAsync(() => adminRead(getConfig), [nonce]);

  // Fetch users in sync with nonce
  useEffect(() => {
    adminRead(listUsers)
      .then((r) => setUsers(r.users))
      .catch((e: unknown) => setUserError(e instanceof Error ? e.message : 'The user list did not load.'));
  }, [nonce]);

  useEffect(() => {
    let active = true;
    setDangerLoading(true);
    setDangerError('');
    adminRead(listDangerSettings)
      .then((r) => { if (active) setDangerSettings(r); })
      .catch(() => { if (active) setDangerError('The connection settings are not available. Only an admin can read them.'); })
      .finally(() => { if (active) setDangerLoading(false); });
    return () => { active = false; };
  }, []);

  // Models the LiteLLM gateway serves — upgrades the analyst-model field from
  // free text to a dropdown. Fetched separately from /config so a slow or down
  // gateway never delays the page; on failure the free-text field remains.
  const [gatewayModels, setGatewayModels] = useState<string[]>([]);
  useEffect(() => {
    let active = true;
    adminRead(getGatewayModels)
      .then((r) => { if (active && r.ok) setGatewayModels(r.models); })
      .catch(() => {});
    return () => { active = false; };
  }, [nonce]);

  // Which RAG-model dropdowns are in "Other…" mode (free-text custom-id input
  // revealed under the select). Keyed by setting key; reset on Discard.
  const [ragCustomModel, setRagCustomModel] = useState<Record<string, boolean>>({});

  // ── Staged settings edits (explicit save/apply) ────────────────────────────
  // Controls no longer persist on change. Instead each edit is STAGED here as a
  // string keyed by setting key (matching setSetting's value type). Controls read
  // the staged value when present, else the server value. A sticky "Apply
  // changes (N)" bar persists all staged edits at once; "Discard" drops them.
  // This removes the "did that save?" ambiguity of the old per-field auto-save.
  const [staged, setStaged] = useState<Record<string, string>>({});
  // Bumped on discard/apply to force uncontrolled inputs (NumberField/text, which
  // use defaultValue) to remount and re-read the current server/staged value.
  const [formNonce, setFormNonce] = useState(0);
  const remountOnData = useRef(false);
  // The value that the server holds for a key that it changed, until the next
  // read of the settings lands: the page shows the earlier value until then.
  // null: "Use the default" removed the value, and only the read names the new one.
  const unread = useRef<Record<string, string | null>>({});
  useEffect(() => {
    if (!remountOnData.current) return;
    remountOnData.current = false;
    unread.current = {};
    setFormNonce((n) => n + 1);
  }, [data]);
  const [applying, setApplying] = useState(false);
  // The key whose "Use the default" request is in flight.
  const [clearing, setClearing] = useState<string | null>(null);
  // Per-key apply errors, surfaced inline beside the offending control.
  const [applyErrors, setApplyErrors] = useState<Record<string, string>>({});
  // Sticky-bar result after an Apply: how many saved, and whether any need a restart.
  const [applyResult, setApplyResult] = useState<{ ok: boolean; msg: string } | null>(null);
  // "Applied N changes." stayed for minutes across sections (RC13). A success
  // is a notice: it leaves after 8 s. A failure stays, beside its fields.
  useEffect(() => {
    if (!applyResult?.ok) return;
    const t = setTimeout(() => setApplyResult(null), APPLY_NOTICE_MS);
    return () => clearTimeout(t);
  }, [applyResult]);

  // ── Analyst-model fitness (E1.1) ───────────────────────────────────────────
  // A model that LISTS on the gateway can still be unfit (all-fallback verdicts).
  // We grade it: on the page loading, on an Apply that changes the analyst
  // model, or on a manual "Check fitness", fire the probe and show the grade
  // inline. Strictly non-blocking — it NEVER gates Apply; a fetch error shows
  // nothing (neutral), never an error.
  const [fitness, setFitness] = useState<ModelFitness | null>(null);
  const [fitnessLoading, setFitnessLoading] = useState(false);
  // The analyst model currently selected (staged edit wins over the server value).
  const appliedAnalystModel = String(
    data?.groups.flatMap((g) => g.items).find((i) => i.key === 'analyst_model')?.value ?? '',
  );
  const currentAnalystModel = staged['analyst_model'] ?? appliedAnalystModel;
  // The probe takes no model of its own: it grades the analyst model the server
  // is RUNNING. So a staged, unapplied pick cannot be graded — the chip would
  // show the applied model's grade beside a different name, the one verdict it
  // exists to prevent. While the pick is staged the chip offers the check for
  // after Apply instead.
  const analystStaged = currentAnalystModel !== appliedAnalystModel;
  // The model the chip sits beside. A probe answer names the model it graded;
  // an answer for any other model (a slow manual check that lands after the
  // dropdown moved on) is dropped rather than shown under the wrong name.
  const fitnessModelRef = useRef('');
  const acceptFitness = (r: ModelFitness) =>
    setFitness(r.model && r.model !== fitnessModelRef.current ? null : r);

  // Why the last fitness check did not finish. The check aborted at the 20 s
  // default while the server needed 26 to 53 s, and the previous chip vanished
  // with no word (RC3). Now the previous grade stays and this line says why.
  const [fitnessError, setFitnessError] = useState('');
  const runFitness = (force = false) => {
    if (analystStaged) {
      setFitness(null);
      return;
    }
    setFitnessLoading(true);
    setFitnessError('');
    getModelFitness(force)
      .then(acceptFitness)
      // The previous grade stays: a check that did not finish measured nothing,
      // so it can neither confirm nor clear the grade on screen.
      .catch((e: unknown) => setFitnessError(e instanceof Error ? e.message : String(e)))
      .finally(() => setFitnessLoading(false));
  };

  // ── Fitness battery (design spec 2026-08-05) ────────────────────────────
  const [battery, setBattery] = useState<ModelBatteryStatus | null>(null);
  const batteryModel = String(currentAnalystModel);
  // Why the start request itself was refused (a 5xx, a permission error) —
  // distinct from battery.error, which the server reports about a run that did
  // start. Shown under the buttons so a refused click is not a silent one.
  const [batteryStartError, setBatteryStartError] = useState('');
  // Bumped after every start request so the effect below re-arms its poll.
  // The loop only re-arms itself while the server says running, and the mount
  // poll of an idle model leaves no timer behind — so without this, a run
  // started from the buttons was never polled and its result never appeared.
  const [batteryPollNonce, setBatteryPollNonce] = useState(0);
  // The model the battery on screen belongs to: the result is cleared only
  // when this changes, never on a plain re-arm.
  const batteryModelRef = useRef('');

  // Load the stored result for the selected model; keep polling while running.
  // The server's answer is the only source of `running` — the effect's cleanup
  // cancels the previous loop, so there is never more than one timer.
  useEffect(() => {
    if (!batteryModel) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = () => {
      getModelBattery(batteryModel)
        .then((r) => {
          if (cancelled) return;
          setBattery(r);
          if (r.running) timer = setTimeout(poll, 2000);
        })
        .catch(() => {
          if (!cancelled) setBattery(null);
        });
    };
    if (batteryModelRef.current !== batteryModel) {
      batteryModelRef.current = batteryModel;
      setBattery(null); // model changed — a stale battery result would mislead
      setBatteryStartError('');
    }
    poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [batteryModel, batteryPollNonce]);

  const runBattery = () => {
    setBatteryStartError('');
    startModelBattery(batteryModel)
      .catch((e: unknown) => {
        // 409 = one is already running; the re-sync below simply picks it up.
        if (e instanceof ApiError && e.status === 409) return;
        setBatteryStartError(e instanceof Error ? e.message : String(e));
      })
      // Whatever the answer, re-sync from the server rather than assume: a
      // refused start then settles back to idle instead of freezing the panel
      // in a run that never began.
      .finally(() => setBatteryPollNonce((n) => n + 1));
  };

  // Does the CURRENT state (staged edit wins over server value) already match
  // the battery's recommendation? Then the banner reads "already on the
  // recommended settings" instead of nagging Apply (dogfood 2026-08-05).
  const currentKnob = (key: string) => {
    const server = data?.groups.flatMap((g) => g.items).find((i) => i.key === key)?.value;
    return staged[key] ?? String(server ?? '');
  };
  const rec = battery?.result?.recommendation ?? null;
  const liveKnob = (key: string) =>
    String(data?.groups.flatMap((g) => g.items).find((i) => i.key === key)?.value ?? '');
  const recMatches = (read: (key: string) => string) =>
    !!rec &&
    read('synthesizer_output_mode') === rec.synthesizer_output_mode &&
    read('analyst_tool_choice_required') === String(rec.analyst_tool_choice_required);
  // The match line reads the LIVE value. A staged pick that matches is not yet
  // the running config, and "the current settings match" right after the
  // recommendation's Apply stage was a claim about a save that never ran (RC5).
  const recApplied: 'live' | 'staged' | 'none' = recMatches(liveKnob)
    ? 'live'
    : recMatches(currentKnob)
      ? 'staged'
      : 'none';

  // One click, both measurements: force a fresh fitness check and start the
  // battery together (dogfood 2026-08-05).
  const runAllChecks = () => {
    runFitness(true);
    runBattery();
  };

  // Stage (never save) the recommendation's two knob values — they ride the
  // normal Apply/Discard flow, audit trail included.
  const applyBatteryRec = (rec: BatteryRecommendation) => {
    const serverOf = (key: string) =>
      String(data?.groups.flatMap((g) => g.items).find((i) => i.key === key)?.value ?? '');
    stage('synthesizer_output_mode', rec.synthesizer_output_mode, serverOf('synthesizer_output_mode'));
    stage(
      'analyst_tool_choice_required',
      String(rec.analyst_tool_choice_required),
      serverOf('analyst_tool_choice_required'),
    );
  };

  // Auto-run (debounced) whenever the selected analyst model changes. The grade
  // is model-specific, so a stale grade for the previous model would mislead —
  // clear it immediately, then re-probe after a short settle so rapid dropdown
  // changes don't spam the gateway. A staged pick is cleared but not probed
  // (see analystStaged); it is probed once Apply makes it the running model.
  // The cleanup cancels a probe still in flight, so its answer cannot land on
  // a chip that has since moved to another model.
  useEffect(() => {
    fitnessModelRef.current = String(currentAnalystModel);
    if (!currentAnalystModel) return;
    setFitness(null);
    setFitnessError('');
    if (analystStaged) return;
    let cancelled = false;
    const t = setTimeout(() => {
      setFitnessLoading(true);
      getModelFitness()
        .then((r) => { if (!cancelled) acceptFitness(r); })
        .catch((e: unknown) => {
          if (cancelled) return;
          setFitness(null);
          // An abort is the one error the page load must name: the server is
          // still working, and a blank chip read as "never measured".
          if (isRequestTimeout(e)) setFitnessError(e.message);
        })
        .finally(() => { if (!cancelled) setFitnessLoading(false); });
    }, 600);
    return () => {
      cancelled = true;
      clearTimeout(t);
      setFitnessLoading(false);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentAnalystModel, analystStaged]);

  const dirtyKeys = Object.keys(staged);
  const isDirty = dirtyKeys.length > 0;

  // The apply bar is sticky, so it lies over the rows at the bottom of the
  // view. While it shows, the scroll container keeps its height free: a row that
  // was just staged, and a control that Tab reaches, stop above the bar (panel
  // of 1.6.2, L8). A new chip can wrap the bar, so the count runs this again.
  const applyBar = useRef<HTMLDivElement>(null);
  const lastStaged = useRef<string | null>(null);
  const barShown = isDirty || applyResult !== null;
  useLayoutEffect(() => {
    const bar = applyBar.current;
    const pane = bar && scrollContainerOf(bar);
    if (!pane) return;
    const before = pane.style.scrollPaddingBottom;
    // The bar stands 16 px above the edge of the pane. Keep 16 px above the
    // bar too.
    pane.style.scrollPaddingBottom = `${bar.offsetHeight + 32}px`;
    // The notice of an update and a toast float at the bottom right, where the
    // bar has its buttons. They stand above the bar while it shows.
    document.documentElement.style.setProperty('--page-bar', `${bar.offsetHeight + 16}px`);
    if (lastStaged.current) {
      document
        .querySelector<HTMLElement>(`[data-setting-key="${CSS.escape(lastStaged.current)}"]`)
        ?.scrollIntoView?.({ block: 'nearest' });
      lastStaged.current = null;
    }
    // The pages share this container, so the padding goes back.
    return () => {
      pane.style.scrollPaddingBottom = before;
      document.documentElement.style.removeProperty('--page-bar');
    };
  }, [barShown, dirtyKeys.length]);

  const { toast } = useToast();
  // The signed-in user: which Users row is "you", whether the console has a
  // user at all (a token needs one), and whether the generated admin password
  // is still in use. null = not known; nothing is hidden on null.
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    let live = true;
    getMe()
      .then((m) => { if (live) setMe(m); })
      .catch(() => { if (live) setMe(null); });
    return () => { live = false; };
  }, [nonce]);
  // The kept edits come back one time, when the settings and the user are both
  // read. Until then nothing is stored, so the empty first render removes no
  // record. An edit of this visit wins over a kept one.
  const [draftUser, setDraftUser] = useState<string | null>(null);
  const [earlierApply] = useState(openApply);
  useEffect(() => {
    if (!data || !me || draftUser !== null) return;
    // A key that an Apply of an earlier visit sent stays also when it equals the
    // value here: this read can be older than the save.
    const sent = earlierApply?.user === me.username ? earlierApply.sent : {};
    const server = new Map(data.groups.flatMap((g) => g.items).map((i) => [i.key, String(i.value)]));
    const kept = Object.entries(loadDraft(me.username)).filter(
      ([key, value]) => server.has(key) && (server.get(key) !== value || key in sent),
    );
    if (kept.length) {
      setStaged((s) => ({ ...Object.fromEntries(kept), ...s }));
      setFormNonce((n) => n + 1); // remount uncontrolled inputs on the kept values
    }
    setDraftUser(me.username);
  }, [data, me, draftUser, earlierApply]);
  useEffect(() => {
    if (draftUser !== null) saveDraft(draftUser, staged);
  }, [draftUser, staged]);
  // Read the settings again. The uncontrolled fields remount only once the read
  // LANDS. Bumped beside it, they remounted on the old server value and showed
  // it until a reload (RC1). Until then they keep the typed value, which is the
  // value just applied.
  const readAgain = (changed: Record<string, string | null>) => {
    Object.assign(unread.current, changed);
    remountOnData.current = true;
    setNonce((n) => n + 1);
  };
  // Show the answer of an Apply. Each refusal is inline on its control, and that
  // edit stays staged. The saved ones clear, and the settings are read again,
  // also when the server refused some: a saved row showed its old value.
  const landApply = (answer: ApplyAnswer) => {
    const saved = answer.savedKeys.length;
    const failed = Object.keys(answer.errors).length;
    setApplyErrors(answer.errors);
    setStaged((s) => stillUnsaved(s, answer));
    setApplyResult(
      failed === 0
        ? {
            ok: true,
            msg: answer.restartRequired
              ? `Applied ${saved} change${saved === 1 ? '' : 's'}. Some changes need a service restart.`
              : `Applied ${saved} change${saved === 1 ? '' : 's'}.`,
          }
        : {
            ok: false,
            msg: `${saved} applied, ${failed} failed. Check the highlighted field${failed === 1 ? '' : 's'}.`,
          },
    );
    if (saved) readAgain(savedValues(answer));
    setApplying(false);
  };
  // An Apply of an earlier visit was open when this page opened. Its answer
  // comes here, after the kept edits are back. Another user gets the new values
  // and not the answer.
  useEffect(() => {
    if (!earlierApply || draftUser === null) return;
    let live = true;
    const own = earlierApply.user === draftUser;
    if (own) setApplying(true);
    void earlierApply.answer.then((answer) => {
      if (!live) return;
      if (own) landApply(answer);
      else readAgain(savedValues(answer));
    });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [earlierApply, draftUser]);
  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [confirmResetId, setConfirmResetId] = useState<number | null>(null);
  const [confirmAdminId, setConfirmAdminId] = useState<number | null>(null);
  const [tokenName, setTokenName] = useState('');
  const [tokenNameError, setTokenNameError] = useState('');
  const [confirmRevokeId, setConfirmRevokeId] = useState<number | null>(null);
  const [mintedName, setMintedName] = useState('');
  const copyText = (text: string, what: string) => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => toast({ tone: 'success', message: `soc-ai copied the ${what}.` }))
      .catch(() => toast({ tone: 'danger', message: `The browser did not copy the ${what}. Select the text and copy it.` }));
  };

  const [minted, setMinted] = useState('');
  // The API-tokens section has no error strip of its own; this carries the demo
  // note (mint/revoke are blocked in the read-only demo) via the section's own
  // inline status element rather than a new toast.
  const [tokenMsg, setTokenMsg] = useState('');

  // Auto-dismiss the freshly-minted token banner so the secret doesn't linger
  // on screen until reload. It still carries a manual ✕ for immediate dismissal.
  useEffect(() => {
    if (!minted) return;
    const t = setTimeout(() => setMinted(''), 30000);
    return () => clearTimeout(t);
  }, [minted]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [userError, setUserError] = useState('');
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'analyst' });
  const [resetPw, setResetPw] = useState<{ id: number; password: string } | null>(null);

  // Auto-dismiss the plaintext reset-password banner, same as the mint-token
  // banner above — so the secret doesn't linger on an unattended screen. Still
  // carries a manual ✕ for immediate dismissal.
  useEffect(() => {
    if (!resetPw) return;
    const t = setTimeout(() => setResetPw(null), 30000);
    return () => clearTimeout(t);
  }, [resetPw]);

  // Danger-zone state
  const [dangerSettings, setDangerSettings] = useState<DangerSetting[]>([]);
  const [dangerLoading, setDangerLoading] = useState(false);
  const [dangerError, setDangerError] = useState('');
  const [dangerEditKey, setDangerEditKey] = useState<string | null>(null);
  // The Edit button goes when its form opens, and the form goes on Cancel and
  // on a save. Each time the browser dropped the focus on the body (obs-6 of
  // the 1.6.2 dogfood). An answer that comes late takes the focus from no
  // other control.
  const lastEditKey = useRef<string | null>(null);
  useEffect(() => {
    if (dangerEditKey) {
      lastEditKey.current = dangerEditKey;
      document.getElementById(`conn-edit-${dangerEditKey}`)?.focus();
      return;
    }
    const key = lastEditKey.current;
    lastEditKey.current = null;
    if (key && hasFocus(null)) document.getElementById(`conn-open-${key}`)?.focus();
  }, [dangerEditKey]);
  const [dangerEditValue, setDangerEditValue] = useState('');
  const [dangerConfirm, setDangerConfirm] = useState('');
  const [dangerSaving, setDangerSaving] = useState(false);
  const [dangerSaveMsg, setDangerSaveMsg] = useState<{ key: string; msg: string; ok: boolean } | null>(null);
  const [connTestResults, setConnTestResults] = useState<Record<string, ConnTestResult & { loading?: boolean }>>({});
  // The Test result of an edited connection value, before a save (H1-I2).
  const [editTest, setEditTest] = useState<(ConnTestResult & { loading?: boolean; key: string }) | null>(null);
  // Audit chain verify — its own state, not folded into connTestResults: the
  // endpoint is NOT fail-soft (raises rather than answering on an unreachable
  // or partial read), so a request failure and an `ok:false` (tampered)
  // result are two different outcomes that must render as two different
  // things — `error` and `result` are therefore tracked separately rather
  // than collapsed into one ok/detail pair the way ConnTestResult is.
  const [auditVerify, setAuditVerify] = useState<{
    loading: boolean;
    result: AuditChainVerifyResult | null;
    error: string | null;
  }>({ loading: false, result: null, error: null });

  // ── Runbook re-embed (E4.1) ────────────────────────────────────────────────
  // One admin action for the opt-in semantic tier: embed every runbook whose
  // vector is missing (gateway was down during a save) or stale (the embed
  // model id changed). Counts are shown verbatim — honest, incl. failures.
  const [reembedding, setReembedding] = useState(false);
  const [reembedResult, setReembedResult] = useState<RagReembedResult | null>(null);
  const [reembedError, setReembedError] = useState('');
  const runReembed = () => {
    const blocked = demoBlocked(demo);
    if (blocked) { setReembedError(blocked); return; } // demo: no doomed write
    setReembedding(true);
    setReembedResult(null);
    setReembedError('');
    reembedRunbooks()
      .then((r) => setReembedResult(r))
      .catch((e: unknown) =>
        setReembedError(e instanceof Error ? e.message : 'The re-embed failed.'),
      )
      .finally(() => setReembedding(false));
  };

  // Internal-identifier managed list (separate nonce so its mutations refetch
  // independently of the settings/users blocks above).
  const [identNonce, setIdentNonce] = useState(0);
  const [idents, setIdents] = useState<InternalIdentifiers | null>(null);
  const [identError, setIdentError] = useState('');
  const [scanning, setScanning] = useState(false);
  useEffect(() => {
    let active = true;
    adminRead(getInternalIdentifiers)
      .then((r) => { if (active) { setIdents(r); setIdentError(''); } })
      .catch((e: unknown) => { if (active) setIdentError(e instanceof Error ? e.message : 'The identifier list did not load.'); });
    return () => { active = false; };
  }, [identNonce]);

  const refetchIdents = () => setIdentNonce((n) => n + 1);

  // A scan the SERVER is still running, which this screen used to have no way
  // of knowing about: `scanning` was set by the click handler and died with the
  // navigation, so coming back to a page whose scan was still grinding drew an
  // idle "Scan now" over it — indistinguishable from a scan that finished and
  // found nothing, and the analyst's next move is to click it again.
  // `last_scan` IS the object GET /discovery/scan answers with (the identifiers
  // route returns the same status), so the running flag is already on the wire.
  const scanAdopted = !!idents?.last_scan?.running;
  const scanInFlight = scanning || scanAdopted;

  // Follow an adopted scan to its end, so its outcome — including the "Scan
  // degraded" note below — lands without a reload. Keyed on `idents` rather
  // than on the nonce, so a slow answer delays the next poll instead of
  // stacking requests on it; a failed refetch stops the loop and shows its
  // error, rather than hammering a server that is already unwell.
  useEffect(() => {
    if (!scanAdopted || scanning) return;
    const t = setTimeout(() => setIdentNonce((n) => n + 1), 4000);
    return () => clearTimeout(t);
  }, [scanAdopted, scanning, idents]);

  // ── Master-detail section model ────────────────────────────────────────────
  // The two-level nav (lib/configLayout) is the master; the content pane renders
  // ONLY the selected section. Replaces the single 32,000px scroll of all 31
  // sections the dogfood walkthrough measured (2026-08-01) — and with it the
  // scroll-spy, which has no long page left to track.
  const layout = useMemo<ConfigParent[]>(() => buildConfigLayout(data?.groups), [data?.groups]);
  const flatSections = useMemo(() => layout.flatMap((p) => p.children), [layout]);
  const keyToSection = useMemo(() => keyToSectionId(layout), [layout]);
  // Same shape as keyToSection, but title-valued — the apply-bar chip needs
  // the group's TITLE (not its DOM id) to name the Advanced-fold key it may
  // need to unfold (see the chip's onClick below).
  const keyToTitle = useMemo(() => keyToSectionTitle(layout), [layout]);
  // Same derivation, day1-valued. The chip and search-hit paths below already
  // have a Setting/SearchHit in hand to read `.day1` off directly; the
  // palette hand-off effect only has the bare key, so it needs this map.
  const keyIsDay1 = useMemo(() => keyToDay1(layout), [layout]);
  // Section title -> id, so a "Settings > <Section>" reference in a help text
  // links the live layout, a new server section included.
  const sectionIds = useMemo(() => sectionIdsFromLayout(layout), [layout]);

  // Selection: nav click > the URL's hash > last-visited (localStorage) > the
  // first section. Stored so "come back to where I was tuning" survives.
  //
  // The hash is read HERE — as derived state, on the first render that has a
  // layout to resolve it against — not only in the effect below. Waiting for
  // the effect means one committed frame showing the fallback section, and
  // that frame is what writes the fallback into localStorage (A6).
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [storedSection] = useState<string | null>(() => {
    try {
      return localStorage.getItem('soc-ai:config:section');
    } catch {
      return null;
    }
  });
  const hashId = location.hash.replace('#', '');
  const validId = (id: string | null): id is string =>
    !!id && flatSections.some((s) => s.id === id);
  const effectiveId = validId(selectedId)
    ? selectedId
    : validId(hashId)
      ? hashId
      : validId(storedSection)
        ? storedSection
        : (flatSections[0]?.id ?? '');
  // A link to another section starts at the top of the page. The page kept the
  // scroll of the section before, so the list of sections stood in part under
  // the top bar (SS-12 of the 1.6.2 dogfood). This effect is above
  // usePageScroll, so on Back that hook puts the old place back after it.
  const lastHash = useRef(hashId);
  useLayoutEffect(() => {
    if (lastHash.current === hashId) return;
    lastHash.current = hashId;
    const box = scrollBoxOf(pageScrollRef.current);
    if (box) jumpTo(box, 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hashId]);
  // The place of the page on Back, by address (seams Y6). A click in the
  // nav writes the section into the hash, so the hash names the section
  // that the page shows and is part of the place. The key reads the
  // address only: the layout that resolves a section loads later, and the
  // place of the open must be the place of the Back. A sub-anchor such as
  // #rag-reembed stays an anchor.
  const pageScrollRef = usePageScroll(
    !!data && !!effectiveId,
    pageScrollKey(location.pathname, `${location.search}${location.hash}`),
    { hashIsPlace: !hashId || validId(hashId) },
  );
  // A section change also ends an "Applied N changes." notice (RC13). The
  // notice is about the edits just saved, not about the section now on screen.
  useEffect(() => {
    setApplyResult((r) => (r?.ok ? null : r));
  }, [effectiveId]);
  useEffect(() => {
    if (!effectiveId) return;
    try {
      localStorage.setItem('soc-ai:config:section', effectiveId);
    } catch {
      /* private mode — selection just won't persist */
    }
  }, [effectiveId]);

  // The setting row to flash after a jump (search hit, apply-bar chip, or the
  // palette's navigate('/config#…', { state: { highlightKey } }) hand-off).
  const [highlightKey, setHighlightKey] = useState<string | null>(null);
  useEffect(() => {
    if (!highlightKey) return;
    // A panel row (an agent tool, a data source, an API key) renders after
    // its own fetch, so the first look can miss it. Look again a few times.
    let marked: HTMLElement | null = null;
    const timers: ReturnType<typeof setTimeout>[] = [];
    const find = () => {
      const el = document.querySelector<HTMLElement>(`[data-setting-key="${CSS.escape(highlightKey)}"]`);
      if (!el || marked) return;
      el.scrollIntoView?.({ behavior: 'auto', block: 'center' });
      // A settings row draws its own ring. A panel row gets an outline here.
      if (!el.hasAttribute('data-highlighted')) {
        marked = el;
        el.style.outline = '2px solid rgb(var(--accent) / 0.7)';
        el.style.outlineOffset = '-2px';
      }
    };
    find();
    for (const ms of [250, 800]) timers.push(setTimeout(find, ms));
    const t = setTimeout(() => setHighlightKey(null), 2500);
    return () => {
      clearTimeout(t);
      timers.forEach(clearTimeout);
      if (marked) {
        marked.style.outline = '';
        marked.style.outlineOffset = '';
      }
    };
  }, [highlightKey, effectiveId]);

  // ── Settings search (spans every section) ──────────────────────────────────
  const [query, setQuery] = useState('');
  const trimmedQuery = query.trim().toLowerCase();
  const searching = trimmedQuery.length >= 2;

  // Nav click / chip click / search hit: select the section, expand it if its
  // header was folded, sync the hash (deep-linkable), and start the fresh
  // section at the top of the content pane.
  const navigateToSection = (id: string) => {
    const label = flatSections.find((s) => s.id === id)?.label;
    if (label) setCollapsed((c) => ({ ...c, [label]: false }));
    setSelectedId(id);
    setQuery('');
    // Through the ROUTER, not a raw history.replaceState: the effect below
    // reads `location.hash`, and a URL moved behind the router's back left that
    // pinned to whatever the page was ENTERED with. Any later layout rebuild —
    // applying a setting refetches the config — then re-ran the effect and
    // re-applied the stale entry hash, throwing the analyst out of the section
    // they were editing while the address bar still read the right one (A6).
    // `replace` keeps the historic behaviour: switching sections is not a
    // history entry, so Back leaves the Config page. `search` is carried over
    // explicitly because a partial Path defaults it to '' — the replaceState
    // this replaced preserved the query string, and silently dropping it would
    // make any future ?tab= / ?highlight= vanish on the first nav click.
    navigate({ search: location.search, hash: id }, { replace: true });
    requestAnimationFrame(() => {
      const el = document.getElementById(id);
      const sc = el ? scrollContainerOf(el) : null;
      if (sc) jumpTo(sc, 0);
    });
  };

  // Deep-link entry: /config#<section> selects that section (dashboard links,
  // the sidebar version line, the palette). A sub-anchor that lives INSIDE a
  // section (#rag-reembed) selects its host section, then scrolls to the card.
  // Router state may carry a highlightKey (palette jump-to-setting).
  //
  // A plain section hash is already honoured by `effectiveId` above, on the
  // first render that can resolve it; this effect is what SETTLES it (and what
  // resolves the two cases derived state cannot: sub-anchors and highlightKey).
  // It is safe to re-run on a layout rebuild only because `navigateToSection`
  // goes through the router, so `location.hash` names the section the analyst
  // is actually on rather than the one they arrived on.
  useEffect(() => {
    if (!flatSections.length) return;
    const raw = hashId;
    const state = (location.state ?? null) as { highlightKey?: string } | null;
    let target = raw;
    let subAnchor: string | null = null;
    if (raw && !flatSections.some((s) => s.id === raw)) {
      const hostLabel = SUB_ANCHOR_HOSTS[raw];
      const host = hostLabel ? flatSections.find((s) => s.label === hostLabel) : undefined;
      if (host) {
        target = host.id;
        subAnchor = raw;
      } else {
        target = '';
      }
    }
    if (target) {
      const label = flatSections.find((s) => s.id === target)?.label;
      if (label) setCollapsed((c) => ({ ...c, [label]: false }));
      setSelectedId(target);
    }
    if (state?.highlightKey) {
      setHighlightKey(state.highlightKey);
      // Tier-aware unfold — same rule as the search-hit and chip jumps below:
      // a palette jump can land on a non-day1 setting folded behind its
      // section's Advanced reveal, and unfolding is the only way the flash
      // below lands on a row actually in the DOM. Gated to non-day1 targets
      // only: a day1 target is already visible, and unfolding it anyway
      // would also PERSIST the unfold (`collapsed` mirrors to localStorage),
      // silently popping that section's Advanced fold open for every later
      // visit — the day-1 view eroding through normal use.
      const title = keyToTitle[state.highlightKey];
      if (title && keyIsDay1[state.highlightKey] === false) {
        setCollapsed((c) => ({ ...c, [`${title}:advanced`]: false }));
      }
    }
    if (subAnchor) {
      const t = setTimeout(
        () => document.getElementById(subAnchor)?.scrollIntoView?.({ behavior: 'auto', block: 'start' }),
        60,
      );
      return () => clearTimeout(t);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flatSections, hashId, location.key]);

  // Search corpus: every setting (label + key + help) in every section, every
  // section name, and the Danger Zone settings. All already client-side — the
  // page had 275 controls and no way to find one (dogfood 2026-08-01).
  interface SearchHit {
    /** 'row' = a row of a panel: an agent tool, a data source, an API key. */
    kind: 'setting' | 'section' | 'row';
    settingKey?: string;
    label: string;
    haystack: string;
    sectionId: string;
    sectionLabel: string;
    parent: string;
    /** Day1 tier of the underlying setting — absent for a section-kind hit
     * (no single tier) and for a Danger Zone hit (no Advanced fold to gate).
     * Threaded through so a click can decide whether to unfold the owning
     * section's Advanced fold (see resultsPane's onClick below). */
    day1?: boolean;
  }
  const [panelHits, setPanelHits] = useState<SearchHit[] | null>(null);
  const searchIndex = useMemo<SearchHit[]>(() => {
    const out: SearchHit[] = [];
    for (const p of layout) {
      for (const c of p.children) {
        const keywords = c.kind === 'panel' ? (PANELS.find((d) => d.id === c.id)?.keywords ?? '') : '';
        out.push({
          kind: 'section',
          label: c.label,
          haystack: `${c.label} ${p.label} ${keywords}`.toLowerCase(),
          sectionId: c.id,
          sectionLabel: c.label,
          parent: p.label,
        });
        if (c.kind === 'group') {
          for (const it of c.group.items) {
            out.push({
              kind: 'setting',
              settingKey: it.key,
              label: it.label || it.key,
              haystack: `${it.label} ${it.key} ${it.help} ${SETTING_KEYWORDS[it.key] ?? ''}`.toLowerCase(),
              sectionId: c.id,
              sectionLabel: c.label,
              parent: p.label,
              day1: it.day1,
            });
          }
        }
      }
    }
    for (const ds of dangerSettings) {
      out.push({
        kind: 'setting',
        settingKey: ds.key,
        label: ds.label,
        haystack: `${ds.label} ${ds.key}`.toLowerCase(),
        sectionId: 'danger-zone',
        sectionLabel: 'Connections',
        parent: 'System',
      });
    }
    return out.concat(panelHits ?? []);
  }, [layout, dangerSettings, panelHits]);
  // Where a doctor hint's setting lives: "set ABUSE_CH_AUTH_KEY" links to its
  // row in Settings. The doctor names the environment name, and the setting
  // key is that name in lowercase.
  const doctorSettingTarget = useCallback(
    (key: string): SettingTarget | null => {
      const hit = searchIndex.find(
        (h) => (h.kind === 'setting' || h.kind === 'row') && (h.settingKey === key || h.settingKey === `apikey:${key}`),
      );
      return hit && hit.settingKey
        ? { sectionId: hit.sectionId, highlightKey: hit.settingKey, label: hit.label }
        : null;
    },
    [searchIndex],
  );

  // The rows of the panels that fetch their own data, for the search. Read on
  // the first search only, so a page view costs no extra request.
  useEffect(() => {
    if (!searching || panelHits !== null) return;
    let live = true;
    const parentOf = (id: string) => PANELS.find((d) => d.id === id)?.parent ?? 'Settings';
    void Promise.allSettled([getAgentTools(), getDataSources(), getApiKeys()]).then(
      ([tools, sources, keys]) => {
        if (!live) return;
        const rows: SearchHit[] = [];
        if (tools.status === 'fulfilled') {
          for (const t of tools.value.tools ?? []) {
            rows.push({
              kind: 'row',
              settingKey: `tool:${t.name}`,
              label: t.name,
              haystack: `${t.name} ${t.category} ${t.description}`.toLowerCase(),
              sectionId: 'agent-tools',
              sectionLabel: 'Agent tools',
              parent: parentOf('agent-tools'),
            });
          }
        }
        if (sources.status === 'fulfilled') {
          for (const d of sources.value.sources ?? []) {
            rows.push({
              kind: 'row',
              settingKey: `source:${d.id}`,
              label: d.name,
              haystack: `${d.name} ${d.id} ${d.category} ${d.note}`.toLowerCase(),
              sectionId: 'data-sources',
              sectionLabel: 'Data sources',
              parent: parentOf('data-sources'),
            });
          }
        }
        if (keys.status === 'fulfilled') {
          for (const k of keys.value ?? []) {
            rows.push({
              kind: 'row',
              settingKey: `apikey:${k.key}`,
              label: k.label,
              haystack: `${k.label} ${k.key} ${k.help}`.toLowerCase(),
              sectionId: 'api-keys',
              sectionLabel: 'API keys',
              parent: parentOf('api-keys'),
            });
          }
        }
        setPanelHits(rows);
      },
    );
    return () => { live = false; };
  }, [searching, panelHits]);

  // Every whitespace-separated term must match; ranked label-match, then
  // key/help match, sections after settings within a tier.
  const searchHits = useMemo<SearchHit[]>(() => {
    if (!searching) return [];
    const terms = trimmedQuery.split(/\s+/);
    const scored: { h: SearchHit; score: number }[] = [];
    for (const h of searchIndex) {
      if (!terms.every((t) => h.haystack.includes(t))) continue;
      const labelHit = terms.every((t) => h.label.toLowerCase().includes(t));
      scored.push({ h, score: (labelHit ? 0 : 2) + (h.kind === 'section' ? 1 : 0) });
    }
    return scored
      .sort((a, b) => a.score - b.score)
      .slice(0, 50)
      .map((s) => s.h);
  }, [searchIndex, searching, trimmedQuery]);

  // Wrap a mutation so any error surfaces inline and the list refetches on success.
  // Takes a THUNK, not a live promise: in demo we must decide BEFORE the request
  // is created, so the request is never fired (add/remove/toggle/dismiss).
  const identMutation = (makeP: () => Promise<unknown>) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setIdentError(blocked); return; } // demo: no doomed write
    setIdentError('');
    makeP().then(refetchIdents).catch((e: unknown) =>
      setIdentError(e instanceof Error ? e.message : 'The action failed.'),
    );
  };

  // Bulk identifier mutation: fire every per-row call, report failures honestly,
  // refetch ONCE at the end (not per row). Same demo gate as identMutation.
  const identBulk = (makeAll: () => Promise<unknown>[]) => {
    const blocked = demoBlocked(demo);
    if (blocked) {
      setIdentError(blocked);
      return;
    }
    setIdentError('');
    void Promise.allSettled(makeAll()).then((results) => {
      const failed = results.filter((r) => r.status === 'rejected').length;
      if (failed) setIdentError(`${failed} of ${results.length} bulk actions failed`);
      refetchIdents();
    });
  };

  const runScanNow = async () => {
    const blocked = demoBlocked(demo);
    if (blocked) { setIdentError(blocked); return; } // demo: no doomed write
    setIdentError('');
    setScanning(true);
    try {
      const start = await startDiscoveryScan();
      if (start.note === 'discovery disabled') {
        setIdentError('Discovery is off. Turn on discovery in Settings to run a scan.');
        setScanning(false);
        return;
      }
      // Poll until the scan is no longer running, then refetch the list. A bounded
      // number of polls (≈2 min at 1.5s each) hands a long scan back to the
      // slower adoption poll above rather than holding this handler open — the
      // button keeps saying "Scanning…" either way, because the server is still
      // scanning, and this note says so out loud instead of going quiet.
      let running = start.running;
      for (let i = 0; running && i < 80; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        running = (await getDiscoveryScan()).running;
      }
      if (running) {
        setIdentError('The scan still runs. Check this section again in a few minutes.');
      }
    } catch (e: unknown) {
      setIdentError(e instanceof Error ? e.message : 'The scan failed.');
    } finally {
      setScanning(false);
      refetchIdents();
    }
  };

  // Current value of a setting, honouring any staged (unapplied) edit. Used for
  // dependent-field logic (e.g. the auto-ack threshold enable + the #7 warning).
  const stagedBool = (key: string, fallback: boolean) =>
    staged[key] !== undefined ? staged[key] === 'true' : fallback;
  const stagedStr = (key: string, fallback: string) =>
    staged[key] !== undefined ? staged[key] : fallback;

  const findSetting = (key: string): Setting | undefined =>
    data?.groups.flatMap((g) => g.items).find((i) => i.key === key);

  // Derived: current value of the auto-ack toggle (staged edit takes precedence).
  const autoAckEnabled = (s: Setting | undefined) => {
    if (!s) return false;
    return stagedBool('auto_ack_fp_enabled', s.value as boolean);
  };

  if (loading && !data) return <div className="p-6"><LoadingState label="Loading settings" /></div>;
  // The hosted demo refuses admin-gated reads outright (403 `demo_mode` — the
  // read-side mirror of its write lock). That is policy, not an incident, and
  // it must not wear the alarm-red outage card: it is the first thing a demo
  // visitor who clicks Config ever sees.
  if (error instanceof ApiError && error.reason === 'demo_mode') {
    return <div className="p-6"><DemoDisabledState what="Admin configuration" /></div>;
  }
  // The same for a role that is not admin. An analyst can still follow a link
  // to a section, and the reason was behind "Details" of the outage card
  // (panel 1.6.2, O11). About is open to each signed-in user, and the version
  // line of the sidebar opens it here.
  if (error instanceof ApiError && error.reason === 'admin_required') {
    return (
      <div className="p-6">
        {hashId !== 'about' && (
          <div className="mb-6 rounded-panel border border-border bg-surface-1 px-4 py-8 text-center">
            <div className="text-body font-semibold text-text-2">Only an admin can open Settings.</div>
            <div className="mt-2 text-body leading-[1.6] text-faint">Ask an admin to read or change a setting.</div>
          </div>
        )}
        <AboutPanel />
      </div>
    );
  }
  if (error) return <div className="p-6"><ErrorState error={error} /></div>;
  if (!data) return null;

  const toggleValue = (s: Setting) => stagedBool(s.key, s.value as boolean);

  // Stage an edit locally (does NOT persist — Apply does that). Records the value
  // as a string; clears back to "not staged" when it matches the server value so
  // a no-op round-trip doesn't leave the form spuriously dirty. During an open
  // Apply that sent the key, the server value is about to change, so a return to
  // it stays an edit until the answer (landApply). "Use the default" is the same.
  // From the answer to the next read, the value to compare with is in `unread`.
  const stage = (key: string, value: string, serverValue: string) => {
    const sentNow = (openApply?.user === draftUser && key in openApply.sent) || clearing === key;
    const held = key in unread.current ? unread.current[key] : serverValue;
    // A text field stages on each keystroke. Only the first one adds a chip, so a
    // later one must not leave a scroll that waits for Apply.
    if (value !== held && !(key in staged)) lastStaged.current = key;
    setApplyResult(null);
    setApplyErrors((e) => {
      if (!(key in e)) return e;
      const next = { ...e };
      delete next[key];
      return next;
    });
    setStaged((s) => {
      const next = { ...s };
      if (value === held && !sentNow) delete next[key];
      else next[key] = value;
      return next;
    });
  };

  const discardStaged = () => {
    setStaged({});
    setApplyErrors({});
    setApplyResult(null);
    setRagCustomModel({}); // drop "Other…" modes so the selects re-show server values
    setFormNonce((n) => n + 1); // remount uncontrolled inputs so they reset
  };

  // Drop ONE staged edit (the apply-bar chip's ✕) — the rest stay staged.
  const discardOne = (key: string) => {
    setStaged((s) => {
      const next = { ...s };
      delete next[key];
      return next;
    });
    setApplyErrors((e) => {
      const next = { ...e };
      delete next[key];
      return next;
    });
    setFormNonce((n) => n + 1); // remount uncontrolled inputs so the field resets
  };

  // Persist every staged edit. landApply shows the answer, on this page or on the
  // one that is open when it comes.
  const applyStaged = async () => {
    if (!isDirty) return;
    const blocked = demoBlocked(demo);
    if (blocked) { setApplyResult({ ok: false, msg: blocked }); return; } // demo: no doomed write
    setApplying(true);
    setApplyErrors({});
    setApplyResult(null);
    const before = Object.fromEntries(
      Object.keys(staged).map((key) => [key, unread.current[key] ?? String(findSetting(key)?.value)]),
    );
    const mine = { user: draftUser, sent: staged, answer: sendEdits(draftUser, staged, before) };
    openApply = mine;
    const answer = await mine.answer;
    if (openApply === mine) openApply = null;
    landApply(answer);
  };

  // "Use the default": drop the console value of one setting. The console
  // had no way back to the .env value or the default (dogfood 2026-10-19,
  // R5-D8, R5-I1).
  const returnToBase = (s: Setting) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setApplyResult({ ok: false, msg: blocked }); return; } // demo: no doomed write
    setClearing(s.key);
    const what = s.base_source === 'env' ? 'the .env value' : 'the default';
    const label = s.label || s.key;
    // The edit of the row at the press goes. A later edit stays.
    const atPress = staged[s.key];
    const without = (edits: Record<string, string>, value: string | undefined) =>
      Object.fromEntries(Object.entries(edits).filter(([key, v]) => key !== s.key || v !== value));
    clearSetting(s.key)
      .then((r) => {
        // Settings can be closed now, and then no render stores the rest.
        trimDraft(draftUser, (kept) => without(kept, atPress));
        setApplyResult({
          ok: true,
          msg: r.restart_required
            ? `${label} returns to ${what} at the next restart of soc-ai.`
            : `${label} now uses ${what}.`,
        });
        setStaged((st) => without(st, atPress));
        readAgain({ [s.key]: null });
      })
      .catch((e: unknown) => {
        // The server still holds the value, so a return to it is no edit.
        setStaged((st) => without(st, String(s.value)));
        setApplyErrors((er) => ({ ...er, [s.key]: e instanceof Error ? e.message : 'soc-ai could not remove the value.' }));
      })
      .finally(() => setClearing(null));
  };

  const renderControl = (s: Setting) => {
    const serverStr = String(s.value);
    const err = applyErrors[s.key];
    let control: ReactNode;
    if (s.type === 'toggle') {
      control = (
        <Toggle
          on={toggleValue(s)}
          onChange={(next) => stage(s.key, String(next), serverStr)}
          label={s.label || s.key}
        />
      );
    } else if (s.type === 'number') {
      // The auto-ack threshold is only meaningful when the toggle is on.
      const isAutoAckThreshold = s.key === 'auto_ack_fp_threshold';
      const thresholdEnabled = !isAutoAckThreshold || autoAckEnabled(findSetting('auto_ack_fp_enabled'));
      const current = Number(stagedStr(s.key, serverStr));
      control = (
        <div
          aria-disabled={isAutoAckThreshold && !thresholdEnabled}
          style={isAutoAckThreshold && !thresholdEnabled ? { opacity: 0.4, pointerEvents: 'none' } : undefined}
        >
          <NumberField
            key={`${s.key}-${formNonce}`}
            value={current}
            bounds={s.bounds}
            label={s.label || s.key}
            onChange={(v) => stage(s.key, String(v), serverStr)}
          />
          {isAutoAckThreshold && !thresholdEnabled && (
            <div className="text-micro text-faint mt-1">This value applies if the automatic acknowledge is on.</div>
          )}
        </div>
      );
    } else if (s.type === 'select') {
      control = (
        <Select
          value={stagedStr(s.key, serverStr)}
          options={s.options}
          label={s.label || s.key}
          onChange={(v) => stage(s.key, v, serverStr)}
        />
      );
    } else if (s.key === 'notify_format') {
      // Fixed-option webhook body shape — render a select over the three formats
      // instead of a free-text field (the backend validates it to json|slack|matrix).
      control = (
        <Select
          value={stagedStr(s.key, serverStr)}
          options={['json', 'slack', 'matrix']}
          onChange={(v) => stage(s.key, v, serverStr)}
        />
      );
    } else if (s.key === 'analyst_model' && gatewayModels.length > 0) {
      // The gateway told us what it serves — offer exactly that list instead of a
      // blind free-text field. The current value stays selectable even if the
      // gateway no longer lists it (so loading the page never mutates config).
      const current = stagedStr(s.key, serverStr);
      const options = gatewayModels.includes(current)
        ? gatewayModels
        : [current, ...gatewayModels];
      control = (
        <div className="flex flex-col items-start gap-2">
          <Select
            value={current}
            options={options}
            onChange={(v) => stage(s.key, v, serverStr)}
          />
          <ModelFitnessChip
            fitness={fitness}
            loading={fitnessLoading}
            staged={analystStaged}
            error={fitnessError}
            onCheck={() => runFitness(true)}
          />
          <ModelBatteryPanel
            battery={battery}
            running={!!battery?.running}
            startError={batteryStartError}
            demo={demo}
            staged={analystStaged}
            onRun={runBattery}
            onRunAll={runAllChecks}
            onApply={applyBatteryRec}
            recApplied={recApplied}
          />
        </div>
      );
    } else if (RAG_MODEL_KEYS.has(s.key) && gatewayModels.length > 0) {
      // RAG model pickers — the analyst-model dropdown pattern (the gateway told
      // us what it serves) with two extras: "(off)" (empty string = the tier's
      // documented OFF semantics) and "Other…" (a free-text input for a custom
      // id — /v1/models can't distinguish embed/rerank/chat models, so ALL served
      // ids are listed rather than filtered). The current value stays selectable
      // even if the gateway no longer lists it (loading the page never mutates
      // config). Falls through to plain free text when the gateway list is empty.
      const current = stagedStr(s.key, serverStr);
      const custom = !!ragCustomModel[s.key];
      const options = [
        { value: '', label: '(off)' },
        ...(current !== '' && !custom && !gatewayModels.includes(current) ? [current] : []),
        ...gatewayModels,
        { value: OTHER_MODEL_OPTION, label: 'Other' },
      ];
      control = (
        <div className="flex flex-col items-end gap-1.5">
          <Select
            value={custom ? OTHER_MODEL_OPTION : current}
            options={options}
            onChange={(v) => {
              if (v === OTHER_MODEL_OPTION) {
                setRagCustomModel((m) => ({ ...m, [s.key]: true }));
                return; // nothing staged yet — the input below stages the id
              }
              setRagCustomModel((m) => ({ ...m, [s.key]: false }));
              stage(s.key, v, serverStr);
            }}
          />
          {custom && (
            <input
              key={`${s.key}-other-${formNonce}`}
              defaultValue={current}
              placeholder="custom model id"
              onChange={(e) => stage(s.key, e.target.value, serverStr)}
              className="w-[200px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
            />
          )}
        </div>
      );
    } else if (s.key === 'analyst_model') {
      // No gateway list (gateway down / empty) — keep the free-text field, with
      // the same fitness chip: it grades the applied id, so a typed id gets its
      // check once it is applied.
      control = (
        <div className="flex flex-col items-start gap-2">
          <input
            key={`${s.key}-${formNonce}`}
            defaultValue={stagedStr(s.key, serverStr)}
            onChange={(e) => stage(s.key, e.target.value, serverStr)}
            className="w-[200px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
          />
          <ModelFitnessChip
            fitness={fitness}
            loading={fitnessLoading}
            staged={analystStaged}
            error={fitnessError}
            onCheck={() => runFitness(true)}
          />
          <ModelBatteryPanel
            battery={battery}
            running={!!battery?.running}
            startError={batteryStartError}
            demo={demo}
            staged={analystStaged}
            onRun={runBattery}
            onRunAll={runAllChecks}
            onApply={applyBatteryRec}
            recApplied={recApplied}
          />
        </div>
      );
    } else {
      control = (
        <input
          key={`${s.key}-${formNonce}`}
          defaultValue={stagedStr(s.key, serverStr)}
          aria-label={s.label || s.key}
          onChange={(e) => stage(s.key, e.target.value, serverStr)}
          className={`${WIDE_CONTROL_KEYS.has(s.key) ? 'w-full' : 'w-[200px]'} rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent`}
        />
      );
    }
    const wide = WIDE_CONTROL_KEYS.has(s.key);
    return (
      <div className={`flex flex-col gap-1 ${wide ? 'w-full items-start' : 'items-end'}`}>
        {control}
        {err && (
          <span className={`max-w-[220px] text-micro text-danger${wide ? '' : ' text-right'}`}>{err}</span>
        )}
      </div>
    );
  };

  // ── #7 Auto-ack coupling: does the current (staged) config actually let
  // auto-ack do anything? Auto-ack only acks FPs that get INVESTIGATED, so it is
  // inert unless auto-triage runs, and its severity floor is medium/low (high/
  // critical alerts are held, unless a standing rule decision covers the rule).
  // Detect the inert case to escalate the note to
  // a warning. Sibling settings may live in the DB config; fall back gracefully.
  const autoAckToggle = findSetting('auto_ack_fp_enabled');
  const autoAckOn = autoAckToggle ? autoAckEnabled(autoAckToggle) : false;
  const scheduleSetting = findSetting('auto_triage_schedule_enabled');
  const scheduleOn = scheduleSetting
    ? stagedBool('auto_triage_schedule_enabled', scheduleSetting.value as boolean)
    : undefined;
  const minSevSetting = findSetting('auto_triage_min_severity');
  const minSev = minSevSetting
    ? stagedStr('auto_triage_min_severity', String(minSevSetting.value))
    : undefined;
  const floorTooHigh = minSev === 'high' || minSev === 'critical';
  // Warn only when we can positively see a coupling problem: scheduled auto-triage
  // is off, or the severity floor excludes everything auto-ack could ever clear.
  const autoAckInert = autoAckOn && (scheduleOn === false || floorTooHigh);

  const handleDangerSave = async (key: string) => {
    if (dangerConfirm !== key) return;
    const blocked = demoBlocked(demo);
    if (blocked) { setDangerSaveMsg({ key, msg: blocked, ok: false }); return; } // demo: no doomed write
    setDangerSaving(true);
    setDangerSaveMsg(null);
    try {
      const res = await saveDangerSetting(key, dangerEditValue, dangerConfirm);
      setDangerSaveMsg({
        key,
        msg: res.restart_required ? 'soc-ai saved the value. Restart soc-ai to apply it.' : 'soc-ai saved and applied the value.',
        ok: true,
      });
      setDangerEditKey(null);
      setDangerEditValue('');
      setDangerConfirm('');
      listDangerSettings().then(setDangerSettings).catch(() => {});
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'The save failed.';
      setDangerSaveMsg({ key, msg, ok: false });
    } finally {
      setDangerSaving(false);
    }
  };

  const handleConnTest = async (target: 'es' | 'llm') => {
    const blocked = demoBlocked(demo);
    if (blocked) { setConnTestResults(prev => ({ ...prev, [target]: { ok: false, detail: blocked, loading: false } })); return; } // demo: no doomed probe
    setConnTestResults(prev => ({ ...prev, [target]: { ok: false, detail: '', loading: true } }));
    try {
      const result = await testConnection(target);
      setConnTestResults(prev => ({ ...prev, [target]: { ...result, loading: false } }));
    } catch (e: unknown) {
      const detail = e instanceof Error ? e.message : 'The connection test failed.';
      setConnTestResults(prev => ({ ...prev, [target]: { ok: false, detail, loading: false } }));
    }
  };

  const handleVerifyChain = async () => {
    const blocked = demoBlocked(demo);
    if (blocked) { setAuditVerify({ loading: false, result: null, error: blocked }); return; } // demo: no doomed probe against the demo's mock ES
    setAuditVerify({ loading: true, result: null, error: null });
    try {
      const result = await verifyAuditChain();
      setAuditVerify({ loading: false, result, error: null });
    } catch (e: unknown) {
      // Civil, same idiom as handleConnTest's catch — but this one is load-
      // bearing rather than cosmetic: the endpoint is NOT fail-soft, so EVERY
      // non-2xx or network failure lands here, and it must never be confused
      // with a tampered chain (that's `result.ok === false`, a 200 response).
      const detail = e instanceof Error ? e.message : 'Could not verify the audit chain';
      setAuditVerify({ loading: false, result: null, error: detail });
    }
  };

  // Chain verify's result line — built client-side because, unlike
  // ConnTestResult, the endpoint answers structured fields rather than a
  // pre-formatted `detail` string. `first_broken_seq` is guaranteed non-null
  // whenever `ok` is false (soc_ai.audit.chain.verify_chain's own contract),
  // so the tampered branch never has to guess at a seq to show.
  //
  // Not two outcomes, not even three: a capped-but-ok scan must NOT wear full
  // success livery (soc_ai/audit/verify.py's own module docstring: "a capped
  // scan cannot claim the whole chain was verified... the caller MUST surface
  // it"), so capped+ok gets its own amber "Partial verification" line with no
  // checkmark — never the green ✓. Tampered stays its own red line regardless
  // of capped or epochs (a break found within the scanned prefix, or within
  // one epoch of a fragmented chain, is a real, definitive finding either
  // way) — but now reports its BLAST RADIUS, not just its existence: every
  // epoch is checked (never just the first broken one), so the line names how
  // many broke, the oldest (`first_broken_seq`/`first_broken_epoch_start`,
  // kept for compat) and the newest (`newest_broken_epoch_start` — the field
  // that actually answers "is anything current broken"). Live prod
  // (2026-08-21) is why this matters: a REAL duplicate-seq artifact from the
  // historic pre-1.2.8 write-side stale-head seq-reuse bug, mid-epoch, on top
  // of the already-known genesis-reset fragmentation — stopping at the first
  // break could not say whether that was the only damage. `latest_epoch_broken`
  // picks the closing sentence: reassuring ("every epoch after the newest
  // break verified intact") when something clean comes after it, or the loud
  // "the latest epoch is broken" when the break IS the most recent thing on
  // record — and neither claim is made at all when `capped`, since a capped
  // scan cannot vouch for epochs it never fetched (the cap always truncates
  // the NEWEST end — see the capped note below).
  //
  // epochs > 1 is its own amber branch too, distinct from capped: the audit
  // chain is verified PER EPOCH, cut at every process-restart boundary (a
  // genesis `seq=0` record's `prev_hash` is the all-zero hash by
  // construction, so it never links back to whatever epoch preceded it — see
  // soc_ai/audit/verify.py's module docstring for the chain-head recovery bug,
  // fixed 2026-08-17, that made a 134-epoch chain a real prod shape). An
  // all-clear across every epoch is still short of "one unbroken chain" —
  // cross-epoch linkage can never be checked — so it never wears the green
  // line's livery either, even though nothing capped the scan and no tamper
  // was found. Checked after `capped` on purpose: a capped scan that also
  // spans multiple epochs is still, first and foremost, a read that did not
  // reach the end of the index, so the capped branch (below) keeps the
  // amber/no-checkmark precedence — it does not fall through to a sixth
  // state. Its copy composes the epoch count in rather than staying silent
  // about it, though: "intact from the start of the chain" with no epoch
  // mention would overstate a fragmented chain's coverage.
  //
  // The records a capped scan actually covers are the OLDEST ones, not the
  // newest — now the oldest EPOCHS, not just the oldest records:
  // `_fetch_audit_records` pages `search_after` timestamp-ascending
  // (soc_ai/audit/verify.py `_fetch_audit_records`/`sort`) and the cap fires
  // mid-scan — before the newest records (whichever epoch they belong to) are
  // ever reached. So a capped read has verified nothing about recent
  // activity, which is the direction that matters most for "is something
  // being tampered with right now" — the copy below says "from the start of
  // the chain" rather than "newest" for exactly that reason.
  const auditChainColor = (result: AuditChainVerifyResult): string =>
    !result.ok
      ? 'rgb(var(--danger))'
      : result.capped
        ? 'rgb(var(--warn))'
        : result.epochs > 1
          ? 'rgb(var(--warn))'
          : 'rgb(var(--success))';

  const auditChainPrefix = (result: AuditChainVerifyResult): string =>
    !result.ok ? '✗' : result.capped ? '⚠' : result.epochs > 1 ? '⚠' : '✓';

  const auditChainDetail = (result: AuditChainVerifyResult): string => {
    const verified = plural(result.records_verified, 'record');
    if (!result.ok) {
      // The tally: how many epochs broke (every epoch is checked, never just
      // the first broken one — see soc_ai/audit/verify.py's module docstring
      // for the live prod finding — a real duplicate-seq artifact from the
      // historic pre-1.2.8 write-side stale-head seq-reuse bug — that made
      // "keep checking past the first break" a real requirement). Singular
      // gets its own phrasing: naming "oldest" and "newest" for the same one
      // broken epoch would be true but redundant.
      const tally =
        result.epochs_broken === 1
          ? `1 of ${result.epochs} epochs broken. The break is at seq ${result.first_broken_seq} ` +
            `in epoch ${result.first_broken_epoch_start}.`
          : `${result.epochs_broken} of ${result.epochs} epochs broken. The oldest break is at seq ` +
            `${result.first_broken_seq} in epoch ${result.first_broken_epoch_start}. The newest ` +
            `broken epoch is ${result.newest_broken_epoch_start}.`;
      // Neither claim below is honest under `capped`: the cap always
      // truncates the NEWEST end of the chain (the fetch is oldest-first),
      // so a capped scan cannot vouch for anything past its own prefix —
      // regardless of which way `latest_epoch_broken` happens to land for
      // what it did see. The cappedNote below already says "not the full
      // chain".
      let trailing = '';
      if (!result.capped) {
        trailing = result.latest_epoch_broken
          ? ' The latest epoch is broken.'
          : ` Every epoch after ${result.newest_broken_epoch_start} is intact.`;
      }
      const cappedNote = result.capped ? ' The scan was capped. It did not cover the full chain.' : '';
      // What kind of break, not just that there is one. Two writers claiming
      // one position leaves records that each still match their own hash; an
      // edit does not. Reading the same sentence for both is how a known
      // concurrency defect and someone rewriting a decision look identical.
      // Prefer the blast radius over the first break's own sentence. Those
      // two describe the same break at different sizes — the detail names one
      // position, the radius counts every one — and this screen used to show
      // the smaller number while the CLI and the bell showed the larger.
      const what =
        result.blast_radius || result.newest_break_detail || result.first_break_detail;
      const kindNote = what ? ` ${utcTimesInText(what).replace(/\.$/, '')}.` : '';
      return `Chain tampered. ${tally}${cappedNote}${trailing}${kindNote}`;
    }
    if (result.capped) {
      // A fragmented chain's capped read is still just a prefix — but an
      // un-composed "intact from the start of the chain" overstates it when
      // that prefix itself already spans more than one restart: say so.
      const epochNote = result.epochs > 1 ? ` within ${result.epochs} epochs` : '';
      return `Partial verification. ${verified} intact${epochNote} from the start of the chain. The scan was capped. It did not check the full chain. The window is the last ${AUDIT_VERIFY_DAYS} days.`;
    }
    if (result.epochs > 1) {
      return (
        `Chain intact within ${result.epochs} epochs. ${verified} verified in the last ` +
        `${AUDIT_VERIFY_DAYS} days. An epoch boundary ` +
        `is a process restart. soc-ai fixed a chain-head recovery bug on 2026-08-17. soc-ai ` +
        `cannot prove the linkage between two epochs.`
      );
    }
    return `Chain intact. ${verified} verified in the last ${AUDIT_VERIFY_DAYS} days.`;
  };

  // What the last scan could not read. The lists below are the scan's OUTPUT,
  // so a scan that failed half its queries renders as a shorter list rather
  // than as a failure — indistinguishable, with only the timestamp on screen,
  // from a scan that read everything and found nothing new.
  const scanErrors = sweepErrorList(idents?.last_scan?.last_summary);
  // Hidden while a scan is in flight, like the timestamp beside it: the run on
  // screen is about to replace this verdict. In flight means the SERVER's scan,
  // not this tab's click — the two differ after a navigation, and the server is
  // the one that knows.
  const scanDegraded = scanErrors.length > 0 && !scanInFlight;

  // Internal-identifiers section, defined here so it can be interleaved into the
  // settings-group map (rendered immediately after the Discovery group).
  const internalIdentifiersSection = (
    <CollapsibleConfigSection
      id="internal-identifiers"
      title="Internal identifiers"
      collapsed={!!collapsed['Internal identifiers']}
      onToggle={() => toggleSection('Internal identifiers')}
      right={
        <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
          {/* The tag rides in the header, not only in the body note, because the
              section folds — and a folded section that still says "last scan:
              <time>" would be the same false all-clear in one line. */}
          {scanDegraded && (
            <span data-testid="identifier-scan-degraded-tag">
              <StateChip tone="waits">Scan degraded</StateChip>
            </span>
          )}
          {idents?.last_scan?.last_scan && !scanInFlight && (
            <span className="text-micro text-faint">
              last scan: <UtcTime iso={idents.last_scan.last_scan} />
            </span>
          )}
          <Button
            onClick={runScanNow}
            disabled={scanInFlight}
          >
            {scanInFlight && <Spinner size={11} />}
            {scanInFlight ? 'Scanning' : 'Scan now'}
          </Button>
        </div>
      }
    >
      <div className="mb-2.5 text-meta text-dim">
        soc-ai learns these redaction identifiers from your data. You confirm them here. soc-ai
        strips an internal domain suffix and a bare hostname from a payload before a review
        by the Oracle. On means soc-ai uses the identifier to redact and classify. Off means soc-ai
        ignores the identifier. Reserved defaults stay on.
      </div>
      <div className="mb-2.5 text-meta text-dim">
        <strong>Dismiss</strong> a suggestion you do not want. soc-ai removes a dismissed suggestion
        from the list permanently. An identifier that is off stays in the list and stays unused. Add a
        dismissed identifier again by hand to restore it.
      </div>

      {scanDegraded && (
        <div
          data-testid="identifier-scan-degraded"
          className="mb-2.5 rounded-panel border border-warn/30 bg-warn/[0.06] px-3.5 py-2.5"
        >
          <StateChip tone="waits">Scan degraded</StateChip>
          <div className="mt-1 text-meta leading-[1.5] text-text-2">
            The last scan hit {plural(scanErrors.length, 'error')} and could not read all of your
            data. The lists below are incomplete. A suffix, hostname or subnet that is missing here
            may be one the scan never saw. A second scan runs the same queries. Start with the
            errors below:
          </div>
          {/* The strings, not just how many. This channel carries local faults
              as well as grid ones ("no internal CIDRs configured; cannot scope
              internal source"), and a bare count sends the operator off to wait
              on Security Onion for something Security Onion will never fix. */}
          <ul className="mt-1.5 space-y-0.5 text-meta text-dim">
            {scanErrors.slice(0, SHOWN_ERRORS).map((e, i) => (
              <li key={i} className="break-all font-mono" title={e}>
                {e}
              </li>
            ))}
            {scanErrors.length > SHOWN_ERRORS && (
              <li className="text-faint">
                and {(scanErrors.length - SHOWN_ERRORS).toLocaleString()} more
              </li>
            )}
          </ul>
        </div>
      )}

      {identError && <PressError text={identError} className="mb-2 text-meta text-danger" />}

      {idents == null && !identError ? (
        <LoadingState label="Loading internal identifiers" />
      ) : idents ? (
        (['suffix', 'host', 'cidr'] as const).map((kind) => {
          const group = idents.groups.find((g) => g.kind === kind);
          const meta: Record<
            IdentifierKind,
            { title: string; placeholder: string; hint?: string }
          > = {
            suffix: { title: 'Domain suffixes', placeholder: '.corp.acme.com' },
            host: { title: 'Bare hostnames', placeholder: 'WIN11-01' },
            cidr: {
              title: 'Internal subnets',
              placeholder: '10.50.0.0/24',
              // Suggest-first: a CIDR flips hosts internal↔external (changing
              // triage/enrichment), so detected subnets land off and never
              // auto-activate — the operator turns one on to apply it. Manual
              // adds are active immediately.
              hint: 'A detected subnet is a suggestion. Turn a subnet on to treat it as internal. A subnet change can move hosts between internal and external. soc-ai never turns a detected subnet on automatically. A subnet that you add by hand applies at once.',
            },
          };
          return (
            <div key={kind}>
              {meta[kind].hint && (
                <div className="mb-1.5 mt-1 text-meta text-faint">{meta[kind].hint}</div>
              )}
              <ManagedList
                title={meta[kind].title}
                addPlaceholder={meta[kind].placeholder}
                rows={group?.rows ?? []}
                onAdd={(value) => identMutation(() => addInternalIdentifier(kind, value))}
                onSetActive={(id, active) => identMutation(() => setIdentifierActive(id, active))}
                onRemove={(id) => identMutation(() => removeIdentifier(id))}
                onDismiss={(id) => identMutation(() => dismissIdentifier(id))}
                searchable
                pageSize={25}
                bulk={{
                  onSetActiveMany: (ids, active) =>
                    identBulk(() => ids.map((id) => setIdentifierActive(id, active))),
                  onDismissMany: (ids) => identBulk(() => ids.map((id) => dismissIdentifier(id))),
                }}
              />
            </div>
          );
        })
      ) : null}
    </CollapsibleConfigSection>
  );

  // Runbook re-embed card, interleaved right after the Retrieval (RAG) settings
  // group. The button is only meaningful once an embed model is configured AND
  // APPLIED (the endpoint reads the live setting, so a merely-staged edit still
  // 400s) — until then it renders disabled with the hint.
  const ragEmbedModelApplied = String(findSetting('rag_embed_model')?.value ?? '').trim() !== '';
  const ragReembedSection = (
    <div id="rag-reembed" className="mb-6 -mt-2.5">
      <div className="rounded-panel border border-border bg-surface-1 px-4 py-3">
        <div className="flex items-center gap-3.5">
          <div className="min-w-0 flex-1">
            <div className="text-body font-semibold text-text">Re-embed runbooks</div>
            <div className="mt-1 text-meta text-dim">
              This action embeds every runbook with a missing vector or a stale vector. A vector is
              missing if the gateway was down during a save. A vector is stale if the embeddings
              model changed. A runbook embeds automatically on save. Use this action to embed the
              runbooks that a save missed. It needs an applied embeddings model above.
            </div>
          </div>
          <div className="flex-none">
            <Button
              onClick={runReembed}
              disabled={reembedding || !ragEmbedModelApplied}
            >
              {reembedding && <Spinner size={11} />}
              {reembedding ? 'Re-embedding' : 'Re-embed runbooks'}
            </Button>
          </div>
        </div>
        {reembedResult && (
          <div
            className="mt-2 text-meta"
            style={{ color: reembedResult.ok ? 'rgb(var(--success))' : 'rgb(var(--sev-high))' }}
          >
            {reembedResult.embedded} embedded · {reembedResult.skipped} already current ·{' '}
            {reembedResult.failed} failed · {reembedResult.total} total
            {reembedResult.failed > 0 && ' · Check the embeddings model and Diagnostics.'}
          </div>
        )}
        {reembedError && <PressError text={reembedError} className="mt-2 text-meta text-danger" />}
      </div>
    </div>
  );

  // The origin of a value in words. A saved row names the value under it and
  // offers to return to it; an ENV row names the default (R5-D7, R5-D19).
  const renderOrigin = (s: Setting) => {
    if (savedInConsole(s)) {
      const what = s.base_source === 'env' ? 'The .env value' : 'The default';
      return (
        <div data-testid={`origin-${s.key}`} className="mt-1 flex flex-wrap items-center gap-2 text-meta text-faint">
          <span>
            Saved in the console. {what} is {showValue(s.base_value)}.
          </span>
          {/* Quiet: a return to the base value is a reset, and the row has
              the stronger controls of the value (review 2026-12-05). */}
          <Button variant="quiet" onClick={() => returnToBase(s)} loading={clearing === s.key}>
            {s.base_source === 'env' ? 'Use the .env value' : 'Use the default'}
          </Button>
        </div>
      );
    }
    if (s.source === 'env' && s.default !== undefined && s.default !== null) {
      return (
        <div data-testid={`origin-${s.key}`} className="mt-1 text-meta text-faint">
          Set in the environment. The default is {showValue(s.default)}.
        </div>
      );
    }
    return null;
  };

  // One row of a settings group: label/key/badges, its control, and the
  // (setting-specific) auto-ack coupling note. Factored out of renderGroup so
  // day1 rows and folded Advanced rows share identical markup —
  // `data-setting-key` must land on every row either way (search flash and
  // the apply-bar chip jump both depend on it).
  const renderSettingRow = (s: Setting, tour?: string) => (
    <div
      key={s.key}
      data-setting-key={s.key}
      data-tour={tour}
      data-highlighted={highlightKey === s.key ? 'true' : undefined}
      className="border-b border-border-faint px-4 py-3 transition-shadow"
      style={
        highlightKey === s.key
          ? { boxShadow: 'inset 0 0 0 2px rgb(var(--accent) / 0.7)' }
          : undefined
      }
    >
      {/* items-start (not center): tall controls like the analyst-model
          cell (select + fitness + battery) otherwise float the title to
          the middle of the cell (dogfood 2026-08-05). */}
      {/* The control wraps under the help when the two do not fit side by
          side. At 1100 px the help of the model row was a column of about
          200 px beside the model control (review 2026-12-05, Settings). */}
      <div className="flex flex-wrap items-start gap-x-3.5 gap-y-2.5">
        <div className="min-w-0 flex-1 basis-[360px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-body font-semibold text-text">{s.label || s.key}</span>
            {!UNPRINTED_KEYS.has(s.key) && <span className="font-mono text-micro text-faint">{s.key}</span>}
            {/* The two tokens wrap as one group, so neither sits alone on
                a line (review 2026-12-05, R7). */}
            <span className="flex flex-none items-center gap-2">
              {/* The line "Saved in the console." states the same origin in
                  words, so the badge "db" does not repeat it (D-37). */}
              {!savedInConsole(s) && <SourceBadge source={s.source} />}
              <ApplyBadge apply={s.apply} />
            </span>
            {s.pending_restart && (
              <StateChip
                tone="waits"
                testId={`pending-restart-${s.key}`}
                title="The saved value applies at the next restart of soc-ai."
              >
                Waits for restart
              </StateChip>
            )}
            {staged[s.key] !== undefined && <StateChip tone="waits">Unsaved</StateChip>}
          </div>
          <div className="mt-1 text-meta text-dim">
            <HelpText text={s.help} sections={sectionIds} />
          </div>
          {renderOrigin(s)}
        </div>
        {/* The model row holds a select, a fitness line and the battery.
            That control takes the whole width under the help, so its
            sentences read at full length (review 2026-12-06, shell-w4). */}
        <div
          data-testid={`control-${s.key}`}
          className={WIDE_CONTROL_KEYS.has(s.key) ? 'w-full' : 'ml-auto max-w-full flex-none'}
        >
          {renderControl(s)}
        </div>
      </div>
      {/* #7 Auto-ack coupling note — auto-ack only acks FPs that get
          INVESTIGATED, so it is inert without auto-triage running and a
          medium/low floor. Warn when we can see the inert case; else hint. */}
      {s.key === 'auto_ack_fp_enabled' && autoAckOn && (
        // A line of the row, not a bordered box in the panel (one border
        // depth, review 2026-12-05). Amber only when the setting is inert.
        <div
          data-testid="auto-ack-note"
          data-tone={autoAckInert ? 'waits' : 'neutral'}
          className={`mt-2.5 flex max-w-[80ch] items-start gap-2 text-meta leading-relaxed ${autoAckInert ? 'text-warn' : 'text-dim'}`}
        >
          <span aria-hidden className="flex-none pt-px">{autoAckInert ? '⚠' : 'ℹ'}</span>
          <span>
            The automatic acknowledge acts only on a false positive that soc-ai investigates.
            {autoAckInert && scheduleOn === false && ' Continuous Auto-Investigate is off. soc-ai investigates nothing automatically.'}
            {autoAckInert && floorTooHigh && ` The Auto-Investigate severity floor is “${minSev}”. The automatic acknowledge holds each critical alert, and each high alert that is not informational. A standing rule decision lifts this hold for one rule.`}
            {' '}Run Auto-Investigate to clear a backlog.
            {scheduleOn !== true && ' You can also turn on Continuous Auto-Investigate in this group.'}
            {' '}Set its severity floor to medium or low.
          </span>
        </div>
      )}
    </div>
  );

  // One server-driven settings group (id = the pre-computed collision-proof
  // slug from `layout`). The RAG group carries the re-embed card as an appendix.
  //
  // Day1 tier (Wave 2): a group's day1 items render up front; everything else
  // sits behind a per-section "Advanced (N)" fold, keyed `${g.title}:advanced`
  // in the SAME `collapsed` record whole-section folds already use (so it
  // persists the same way). A group with no day1 items shows each row and no
  // fold line: a line over every row of a section separates nothing, and it
  // called the main switch of 14 sections advanced (D-36 of the 1.6.2 dogfood).
  const renderGroup = (id: string, g: SettingGroup) => {
    const day1Items = g.items.filter((s) => s.day1);
    const advItems = g.items.filter((s) => !s.day1);
    const advKey = `${g.title}:advanced`;
    // Default: collapsed. The stored choice of the user wins. A section with
    // no day1 item has no fold, so a choice stored for it by an older build
    // has no effect.
    const hasFold = day1Items.length > 0 && advItems.length > 0;
    const advCollapsed = hasFold && (collapsed[advKey] ?? true);
    // The first row on screen carries the tour anchor of a setting row.
    const firstRow = day1Items[0] ?? (advCollapsed ? undefined : advItems[0]);
    const row = (s: Setting) => renderSettingRow(s, s === firstRow ? 'settings-row' : undefined);
    return (
    <>
      <div id={id} data-tour="settings-section" className="mb-6 scroll-mt-16">
        {/* One fold head: the chevron before the words, the count as dim
            text at the right (review 2026-12-06, shell-product-z1). */}
        <button
          type="button"
          onClick={() => toggleSection(g.title)}
          aria-expanded={!collapsed[g.title]}
          data-testid="settings-section-toggle"
          className="group w-full text-left"
        >
          <SectionTitle
            right={<span className="font-mono text-micro text-dim">{g.items.length}</span>}
          >
            <span className="inline-flex items-center gap-2">
              <ChevronRight
                size={15}
                aria-hidden
                className="flex-none text-faint transition-transform group-hover:text-text-2"
                style={{ transform: collapsed[g.title] ? 'none' : 'rotate(90deg)' }}
              />
              {g.title}
            </span>
          </SectionTitle>
        </button>
        {/* L3: the Quality section opens with the last evaluation result. It
            held four settings and no result (review 2026-11-12). */}
        {id === 'quality' && !collapsed[g.title] && <QualityLastRun />}
        {!collapsed[g.title] && (
        <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
          {day1Items.map(row)}
          {hasFold && (
            <button
              type="button"
              onClick={() => toggleAdvanced(advKey, advCollapsed)}
              aria-expanded={!advCollapsed}
              className="group flex w-full items-center gap-1.5 border-b border-border-2 px-4 py-2 text-left text-meta font-medium text-dim hover:text-text"
            >
              <ChevronRight
                size={12}
                className="flex-none transition-transform"
                style={{ transform: advCollapsed ? 'none' : 'rotate(90deg)' }}
              />
              Advanced ({advItems.length})
            </button>
          )}
          {!advCollapsed && advItems.map(row)}
        </div>
        )}
      </div>
      {g.title === 'Retrieval (RAG)' && ragReembedSection}
    </>
    );
  };

  // Standalone System-parent sections, lifted out of the return so the
  // two-level layout loop can place them by id (see PANELS).
  const resetTarget = users.find((u) => u.id === confirmResetId) ?? null;
  const doReset = (u: AdminUser) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setUserError(blocked); return; } // demo: no doomed write
    setUserError('');
    setConfirmResetId(null);
    resetUserPassword(u.id)
      // No refetch: a reset changes no field of the list. The old refetch of a
      // self-reset met a 401 and left the page before the password showed
      // (dogfood 2026-10-19, H1-D1).
      .then((r) => setResetPw({ id: u.id, password: r.password }))
      .catch((e: unknown) => setUserError(e instanceof Error ? e.message : 'soc-ai could not reset the password.'));
  };
  const doSetRole = (u: AdminUser, role: string) =>
    setUserRole(u.id, role)
      .then(() => setNonce((n) => n + 1))
      .catch((e: unknown) => setUserError(e instanceof Error ? e.message : 'soc-ai could not set the role.'));
  // The question closes, and the focus goes back to the role list of the row.
  const closeAdminConfirm = (u: AdminUser) => {
    setConfirmAdminId(null);
    document.getElementById(`user-role-${u.id}`)?.focus();
  };
  const usersSection = (
      <CollapsibleConfigSection
        id="users"
        title="Users"
        right={<Users size={14} />}
        collapsed={!!collapsed['Users']}
        onToggle={() => toggleSection('Users')}
      >
        {me?.password_is_generated && (
          <div
            data-testid="generated-password-banner"
            className="mb-2.5 flex items-center gap-2.5 rounded-panel border px-3.5 py-3"
            style={{ borderColor: 'rgb(var(--warn) / .3)', background: 'rgb(var(--warn) / .06)' }}
          >
            <span className="text-warn"><Key size={15} /></span>
            <div className="flex-1 text-meta text-text-2">
              <div className="font-semibold text-warn">You still use the generated admin password.</div>
              <div className="mt-0.5">
                The password is in a plaintext file on the server. A reader of that file can sign in as
                admin. Change the password now.
              </div>
            </div>
            <Button variant="primary"
              onClick={() => setPwModalOpen(true)}
            >
              Change password
            </Button>
          </div>
        )}
        {resetPw && (
          <div className="mb-2.5 flex items-center gap-2.5 rounded-panel border px-3.5 py-3" style={{ borderColor: 'rgb(var(--warn) / .3)', background: 'rgb(var(--warn) / .06)' }}>
            <span className="text-warn"><Key size={15} /></span>
            <div className="flex-1">
              <div className="text-meta font-semibold text-warn">
                New password for <span className="font-mono">{users.find((u) => u.id === resetPw.id)?.username ?? `user #${resetPw.id}`}</span>. Copy it now. soc-ai does not show it again.
              </div>
              <div className="mt-0.5 font-mono text-meta text-text">{resetPw.password}</div>
              <div className="mt-0.5 text-micro text-faint">This banner closes in 30 seconds.</div>
            </div>
            <Button
              onClick={() => copyText(resetPw.password, 'password')}
            >
              <Copy size={12} /> Copy
            </Button>
            <Button variant="quiet"
              onClick={() => setResetPw(null)}
              aria-label="Close"
            >
              ✕
            </Button>
          </div>
        )}

        <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
          {users.map((u) => {
            const enabledAdminCount = users.filter((x) => x.role === 'admin' && !x.disabled).length;
            const isLastEnabledAdmin = u.role === 'admin' && !u.disabled && enabledAdminCount === 1;
            // Your own row has Change password, not Reset. The server refuses
            // a self-reset: it ended your session before the new password
            // showed, and locked out the only admin (H1-D1).
            const isMe = !!me?.signed_in && me.username === u.username;
            return (
              <div key={u.id} className="border-b border-border-faint px-4 py-3">
              {/* The controls take a line of their own when the row has no room
                  for them beside 220 px of text. */}
              <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                <div className="min-w-0 flex-1 basis-[220px]">
                  <div className="break-words text-body font-semibold">
                    {u.username}
                    {isMe && <span className="ml-1.5 text-micro font-normal text-faint">(you)</span>}
                  </div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-meta text-faint">
                    <RoleChip role={u.role} />
                    <span
                      className="rounded-chip px-1.5 py-0.5 text-micro font-semibold"
                      style={u.disabled
                        ? { background: 'rgb(var(--danger) / .1)', color: 'rgb(var(--danger))' }
                        : { background: 'rgb(var(--success) / .1)', color: 'rgb(var(--success))' }}
                    >
                      {u.disabled ? 'disabled' : 'enabled'}
                    </span>
                    {u.lastLoginAt && (
                      <span>last sign-in <UtcTime iso={u.lastLoginAt} /></span>
                    )}
                  </div>
                  {u.status && (
                    <div className="mt-0.5 break-words text-micro italic text-faint">{u.status}</div>
                  )}
                </div>
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <Select
                    value={u.role}
                    options={USER_ROLES}
                    label={`Role of ${u.username}`}
                    id={`user-role-${u.id}`}
                    onChange={(role) => {
                      const blocked = demoBlocked(demo);
                      if (blocked) { setUserError(blocked); return; } // demo: no doomed write
                      setUserError('');
                      // An admin can change each setting and each user, so this
                      // role asks first. The list keeps the present role until
                      // the answer (SS-29 of the 1.6.2 dogfood).
                      if (role === 'admin') {
                        setConfirmResetId(null);
                        setConfirmAdminId(u.id);
                      } else {
                        doSetRole(u, role);
                      }
                    }}
                  />
                  <Button
                    onClick={() => {
                      if (isLastEnabledAdmin) return;
                      const blocked = demoBlocked(demo);
                      if (blocked) { setUserError(blocked); return; } // demo: no doomed write
                      setUserError('');
                      toggleUserDisabled(u.id)
                        .then(() => setNonce((n) => n + 1))
                        .catch((e: unknown) => setUserError(e instanceof Error ? e.message : 'soc-ai could not enable or disable the user.'));
                    }}
                    disabled={isLastEnabledAdmin}
                    title={isLastEnabledAdmin ? 'soc-ai keeps one enabled admin. Add another admin first.' : undefined}
                  >
                    {u.disabled ? 'Enable' : 'Disable'}
                  </Button>
                  {isMe ? (
                    <Button
                      onClick={() => setPwModalOpen(true)}
                    >
                      Change password
                    </Button>
                  ) : (
                    // Neutral, as Disable beside it. The question that this
                    // button opens has the red one (SS-29).
                    <Button
                      onClick={() => { setUserError(''); setConfirmAdminId(null); setConfirmResetId(u.id); }}
                      disabled={resetPw?.id === u.id || confirmResetId === u.id}
                    >
                      Reset password
                    </Button>
                  )}
                </div>
              </div>
              {confirmAdminId === u.id && (
                <div
                  role="group"
                  aria-label={`Confirm the admin role of ${u.username}`}
                  data-testid="admin-confirm"
                  onKeyDown={(e) => { if (e.key === 'Escape') closeAdminConfirm(u); }}
                  className="mt-2.5 flex flex-wrap items-center gap-2 rounded-control border px-3 py-2"
                  style={{ borderColor: 'rgb(var(--danger) / .3)', background: 'rgb(var(--danger) / .05)' }}
                >
                  <span className="min-w-0 flex-1 basis-[220px] text-meta leading-[1.45] text-text-2">
                    Make <span className="font-mono">{u.username}</span> an admin? An admin can change each
                    setting and each user.
                  </span>
                  <Button variant="danger"
                    onClick={() => { closeAdminConfirm(u); doSetRole(u, 'admin'); }}
                  >
                    Make admin
                  </Button>
                  {/* The arrow keys of the role list open this question, so
                      the focus goes to the button that writes nothing. */}
                  <Button variant="quiet"
                    autoFocus
                    onClick={() => closeAdminConfirm(u)}
                  >
                    Cancel
                  </Button>
                </div>
              )}
              {resetTarget?.id === u.id && (
                <div
                  role="group"
                  aria-label={`Confirm the password reset of ${u.username}`}
                  data-testid="reset-confirm"
                  onKeyDown={(e) => { if (e.key === 'Escape') setConfirmResetId(null); }}
                  className="mt-2.5 flex flex-wrap items-center gap-2 rounded-control border px-3 py-2"
                  style={{ borderColor: 'rgb(var(--danger) / .3)', background: 'rgb(var(--danger) / .05)' }}
                >
                  <span className="min-w-0 flex-1 text-meta leading-[1.45] text-text-2">
                    Reset the password of <span className="font-mono">{u.username}</span>? soc-ai ends every
                    session of this user and revokes the API tokens that this user created. soc-ai shows the
                    new password once.
                  </span>
                  <Button variant="danger"
                    autoFocus
                    onClick={() => doReset(u)}
                  >
                    Reset the password
                  </Button>
                  <Button variant="quiet"
                    onClick={() => setConfirmResetId(null)}
                  >
                    Cancel
                  </Button>
                </div>
              )}
              </div>
            );
          })}
        </div>

        {/* Create user form */}
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <div className="flex flex-col gap-1">
            <label htmlFor="new-user-name" className="text-meta text-dim">Username</label>
            <input
              id="new-user-name"
              value={newUser.username}
              onChange={(e) => setNewUser((u) => ({ ...u, username: e.target.value }))}
              className="w-[160px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="new-user-password" className="text-meta text-dim">Password</label>
            <input
              id="new-user-password"
              type="password"
              aria-describedby="new-user-password-rule"
              value={newUser.password}
              onChange={(e) => setNewUser((u) => ({ ...u, password: e.target.value }))}
              className="w-[160px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
            />
          </div>
          <div className="flex items-center gap-2">
            <Select
              value={newUser.role}
              options={USER_ROLES}
              label="Role of the new user"
              onChange={(role) => setNewUser((u) => ({ ...u, role }))}
            />
            <Button
              onClick={() => {
                const blocked = demoBlocked(demo);
                if (blocked) { setUserError(blocked); return; } // demo: no doomed write
                setUserError('');
                createUser(newUser.username, newUser.password, newUser.role)
                  .then(() => {
                    setNonce((n) => n + 1);
                    setNewUser({ username: '', password: '', role: 'analyst' });
                  })
                  .catch((e: unknown) => {
                    setUserError(e instanceof Error ? e.message : 'soc-ai could not create the user.');
                  });
              }}
            >
              Create user
            </Button>
          </div>
        </div>
        <div id="new-user-password-rule" className="mt-1.5 text-meta text-dim">
          Use a password of at least 8 characters.
        </div>
        {userError && (
          <PressError text={userError} className="mt-1.5 text-meta text-danger" />
        )}
        {/* Mounted only while open: the dialog reads the shell context,
            and the Settings page renders in tests without the shell. */}
        {pwModalOpen && (
          <ChangePasswordModal
            open
            onClose={() => {
              setPwModalOpen(false);
              // The cached /me is dropped on success, so a fresh read says if
              // the generated password is still in use.
              getMe().then(setMe).catch(() => {});
            }}
          />
        )}
      </CollapsibleConfigSection>
  );

  // With authentication off and no signed-in user, the server refuses a new
  // token: a token needs a user to own it. The button was enabled and the
  // refusal blamed a bearer-token caller (dogfood 2026-10-19, R5-D11).
  const tokenBlocked = me !== null && me.signed_in === false;
  const TOKEN_NAME_RE = /^[\w .-]+$/;
  const createToken = () => {
    const blocked = demoBlocked(demo);
    if (blocked) { setTokenMsg(blocked); return; } // demo: no doomed write
    const name = tokenName.trim();
    if (!name) { setTokenNameError('Enter a name for the token.'); return; }
    if (!TOKEN_NAME_RE.test(name)) {
      setTokenNameError('Use letters, digits, spaces, dots, dashes and underscores only.');
      return;
    }
    setTokenNameError('');
    setTokenMsg('');
    mintToken(name)
      .then((t) => { setMinted(t); setMintedName(name); setTokenName(''); setNonce((n) => n + 1); })
      .catch((e: unknown) => setTokenMsg(e instanceof Error ? e.message : 'soc-ai could not create the token.'));
  };
  const doRevoke = (id: number, name: string) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setTokenMsg(blocked); return; } // demo: no doomed write
    setConfirmRevokeId(null);
    revokeToken(id)
      .then(() => {
        toast({ tone: 'success', message: `soc-ai revoked the token ${name}.` });
        setNonce((n) => n + 1);
      })
      .catch((e: unknown) => setTokenMsg(e instanceof Error ? e.message : 'soc-ai could not revoke the token.'));
  };
  const apiTokensSection = (
      <CollapsibleConfigSection
        id="api-tokens"
        title="API tokens"
        collapsed={!!collapsed['API tokens']}
        onToggle={() => toggleSection('API tokens')}
      >
        <div className="mb-2.5 text-meta text-dim">
          An integration sends a token in the Authorization header. Give each integration its own token,
          so that you can revoke one without the others.
        </div>
        {tokenBlocked ? (
          <div
            data-testid="token-blocked"
            className="mb-2.5 rounded-panel border border-border bg-surface-2 px-3.5 py-2.5 text-body text-text-2"
          >
            Sign in as an admin to create a token. Authentication is off, so this console has no
            signed-in user to own the token.{' '}
            <Link to="/login" className="font-semibold text-accent hover:underline">
              Sign in
            </Link>
          </div>
        ) : (
          <div className="mb-2.5 flex flex-col items-start gap-1">
            <label htmlFor="token-name" className="text-meta text-dim">Token name</label>
            <div className="flex flex-wrap items-center gap-2">
              <input
                id="token-name"
                value={tokenName}
                onChange={(e) => { setTokenName(e.target.value); setTokenNameError(''); }}
                onKeyDown={(e) => { if (e.key === 'Enter') createToken(); }}
                placeholder="siem-export"
                maxLength={64}
                aria-invalid={tokenNameError ? true : undefined}
                className="w-[260px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
              />
              <Button
                onClick={createToken}
              >
                Create token
              </Button>
            </div>
            {tokenNameError && (
              <PressError as="span" alert text={tokenNameError} className="text-micro text-danger" />
            )}
          </div>
        )}
        {tokenMsg && (
          <div
            role="alert"
            className="mb-2.5 flex items-center gap-2.5 rounded-panel border px-3.5 py-2.5 text-body text-text-2"
            style={{ borderColor: 'rgb(var(--danger) / .30)', background: 'rgb(var(--danger) / .06)' }}
          >
            <span className="flex-1">{tokenMsg}</span>
            <Button variant="quiet" onClick={() => setTokenMsg('')} aria-label="Dismiss">
              ✕
            </Button>
          </div>
        )}
        {minted && (
          <div className="mb-2.5 flex items-center gap-2.5 rounded-panel border px-3.5 py-3" style={{ borderColor: 'rgb(var(--warn) / .3)', background: 'rgb(var(--warn) / .06)' }}>
            <span className="text-warn"><Key size={15} /></span>
            <div className="min-w-0 flex-1">
              <div className="text-meta font-semibold text-warn">
                Copy the token {mintedName} now. soc-ai does not show it again.
              </div>
              <div className="mt-0.5 break-all font-mono text-meta text-text">{minted}</div>
            </div>
            <Button
              onClick={() => copyText(minted, 'token')}
            >
              <Copy size={12} /> Copy
            </Button>
            <Button variant="quiet"
              onClick={() => setMinted('')}
              aria-label="Close"
            >
              ✕
            </Button>
          </div>
        )}

        <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
          {data.tokens.length === 0 && (
            <div data-testid="tokens-empty" className="px-4 py-4 text-body text-faint">
              No API token exists. Create a token for each integration.
            </div>
          )}
          {data.tokens.map((tk) => (
            <div key={tk.id} className="border-b border-border-faint px-4 py-3">
              <div className="flex items-center gap-3">
                <span className="text-faint"><Key size={15} /></span>
                <div className="flex-1">
                  <div className="text-body font-semibold">{tk.name}</div>
                  <div className="mt-0.5 text-meta text-faint">
                    created {tk.created} · last used {tk.used}
                  </div>
                </div>
                <Button variant="danger"
                  onClick={() => setConfirmRevokeId(tk.id)}
                  disabled={confirmRevokeId === tk.id}
                >
                  Revoke
                </Button>
              </div>
              {confirmRevokeId === tk.id && (
                <div
                  role="group"
                  aria-label={`Confirm the revoke of ${tk.name}`}
                  data-testid="revoke-confirm"
                  onKeyDown={(e) => { if (e.key === 'Escape') setConfirmRevokeId(null); }}
                  className="mt-2.5 flex flex-wrap items-center gap-2 rounded-control border px-3 py-2"
                  style={{ borderColor: 'rgb(var(--danger) / .3)', background: 'rgb(var(--danger) / .05)' }}
                >
                  <span className="min-w-0 flex-1 text-meta leading-[1.45] text-text-2">
                    Revoke the token <span className="font-mono">{tk.name}</span>? Every client that sends it
                    stops at once. You cannot undo this.
                  </span>
                  <Button variant="danger"
                    autoFocus
                    onClick={() => doRevoke(tk.id, tk.name)}
                  >
                    Revoke the token
                  </Button>
                  <Button variant="quiet"
                    onClick={() => setConfirmRevokeId(null)}
                  >
                    Cancel
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      </CollapsibleConfigSection>
  );

  const diagnosticsSection = (
      <CollapsibleConfigSection
        id="diagnostics"
        title="Diagnostics"
        collapsed={!!collapsed['Diagnostics']}
        onToggle={() => toggleSection('Diagnostics')}
        right={
          // One chip per grade with rows, FAIL first. The single WARN chip
          // read "4 warnings" while 6 checks failed (dogfood 2026-10-19,
          // H1-D9). A chip shows that grade only; a second press shows all.
          !collapsed['Diagnostics'] ? (
            <span className="flex items-center gap-1.5">
              {DOCTOR_CHIPS.filter((c) => (doctorCounts[c.grade] ?? 0) > 0).map((c) => {
                const on = doctorFilter === c.grade;
                return (
                  <button
                    key={c.grade}
                    type="button"
                    data-testid={`doctor-${c.grade.toLowerCase()}-chip`}
                    aria-pressed={on}
                    onClick={() => setDoctorFilter((f) => (f === c.grade ? null : c.grade))}
                    title={on ? 'Show every check.' : c.title}
                    className={`inline-flex min-h-5 items-center gap-1 rounded-chip px-1.5 text-meta font-medium ${c.tone} ${
                      on ? 'ring-1 ring-inset ring-current' : ''
                    }`}
                  >
                    <span className="font-mono tabular-nums">{doctorCounts[c.grade]}</span>{' '}
                    {gradeWord(c.grade)}
                  </button>
                );
              })}
            </span>
          ) : undefined
        }
      >
        <div className="text-meta text-dim mb-2">These checks are read-only. They are safe to run at any time.</div>
        <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
          <div className="flex gap-3 px-4 py-3">
            {(['es', 'llm'] as const).map(target => {
              const res = connTestResults[target];
              return (
                <div key={target} className="flex items-center gap-2">
                  <Button
                    onClick={() => handleConnTest(target)}
                    disabled={res?.loading}
                  >
                    {res?.loading ? 'Testing' : CONN_TEST_LABEL[target]}
                  </Button>
                  {res && !res.loading && (
                    <span className="text-micro" style={{ color: res.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}>
                      {res.ok ? '✓' : '✗'} {res.detail}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
          {/* Audit chain verify — its own row, not folded into the ES/LLM
              map above: unlike those two, this probe is NOT fail-soft (the
              endpoint raises rather than answering on an unreachable or
              partial read) and its result needs FIVE visually distinct
              states rather than two — intact (green), partial/capped (amber,
              no checkmark — the scan hit the record cap), intact within N
              epochs (amber, no checkmark — every restart's own trail checked
              out, but that is short of one unbroken chain; see
              auditChainDetail above), TAMPERED (red, its own line, never the
              success line above it), and "could not verify" (amber — a
              network/permission failure must never read as any of the other
              four; a false all-clear outranks any 500, and a false alarm is
              nearly as costly). */}
          <div className="flex flex-wrap items-center gap-2 border-t border-border-faint px-4 py-3">
            <Button
              onClick={handleVerifyChain}
              disabled={auditVerify.loading}
            >
              {auditVerify.loading ? 'Verifying' : 'Verify audit chain'}
            </Button>
            {auditVerify.result && !auditVerify.loading && (
              <span
                className="text-micro"
                style={{ color: auditChainColor(auditVerify.result) }}
              >
                {auditChainPrefix(auditVerify.result)} {auditChainDetail(auditVerify.result)}
              </span>
            )}
            {auditVerify.error && !auditVerify.loading && (
              <span className="text-micro" style={{ color: 'rgb(var(--warn))' }}>
                ⚠ Could not verify: {auditVerify.error}
              </span>
            )}
          </div>
          {/* Every doctor row. The Setup health card shows FAIL and WARN
              only, and the INFO and PASS rows had no other surface. */}
          <DoctorList
            filter={doctorFilter}
            onRows={(rows) => setDoctorCounts(statusCounts(rows))}
            settingTarget={doctorSettingTarget}
          />
        </div>
      </CollapsibleConfigSection>
  );

  const testEdited = (key: string) => {
    const target = CONN_TEST_TARGET[key];
    if (!target) return;
    const blocked = demoBlocked(demo);
    if (blocked) { setEditTest({ key, ok: false, detail: blocked }); return; } // demo: no doomed probe
    setEditTest({ key, ok: false, detail: '', loading: true });
    testConnection(target, { key, value: dangerEditValue })
      .then((r) => setEditTest({ key, ...r }))
      .catch((e: unknown) =>
        setEditTest({ key, ok: false, detail: e instanceof Error ? e.message : 'The test did not finish.' }),
      );
  };

  // "Danger Zone" is now "Connections". The rows showed only "env" and an
  // empty Edit field, so a fix needed the old value from memory; an optional
  // secret read red "Unset" (dogfood 2026-10-19, H1-D15, H1-I2).
  // The section wore the red of a threat, and nothing in it is a threat
  // (review 2026-12-06, shell S2). It has the head of each other section, so
  // the fold arrow has one place on the page (SS-28 of the 1.6.2 dogfood).
  // The note of the head states the restart.
  const dangerZoneSection = (
      <div id="danger-zone" className="mb-6 scroll-mt-16">
        <button
          type="button"
          onClick={() => toggleSection('Connections')}
          aria-expanded={!collapsed['Connections']}
          className="group w-full text-left"
        >
          <SectionTitle
            right={
              <span className="text-right text-meta text-dim">
                A change to the grid or the model gateway needs a restart
              </span>
            }
          >
            <span className="inline-flex items-center gap-2">
              <ChevronRight
                size={15}
                aria-hidden
                className="flex-none text-faint transition-transform group-hover:text-text-2"
                style={{ transform: collapsed['Connections'] ? 'none' : 'rotate(90deg)' }}
              />
              Connections
            </span>
          </SectionTitle>
        </button>

        {/* Settings rows */}
        {!collapsed['Connections'] && (
        <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
        {dangerLoading ? (
          <div className="px-4 py-6 text-meta text-text-muted"><LoadingInline>Loading</LoadingInline></div>
        ) : dangerError ? (
          <div className="px-4 py-4 text-meta text-faint">{dangerError}</div>
        ) : (
          <div>
            {dangerSettings.map(s => {
              const isEditing = dangerEditKey === s.key;
              const confirmOk = dangerConfirm === s.key;
              const saveMsg = dangerSaveMsg?.key === s.key ? dangerSaveMsg : null;
              const testTarget = CONN_TEST_TARGET[s.key];
              const testResult = editTest?.key === s.key ? editTest : null;
              return (
                <div key={s.key} data-setting-key={s.key} className="border-b border-border-faint px-4 py-3 last:border-0">
                  <div className="flex items-center gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="text-body font-medium text-text-primary">{s.label}</div>
                      <div className="text-micro text-text-muted font-mono">{s.key}</div>
                      {s.type !== 'secret' && (
                        <div data-testid={`conn-value-${s.key}`} className="mt-0.5 break-all font-mono text-meta text-text-2">
                          {s.value ? s.value : <span className="text-faint">empty</span>}
                        </div>
                      )}
                    </div>
                    {s.pending_restart && (
                      <StateChip tone="waits" title="The saved value applies at the next restart of soc-ai.">
                        Waits for restart
                      </StateChip>
                    )}
                    {/* A required secret that is not set waits on the
                        operator. An optional one is no fault. */}
                    {s.type === 'secret' && (
                      <StateChip
                        tone={s.isSet ? 'ok' : s.required ? 'waits' : 'neutral'}
                        title={!s.isSet && !s.required ? 'This secret is optional.' : undefined}
                      >
                        {s.isSet ? 'Set' : 'Not set'}
                      </StateChip>
                    )}
                    {s.source !== 'unset' && <SourceBadge source={s.source === 'env' ? 'env' : 'db'} />}
                    {!isEditing && (
                      <Button
                        id={`conn-open-${s.key}`}
                        onClick={() => {
                          setDangerEditKey(s.key);
                          // The edit starts from the current value. A secret
                          // has none to show, so it starts empty.
                          setDangerEditValue(s.type === 'secret' ? '' : (s.value ?? ''));
                          setDangerConfirm('');
                          setDangerSaveMsg(null);
                          setEditTest(null);
                        }}
                      >
                        Edit
                      </Button>
                    )}
                  </div>

                  {isEditing && (
                    <div className="mt-2.5 space-y-2">
                      <div>
                        <label htmlFor={`conn-edit-${s.key}`} className="block text-micro text-text-muted mb-1">
                          {s.type === 'secret' ? 'New value. soc-ai never shows it again.' : 'Value'}
                        </label>
                        <div className="flex gap-2">
                          <input
                            id={`conn-edit-${s.key}`}
                            type={s.type === 'secret' ? 'password' : 'text'}
                            className="w-full rounded-chip border border-border-input bg-surface-2 px-2.5 py-1.5 text-meta font-mono text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent"
                            placeholder={s.type === 'secret' ? 'Enter a new value' : s.label}
                            value={dangerEditValue}
                            onChange={e => { setDangerEditValue(e.target.value); setEditTest(null); }}
                            autoComplete="new-password"
                          />
                          {testTarget && (
                            <Button
                              onClick={() => testEdited(s.key)}
                              disabled={!dangerEditValue || !!testResult?.loading}
                              title="Test this value before you save it. The test saves nothing."
                            >
                              {testResult?.loading ? 'Testing' : 'Test'}
                            </Button>
                          )}
                        </div>
                        {testResult && !testResult.loading && (
                          <div
                            data-testid="conn-edit-test"
                            className="mt-1 text-meta"
                            style={{ color: testResult.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}
                          >
                            {testResult.ok ? '✓' : '✗'} {testResult.detail}
                          </div>
                        )}
                      </div>
                      <div>
                        <label htmlFor={`conn-confirm-${s.key}`} className="block text-micro text-text-muted mb-1">
                          Type <span className="font-mono text-danger">{s.key}</span> to confirm
                        </label>
                        <input
                          id={`conn-confirm-${s.key}`}
                          type="text"
                          className="w-full rounded-chip border border-border-input bg-surface-2 px-2.5 py-1.5 text-meta font-mono text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent"
                          value={dangerConfirm}
                          onChange={e => setDangerConfirm(e.target.value)}
                          autoComplete="off"
                        />
                      </div>
                      {!s.hot && (
                        <div className="flex items-center gap-1.5 text-micro text-sev-high">
                          <span>⚠</span>
                          <span>Restart soc-ai to apply this change.</span>
                        </div>
                      )}
                      {saveMsg && (
                        <div className="text-meta" style={{ color: saveMsg.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}>
                          {saveMsg.msg}
                        </div>
                      )}
                      <div className="flex gap-2">
                        <Button variant="danger"
                          onClick={() => handleDangerSave(s.key)}
                          disabled={!confirmOk || !dangerEditValue || dangerSaving}
                        >
                          {dangerSaving ? 'Saving' : 'Save'}
                        </Button>
                        <Button
                          onClick={() => {
                            setDangerEditKey(null);
                            setDangerEditValue('');
                            setDangerConfirm('');
                            setDangerSaveMsg(null);
                            setEditTest(null);
                          }}
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  )}
                  {!isEditing && saveMsg && (
                    <div className="mt-1.5 text-meta" style={{ color: saveMsg.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}>
                      {saveMsg.msg}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
        </div>
        )}
      </div>
  );

  // Renderable node per standalone-panel id; PANELS placement decides where
  // each lands in the two-level layout.
  const panelNodes: Record<string, ReactNode> = {
    about: (
      <AboutPanel
        collapsed={!!collapsed['About']}
        onToggleCollapse={() => toggleSection('About')}
        refreshKey={nonce}
      />
    ),
    'agent-tools': (
      <AgentToolsPanel
        collapsed={!!collapsed['Agent tools']}
        onToggleCollapse={() => toggleSection('Agent tools')}
      />
    ),
    'notifications-webhook': (
      <NotificationsPanel
        collapsed={!!collapsed['Notification webhook']}
        onToggleCollapse={() => toggleSection('Notification webhook')}
      />
    ),
    runbooks: (
      <RunbooksPanel
        collapsed={!!collapsed['Runbooks']}
        onToggleCollapse={() => toggleSection('Runbooks')}
      />
    ),
    'egress-policy': (
      <EgressPolicyPanel
        collapsed={!!collapsed['Egress policy']}
        onToggleCollapse={() => toggleSection('Egress policy')}
      />
    ),
    'internal-identifiers': internalIdentifiersSection,
    'redaction-preview': (
      <RedactionPreviewPanel
        collapsed={!!collapsed['Redaction preview']}
        onToggleCollapse={() => toggleSection('Redaction preview')}
      />
    ),
    'data-sources': (
      <DataSourcesPanel
        collapsed={!!collapsed['Data sources']}
        onToggleCollapse={() => toggleSection('Data sources')}
      />
    ),
    'detection-tuning': (
      <DetectionTuningPanel
        collapsed={!!collapsed['Detection tuning']}
        onToggleCollapse={() => toggleSection('Detection tuning')}
      />
    ),
    'api-keys': (
      <ApiKeysPanel
        collapsed={!!collapsed['API keys']}
        onToggleCollapse={() => toggleSection('API keys')}
      />
    ),
    users: usersSection,
    'api-tokens': apiTokensSection,
    maintenance: (
      <MaintenancePanel
        collapsed={!!collapsed['Feed files and backups']}
        onToggleCollapse={() => toggleSection('Feed files and backups')}
      />
    ),
    tls: <TlsPanel collapsed={!!collapsed['TLS']} onToggleCollapse={() => toggleSection('TLS')} />,
    diagnostics: diagnosticsSection,
    'danger-zone': dangerZoneSection,
  };

  const searchInput = (className: string, tour?: string) => (
    <input
      data-tour={tour}
      value={query}
      onChange={(e) => setQuery(e.target.value)}
      // Escape clears the search (R5-D23).
      onKeyDown={(e) => { if (e.key === 'Escape') setQuery(''); }}
      placeholder="Search settings"
      aria-label="Search settings"
      className={`h-8 rounded-control border border-border-input bg-bg px-3 text-body text-text outline-none placeholder:text-faint focus:border-accent ${className}`}
    />
  );

  // The section chosen by the master nav — the ONLY section in the DOM.
  const selectedPane = (() => {
    for (const p of layout) {
      const c = p.children.find((child) => child.id === effectiveId);
      if (!c) continue;
      return (
        <Fragment key={c.id}>
          <div className="mb-4 flex items-center gap-2.5">
            {/* Sentence case and a neutral colour: accent is for a thing to
                press (review 2026-12-05, B5). */}
            <div className="text-meta font-semibold text-dim">{parentTitle(p.label)}</div>
            <div className="h-px flex-1 bg-border" />
          </div>
          {c.kind === 'group' ? renderGroup(c.id, c.group) : (panelNodes[c.id] ?? null)}
        </Fragment>
      );
    }
    return null;
  })();

  // Search results replace the pane while a query is live; a hit jumps to the
  // owning section and flashes the exact row.
  const resultsPane = (
    <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
      {searchHits.length === 0 ? (
        <div className="px-4 py-6 text-body text-faint">
          No setting matches “{query.trim()}”. Check the spelling, or search for the setting key.
        </div>
      ) : (
        searchHits.map((h) => (
          <button
            key={h.kind === 'section' ? `section-${h.sectionId}` : h.settingKey}
            type="button"
            data-testid={`search-result-${h.kind === 'section' ? `section-${h.sectionId}` : h.settingKey}`}
            onClick={() => {
              navigateToSection(h.sectionId);
              if (h.kind === 'row') setHighlightKey(h.settingKey ?? null);
              if (h.kind === 'setting') {
                setHighlightKey(h.settingKey ?? null);
                // The hit may be a non-day1 item sitting behind its section's
                // Advanced fold — unfolding the section alone would flash a
                // row that was never in the DOM. `sectionLabel` IS the
                // group's title for a group-kind hit (see the searchIndex
                // build above), the same key renderGroup folds under. Gated
                // to non-day1 hits only: a day1 hit is already visible, and
                // unfolding (and thereby PERSIST-unfolding, since `collapsed`
                // mirrors to localStorage) its section's fold anyway would
                // silently pop it open for every later visit.
                if (!h.day1) {
                  setCollapsed((c) => ({ ...c, [`${h.sectionLabel}:advanced`]: false }));
                }
              }
            }}
            className="flex w-full items-center gap-3 border-b border-border-faint px-4 py-3 text-left last:border-0 hover:bg-surface-2"
          >
            <div className="min-w-0 flex-1">
              <span className="text-body font-semibold text-text">{h.label}</span>
              {h.kind === 'setting' && !UNPRINTED_KEYS.has(h.settingKey ?? '') && (
                <span className="ml-2 font-mono text-micro text-faint">{h.settingKey}</span>
              )}
            </div>
            <span className="flex-none text-meta text-faint">
              {parentTitle(h.parent)} / {h.sectionLabel}
            </span>
          </button>
        ))
      )}
    </div>
  );

  return (
    // The frame of an object page: the left edge of every page, and the
    // workstation width at the left. The page was centered, so its edge
    // moved at a wide window (review 2026-12-06, shell S2).
    <div ref={pageScrollRef} className={pageFrame('object', 'flex gap-6')}>
      <aside className="hidden w-[190px] flex-none lg:block">
        {searchInput('mb-3 w-full', 'settings-search')}
        {/* The results come from more than one section, so no entry is active. */}
        <ConfigNav groups={layout} activeId={searching ? '' : effectiveId} onNavigate={navigateToSection} />
      </aside>
      <div className="min-w-0 max-w-permalink flex-1">
      <ConfigNavSelect groups={layout} activeId={effectiveId} onNavigate={navigateToSection} />
      {/* The nav entry and the page share one name. The nav said "Config"
          over a page the guide called "Settings" (dogfood 2026-10-06). The
          explainer of the origin badges is one sentence now, because no
          paragraph comes before the first content (review 2026-12-05,
          design rule 3). A saved value has a line in place of the badge. */}
      <PageHeader
        title="Settings"
        tour="settings-header"
        testId="settings-header"
        className="mb-4"
        sentence="A value that you save here wins over the .env value and the code default. Each row names the origin of its value."
      />
      {searchInput('mb-4 w-full lg:hidden')}

      {searching ? resultsPane : selectedPane}

      {/* Sticky save/apply bar (FIX #8) — settings above stage locally; nothing
          persists until Apply. The bar is only shown when there are staged edits
          or a fresh apply result to report, removing the "did that save?"
          ambiguity of the old per-field auto-save. A sticky box stops at the
          80 px padding of the page (pb-20), so -bottom-16 puts the bar 16 px
          above the edge. The page ends 128 px under the last row (pb-12 of the
          frame more), and -mb-28 takes 112 px of that, so the bar keeps its
          place at the end of the page (SS2-08 of the 1.6.2 dogfood). */}
      {(isDirty || applyResult) && (
        <div ref={applyBar} data-testid="apply-bar" className="sticky -bottom-16 z-20 -mb-28 mt-4 flex flex-wrap items-center gap-3 rounded-panel border border-border-strong bg-surface-2/95 px-4 py-3 shadow-lg backdrop-blur">
          {/* The chips ask for 16rem. A narrow bar has no room for them beside the
              buttons, so the buttons go to their own line. At 390 px Discard lay
              over the ✕ of a chip, and a press there dropped each edit. */}
          <div className="flex min-w-0 flex-[1_1_16rem] flex-wrap items-center gap-1.5 text-body">
            {isDirty ? (
              <>
                {/* Every staged edit is NAMED: a chip per dirty setting. Click →
                    jump to the owning section with the row flashed (an edit
                    staged screens ago is findable, not a blind commit); ✕ →
                    discard just that one. Tooltip carries old → new. */}
                <span className="mr-1 text-text">
                  <span className="font-semibold">{dirtyKeys.length}</span> unsaved
                </span>
                {dirtyKeys.map((key) => {
                  const s = findSetting(key);
                  const label = s?.label || key;
                  // Jump to the owning section and flash the row — shared by
                  // the chip's click AND its Enter-key path so they can't
                  // drift apart (the fold-unfold miss this fixes was exactly
                  // that shape: a handler fixed in one place, not its twin).
                  const jumpToChip = () => {
                    navigateToSection(keyToSection[key] ?? effectiveId);
                    setHighlightKey(key);
                    // The staged setting may be a non-day1 item sitting
                    // behind its section's Advanced fold — stage it, wander
                    // off, and the fold can still be collapsed when the chip
                    // is clicked. Unfold it too, or the flash lands on a row
                    // that isn't in the DOM (same fix as the search hit above).
                    // Gated to non-day1 settings only: staging (and revisiting
                    // via its chip) a day1 setting must not unfold — and
                    // thereby PERSIST-unfold, since `collapsed` mirrors to
                    // localStorage — a fold the analyst never asked to open.
                    const title = keyToTitle[key];
                    if (title && s && !s.day1) {
                      setCollapsed((c) => ({ ...c, [`${title}:advanced`]: false }));
                    }
                  };
                  return (
                    // Two sibling buttons in a plain span: the chip was a
                    // role=button with a button inside it (R5-D23). A click on
                    // the label button bubbles to the span, which jumps.
                    <span
                      key={key}
                      data-testid={`chip-${key}`}
                      title={`${String(s?.value ?? '')} → ${staged[key]}`}
                      onClick={jumpToChip}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-chip border border-border-strong bg-surface-3 px-2 py-0.5 text-meta font-medium text-text hover:border-accent"
                    >
                      <button type="button" aria-label={`Open ${label}`} className="outline-none focus-visible:underline">
                        {label}
                      </button>
                      <button
                        type="button"
                        aria-label={`Discard ${label}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          discardOne(key);
                        }}
                        className="text-faint hover:text-danger"
                      >
                        ×
                      </button>
                    </span>
                  );
                })}
              </>
            ) : applyResult ? (
              <span className={applyResult.ok ? 'text-success' : 'text-danger'}>
                {applyResult.ok ? '✓ ' : '✗ '}{applyResult.msg}
              </span>
            ) : null}
          </div>
          <div className="ml-auto flex items-center gap-3">
            <Button size="md" onClick={discardStaged} disabled={!isDirty || applying}>
              Discard
            </Button>
            <Button variant="primary" size="md" onClick={applyStaged} loading={applying} disabled={!isDirty}>
              {`Apply changes${isDirty ? ` (${dirtyKeys.length})` : ''}`}
            </Button>
          </div>
        </div>
      )}
      </div>
    </div>
  );
}
