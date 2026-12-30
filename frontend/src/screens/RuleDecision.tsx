import { AlertTriangle, ArrowRight, CheckCircle2, ChevronLeft, CloudOff } from 'lucide-react';
import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { SeverityTag, VerdictPill } from '../components/Badges';
import { EntityLink } from '../components/EntityLink';
import { Panel, PanelHeader } from '../components/Panel';
import { UtcTime } from '../components/UtcTime';
import { RuleDayBars } from '../components/rule/RuleDayBars';
import { RuleDecisionBar, RuleHistory } from '../components/rule/RuleDecisionBar';
import { CONFIDENT_COLOR, WEAK_COLOR } from '../components/rule/RuleRowFacts';
import { ErrorState, NotFoundState, ObjectSkeleton } from '../components/States';
import { Brief, BriefSection, type BriefTone } from '../components/ui/Brief';
import { NavArrow } from '../components/ui/NavArrow';
import { StateChip } from '../components/ui/Chip';
import { useOptionalShell } from '../shell/ShellContext';
import {
  getRuleDecision,
  isNotFound,
  ruleNameOf,
  type RuleDecisionDetail,
  type RuleDecisionGroupName,
  type RuleDecisionMachine,
  type RuleDecisionSample,
  type RuleHeldAlert,
} from '../lib/api';
import { machineHref } from '../lib/hostsList';
import {
  RULE_GROUP_ABOUT,
  RULE_GROUP_EMPTY,
  RULE_GROUP_TITLE,
  RULE_PAGE_LABEL,
  groupFactsWords,
  gridReadWords,
  heldAlertHref,
  heldWords,
  openAlertsWords,
  reasonLabel,
  ruleSummaryWords,
  samplesId,
  samplesOf,
  truePositiveAlarmWords,
  truePositivePairsWords,
} from '../lib/ruleDecision';
import type { Severity } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { useTabTitle } from '../lib/useTabTitle';
import { PAGE_FRAME } from '../components/ui/PageFrame';
import { usePageScroll } from '../lib/pageScroll';
import { TimeText } from '../components/TimeText';

// ---------------------------------------------------------------------------
// The decision on one rule (round 3, RC2).
//
// soc-ai gives a false positive verdict and a guard holds the automatic
// acknowledge, so the alert stays open on the grid. The page prepares the
// facts of the rule, and the analyst decides once for all of them. Graphical
// first: one bar chart of the events for each UTC day with the two groups
// stacked, then the machines with their counts, then the two groups. Each
// group states its hold reasons with counts and shows its sample
// investigations. A rule that also holds a true positive states that at the
// top in the danger color. The page states the read time of the grid when
// the grid did not answer. The decision bar sits under the title
// (components/rule/RuleDecisionBar.tsx).
//
// The page reads the rule once a minute.
// ---------------------------------------------------------------------------

const REFETCH_MS = 60_000;

export function RuleDecision() {
  const { ruleKey = '' } = useParams();
  const detail = useAsync<RuleDecisionDetail>(() => getRuleDecision(ruleKey), [ruleKey], {
    refetchInterval: REFETCH_MS,
  });
  const d = detail.data;
  useTabTitle(d?.ruleName || ruleNameOf(ruleKey) || RULE_PAGE_LABEL);
  // The way back: the page the analyst left, from the shell, and Needs you
  // when the shell knows none. The page had no way back (finding queue-14).
  const previousPage = useOptionalShell()?.previousPage ?? null;
  const backTo = previousPage?.path ?? '/needs-you';
  const backLabel = previousPage?.label ?? 'Needs you';
  // The place of the page on Back, as on the other pages (seams Y6).
  const pageScrollRef = usePageScroll(!!d);
  // A press of a decision on this page: the section keeps the name
  // "Decision" while it holds the result line.
  const [decidedHere, setDecidedHere] = useState(false);

  // The skeleton of the page: the h1 stands at its y before and after the
  // load (review 2026-12-06, shell-w2).
  if (detail.loading && !d) {
    return (
      <div className={PAGE_FRAME}>
        <ObjectSkeleton label="Reading the rule" />
      </div>
    );
  }
  // The card keeps the page gutter. The missing-rule state ran its panel
  // edge to edge (review 2026-12-06, decide-w13).
  if (detail.error && !d) {
    return (
      <div className={PAGE_FRAME}>
        {isNotFound(detail.error) ? (
          <NotFoundState what="rule" id={ruleKey} backTo="/needs-you" backLabel="Back to Needs you" />
        ) : (
          <ErrorState error={detail.error} onRetry={detail.refetch} label="this rule" />
        )}
      </div>
    );
  }
  if (!d) return null;
  const groups = [d.confident, d.weak];
  const open = d.confident.count + d.weak.count;
  // The rail of the brief: red for a true positive on the rule, amber while
  // a decision waits, and neutral when nothing is open.
  const held = d.heldAlerts ?? [];
  const tone: BriefTone = d.truePositives.length > 0 ? 'threat' : open > 0 || held.length > 0 ? 'waits' : 'neutral';
  // A rule with a true positive and no open false positive leads with the
  // alarm of the true positive. The page showed a False positive pill, an
  // empty section of open false positives, an empty machine panel and two
  // empty groups (review D6).
  const tpOnly = open === 0 && d.truePositives.length > 0;

  return (
    <div ref={pageScrollRef} className="px-6 pb-12 pt-5" data-testid="rule-decision-page">
      <Link
        to={backTo}
        // The link means Back: the list opens at the place that the
        // analyst left (lib/pageScroll.ts, triage-x4).
        state={{ back: true }}
        data-testid="rule-back"
        className="mb-3 inline-flex items-center gap-1.5 text-body text-dim transition-colors duration-120 ease-out hover:text-text"
      >
        {/* The back link names the page, as on the hunt and the lead page. */}
        <ChevronLeft size={13} aria-hidden /> {backLabel}
      </Link>
      {/* One framed block opens the page: the rule, the answer and the
          decision (design system, 2026-12-05). */}
      <Brief
        tone={tone}
        title={d.ruleName}
        testId="rule-brief"
        titleTestId="rule-name"
        meta={RULE_PAGE_LABEL}
        chips={
          <>
            {open > 0 && <VerdictPill verdict="false_positive" conf={null} />}
            {/* A rule with no open false positive holds no severity: the
                server reads it from the open rows. "Unknown" said nothing
                (finding queue-14). */}
            {(d.severity || open > 0) && <SeverityTag sev={(d.severity ?? 'unknown') as Severity} />}
          </>
        }
      >
        {!tpOnly && (
          <BriefSection label="Open false positives">
            <p data-testid="rule-summary" className="break-words text-lead text-text">
              {ruleSummaryWords(d.confident.count, d.weak.count)}
            </p>
            <GridFacts d={d} />
            {d.selfAcknowledging?.sentence && (
              <p data-testid="rule-self-ack" className="mt-1 flex items-start gap-1.5 break-words text-body text-text-2">
                <CheckCircle2 size={13} aria-hidden className="mt-1 flex-none text-success" />
                <span className="min-w-0">{d.selfAcknowledging.sentence}</span>
              </p>
            )}
          </BriefSection>
        )}
        {d.truePositives.length > 0 && <TruePositiveAlarm d={d} />}
        {held.length > 0 && (
          <BriefSection label="Held alerts" testId="rule-held-alerts">
            <p data-testid="rule-held-why" className="break-words text-body text-text">
              {d.heldAlertsWhy}
            </p>
            <ol className="mt-1">
              {held.map((a) => (
                <HeldAlertRow key={a.alertId} alert={a} />
              ))}
            </ol>
            {(d.heldAlertsTotal ?? 0) > held.length && (
              <p className="mt-1 text-meta text-dim">
                {`The list shows ${held.length.toLocaleString()} of ${(d.heldAlertsTotal ?? 0).toLocaleString()} held alerts.`}
              </p>
            )}
          </BriefSection>
        )}
        {(d.machineThreats?.length ?? 0) > 0 && <MachineThreats d={d} />}
        {/* The decision is why the analyst opens the page: it sits in the
            brief, under the answer. */}
        {/* With no open false positive and no decision in force, the
            section holds the Mute control only, and its name says so. The
            page said "Decision" where no decision waits (walk 3
            2026-12-06, decide-x15). Mute and the rule decision stay one
            section (RU2). */}
        <BriefSection
          label={open === 0 && held.length === 0 && !d.standing && !d.leftOpen && !decidedHere ? 'Mute' : 'Decision'}
          testId="rule-decision-section"
        >
          <RuleDecisionBar
            detail={d}
            onRefresh={detail.refetch}
            nothingOpenLine={false}
            history={false}
            onDecided={() => setDecidedHere(true)}
          />
        </BriefSection>
        {/* The decisions on record have a section of their own, with the
            one caps label of a brief section. */}
        {d.history.length > 0 && (
          <BriefSection label="Earlier decisions">
            <RuleHistory history={d.history} />
          </BriefSection>
        )}
      </Brief>
      {/* A rule with no open false positive and no true positive has no
          event to chart, no machine and no group: each panel stated one
          empty sentence, and the brief states the same fact. The page
          stated it four times (review 2026-12-06, decide-f12). A true
          positive keeps the chart, because its day marks live there. */}
      {(open > 0 || d.truePositives.length > 0) && (
        <>
          <RuleDayBars
            days={d.histogram}
            confident={d.confident.count}
            weak={d.weak.count}
            marks={d.truePositives.map((tp) => tp.eventAt?.slice(0, 10) ?? '').filter(Boolean)}
          />
          {/* With no open false positive, the machines and the two groups
              are empty (review D6). The chart keeps the day marks of the
              true positives. */}
          {!tpOnly && <Machines machines={d.machines} />}
          {!tpOnly &&
            (['confident', 'weak'] as const).map((name) => (
              <GroupPanel
                key={name}
                name={name}
                d={d}
                samples={samplesOf(d.samples, name)}
                label={(code) => reasonLabel(code, groups)}
              />
            ))}
        </>
      )}
      {d.investigationsHref && (
        <NavArrow to={d.investigationsHref} size="body" data-testid="rule-investigations-link" className="mt-3">
          Open the investigations of this rule in the list
        </NavArrow>
      )}
    </div>
  );
}

/** A rule that also holds a true positive verdict: the alarm, in the danger
 *  color, with a link to each investigation. */
function TruePositiveAlarm({ d }: { d: RuleDecisionDetail }) {
  const onPairs = (d.truePositivePairs?.confident ?? 0) + (d.truePositivePairs?.weak ?? 0);
  return (
    // A section of the brief with no box: the red rail of the brief and
    // the red words state the threat (one border depth).
    <div role="alert" data-testid="rule-true-positives">
      <div className="flex items-start gap-2 text-body font-semibold text-danger">
        <AlertTriangle size={14} aria-hidden className="mt-1 flex-none" />
        <span className="min-w-0 break-words">{truePositiveAlarmWords(d.truePositives.length)}</span>
      </div>
      {onPairs > 0 && (
        <p data-testid="rule-true-positive-pairs" className="mt-1 break-words pl-6 text-body text-text">
          {truePositivePairsWords(onPairs)}
        </p>
      )}
      <ul className="mt-1.5 flex flex-col gap-1 pl-6">
        {d.truePositives.map((tp) => (
          <li key={tp.id} data-testid="rule-true-positive" className="flex flex-wrap items-baseline gap-x-2 text-body">
            <span className="min-w-0 break-words text-text">{tp.title}</span>
            <UtcTime className="whitespace-nowrap text-meta text-dim" iso={tp.eventAt} seconds={false} />
            <NavArrow to={`/investigation/${encodeURIComponent(tp.id)}`} size="body">
              Open the investigation
            </NavArrow>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The true positives of other rules on the machines of this rule. An
 *  acknowledge closes the false positives of a machine that a verdict calls
 *  infected, so the warning stands above the buttons (pilot item 3). It
 *  changes no selection. The server leaves shared servers out. */
function MachineThreats({ d }: { d: RuleDecisionDetail }) {
  const threats = d.machineThreats ?? [];
  const machines = d.machineThreatMachines ?? new Set(threats.map((t) => t.machine)).size;
  const total = d.machineThreatTotal ?? threats.length;
  const [stands, read] =
    total === 1
      ? ['A true positive of another rule stands', 'Read it']
      : ['True positives of other rules stand', 'Read them'];
  return (
    <div data-testid="rule-machine-threats">
      <div className="flex items-start gap-2 text-body font-semibold text-warn">
        <AlertTriangle size={14} aria-hidden className="mt-1 flex-none" />
        <span className="min-w-0 break-words">
          {`${stands} on ${machines.toLocaleString()} of these machines. ${read} before you acknowledge.`}
        </span>
      </div>
      <ul className="mt-1.5 flex flex-col gap-1 pl-6">
        {threats.map((t) => (
          <li
            key={`${t.machine}|${t.investigationId}`}
            data-testid="rule-machine-threat"
            className="flex flex-wrap items-baseline gap-x-2 text-body"
          >
            <span className="min-w-0 break-words text-text">
              {t.name && <span className="font-semibold">{t.name} </span>}
              {t.role && `(${t.role}) `}
              {t.address && <span className="font-mono text-meta">{t.address}</span>}
              {`: ${t.ruleName}`}
            </span>
            {t.eventAt && <UtcTime className="whitespace-nowrap text-meta text-dim" iso={t.eventAt} seconds={false} />}
            <NavArrow to={`/investigation/${encodeURIComponent(t.investigationId)}`} size="body">
              Open the investigation
            </NavArrow>
          </li>
        ))}
      </ul>
      {total > threats.length && (
        <p data-testid="rule-machine-threats-bound" className="mt-1.5 pl-6 text-meta text-dim">
          {`The list shows the newest ${threats.length.toLocaleString()} of ${total.toLocaleString()}.`}
        </p>
      )}
    </div>
  );
}

/** The state of the grid: the open alerts of the rule, and the read time
 *  when the grid did not answer or soc-ai did not read it yet. */
function GridFacts({ d }: { d: RuleDecisionDetail }) {
  // With no open false positive there is no alert to read: the line "soc-ai
  // did not read the grid for these alerts" spoke of nothing (finding
  // queue-14).
  const read = d.confident.count + d.weak.count > 0 ? gridReadWords(d.gridAnswered, d.readAt) : null;
  const open = openAlertsWords(d.openAlerts, d.openAlertsDays);
  if (!read && !open) return null;
  return (
    <div className="mt-1 flex flex-col gap-0.5 text-body">
      {open && (
        <span data-testid="rule-open-alerts" className="break-words text-text-2">
          {open}
        </span>
      )}
      {read && (
        // A read that the grid did not answer is a condition of the read: a
        // dim line with an amber icon. Amber text states a wait.
        <span data-testid="rule-grid-read" className="flex items-start gap-1.5 break-words text-text-2">
          <CloudOff size={13} aria-hidden className="mt-1 flex-none text-warn" />
          <TimeText text={read} />
        </span>
      )}
    </div>
  );
}

const ROLE_WORD: Record<RuleDecisionMachine['role'], string> = {
  source: 'Source',
  destination: 'Destination',
};

/** The machines with the most investigations, each with its role and a bar of its
 *  count. */
function Machines({ machines }: { machines: readonly RuleDecisionMachine[] }) {
  const peak = Math.max(1, ...machines.map((m) => m.count));
  return (
    <Panel className="mt-3">
      <PanelHeader title="Machines" right={<span className="text-meta text-faint">The machines with the most investigations</span>} />
      {machines.length === 0 ? (
        <div className="px-4 py-3 text-body text-dim">No machine is on record.</div>
      ) : (
        <ol data-testid="rule-machines">
          {machines.map((m, i) => {
            const name = m.name || m.address || m.key || 'Unknown machine';
            return (
              <li
                key={`${m.role}|${m.key ?? m.address ?? m.name ?? i}`}
                data-testid="rule-machine"
                data-role={m.role}
                className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border-faint px-4 py-2 first:border-t-0"
              >
                <span className="w-[86px] flex-none text-meta text-dim">{ROLE_WORD[m.role] ?? m.role}</span>
                <span className="flex min-w-0 flex-[1_1_16rem] flex-wrap items-baseline gap-x-2">
                  {m.key ? (
                    <Link to={machineHref(m.key)} className="break-words font-semibold text-text hover:text-accent hover:underline">
                      {name}
                    </Link>
                  ) : (
                    <span className="break-words font-semibold text-text">{name}</span>
                  )}
                  {m.name && m.address && <span className="font-mono text-meta text-text-2">{m.address}</span>}
                  {m.truePositive && (
                    <StateChip tone="threat" testId="rule-machine-true-positive">
                      True positive
                    </StateChip>
                  )}
                </span>
                <span className="flex flex-none items-center gap-2">
                  <svg width={120} height={8} aria-hidden className="flex-none">
                    <rect x={0} y={0} width={120} height={8} rx={2} fill="rgb(var(--border-strong))" />
                    <rect x={0} y={0} width={Math.max(2, (m.count / peak) * 120)} height={8} rx={2} fill={CONFIDENT_COLOR} opacity={0.8} />
                  </svg>
                  <span data-testid="rule-machine-count" className="min-w-[86px] whitespace-nowrap text-meta text-text-2">
                    <span className="font-mono tabular-nums">{m.count.toLocaleString()}</span>{' '}
                    {m.count === 1 ? 'investigation' : 'investigations'}
                  </span>
                </span>
              </li>
            );
          })}
        </ol>
      )}
    </Panel>
  );
}

/** One group: what it is, its hold reasons with counts, its facts and its
 *  sample investigations. */
function GroupPanel({
  name,
  d,
  samples,
  label,
}: {
  name: RuleDecisionGroupName;
  d: RuleDecisionDetail;
  samples: readonly RuleDecisionSample[];
  label: (code: string | null) => string | null;
}) {
  const group = d[name];
  const color = name === 'confident' ? CONFIDENT_COLOR : WEAK_COLOR;
  const facts = groupFactsWords(group);
  return (
    <section aria-label={RULE_GROUP_TITLE[name]} data-testid={`rule-group-${name}`} className="mt-3">
      <Panel>
        <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-3">
          <span className="h-[10px] w-[10px] flex-none rounded-none" style={{ background: color }} aria-hidden />
          <h2 className="text-body font-semibold">{RULE_GROUP_TITLE[name]}</h2>
          <span data-testid={`rule-group-${name}-count`} className="font-mono text-meta tabular-nums text-faint">
            {group.count.toLocaleString()}
          </span>
        </div>
        {group.count === 0 ? (
          <div className="px-4 py-3 text-body text-dim">{RULE_GROUP_EMPTY[name]}</div>
        ) : (
          <div className="px-4 py-3">
            <p className="break-words text-body text-text-2">{RULE_GROUP_ABOUT[name]}</p>
            {group.reasons.length > 0 && (
              <ul data-testid={`rule-group-${name}-reasons`} className="mt-2 flex flex-col gap-1">
                {group.reasons.map((r) => (
                  <li key={r.code} data-testid="rule-reason" className="flex flex-wrap items-baseline gap-x-2 text-body">
                    <span className="min-w-0 break-words text-text">{r.label || label(r.code)}</span>
                    <span className="text-meta text-text-2">
                      <span className="font-mono tabular-nums">{r.count.toLocaleString()}</span>{' '}
                      {r.count === 1 ? 'investigation' : 'investigations'}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {facts && <p className="mt-2 break-words text-meta text-dim"><TimeText text={facts} /></p>}
            {samples.length > 0 && (
              // The warning of the decision bar links here and moves the focus
              // here, so the next Tab reaches the first sample (NY2-06).
              <div id={samplesId(name)} tabIndex={-1} className="mt-3 scroll-mt-4 outline-none">
                <h3 className="text-meta font-medium text-dim">Sample investigations</h3>
                <ol data-testid={`rule-group-${name}-samples`} className="mt-1">
                  {samples.map((s) => (
                    <SampleRow key={s.id} sample={s} reason={label(s.reason)} />
                  ))}
                </ol>
              </div>
            )}
          </div>
        )}
      </Panel>
    </section>
  );
}

/** One held alert: its time, its ends, the indicators behind the hold, and
 *  the links to the alert and to the investigation of its verdict. */
function HeldAlertRow({ alert: a }: { alert: RuleHeldAlert }) {
  const href = heldAlertHref(a.alertId, a.eventAt);
  return (
    <li
      data-testid="rule-held-alert"
      className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t border-border-faint py-2 first:border-t-0"
    >
      <UtcTime className="whitespace-nowrap text-meta text-dim" iso={a.eventAt} seconds={false} />
      <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-meta">
        {a.src ? <EntityLink value={a.src} /> : <span className="text-faint">No source on record</span>}
        <ArrowRight size={12} aria-label="to" className="flex-none text-dim" />
        {a.dst ? <EntityLink value={a.dst} /> : <span className="text-faint">No destination on record</span>}
      </span>
      {a.indicators.length > 0 && (
        <span data-testid="rule-held-indicators" className="min-w-0 break-all font-mono text-meta text-text">
          {a.indicators.join(', ')}
        </span>
      )}
      {(a.feeds ?? []).length > 0 && (
        <span data-testid="rule-held-feeds" className="min-w-0 break-words text-meta text-dim">
          {`Listed by ${(a.feeds ?? []).join(', ')}`}
        </span>
      )}
      <span className="flex flex-wrap gap-x-4">
        {href && <NavArrow to={href}>Open the alert</NavArrow>}
        <NavArrow to={`/investigation/${encodeURIComponent(a.investigationId)}`}>
          Open the investigation of the verdict
        </NavArrow>
      </span>
    </li>
  );
}

/** One sample: the event time, the machines, the confidence, the hold
 *  reason, the one sentence of soc-ai and a link. */
function SampleRow({ sample: s, reason }: { sample: RuleDecisionSample; reason: string | null }) {
  return (
    <li
      data-testid="rule-sample"
      className="flex flex-wrap items-start gap-x-4 gap-y-1 border-t border-border-faint py-2 first:border-t-0"
    >
      <span className="flex w-[150px] flex-none flex-col gap-1">
        <VerdictPill verdict="false_positive" conf={s.confidence} />
        <UtcTime
          testId="rule-sample-time"
          className="whitespace-nowrap text-meta text-faint"
          iso={s.eventAt}
          seconds={false}
        />
      </span>
      <span className="flex min-w-0 flex-[1_1_22rem] flex-col gap-1">
        <span data-testid="rule-sample-machines" className="flex flex-wrap items-center gap-1.5 text-meta">
          {s.src ? <EntityLink value={s.src} /> : <span className="text-faint">No source on record</span>}
          <ArrowRight size={12} aria-label="to" className="flex-none text-dim" />
          {s.dst ? <EntityLink value={s.dst} /> : <span className="text-faint">No destination on record</span>}
        </span>
        {s.summary && (
          <span data-testid="rule-sample-summary" className="break-words text-body text-text-2">
            {s.summary}
          </span>
        )}
        {reason && (
          <span data-testid="rule-sample-reason" className="break-words text-meta text-dim">
            {heldWords(reason)}
          </span>
        )}
      </span>
      <NavArrow to={`/investigation/${encodeURIComponent(s.id)}`} className="flex-none whitespace-nowrap">
        Open the investigation
      </NavArrow>
    </li>
  );
}
