// The rule section of Needs you (bulk plan, decisions 42 and 44).
//
//   RuleStrip      the summary row of the closed section and the reason chips
//   RuleBanner     the banner of the failed automatic acknowledges, with its
//                  bulk bar. The page keeps it mounted, so a press of the
//                  banner keeps its poll, its progress line and Stop when the
//                  strip leaves the screen.
//   RuleAckButton  the row button of one rule: "Acknowledge 523 alerts"
//
// Every count is a count of the server. The row button and the banner press
// the bulk verbs (lib/bulkApi): one preview of the filter of the page, then
// one press. No press opens a confirm: Acknowledge never asks first.

import { useEffect, useMemo, useRef, useState } from 'react';
import { ApiError } from '../../lib/api';
import {
  executeBulk,
  getBulkPress,
  previewBulk,
  type BulkFilter,
  type BulkPlan,
  type BulkPress,
} from '../../lib/bulkApi';
import { bulkResultLine, bulkTone, noWriteLine, onTruePositiveWords } from '../../lib/bulkWords';
import { refreshNeedsYou } from '../../lib/needsYou';
import {
  RULE_REASON_CHIPS,
  RULE_SECTION_LABEL,
  autoAckFailedWords,
  ruleAckLabel,
  ruleCountChangedWords,
  ruleSummaryWords,
  type NeedsYouAutoAckFailed,
  type NeedsYouRuleFacts,
} from '../../lib/needsYouItems';
import type { BulkWindow } from '../../lib/timeRange';
import { useToast } from '../../lib/toast';
import { BulkBar, POLL_FAILED_LINE, POLL_FAILS_SHOWN, POLL_MS } from '../BulkBar';
import { FilterChip } from '../ListToolbar';
import { Button } from '../ui/Button';
import { TimeText } from '../TimeText';

/** The line of a rule whose open false positives all have weak evidence. */
export const RULE_WEAK_ONLY =
  'Each open false positive of the rule has weak evidence. Open the rule to decide on them.';

/** The line of a rule whose false positives with checked evidence are all on
 *  the machines of a true positive of the rule. The press leaves them out. */
export const RULE_ON_TRUE_POSITIVE =
  'Each open false positive with checked evidence is on the machines of a true positive of the rule. Open the rule to decide on them.';

/** The line of a rule whose open false positives that the press can take all
 *  have an indicator on a blocklist or in a MISP event. */
export const RULE_FEED_HOLD =
  'A blocklist or a MISP event lists an indicator of each open false positive that the press can take. Acknowledge one of them on the Alerts page.';

/** The line of a plan that takes no false positive of the rule. */
export const RULE_NOTHING_OPEN =
  'The rule has no open false positive to acknowledge in the window. Open the rule to decide on its false positives.';

/** The options of the plan that the banner does not show. */
const BANNER_HIDDEN_OPTIONS: readonly string[] = ['standing'];

/** The hover of the row button: what one press writes. */
export const RULE_ACK_WRITES = 'This writes the acknowledge to Security Onion. No undo exists.';

/** The sentence of the row button when the grid is down. */
export const RULE_ACK_UNKNOWN = 'The grid did not answer. The alert count is not known.';
const PRESS_AGAIN_TO_ACK = 'Press again to acknowledge them.';

/** The line of a row button whose alerts Security Onion holds closed already:
 *  the press writes no alert, and the rule had no other way out of the list
 *  (verify of 2026-12-22, v-first9-2). */
export function ruleClosesOnly(plan: Pick<BulkPlan, 'held_feed'>): string {
  return `${noWriteLine(plan)} Press again to do that.`;
}

/** The line of a plan over the cap of one press. */
export const RULE_OVER_CAP = 'The press reached its cap. Press again for the rest.';

/** The line of a plan that takes nothing, from the first skip of the server. */
export function ruleSkipLine(plan: BulkPlan | undefined): string {
  switch (plan?.skips?.[0]?.reason) {
    case 'weak_only':
      return RULE_WEAK_ONLY;
    case 'rule_feed_hold':
      return RULE_FEED_HOLD;
    case 'over_cap':
      return RULE_OVER_CAP;
    default:
      return RULE_NOTHING_OPEN;
  }
}

function errorText(e: unknown): string {
  if (e instanceof ApiError && e.message) return e.message;
  if (e instanceof Error && e.message) return e.message;
  return 'The request failed. Try again.';
}

/** The summary row of the rule section, its reason chips and the banner. */
export function RuleStrip({
  facts,
  reason,
  onReason,
  open,
  onToggle,
}: {
  facts: NeedsYouRuleFacts;
  /** The reason chip that filters the page, or null. */
  reason: string | null;
  onReason: (value: string | null) => void;
  /** The rows of the section are on screen. */
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <section
      data-testid="needs-you-rule-strip"
      aria-label={RULE_SECTION_LABEL}
      className="mt-3 rounded-panel border border-border bg-surface-1 px-4 py-3"
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-body font-semibold text-text">{RULE_SECTION_LABEL}</h2>
        <span data-testid="needs-you-rule-summary" className="text-meta text-text-2">
          {ruleSummaryWords(facts)}
        </span>
        {facts.rules > 0 && (
          <Button
            variant="quiet"
            size="sm"
            data-testid="needs-you-rules-toggle"
            aria-expanded={open}
            onClick={onToggle}
          >
            {open ? 'Hide the rules' : 'Show the rules'}
          </Button>
        )}
      </div>
      <nav aria-label="Filter the rules by hold reason" className="mt-2 flex flex-wrap gap-1">
        {RULE_REASON_CHIPS.map(({ value, label, title }) => {
          const n = facts.reasons[value] ?? 0;
          const on = reason === value;
          if (n === 0 && !on) return null;
          return (
            <FilterChip
              key={value}
              testId={`needs-you-reason-${value}`}
              label={label}
              title={title}
              count={n.toLocaleString('en-US')}
              active={on}
              onClick={() => onReason(on ? null : value)}
            />
          );
        })}
      </nav>
    </section>
  );
}

/** The banner of the failed automatic acknowledges and its one press. The
 *  page mounts it at one place for its whole life: `failed` is null when the
 *  banner is not on screen. The bar then has no selection and shows only a
 *  press that still works, with its progress line and Stop. The bar sat in
 *  the rule strip, and a type chip or a new read unmounted it with its poll
 *  (lane B review 2026-12-15). */
export function RuleBanner({
  failed,
  bulkWindow,
  onDone,
}: {
  failed: NeedsYouAutoAckFailed | null;
  /** The window of the page, as a bulk filter sends it. */
  bulkWindow: BulkWindow;
  onDone: (press: BulkPress) => void;
}) {
  // The one press of the banner: every rule with a failed automatic
  // acknowledge in the window of the page. The filter keeps its identity
  // while the window stays, so the bar asks for one preview.
  const banner = useMemo<BulkFilter>(
    () => ({ ...bulkWindow, types: ['rule'], reasons: ['auto_ack_failed'] }),
    [bulkWindow],
  );
  return (
    <div
      data-testid={failed ? 'needs-you-auto-ack-banner' : 'needs-you-auto-ack-bar'}
      className={failed ? 'mt-3 flex flex-col gap-2 rounded-panel border border-warn/40 bg-warn/10 px-3 py-2' : undefined}
    >
      {failed && <p className="text-meta text-text"><TimeText text={autoAckFailedWords(failed)} /></p>}
      <BulkBar
        scope="needs_you"
        targets={[]}
        allMatching={failed ? banner : null}
        matchingTotal={failed?.rules ?? 0}
        verbs={['acknowledge']}
        onDone={onDone}
        // The banner holds the reason filter, and the operator cannot clear
        // it here. A standing decision needs no reason, so the option never
        // applies, and its hint named a step that did not work (dogfood
        // 2026-12-16).
        hiddenOptions={BANNER_HIDDEN_OPTIONS}
      />
    </div>
  );
}

/** The row button of one rule: one press acknowledges its open false
 *  positives in the window of the page. The label states the count of the
 *  plan of the server: the false positives with checked evidence off the
 *  machines of a true positive of the rule. The press takes no weak
 *  evidence. A plan with another count writes nothing: the label takes the
 *  new count, and the next press acts on it. */
export function RuleAckButton({
  ruleName,
  count,
  confident = 0,
  bulkWindow,
  reasons,
  alertsKnown = true,
  onTruePositive = 0,
  onDone,
}: {
  ruleName: string;
  /** The alerts that one press takes, in the window: `acknowledges` of the row. */
  count: number;
  /** The open false positives of the rule with checked evidence, in the window. */
  confident?: number;
  bulkWindow: BulkWindow;
  reasons: readonly string[];
  /** False when the grid is down: the label counts the false positives of
   *  the store, and the hover states the unknown count. */
  alertsKnown?: boolean;
  /** The false positives with checked evidence on the machines of a true
   *  positive: the button leaves them out, and the row states it. */
  onTruePositive?: number;
  onDone?: (press: BulkPress) => void;
}) {
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const [line, setLine] = useState<string | null>(null);
  // The count of the label. A plan with another count sets it, and a new
  // read of the row sets it again.
  const [shown, setShown] = useState(count);
  // True once the grid counted the alerts that the press writes. Until then
  // the label states the false positives of the store.
  const [counted, setCounted] = useState(false);
  // True once the line stated that the grid did not count the alerts.
  const [unknownStated, setUnknownStated] = useState(!alertsKnown);
  // The line that stated that the press writes no alert, or null.
  const [closesStated, setClosesStated] = useState<string | null>(null);
  useEffect(() => {
    setShown(count);
    setCounted(false);
    setClosesStated(null);
  }, [count]);
  useEffect(() => setUnknownStated(!alertsKnown), [alertsKnown]);
  // The width of the button at its first press. A shorter label keeps it, so
  // the button beside it stays in place.
  const [minWidth, setMinWidth] = useState<number>();
  const alive = useRef(true);
  useEffect(
    () => () => {
      alive.current = false;
    },
    [],
  );

  async function press() {
    setBusy(true);
    setLine(null);
    try {
      const preview = await previewBulk({
        scope: 'needs_you',
        filter: {
          ...bulkWindow,
          types: ['rule'],
          rules: [ruleName],
          ...(reasons.length > 0 ? { reasons: [...reasons] } : {}),
        },
      });
      const plan = preview.plans.find((p) => p.verb === 'acknowledge');
      if (!plan || plan.applies === 0) {
        if (alive.current) setLine(ruleSkipLine(plan));
        return;
      }
      const closesOnly = plan.alerts === 0 && plan.alerts_known;
      if (closesOnly && !closesStated) {
        // The label keeps the false positives of the store, and the button
        // stays on: the next press takes them out of the list.
        if (alive.current) {
          setShown(count);
          setCounted(false);
          setClosesStated(ruleClosesOnly(plan));
          setLine(ruleClosesOnly(plan));
        }
        return;
      }
      // An alert opened after the line stated that the press writes none. The
      // new count can equal the count of the label, so the line decides here.
      const opened = closesStated !== null && !closesOnly;
      if (!closesOnly && (opened || (plan.alerts != null && plan.alerts !== shown))) {
        // The label is a promise: a press never writes a count that the
        // label does not state.
        if (alive.current) {
          setClosesStated(null);
          if (plan.alerts != null) setShown(plan.alerts);
          setCounted(plan.alerts != null && plan.alerts_known);
          setLine(plan.alerts != null && plan.alerts_known ? ruleCountChangedWords(plan.alerts) : `${RULE_ACK_UNKNOWN} ${PRESS_AGAIN_TO_ACK}`);
          setUnknownStated(!plan.alerts_known);
        }
        return;
      }
      if (!plan.alerts_known && !unknownStated) {
        // The count of the label can be less than the press writes, so the
        // operator reads that before the write.
        if (alive.current) {
          setLine(`${RULE_ACK_UNKNOWN} ${PRESS_AGAIN_TO_ACK}`);
          setUnknownStated(true);
        }
        return;
      }
      let result = await executeBulk({ token: preview.token, verb: 'acknowledge', expected: plan.applies });
      if (alive.current) setLine(bulkResultLine(result));
      // A failed read does not end the poll: the press works on in the
      // server. One failed read ended the press of the button, and its
      // result never showed (integrated review 2026-12-15).
      let fails = 0;
      while (result.state === 'running') {
        await new Promise((resolve) => window.setTimeout(resolve, POLL_MS));
        try {
          result = await getBulkPress(result.press_id);
          fails = 0;
        } catch {
          if (!alive.current) return;
          fails += 1;
        }
        if (alive.current) {
          setLine(fails >= POLL_FAILS_SHOWN ? `${bulkResultLine(result)} ${POLL_FAILED_LINE}` : bulkResultLine(result));
        }
      }
      toast({ message: bulkResultLine(result), tone: bulkTone(result), duration: 0 });
      if (alive.current) setLine(null);
      onDone?.(result);
      refreshNeedsYou();
    } catch (e) {
      if (alive.current) setLine(errorText(e));
    } finally {
      if (alive.current) setBusy(false);
    }
  }

  return (
    // The button and its lines stand in the wrapping row of the parent. Each
    // line takes a row of its own after the other buttons, so the button
    // "Decide on the rule" does not move when a line comes.
    <span className="contents">
      <Button
        variant="primary"
        size="sm"
        data-testid="needs-you-rule-ack"
        loading={busy}
        disabled={busy || shown === 0}
        title={
          shown === 0
            ? confident > 0
              ? RULE_ON_TRUE_POSITIVE
              : RULE_WEAK_ONLY
            : closesStated
              ? closesStated
              : alertsKnown
                ? RULE_ACK_WRITES
                : `${RULE_ACK_WRITES} ${RULE_ACK_UNKNOWN}`
        }
        style={minWidth ? { minWidth } : undefined}
        onClick={(e) => {
          // Read the width now. React can call the updater in a later render,
          // and the event then holds no currentTarget.
          const width = e.currentTarget.offsetWidth;
          setMinWidth((was) => was ?? width);
          void press();
        }}
      >
        {ruleAckLabel(shown, counted)}
      </Button>
      {shown > 0 && onTruePositive > 0 && (
        <span data-testid="needs-you-rule-ack-tp" className="order-last basis-full text-meta text-dim">
          {onTruePositiveWords(onTruePositive)}
        </span>
      )}
      {line && (
        <span data-testid="needs-you-rule-ack-line" className="order-last basis-full text-meta text-dim">
          {line}
        </span>
      )}
    </span>
  );
}
