// The bulk bar: the verbs of a selection, with the counts of the server.
//
// Each list uses this one bar. On each change of the selection it asks the
// server for a preview (debounced), so each button states the count that one
// press writes: "Acknowledge 5 rules · 1,121 alerts", "Archive 21
// investigations". The options and the reasons sit in the bar, and no dialog
// opens: the press is the confirm. A Dismiss of an investigation, a lead or a
// campaign stays off until the operator picks a reason.
//
// After the press a toast states the result and offers Undo. A full result
// closes after 10 s, and a result with a failure or a record left stays
// (lib/toast.tsx). The fold of Needs you keeps the Undo of the last 7 days
// (queue/BulkPressFold.tsx). A press that works in the background shows its
// progress and Stop.
//
// A demo answers 403 on the preview. The bar then shows its buttons disabled
// with the line "The demo changes no record." The demo with private copies
// answers the preview.
//
// An undo of more than 500 records answers 202 with a running press too. The
// bar reads it to its end like a press, so keep the bar mounted when the
// selection is empty: it then shows only the progress line and Stop.
//
// When a press or its undo ends, the bar announces a change of Needs you
// (`emitNeedsYouChanged`). The badge of the shell and each surface that
// counts Needs you read the count again at once, on every page.
//
// An option of a plan can hold `{"disabled": "<sentence>"}`. The bar then
// shows the option as a disabled checkbox with the sentence: the reason why
// the option does not apply to this selection.
//
// A list passes its `selection`. The bar is then the one bar at the bottom
// of the window (components/SelectionBar, bulk-chat round 2): the count,
// "Select all N that match the filter", the verbs with their reasons, the
// controls of the page, Clear, and under them the effect line or the
// progress line with Stop. It opens on the first tick and moves no row of
// the list. The banner of the failed automatic acknowledges passes no
// selection, and its bar stays in place.

import { useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { sendUnlessDemo } from '../lib/adminRead';
import { ApiError, emitNeedsYouChanged } from '../lib/api';
import {
  executeBulk,
  getBulkPress,
  previewBulk,
  stopBulkPress,
  undoBulkPress,
  type BulkFilter,
  type BulkPlan,
  type BulkPress,
  type BulkPreview,
  type BulkScope,
  type BulkTarget,
  type Verb,
} from '../lib/bulkApi';
import { useDemoCopy } from '../lib/demoCopy';
import { bulkEffectLine, bulkLabel, bulkResultLine, bulkTone, countNoun } from '../lib/bulkWords';
import { useToast, type ToastTone } from '../lib/toast';
import { useMediaQuery } from '../lib/useMediaQuery';
import { SelectionSummary, type ListToolbarSelection } from './ListToolbar';
import { SelectionBarFrame, focusPageAfterPress, focusPageFromBar } from './SelectionBar';
import { Button } from './ui/Button';
import { PressError } from './PressError';

/** The button of a bar that counts at a press. */
export const COUNT_ALERTS = 'Count the alerts';

/** The hover of the count, in the demo with private copies, and on a page that
 *  does not know the form of the demo yet. */
const COUNT_HINT = {
  open: 'This press counts the alerts in your own copy. It acknowledges no alert.',
  unknown: 'This press counts the alerts. It acknowledges no alert.',
} as const;

/** How long the bar waits after a change of the selection before it asks. */
export const PREVIEW_DEBOUNCE_MS = 250;
/** How often the bar reads a press that works in the background. */
export const POLL_MS = 1500;
/** The failed reads in a row after which the line states them. */
export const POLL_FAILS_SHOWN = 3;
/** The sentence beside the progress after failed reads of a running press. */
export const POLL_FAILED_LINE = 'soc-ai cannot read the progress of the press now. It tries again.';

/** The hanging indent of the first row of the bottom bar: the row starts
 *  its lines 4rem in, and the count hangs back to the edge of the bar. The
 *  count is at least as wide as the indent, so no control lies under it.
 *  Literal strings, so Tailwind sees them. */
// Under 640 px the count takes a line of its own, so the controls start on
// the next line on each page. The Leads bar put "Dismiss 0 leads" beside the
// count, and each other bar started its controls under it (recheck of round
// 2, RC-CON-10).
//
// On its own line the count starts at the indent too, so the count and the
// controls share one left edge (visual dogfood, AL-37). The controls do not
// move to the edge of the bar: there they lie on the column of the row boxes,
// and a second click at the point of a tick then writes with no undo.
export const BAR_GUTTER = { row: 'pl-16', count: 'sm:-ml-16 sm:min-w-16 max-sm:basis-full' } as const;

/** The archive reasons, with the default first. An Archive that holds a true
 *  positive has no default. */
export const ARCHIVE_REASONS: { value: string; label: string }[] = [
  { value: 'old_no_action', label: 'Old, no action' },
  { value: 'duplicate', label: 'Duplicate' },
  { value: 'test_activity', label: 'Test activity' },
  { value: 'other', label: 'Other' },
];

/** The dismiss reasons when the plan names none, as for investigations. The
 *  server stores the label (DISMISS_REASONS of bulk_handlers/investigation.py). The
 *  handler of a type can name its own in `plan.options.reasons`, as
 *  `[{value, label}]`. The bar has no default. */
export const DISMISS_REASONS: { value: string; label: string }[] = [
  { value: 'benign', label: 'Benign activity' },
  { value: 'expected', label: 'Expected activity' },
  { value: 'duplicate', label: 'Duplicate' },
  { value: 'other', label: 'Other' },
];

/** The selection of a list, as the bar at the bottom of the window states
 *  it. The controls of the page go in `extra` of the bar. */
export type BulkBarSelection = Omit<ListToolbarSelection, 'actions'>;

export interface BulkBarProps {
  scope: BulkScope | string;
  /** The selected records. Empty when nothing is selected. */
  targets: BulkTarget[];
  /** The filter of the page after "Select all that match the filter", or null. */
  allMatching: BulkFilter | null;
  /** The count of the page for its filter. The selection strip states it. Each
   *  count of the bar comes from the preview of the server. */
  matchingTotal: number;
  /** The verbs of the page, in the order of the buttons. */
  verbs: Verb[];
  /** More controls after the verbs, such as Re-investigate. */
  extra?: ReactNode;
  /** A press ended, or its undo ended. The page reads its list again. The
   *  bar announces the change of Needs you itself. `pressed` holds the records
   *  of the press, because the selection can change while the press works. It
   *  is null for a press on the whole filter, and absent for an undo and for a
   *  press that this bar did not start. */
  onDone?: (press: BulkPress, pressed?: readonly BulkTarget[] | null) => void;
  /** Each new preview of the server, or null when the bar has none. A page
   *  can state a fact of the plan, such as the cap of the alerts. */
  onPreview?: (preview: BulkPreview | null) => void;
  /** The options of the plan that this bar does not show, such as the
   *  standing option of the banner. The banner holds a reason filter that
   *  the operator cannot clear, so the option never applies there. */
  hiddenOptions?: readonly string[];
  /** The selection of the list. With it the bar is the one bar at the
   *  bottom of the window, and it opens while a row is selected or a press
   *  runs. Without it the bar renders in place. */
  selection?: BulkBarSelection;
  /** The test id of the bar at the bottom of the window. */
  testId?: string;
  /** Lines of the page under the line of the bar, such as the cap of the
   *  alerts. They show while a row is selected. */
  foot?: ReactNode;
  /** A control of the page in the bar that waits on a second press, such as
   *  "Confirm delete (3)". The first Escape cancels it, and a change of the
   *  selection cancels it too. An armed delete stayed after Escape cleared
   *  the selection, so the next tick opened the bar with "Confirm delete
   *  (1)" ready (review of the bar 2026-12-19, finding 4). */
  armed?: { onCancel: () => void } | null;
  /** The page asks before some presses. True when it took the press: the page
   *  then calls `go` to send it, or drops it. `alerts` is the count of the
   *  button, or null when the grid did not give it. The page can hold an older
   *  plan than the button (`onPreview` comes later), so it takes this count. */
  askFirst?: (verb: Verb, alerts: number | null, go: () => void) => boolean;
  /** The page wants no filled verb. Alerts sets it for a selection that holds a
   *  true positive or a group with no verdict: an acknowledge has no undo
   *  (visual dogfood, AL-27 and WK-36, decision D-01). */
  noFilledVerb?: boolean;
}

/** One option of a plan, as the server sends it. */
interface PlanOption {
  adds_items?: number;
  adds_alerts?: number;
  adds_alerts_total?: number;
  /** The sentence of an option that does not apply to the selection. */
  disabled?: string;
}

/** The sentence of a disabled option, or null for an option that applies. */
export function optionDisabled(extra: unknown): string | null {
  if (!extra || typeof extra !== 'object') return null;
  const sentence = (extra as PlanOption).disabled;
  return typeof sentence === 'string' && sentence ? sentence : null;
}

/** The label of the option for weak evidence. `adds_alerts` counts alerts, and
 *  the bar named them false positives: "Include 25 false positives" stood on
 *  a page with 13 (visual dogfood, NY-03). With no answer of the grid the
 *  count is a count of the false positives of the store. */
function weakOptionLabel(n: number, alertsKnown: boolean): string {
  const what = alertsKnown ? countNoun(n, 'alert', 'alerts') : countNoun(n, 'false positive', 'false positives');
  return `Include ${what} with weak evidence`;
}

/** The empty option of a reason list with its label in view. */
const PICK_A_REASON = 'Pick a reason';

/** The first sentence of the line while a Dismiss and an Archive both wait
 *  for a reason (visual dogfood, NY2-10). */
const PICK_BOTH_LINE = 'Pick a reason to dismiss or to archive.';

/** The width from which the bar shows each verb and each label (Tailwind `sm`). */
const SM_QUERY = '(min-width: 640px)';

/** The label of the select of the lead reasons in a mixed Dismiss. */
export const LEAD_REASON_LABEL = 'Reason for the leads';

/** The count of one plan with the options that the operator turned on. A
 *  disabled option adds nothing. `alertsTotal` is the count before the cap. */
export function planCount(
  plan: BulkPlan,
  options: Record<string, boolean>,
): { items: number; alerts: number | null; alertsTotal: number | null } {
  let items = plan.applies;
  let alerts = plan.alerts;
  let alertsTotal = plan.alerts_total ?? null;
  for (const [key, on] of Object.entries(options)) {
    if (key === 'reasons') continue;
    const extra = plan.options?.[key] as PlanOption | undefined;
    if (!on || !extra || typeof extra !== 'object' || optionDisabled(extra)) continue;
    items += extra.adds_items ?? 0;
    if (alerts != null) alerts += extra.adds_alerts ?? 0;
    if (alertsTotal != null) alertsTotal += extra.adds_alerts_total ?? extra.adds_alerts ?? 0;
  }
  return { items, alerts, alertsTotal };
}

/** Whether the end of `press` clears the selection of the page. The press of
 *  the selection clears it once it wrote. An undo ends later, and the rows
 *  ticked since then are a new selection. A press that wrote nothing keeps
 *  its selection, so the operator can press again. Both dropped the
 *  selection (dogfood round 2, R2-BAR-06). */
export function pressClearsSelection(press: BulkPress): boolean {
  return press.undo_of == null && press.done > 0;
}

// The title of a verb while the bar reads the plan of a new selection.
const WAIT_HINT = 'soc-ai reads the selection.';

const NO_ITEM_HINT: Record<Verb, string> = {
  acknowledge: 'No selected item has an alert to acknowledge.',
  dismiss: 'No selected item has a request of soc-ai to dismiss.',
  archive: 'No selected item can go to the archive.',
  restore: 'No selected item is in the archive.',
};

function errorText(e: unknown): string {
  if (e instanceof Error && e.message) return e.message;
  return 'The request failed. Try again.';
}

export function BulkBar({
  scope,
  targets,
  allMatching,
  verbs,
  extra,
  onDone,
  onPreview,
  hiddenOptions,
  selection,
  testId = 'selection-bar',
  foot,
  armed,
  askFirst,
  noFilledVerb = false,
}: BulkBarProps) {
  const { toast } = useToast();
  // The bar at the bottom of a phone. A bar in place on the page, such as the
  // banner of the failed acknowledges, keeps its form.
  const phone = !useMediaQuery(SM_QUERY) && !!selection;
  // The plan of the server with the selection that it answers. A plan of
  // another selection counts as no plan: the bar shows the plain verbs and
  // waits, so it states no count of zero and no refusal of an older
  // selection (recheck of round 2, WALK-13). A plan of the same selection
  // stays while the bar reads it again after a press, so a label keeps its
  // count (RC-CON-12).
  const [planned, setPlanned] = useState<{ key: string; preview: BulkPreview } | null>(null);
  const [loading, setLoading] = useState(false);
  const [demo, setDemo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The refusal of the last press. It stays until the next press or the next
  // selection, so a fresh plan does not hide it.
  const [pressError, setPressError] = useState<string | null>(null);
  const [pressing, setPressing] = useState<Verb | null>(null);
  const [running, setRunning] = useState<BulkPress | null>(null);
  // The failed reads in a row of the running press. Each failed read starts
  // the next timer too: one failed read ended the poll, and the bar showed
  // the progress and Stop with no end (integrated review 2026-12-15).
  const [pollFails, setPollFails] = useState(0);
  // The verb under the pointer or with the keyboard focus. The line states
  // it, and with none it states the first verb that works (dogfood
  // 2026-12-15: the line stayed on the last verb of the pointer, and stated
  // a disabled Dismiss while Archive was the one verb that worked).
  const [focus, setFocus] = useState<Verb | null>(null);
  // Null until the operator picks one: the bar then takes the first reason,
  // or none when the Archive holds a true positive. `withTps` says that the
  // set held a true positive at the pick.
  const [archiveReason, setArchiveReason] = useState<{ value: string; withTps: boolean } | null>(null);
  const [dismissReason, setDismissReason] = useState('');
  const [leadReason, setLeadReason] = useState('');
  const [note, setNote] = useState('');
  const [options, setOptions] = useState<Record<string, boolean>>({});
  // The verb of each press that offers an Undo here, by its id.
  const undoneVerbs = useRef(new Map<number, string>());
  // The records of each press of this bar until it ends, by its id.
  const pressedTargets = useRef(new Map<number, readonly BulkTarget[] | null>());
  const asked = useRef(0);
  const [again, setAgain] = useState(0);

  const selectionKey = useMemo(
    () =>
      JSON.stringify({
        scope,
        ids: allMatching ? null : targets.map((t) => [t.type, t.id, t.seen ?? null]),
        filter: allMatching,
      }),
    [scope, targets, allMatching],
  );
  // Notifications holds one type of record, and its result named "items"
  // (visual dogfood, SS-35).
  const resultType = scope === 'notifications' ? 'notification' : null;
  const empty = !allMatching && targets.length === 0;
  const preview = planned && planned.key === selectionKey ? planned.preview : null;

  useEffect(() => {
    setPressError(null);
  }, [selectionKey]);

  // A new selection cancels an armed control of the page.
  const armedRef = useRef(armed);
  armedRef.current = armed;
  const keyAtArm = useRef(selectionKey);
  useEffect(() => {
    if (keyAtArm.current === selectionKey) return;
    keyAtArm.current = selectionKey;
    armedRef.current?.onCancel();
  }, [selectionKey]);

  // The page reads each new plan of the server.
  const onPreviewRef = useRef(onPreview);
  onPreviewRef.current = onPreview;
  useEffect(() => {
    onPreviewRef.current?.(preview);
  }, [preview]);

  // A bar with no `selection` is on the page at its load, and a preview makes
  // the private copy of the demo. So the bar asks there after a press only.
  const [countAsked, setCountAsked] = useState(false);
  const { mode } = useDemoCopy();
  const countHint = mode === 'closed' ? null : COUNT_HINT[mode];
  const waitsForPress = countHint !== null && !selection && !countAsked && !empty;
  useEffect(() => {
    if (empty || waitsForPress) {
      setPlanned(null);
      setError(null);
      setLoading(false);
      return;
    }
    const key = selectionKey;
    const n = ++asked.current;
    setLoading(true);
    const timer = setTimeout(() => {
      // The demo refuses the POST of the preview with 403 `demo_mode`, so the
      // visitor role sends none (cloud review 1, D2).
      sendUnlessDemo(() =>
        previewBulk(allMatching ? { scope, filter: allMatching } : { scope, ids: targets }),
      )
        .then((answer) => {
          if (n !== asked.current) return;
          setPlanned({ key, preview: answer });
          setError(null);
          setDemo(false);
        })
        .catch((e: unknown) => {
          if (n !== asked.current) return;
          setPlanned(null);
          if (e instanceof ApiError && e.status === 403 && e.reason === 'demo_mode') {
            setDemo(true);
            setError(null);
          } else {
            setError(errorText(e));
          }
        })
        .finally(() => {
          if (n === asked.current) setLoading(false);
        });
    }, PREVIEW_DEBOUNCE_MS);
    return () => clearTimeout(timer);
    // The key holds the selection and the filter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectionKey, again, waitsForPress]);

  // Poll a press that works in the background until it ends. A failed read
  // counts, and the count starts the next timer.
  useEffect(() => {
    if (!running || running.state !== 'running') return;
    const timer = setTimeout(() => {
      getBulkPress(running.press_id)
        .then((press) => {
          setPollFails(0);
          setRunning(press);
          if (press.state !== 'running') finish(press);
        })
        .catch(() => setPollFails((n) => n + 1));
    }, POLL_MS);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running, pollFails]);

  const byType = preview?.by_type ?? {};
  const dismissPlan = preview?.plans.find((p) => p.verb === 'dismiss');
  // The Dismiss of an investigation needs a reason, as "Close with no
  // verdict" of its row does. One press dismissed 19 investigations with no
  // reason, a web shell among them (panel 1.6.2, M1). The plan counts the
  // investigations that the Dismiss takes.
  const dismissesInvestigations = ((dismissPlan?.by_type ?? byType).investigation ?? 0) > 0;
  const hasDismissType = (byType.lead ?? 0) > 0 || (byType.campaign ?? 0) > 0 || dismissesInvestigations;
  // A Dismiss of leads and of another type takes one reason for each: the
  // reasons of the leads come in `options.lead_reasons` of the plan.
  const namedLead = dismissPlan?.options?.lead_reasons;
  const leadReasons = Array.isArray(namedLead) && namedLead.length > 0 ? (namedLead as typeof DISMISS_REASONS) : null;
  // The campaigns name their own reasons in `options.reasons`, so a mix of
  // leads and campaigns shows a second select for the leads.
  const mixedDismiss = !!leadReasons && (byType.lead ?? 0) > 0 && (byType.campaign ?? 0) > 0;
  const namedCampaign = dismissPlan?.options?.campaign_reasons;
  const campaignReasons =
    Array.isArray(namedCampaign) && namedCampaign.length > 0 ? (namedCampaign as typeof DISMISS_REASONS) : null;
  const named = dismissPlan?.options?.reasons;
  // In a mix of leads and campaigns the main select holds the reasons of the
  // campaigns, from their own key when the plan names it.
  const dismissReasons =
    mixedDismiss && campaignReasons
      ? campaignReasons
      : Array.isArray(named) && named.length > 0
        ? (named as typeof DISMISS_REASONS)
        : DISMISS_REASONS;
  // A reason counts only when the select of the plan offers it. The reason
  // of an earlier selection of another type stayed in force: Dismiss was on
  // beside "Pick a reason", and the press sent a reason that the type does
  // not know (integrated review 2026-12-15).
  const dismissPick = dismissReasons.some((r) => r.value === dismissReason) ? dismissReason : '';
  const leadPick = leadReasons?.some((r) => r.value === leadReason) ? leadReason : '';
  useEffect(() => {
    if (!preview) return;
    if (dismissReason && !dismissPick) setDismissReason('');
    if (leadReason && !leadPick) setLeadReason('');
    // The plan decides which reasons hold.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [preview]);

  // An Archive that holds a true positive starts with no reason, so one press
  // does not take it out of the lists (visual dogfood, HHC-24, and decision
  // D-16). A reason that came from a set with no true positive goes too.
  const archiveTps = Number(preview?.plans.find((p) => p.verb === 'archive')?.options?.true_positives ?? 0) > 0;
  const archivePick =
    archiveReason && (archiveReason.withTps || !archiveTps)
      ? archiveReason.value
      : archiveTps
        ? ''
        : ARCHIVE_REASONS[0].value;
  // The pick for one set of true positives does not count for the next set.
  useEffect(() => {
    if (empty) setArchiveReason((r) => (r?.withTps ? null : r));
  }, [empty]);

  // The Undo of one press. A refused undo, or an undo that left records,
  // reads the press again: the server gives the undo back to the press, and
  // the toast offers Undo again (integrated review 2026-12-15).
  //
  // An undo answers with the verb `restore` for each press, so the bar keeps
  // the verb of the press that it takes back: the undo of a Dismiss says
  // "Undid the dismissal of 1 item." here and in the fold of presses.
  function undoAction({ press_id: pressId, verb }: BulkPress) {
    undoneVerbs.current.set(pressId, verb);
    return {
      label: 'Undo',
      onClick: () => {
        // An undo of more than 500 records answers 202 with a running
        // press. The poll reads it to its end, as it reads a press.
        undoBulkPress(pressId)
          .then((undo) => (undo.state === 'running' ? setRunning(undo) : finish(undo)))
          .catch((e: unknown) => offerUndoAgain(pressId, errorText(e), 'danger'));
      },
    };
  }

  /** The words of a press, or of the undo of a press of this bar. */
  function resultWords(press: BulkPress): string {
    const undone = press.undo_of != null ? undoneVerbs.current.get(press.undo_of) : null;
    return bulkResultLine(press, resultType, undone);
  }

  function offerUndoAgain(pressId: number, message: string, tone: ToastTone) {
    getBulkPress(pressId)
      .then((first) =>
        toast({ message, tone, action: first.can_undo ? undoAction(first) : undefined }),
      )
      .catch(() => toast({ message, tone }));
  }

  function finish(press: BulkPress) {
    setRunning(null);
    setPollFails(0);
    setAgain((k) => k + 1);
    const message = resultWords(press);
    const tone = bulkTone(press);
    if (press.undo_of != null && press.state !== 'done') {
      offerUndoAgain(press.undo_of, message, tone);
    } else {
      toast({ message, tone, action: press.can_undo ? undoAction(press) : undefined });
      // The next Tab reaches the Undo of the message, so the focus stays.
      if (!press.can_undo) focusPageAfterPress(pressClearsSelection(press));
    }
    onDone?.(press, pressedTargets.current.get(press.press_id));
    pressedTargets.current.delete(press.press_id);
    emitNeedsYouChanged();
  }

  async function press(verb: Verb, plan: BulkPlan) {
    if (!preview) return;
    setPressing(verb);
    setPressError(null);
    // A disabled option of the plan goes to the server as off.
    const chosen =
      verb === 'acknowledge'
        ? Object.fromEntries(Object.entries(options).filter(([key]) => !optionDisabled(plan.options?.[key])))
        : {};
    const reason = verb === 'archive' ? archivePick : verb === 'dismiss' && hasDismissType ? dismissPick : '';
    // The selection of this press. The operator can change it before the answer.
    const pressed = allMatching ? null : targets;
    const sent: Record<string, unknown> =
      verb === 'dismiss' && mixedDismiss
        ? { lead_reason: leadPick, ...(campaignReasons ? { campaign_reason: dismissPick } : {}) }
        : chosen;
    try {
      const answer = await executeBulk({
        token: preview.token,
        verb,
        expected: planCount(plan, chosen).items,
        reason,
        note: reason === 'other' || (verb === 'dismiss' && mixedDismiss && leadPick === 'other') ? note : '',
        options: sent,
      });
      pressedTargets.current.set(answer.press_id, pressed);
      if (answer.state === 'running') {
        setPollFails(0);
        setRunning(answer);
      } else {
        finish(answer);
      }
    } catch (e) {
      // A selection that changed or a token that ended: read the plan again.
      if (e instanceof ApiError && [409, 410].includes(e.status)) setAgain((k) => k + 1);
      setPressError(errorText(e));
    } finally {
      setPressing(null);
    }
  }

  async function stop() {
    if (!running) return;
    try {
      setRunning(await stopBulkPress(running.press_id));
      setPollFails(0);
    } catch (e) {
      setError(errorText(e));
    }
  }

  // The bar at the bottom of the window opens on a selection that no verb
  // takes too, such as loose events on Alerts: it states the count, the
  // controls of the page and Clear.
  const selecting = selection ? selection.count > 0 || !!selection.matching?.active : !empty;
  if (!selecting && !running) return null;

  const plans = new Map((preview?.plans ?? []).map((p) => [p.verb, p]));
  const ackPlan = plans.get('acknowledge');
  const ackOptions = Object.entries(ackPlan?.options ?? {}).filter(
    ([key]) => key !== 'reasons' && !hiddenOptions?.includes(key),
  ) as [
    string,
    PlanOption,
  ][];
  // The total of the label is the count of the server at the preview. The
  // count of the page can be older: a record that a colleague decided would
  // read as a cap.
  const total = preview?.total;
  // The state of each verb button: its label, whether it works, and its
  // sentence. A disabled button states its reason, and a button that works
  // states its effect.
  const buttons = verbs.map((verb) => {
    const plan = plans.get(verb);
    const count = plan ? planCount(plan, verb === 'acknowledge' ? options : {}) : null;
    // A verb that takes nothing shows its plain name, off, with its reason in
    // the hover. The bar read "Acknowledge 0 investigations · 0 alerts"
    // (visual dogfood, NY-17, and decision D-27).
    const label = plan && (count?.items ?? 0) > 0
      ? bulkLabel(
          verb,
          {
            ...plan,
            applies: count?.items ?? 0,
            alerts: count?.alerts ?? null,
            alerts_total: count?.alertsTotal ?? null,
          },
          { byType, total, count: preview?.count },
        )
      : verb[0].toUpperCase() + verb.slice(1);
    const needsReason =
      verb === 'archive'
        ? !archivePick
        : verb === 'dismiss' && ((hasDismissType && !dismissPick) || (mixedDismiss && !leadPick));
    // "Other" with no words gave the line "Reason: Other." on the page.
    const needsWords = verb === 'dismiss' && dismissesInvestigations && dismissPick === 'other' && !note.trim();
    const off = demo || loading || !plan || (count?.items ?? 0) === 0 || needsReason || needsWords;
    const hint = demo
      ? 'The demo changes no record.'
      : !plan
        ? loading
          ? WAIT_HINT
          : 'This verb does not apply to the selection.'
        : (count?.items ?? 0) === 0
          ? NO_ITEM_HINT[verb]
          : needsReason
            ? verb === 'archive'
              ? `Pick a reason to archive. ${bulkEffectLine(verb, plan, byType)}`
              : mixedDismiss
                ? 'Pick a reason for the leads and a reason for the other items.'
                : 'Pick a reason to dismiss.'
            : needsWords
              ? 'Write the reason.'
              : bulkEffectLine(verb, plan, byType);
    const items = count?.items ?? 0;
    // An Acknowledge of nothing can still grow with an option that stands in
    // the bar.
    const grows =
      verb === 'acknowledge' && ackOptions.some(([, extra]) => !optionDisabled(extra) && (extra?.adds_items ?? 0) > 0);
    return { verb, plan, label, off, needsReason, hint, items, takes: items > 0 || grows, alerts: plan?.alerts_known ? (count?.alerts ?? null) : null };
  });
  // A phone hides a verb that takes nothing. Three verbs that are off and
  // their lists took 338 px of a window of 844 px (visual dogfood, WK2-08).
  // This reverses decision D-27 under 640 px only (decision E-07).
  const shown = phone && preview ? buttons.filter((b) => b.takes) : buttons;
  // The line: the verb under the pointer or with the focus, else the first
  // verb that works. A disabled verb states the reason why it is off.
  // The emphasis goes to the first verb that applies to the selection. The
  // filled button was a disabled "Acknowledge 0 campaigns · 0 alerts" beside
  // the outline "Archive 1 campaign" (dogfood round 2, R2-BAR-08).
  const lead = buttons.find((b) => b.plan && planCount(b.plan, b.verb === 'acknowledge' ? options : {}).items > 0)?.verb ?? null;
  // No button is filled when that verb is a Dismiss of investigations. The
  // blue button invited the operator to clear true positives (panel 1.6.2,
  // M1). The emphasis does not move to Archive. A page can ask for no filled
  // verb too (decision D-01).
  const filled = noFilledVerb || (lead === 'dismiss' && dismissesInvestigations) ? null : lead;
  const pointed = focus ? shown.find((b) => b.verb === focus && b.plan) : undefined;
  // While the bar reads the plan again, the line keeps the sentence of the
  // first verb that applies, and the bar keeps its form.
  const shownButton =
    pointed ??
    shown.find((b) => !b.off) ??
    (loading ? shown.find((b) => b.verb === lead && !b.needsReason) : undefined);
  // An Archive that waits for its reason states its true positives in view.
  // The line named the Archive alone while the Dismiss waited too (visual
  // dogfood, NY2-10).
  const waits = demo ? undefined : shown.find((b) => b.verb === 'archive' && b.items > 0 && b.needsReason);
  const dismissWaits = shown.some((b) => b.verb === 'dismiss' && b.items > 0 && b.needsReason);
  const waitLine =
    waits?.plan && dismissWaits ? `${PICK_BOTH_LINE} ${bulkEffectLine('archive', waits.plan, byType)}` : waits?.hint;
  // With no verb left on a phone, the line states why.
  const noneLine = shown.length === 0 && buttons.length > 0 ? buttons.map((b) => b.hint).join(' ') : null;
  const shownLine = shownButton?.hint ?? waitLine ?? noneLine;

  // Each reason stands beside its verb, with a label in view. The Dismiss
  // reason stood after Archive and its reason, and neither select had a
  // visible label (dogfood round 2, R2-BAR-09).
  const reasonClass = 'flex min-w-0 max-w-full items-center gap-1.5 text-meta text-dim';
  const selectClass = 'h-7 min-w-0 max-w-full rounded-control border border-border-input bg-bg px-2 text-meta text-text max-sm:px-1';
  // On a phone a list with no reason has no label beside it: its empty option
  // prints the words of the label, so the list keeps a name in view (decision
  // E-07). A list with a reason keeps the label.
  const listWords = (label: string, canBeEmpty: boolean, value: string) => {
    const inList = phone && canBeEmpty && !value;
    return { label: inList ? null : label, none: inList ? label : PICK_A_REASON };
  };
  const archiveWords = listWords('Archive reason', archiveTps, archivePick);
  const dismissWords = listWords('Dismiss reason', true, dismissPick);
  const leadWords = listWords(LEAD_REASON_LABEL, true, leadPick);
  const archiveSelect = !empty && verbs.includes('archive') && plans.has('archive') && (
    <label className={reasonClass}>
      {archiveWords.label}
      <select
        aria-label="Archive reason"
        data-testid="bulk-archive-reason"
        value={archivePick}
        onChange={(e) => setArchiveReason(e.target.value ? { value: e.target.value, withTps: archiveTps } : null)}
        className={selectClass}
      >
        {archiveTps && <option value="">{archiveWords.none}</option>}
        {ARCHIVE_REASONS.map((r) => (
          <option key={r.value} value={r.value}>
            {r.label}
          </option>
        ))}
      </select>
    </label>
  );
  const dismissSelects = (
    <>
      {!empty && verbs.includes('dismiss') && hasDismissType && plans.has('dismiss') && (
        <label className={reasonClass}>
          {dismissWords.label}
          <select
            aria-label="Dismiss reason"
            data-testid="bulk-dismiss-reason"
            value={dismissPick}
            onChange={(e) => setDismissReason(e.target.value)}
            className={selectClass}
          >
            <option value="">{dismissWords.none}</option>
            {dismissReasons.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </select>
        </label>
      )}
      {!empty && verbs.includes('dismiss') && mixedDismiss && plans.has('dismiss') && leadReasons && (
        <label className={reasonClass}>
          {leadWords.label}
          <select
            aria-label={LEAD_REASON_LABEL}
            data-testid="bulk-dismiss-lead-reason"
            value={leadPick}
            onChange={(e) => setLeadReason(e.target.value)}
            className={selectClass}
          >
            <option value="">{leadWords.none}</option>
            {leadReasons.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </select>
        </label>
      )}
    </>
  );

  const verbControls = (
    <>
      {waitsForPress && (
        <Button data-testid="bulk-count" title={countHint ?? undefined} onClick={() => setCountAsked(true)}>
          {COUNT_ALERTS}
        </Button>
      )}
      {!empty && !waitsForPress && shown.map(({ verb, plan, label, off, hint, alerts }) => (
        // A verb and its reason wrap as one unit. As two items of the row the
        // Dismiss reason stood beside Archive at 900 px, and the Archive
        // reason stood alone on a line at 1280 px (recheck of round 2,
        // RC-CON-08, WALK-09). On a phone the small gap keeps the two on one
        // line (visual dogfood, WK2-08).
        <span
          key={verb}
          data-testid={`bulk-unit-${verb}`}
          className={verb === 'acknowledge' ? 'contents' : 'flex min-w-0 max-w-full flex-wrap items-center gap-2 max-sm:gap-x-1'}
        >
          <Button
            data-testid={`bulk-${verb}`}
            // A long label wraps inside its border (the rule .bar-controls of
            // index.css). On a window of 390 px "Acknowledge 200 of 463
            // investigations · 200 alerts" ran past the window, and the alert
            // count of a write with no undo was cut (dogfood round 2, R2-BAR-02).
            variant={verb === filled ? 'primary' : 'secondary'}
            disabled={off || !!pressing || !!running}
            loading={pressing === verb}
            title={hint}
            onMouseEnter={() => setFocus(verb)}
            onMouseLeave={() => setFocus((f) => (f === verb ? null : f))}
            onFocus={() => setFocus(verb)}
            onBlur={() => setFocus((f) => (f === verb ? null : f))}
            onClick={() => {
              if (!plan) return;
              const go = () => void press(verb, plan);
              if (!askFirst?.(verb, alerts, go)) go();
            }}
          >
            {label}
          </Button>
          {verb === 'dismiss' && dismissSelects}
          {verb === 'archive' && archiveSelect}
        </span>
      ))}
      {!empty && (archivePick === 'other' || dismissPick === 'other' || leadPick === 'other') && (
        <input
          aria-label="Note"
          data-testid="bulk-note"
          value={note}
          maxLength={2000}
          placeholder="Write the reason"
          onChange={(e) => setNote(e.target.value)}
          className="h-7 w-56 max-w-full rounded-control border border-border-input bg-bg px-2 text-meta text-text"
        />
      )}
      {!empty && ackOptions.map(([key, extra]) => {
        const off = optionDisabled(extra);
        return (
          // The label and the sentence of a disabled option stand in one
          // column of text. As two flex items they stood in two narrow
          // columns, five lines high at 390 px (dogfood round 2, R2-BAR-01).
          <label key={key} className="flex min-w-0 max-w-full items-start gap-1.5 text-meta text-dim">
            <input
              type="checkbox"
              className="mt-0.5 flex-none"
              data-testid={`bulk-option-${key}`}
              checked={!off && !!options[key]}
              disabled={!!off}
              title={off ?? undefined}
              onChange={(e) => setOptions((o) => ({ ...o, [key]: e.target.checked }))}
            />
            <span className="min-w-0">
              {key === 'include_weak'
                ? weakOptionLabel(extra?.adds_alerts ?? 0, ackPlan?.alerts_known ?? false)
                : key === 'standing'
                  ? 'Keep acknowledging these rules for 30 days'
                  : key}
              {off && (
                <span data-testid={`bulk-option-${key}-disabled`} className="block text-faint">
                  {off}
                </span>
              )}
            </span>
          </label>
        );
      })}
      {(selection ? selecting : !empty) && extra}
    </>
  );
  const stopButton = running && (
    <Button variant="quiet" data-testid="bulk-stop" onClick={() => void stop()}>
      Stop
    </Button>
  );
  const lineText = demo
    ? 'The demo changes no record.'
    : running
      ? <>
          {resultWords(running)}
          {pollFails >= POLL_FAILS_SHOWN && (
            <span data-testid="bulk-poll-failed" className="text-warn">
              {` ${POLL_FAILED_LINE}`}
            </span>
          )}
        </>
      : waitsForPress
        ? countHint
        : pressError || error
        ? <PressError as="span" text={pressError ?? error} className="text-danger" />
        : shownLine;
  // The line keeps the height of its longest sentence. A hover on a verb
  // changed the sentence, the bar changed its height, and the verb moved away
  // from the pointer: at 900 px a click on "Archive 66 rules" landed on a row
  // of the list (recheck of round 2, RC-CON-01). Each sentence of a verb sits
  // hidden in the same grid cell as the line, as an empty span with the text
  // in a pseudo element, so it adds no text to the page.
  const hints = shown.filter((b) => b.plan).map((b) => b.hint);
  const reserves = [...new Set(waitLine ? [...hints, waitLine] : hints)];
  const line = (
    <div className="stable-stack min-h-4 text-meta text-dim">
      <div data-testid="bulk-line">{lineText}</div>
      {reserves.map((r) => (
        <span key={r} aria-hidden="true" data-reserve={r} />
      ))}
    </div>
  );

  if (!selection) {
    return (
      <div data-testid="bulk-bar" className="flex flex-col gap-1.5">
        <div className="flex flex-wrap items-center gap-2">
          {verbControls}
          {stopButton}
        </div>
        {line}
      </div>
    );
  }

  // The focus leaves the bar for the page before the bar closes.
  const clear = () => {
    focusPageFromBar();
    selection.onClear();
  };
  // Two rows. The first holds the count and each control of a write. The
  // second holds the effect line or the progress line, then Stop and Clear
  // at its right end, so Clear has one place on each page and at each width.
  //
  // The first row has a hanging indent of BAR_GUTTER. The bar opens under
  // the pointer of a tick near the bottom of the window, and the check box
  // of a row sits 39 to 57 px from the left of the page (an event of an
  // open alert group: 61 to 77 px). A verb that wrapped to the left edge of
  // the bar lay on that column, and a second click at the point of the tick
  // wrote with no undo (review of the bar 2026-12-19, finding 1). From
  // 640 px the count hangs into the column. Below 640 px the count starts at
  // the left edge of the controls. Each control starts 88 px or more from the
  // left of the page, on each line and at each width.
  //
  // The line scrolls with the controls, and the fixed row at the bottom
  // holds Stop and Clear only. At 390 px the fixed row held a sentence of
  // nine lines, and a short window showed only Acknowledge and Clear (recheck
  // of round 2, RC-CON-03). From 640 px the fixed row moves up beside the
  // last line of the sentence, and the sentence keeps room for it at its
  // right end, so a wide bar keeps one row for the line and Clear.
  // A selection that no verb takes has no line, and Clear ends the row of
  // the controls. Clear stood alone on a second row of the Hunts bar
  // (RC-CON-10).
  const hasLine = !empty || !!running || demo || !!pressError || !!error;
  const clearButton = selecting && (
    <Button variant="quiet" onClick={clear}>
      Clear
    </Button>
  );
  return (
    <SelectionBarFrame
      testId={testId}
      onEscape={selecting ? (armed ? armed.onCancel : selection.onClear) : undefined}
    >
      <div data-testid="bulk-bar" className="flex flex-col gap-1">
        {/* On a phone the fixed row is the last item of the bar, also after the
            lines of the page, so the shade above it stands over hidden text. */}
        <div data-testid="list-toolbar-selection" className="flex flex-col gap-1 max-sm:contents">
          {(selecting || !empty) && (
            <div data-testid="bulk-bar-controls" className={`bar-controls flex flex-wrap items-center gap-2 ${BAR_GUTTER.row}`}>
              {selecting && <SelectionSummary selection={selection} countClassName={BAR_GUTTER.count} />}
              {verbControls}
              {!hasLine && clearButton && <span className="ml-auto">{clearButton}</span>}
            </div>
          )}
          {hasLine && (
            <div className={`flex min-w-0 items-center sm:min-h-7 ${running ? 'sm:pr-36' : 'sm:pr-20'}`}>
              <div className="min-w-0 flex-1">{line}</div>
            </div>
          )}
          {/* The row of Clear stays at the bottom of a bar that scrolls, so
              Clear takes a click at each height (dogfood round 2, R2-BAR-01).
              On a phone the row covers the lower padding of the bar, where cut
              text showed under Clear (visual dogfood, NY2-02). */}
          {hasLine && (stopButton || clearButton) && (
            <div
              data-testid="bulk-bar-fixed"
              className="bar-fixed max-sm:order-last max-sm:-bottom-2 max-sm:-mb-2 max-sm:pb-2 sticky bottom-0 flex justify-end border-t border-border bg-surface-3 sm:pointer-events-none sm:-mt-8 sm:border-t-0 sm:bg-transparent"
            >
              <span className="pointer-events-auto flex items-center gap-x-3 bg-surface-3">
                {stopButton}
                {clearButton}
              </span>
            </div>
          )}
        </div>
        {selecting && foot}
      </div>
    </SelectionBarFrame>
  );
}
