import type { AutoTriageStatus } from './api';

/** The newest alerts of one rule that the plan of a sweep reads
 *  (EVENTS_PER_RULE in soc_ai/webui/autotriage.py). */
export const EVENTS_PER_RULE = 20;

const n = (v: number) => v.toLocaleString('en-US');

/** The alerts that the rule prior decided, apart from the investigated ones.
 *  They are in the total of the batch and in no other count (panel 1.6.2, M3). */
export function priorCoveredSentences(s: Pick<AutoTriageStatus, 'prior_covered'>): string[] {
  const covered = s.prior_covered ?? 0;
  return covered > 0
    ? [`Earlier verdicts of their rule gave ${n(covered)} ${covered === 1 ? 'alert' : 'alerts'} a verdict with no model.`]
    : [];
}

/** True while a batch reads the alerts and has no numbers of its own. The
 *  server keeps the counts and the finish of the batch before it until the plan
 *  is ready (`claim` and `reset` in soc_ai/webui/autotriage.py). The first batch
 *  after a start of soc-ai has no counts at all. */
export function batchPlans(s: Pick<AutoTriageStatus, 'active' | 'finished_at' | 'total' | 'skipped'>): boolean {
  return s.active && (!!s.finished_at || s.total + s.skipped === 0);
}

/** The words of a batch that still plans. The Status row uses the same ones. */
export const BATCH_PLANS = 'It reads the alerts.';

/** The finish of the last batch that ended. An older server sends no
 *  `last_finished_at`. */
export function lastFinishOf(s: Pick<AutoTriageStatus, 'finished_at' | 'last_finished_at'>): string | null {
  return s.finished_at ?? s.last_finished_at ?? null;
}

/** True when the counts of both statuses belong to one batch. An older server
 *  sends no id, and the finish alone then tells the batches apart. */
export function sameBatch(a: Pick<AutoTriageStatus, 'batch_id'>, b: Pick<AutoTriageStatus, 'batch_id'>): boolean {
  return (a.batch_id ?? null) === (b.batch_id ?? null);
}

/** The counts of `end` with the plan of `own`, for two statuses of one batch.
 *  The next plan writes its own skip reasons, grid faults and left-out counts
 *  before `reset` replaces the counts of this batch. */
export function withPlanOf(end: AutoTriageStatus, own: AutoTriageStatus): AutoTriageStatus {
  return {
    ...end,
    skipped_reasons: own.skipped_reasons,
    degraded: own.degraded,
    grid_errors: own.grid_errors,
    events_not_read: own.events_not_read,
    pairs_over_cap: own.pairs_over_cap,
  };
}

/** The alerts of the total that the batch finished. A skipped alert is in no
 *  total: with it the band read "49/25 investigated" (panel 1.6.2, M3). */
export function processedOf(s: Pick<AutoTriageStatus, 'hunted' | 'failed' | 'prior_covered'>): number {
  return s.hunted + s.failed + (s.prior_covered ?? 0);
}

/** The counts that stand beside the count of the total. */
export function apartCounts(s: Pick<AutoTriageStatus, 'skipped' | 'prior_covered'>): string[] {
  const out: string[] = [];
  if (s.prior_covered) out.push(`${n(s.prior_covered)} from earlier verdicts`);
  if (s.skipped) out.push(`${n(s.skipped)} skipped`);
  return out;
}

/** What the plan of a sweep left out, in sentences (review 3, Q11).
 *
 *  The words name no plan and no alert pair (dogfood of 1.6.2, SS-23). They do
 *  not say that soc-ai did not investigate the alerts: an earlier sweep can
 *  have investigated them.
 *
 *  The plan reads the newest 20 alerts of each rule, so a burst over many
 *  machines past those 20 got no investigation, and nothing said so. The cap
 *  of one sweep also cut pairs with no word on the status. An older server
 *  sends neither count, and the list is then empty. */
export function sweepLeftOutSentences(s: Pick<AutoTriageStatus, 'events_not_read' | 'pairs_over_cap'>): string[] {
  const out: string[] = [];
  const unread = s.events_not_read ?? 0;
  if (unread > 0) {
    out.push(
      `This sweep left out ${n(unread)} older ${unread === 1 ? 'alert' : 'alerts'} of these rules. ` +
        `A sweep reads the newest ${EVENTS_PER_RULE} alerts of each rule.`,
    );
  }
  const cut = s.pairs_over_cap ?? 0;
  if (cut > 0) {
    out.push(
      cut === 1
        ? 'The limit of one sweep left out 1 alert. The next sweep can take it.'
        : `The limit of one sweep left out ${n(cut)} alerts, one for each rule and pair of machines. The next sweep can take them.`,
    );
  }
  return out;
}
