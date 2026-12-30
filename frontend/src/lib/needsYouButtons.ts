// The buttons of the rows of Needs you, each with one sentence about its press
// (plan 1.7.0-rc2, P-06). The fold "What the buttons do" lists the buttons that
// the page shows. A sentence of the server for a step stays the sentence of
// the server.

import { ACK_RULE_WINDOW, ACK_THIS_ALERT, ACTION_VERB } from '../components/ActionCard';
import { CLOSE_NO_VERDICT_ACTION, PUT_BACK_ACTION, PUT_BACK_TITLE } from '../components/CloseNoVerdict';
import { COUNT_ALERTS } from '../components/BulkBar';
import { OFF_PAGE_WORDS } from '../components/ListToolbar';
import { MARK_HANDLED_ACTION } from '../components/MarkHandled';
import { VERDICT_ASK_ACTION } from '../components/LeadVerdictAsk';
import { PRESS_FOLD_LABEL } from '../components/queue/BulkPressFold';
import type { ButtonHelp } from '../components/queue/ButtonsFold';
import type { Lead, NeedsYouItem } from './api';
import { LEAD_ACTION, REOPEN_UNDO_LABEL, heldByCampaign, huntQueued, leadCampaignWaits, leadState } from './leadState';
import { openCampaignWords, verdictToDecide } from './leadWords';
import { HIDE_RULES, RULE_ALERTS_STAY_OPEN, SHOW_RULES } from './needsYouItems';
import type { StoredUndo } from './sessionReceipts';

const NO_UNDO = 'The write has no undo.';

/** What the button of an investigation row that marks the work writes. */
export const HANDLED_WRITES = 'Stores your name and the time. Nothing goes to Security Onion.';

/** The help of each button that these rows show, in the order of a row. */
export function needsYouButtons(items: readonly NeedsYouItem[], leads: ReadonlyMap<string, Lead>): ButtonHelp[] {
  const out = new Map<string, string>();
  const add = (label: string, does: string) => {
    if (!out.has(label)) out.set(label, does);
  };
  const investigations = items.filter((i) => i.type === 'investigation');
  const actions = investigations.flatMap((i) => i.actions ?? []);
  const has = (type: string) => actions.some((a) => a.type === type);
  const records = items.flatMap((i) => (i.type === 'lead' ? [leads.get(i.id)] : [])).filter((l) => l !== undefined);
  const free = records.filter((l) => !heldByCampaign(l));
  const inState = (...states: string[]) => free.filter((l) => states.includes(leadState(l)));

  if (has('escalate')) {
    add(
      ACTION_VERB.escalate,
      `Opens one Security Onion case for the alerts of the rule on these machines. soc-ai asks first, and the question states the alerts. ${NO_UNDO}`,
    );
  }
  if (has('ack')) {
    add(ACK_THIS_ALERT, `Acknowledges the one alert of the investigation in Security Onion. ${NO_UNDO}`);
    add('Acknowledge rule', `${ACK_RULE_WINDOW} The button states their count. ${NO_UNDO}`);
  }
  if (has('comment')) {
    add(ACTION_VERB.comment, `Adds a comment to a Security Onion case. soc-ai asks first, and the question shows the text. ${NO_UNDO}`);
  }
  if (investigations.some((i) => i.canMarkHandled)) add(MARK_HANDLED_ACTION, HANDLED_WRITES);
  // The step of a row with no write of its own opens a page.
  const step = (i: NeedsYouItem) => {
    if (i.action) add(i.action.label, `Opens the page of the item. ${i.action.writes}`);
  };
  investigations.filter((i) => (i.actions ?? []).length === 0 && !i.canMarkHandled).forEach(step);
  items.filter((i) => i.type === 'campaign').forEach(step);
  const asks = inState('hunted').filter((l) => verdictToDecide(l) !== null);
  if (asks.length > 0) {
    add(VERDICT_ASK_ACTION.close, 'Closes the lead on the verdict of its investigation. You can open the lead again.');
    add(VERDICT_ASK_ACTION.keep, 'Keeps the lead open. The question does not show again for this investigation.');
    add(VERDICT_ASK_ACTION.view, 'Opens the investigation of the lead.');
  }
  if (inState('new', 'fleet_condition').some((l) => !huntQueued(l))) add(LEAD_ACTION.hunt, 'Starts a hunt on the lead and opens it.');
  if (inState('new').some(huntQueued)) add(LEAD_ACTION.huntNow, 'Starts the hunt now. The lead does not wait for the automatic hunt.');
  if (inState('hunted').length > 0) {
    add(LEAD_ACTION.huntAgain, 'Asks first, then starts one more hunt on the lead.');
    add(LEAD_ACTION.readHunt, 'Opens the hunt of the lead.');
  }
  if (inState('in_progress').length > 0) add(LEAD_ACTION.viewHunt, 'Opens the hunt that is in progress.');
  for (const l of records) {
    if (!heldByCampaign(l) || !leadCampaignWaits(l) || !l.campaign) continue;
    add(openCampaignWords(l.campaign), 'Opens the campaign that holds the lead. The decision on the campaign decides the lead.');
  }
  const dismiss = [
    actions.length > 0 && 'On an investigation, it closes the recommended action. The verdict stays, and no case opens.',
    inState('new', 'fleet_condition', 'hunted').length > 0 && 'On a lead, it asks for a reason and closes the lead.',
  ].filter(Boolean);
  if (dismiss.length > 0) add(LEAD_ACTION.dismiss, `${dismiss.join(' ')} You can undo it.`);
  if (investigations.some((i) => i.canCloseNoVerdict)) {
    add(
      CLOSE_NO_VERDICT_ACTION,
      'Asks for a reason, then takes the investigation out of Needs you. The verdict stays, and you can put the investigation back.',
    );
  }
  if (investigations.length > 0) {
    add('Show the evidence', 'Opens the full reason, the cited records, and the open questions under the row.');
  }
  if (items.some((i) => i.type === 'campaign' || i.type === 'lead')) {
    add('Show the full reason', 'Opens the facts that the row does not hold.');
  }
  const rules = items.filter((i) => i.type === 'rule');
  if (rules.length > 0) {
    add('Acknowledge', `On a rule, it acknowledges the alerts of its open false positives in Security Onion. The button states their count. ${NO_UNDO}`);
    rules.forEach(step);
  }
  items.filter((i) => i.type === 'alerts').forEach(step);
  return [...out].map(([label, does]) => ({ label, does }));
}

/** The places of the buttons that are on no row. */
export const ON_BANNER = 'On the line of the failed automatic acknowledges';
export const ON_OLDER = 'On the line of the older items';
export const ON_RULES = 'On the line of the rules';
export const IN_BAR = 'In the bar of a selection';
export const ON_RECEIPT = 'On the line of a decision';
export const ON_PRESS = `Under "${PRESS_FOLD_LABEL}"`;
/** The undo of a Dismiss. */
export const UNDO_DISMISSAL = 'Undo the dismissal';

/** The help of the buttons that the page shows out of the rows. The bar opens
 *  with a selection, so its buttons are in the list while a row has a box. A
 *  label with a count stands here without the count. */
export function needsYouPageButtons({
  older = null,
  rules = null,
  banner,
  countFirst = false,
  selectable,
  selectAll = false,
  offPage = false,
  undos,
  pressUndo = false,
}: {
  /** The label of the button on the line of the older items, "Show them.". Null
   *  when the page has no such line. */
  older?: string | null;
  /** The rules are closed or open, and a button changes that. Null when the
   *  page has no such button. */
  rules?: 'closed' | 'open' | null;
  /** The banner of the failed automatic acknowledges is on the page. */
  banner: boolean;
  /** The banner of a demo counts its alerts at a press. */
  countFirst?: boolean;
  /** The rows that have a box. */
  selectable: readonly Pick<NeedsYouItem, 'type'>[];
  /** The bar offers to select the whole list. */
  selectAll?: boolean;
  /** The selection holds rows that the page does not show. */
  offPage?: boolean;
  /** The undo of each receipt on the page. */
  undos: readonly (StoredUndo | null | undefined)[];
  /** A press of the last 7 days offers Undo. */
  pressUndo?: boolean;
}): ButtonHelp[] {
  const out: ButtonHelp[] = [];
  const stop = 'Shows while a press works in the background. It ends the press after the write in progress.';
  if (older) {
    out.push({
      where: ON_OLDER,
      label: older,
      does: 'Sets the time filter to the items older than 30 days. It changes no item.',
    });
  }
  if (rules) {
    out.push(
      rules === 'closed'
        ? { where: ON_RULES, label: SHOW_RULES, does: 'Opens the rows of the rules on this page. It changes no rule.' }
        : { where: ON_RULES, label: HIDE_RULES, does: 'Closes the rows of the rules on this page. It changes no rule.' },
    );
  }
  if (banner) {
    if (countFirst) {
      out.push({ where: ON_BANNER, label: COUNT_ALERTS, does: 'Counts the alerts of the line. It acknowledges no alert.' });
    }
    out.push({
      where: ON_BANNER,
      label: 'Acknowledge',
      does: `Acknowledges the alerts of each rule of the line in Security Onion. The button states their count. ${NO_UNDO}`,
    });
    out.push({ where: ON_BANNER, label: 'Stop', does: stop });
  }
  if (selectable.length > 0) {
    const rules = selectable.some((i) => i.type === 'rule') ? ` ${RULE_ALERTS_STAY_OPEN}` : '';
    const undo = `You can undo it under "${PRESS_FOLD_LABEL}".`;
    if (selectAll) {
      out.push({
        where: IN_BAR,
        label: 'Select all',
        does: 'Selects each item of the list, also an item that the page does not show. The button states their count. The alert groups stay out.',
      });
    }
    if (offPage) {
      out.push({ where: IN_BAR, label: OFF_PAGE_WORDS, does: 'Takes the rows that the page does not show out of the selection.' });
    }
    out.push(
      {
        where: IN_BAR,
        label: 'Acknowledge',
        does: `Acknowledges the alerts of the selected items in Security Onion. The button states their count. ${NO_UNDO}`,
      },
      {
        where: IN_BAR,
        label: 'Dismiss',
        does: `Asks for a reason, then takes the selected items out of Needs you. ${undo}${rules}`,
      },
      {
        where: IN_BAR,
        label: 'Archive',
        does: `Takes the selected items out of the default lists and out of Needs you. A true positive needs a reason. ${undo}`,
      },
      { where: IN_BAR, label: 'Stop', does: stop },
      { where: IN_BAR, label: 'Clear', does: 'Clears the selection. It changes no item.' },
    );
  }
  const has = (...kinds: StoredUndo['kind'][]) => undos.some((u) => u && kinds.includes(u.kind));
  if (has('restore')) {
    out.push({ where: ON_RECEIPT, label: UNDO_DISMISSAL, does: 'Puts the recommended action back. It waits on you again.' });
  }
  if (has('put-back', 'handled')) out.push({ where: ON_RECEIPT, label: PUT_BACK_ACTION, does: PUT_BACK_TITLE });
  if (has('reopen-lead')) {
    out.push({ where: ON_RECEIPT, label: REOPEN_UNDO_LABEL, does: 'Opens the lead again. It waits on you again.' });
  }
  if (pressUndo) {
    out.push({ where: ON_PRESS, label: 'Undo', does: 'Takes back the Dismiss or the Archive of the line. An Acknowledge has no undo.' });
  }
  return out;
}
