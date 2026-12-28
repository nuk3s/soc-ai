import { Link, useLocation } from 'react-router-dom';
import type { CampaignPairEvents, CampaignParty, CampaignRuleEvents } from '../../lib/api';
import {
  NOT_A_PARTY_TITLE,
  NOT_JUDGED,
  RULE_ALERTS_TITLE,
  machineKeyWords,
  outsideMachines,
  outsideWords,
  unlistedRulesWords,
} from '../../lib/campaignWords';
import { fromCampaignState, machineHref } from '../../lib/hostsList';
import { plural } from '../../lib/plural';
import { localInput } from '../../lib/timeRange';

import { VerdictPill } from '../Badges';
import { selectionHoldsPair, type CampaignSelection } from './selection';
import { PartyLink } from './shared';
import { SidewaysScroll } from '../ui/SidewaysScroll';
import { UtcTime } from '../UtcTime';
import { Button } from '../ui/Button';

const TH = 'px-2.5 py-2 text-left font-semibold';
const MINUTE_MS = 60_000;

/** The Alerts page on one rule over the period of the campaign (CB5): the
 *  custom window from the first event to the last activity, rounded out to
 *  the minute, with the acknowledged alerts in. The Alerts page reads the
 *  rule as an OQL clause on the field that names it: a Zeek notice has its
 *  name in `notice.note`. A rule name with a quote or a backslash cannot sit
 *  in the quoted clause, so that row gets no link. */
export function ruleAlertsHref(
  rule: string,
  from: string,
  to: string,
  field: CampaignRuleEvents['nameField'] = 'rule.name',
): string | null {
  const lo = Date.parse(from);
  const hi = Date.parse(to);
  if (!Number.isFinite(lo) || !Number.isFinite(hi) || !rule.trim() || /["\\]/.test(rule)) return null;
  const p = new URLSearchParams();
  p.set('range', 'custom');
  p.set('from', localInput(Math.floor(lo / MINUTE_MS) * MINUTE_MS));
  p.set('to', localInput(Math.ceil(hi / MINUTE_MS) * MINUTE_MS));
  p.set('hide_acked', 'false');
  p.set('q', `${field}:"${rule}"`);
  return `/alerts?${p}`;
}

/** One row of the Alerts table: one rule between two machines. */
export interface AlertRow {
  key: string;
  pair: CampaignPairEvents;
  rule: CampaignRuleEvents;
}

/** The rules of each pair, the confirmed rules first, then the most alerts. */
export function alertRows(pairs: readonly CampaignPairEvents[]): AlertRow[] {
  const rows: AlertRow[] = [];
  for (const pair of pairs) {
    for (const rule of pair.rules ?? []) {
      rows.push({ key: `${pair.source}|${pair.target}|${rule.name}`, pair, rule });
    }
  }
  const confirmed = (r: AlertRow) => (r.rule.verdict === 'true_positive' ? 0 : 1);
  return rows.sort(
    (a, b) =>
      confirmed(a) - confirmed(b) ||
      b.rule.alerts - a.rule.alerts ||
      a.rule.name.localeCompare(b.rule.name) ||
      a.key.localeCompare(b.key),
  );
}

/** The distinct rule names over all pairs: the count of the Alerts fold. */
export function distinctRules(pairs: readonly CampaignPairEvents[]): number {
  return new Set(pairs.flatMap((p) => (p.rules ?? []).map((r) => r.name))).size;
}

const nameKey = (name: string) => name.trim().split(/\s+/).join(' ');

/** The distinct rules with a verdict whose investigation is in no list of the
 *  page. `listed` holds the names of the listed investigations. The
 *  investigation of a confirmed rule is always one of them, and a finding has
 *  a name of its own, so a confirmed rule does not count. */
export function unlistedRules(pairs: readonly CampaignPairEvents[], listed: readonly string[]): number {
  const known = new Set(listed.map(nameKey));
  const rules = pairs.flatMap((p) => p.rules ?? []);
  for (const r of rules) if (r.verdict === 'true_positive') known.add(nameKey(r.name));
  const judged = rules.filter((r) => r.verdict === 'false_positive' || r.verdict === 'needs_more_info');
  return new Set(judged.map((r) => nameKey(r.name)).filter((n) => !known.has(n))).size;
}

/** The alert events between the machines of the campaign, one row for each
 *  rule of each pair: the rules that soc-ai confirmed, then the rules that it
 *  judged otherwise or did not judge. The verdict cell states which.
 *
 *  A machine or an arrow picked on the attack graph shows only its rows,
 *  under a line that names it and a button that clears it. A mark of the
 *  timeline filters the Investigations table, and this table shows all rows. */
export function CampaignAlerts({
  pairs,
  parties,
  selection = null,
  onClearSelection,
  period,
  readAt = null,
  listed,
}: {
  pairs: CampaignPairEvents[];
  parties: CampaignParty[];
  selection?: CampaignSelection | null;
  onClearSelection?: () => void;
  /** The period of the campaign: each rule links to the Alerts page over it. */
  period?: { from: string; to: string };
  /** The time of the grid read: the note on a machine that is no party
   *  states it. */
  readAt?: string | null;
  /** The names of the investigations in the lists of the page. With none, the
   *  table states no rule whose investigation is in no list. */
  listed?: readonly string[];
}) {
  const location = useLocation();
  const rows = alertRows(pairs);
  if (rows.length === 0) return null;
  const filter = selection && selection.kind !== 'runs' ? selection : null;
  const shown = filter ? rows.filter((r) => selectionHoldsPair(filter, r.pair)) : rows;
  const sum = (list: AlertRow[]) => list.reduce((n, r) => n + r.rule.alerts, 0);
  const partyOf = new Map(parties.map((p) => [p.machineKey, p]));
  // A row between two parties. With none, each row goes outside the
  // parties, and the sentence above the table states it once.
  const partyInTable = shown.some((r) => partyOf.has(r.pair.source) && partyOf.has(r.pair.target));

  // A machine that is no party links to its host page like a party, and
  // carries a dim mark. The key "ip:10.99.0.50" showed raw in mono, with no
  // link, beside a linked FROM cell (review 2026-12-06, objects-f8).
  const machine = (key: string) => {
    const p = partyOf.get(key);
    if (p) return <PartyLink party={p} />;
    return (
      <span data-testid="alert-outside-machine" className="inline-flex flex-col">
        <Link
          to={machineHref(key)}
          state={fromCampaignState(location.pathname, location.search)}
          title={NOT_A_PARTY_TITLE}
          className="break-words text-accent hover:underline"
        >
          {machineKeyWords(key)}
        </Link>
        {/* The mark shows only when the table also holds a row between two
            parties. Else the sentence above the table states it once. The
            mark stood under each of 17 rows (walk 3, objects-x13). */}
        {partyInTable && <span className="text-meta text-dim">Not a party</span>}
      </span>
    );
  };
  const unlisted = listed ? unlistedRulesWords(unlistedRules(pairs, listed)) : '';
  const outside = outsideWords(outsideMachines(pairs, partyOf.keys()), readAt);

  return (
    <>
      {outside && (
        <p
          data-testid="alerts-outside"
          className="max-w-[80ch] break-words border-b border-border-faint px-4 py-2 text-body text-dim"
        >
          {outside}
        </p>
      )}
      {unlisted && (
        <div data-testid="alerts-unlisted" className="border-b border-border-faint px-4 py-2 text-body text-dim">
          <p className="max-w-[80ch] break-words">{unlisted}</p>
        </div>
      )}
      {filter && (
        <div
          data-testid="alerts-selection"
          className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-border-faint bg-accent/5 px-4 py-2 text-body text-text-2"
        >
          <span className="break-words">
            {`Showing ${sum(shown).toLocaleString()} of ${plural(sum(rows), 'alert')}: ${filter.label}.`}
          </span>
          {onClearSelection && (
            <Button onClick={onClearSelection}>Show all alerts</Button>
          )}
        </div>
      )}
      <SidewaysScroll label="Alerts">
        <table data-testid="campaign-alerts" className="w-full text-body">
          <thead className="label-caps border-b border-border bg-surface-2">
            <tr>
              <th scope="col" className="px-4 py-2 text-left font-semibold">
                Rule
              </th>
              <th scope="col" className="px-2.5 py-2 text-right font-semibold">
                Alerts
              </th>
              <th scope="col" className={TH}>
                From
              </th>
              <th scope="col" className={TH}>
                To
              </th>
              {/* The first and the last alert in one cell, one time on each
                  line: two columns ran the table past the panel at 1100 px
                  (review 2026-12-05, objects-19). */}
              <th scope="col" className={TH}>
                First and last
              </th>
              <th scope="col" className="px-4 py-2 text-left font-semibold">
                Verdict
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr
                key={r.key}
                data-testid="alert-row"
                data-rule={r.rule.name}
                data-verdict={r.rule.verdict}
                className="border-b border-border-faint align-top last:border-b-0"
              >
                <td className="min-w-[14rem] break-words px-4 py-2.5 text-text">
                  <RuleName name={r.rule.name} field={r.rule.nameField} period={period} />
                </td>
                <td className="px-2.5 py-2.5 text-right font-mono tabular-nums text-text-2">
                  {r.rule.alerts.toLocaleString()}
                </td>
                <td className="px-2.5 py-2.5">{machine(r.pair.source)}</td>
                <td className="px-2.5 py-2.5">{machine(r.pair.target)}</td>
                <td className="whitespace-nowrap px-2.5 py-2.5 font-mono text-meta text-text-2">
                  <UtcTime className="block" iso={r.rule.firstAt} seconds={false} />
                  <UtcTime className="block text-dim" iso={r.rule.lastAt} seconds={false} />
                </td>
                <td data-testid="alert-verdict" className="px-4 py-2.5">
                  <RuleVerdict verdict={r.rule.verdict} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </SidewaysScroll>
    </>
  );
}

/** The name of a rule, as a link to the Alerts page over the period of the
 *  campaign when one can name it. */
function RuleName({
  name,
  field,
  period,
}: {
  name: string;
  field?: CampaignRuleEvents['nameField'];
  period?: { from: string; to: string };
}) {
  const href = period ? ruleAlertsHref(name, period.from, period.to, field) : null;
  if (!href) return <>{name}</>;
  return (
    <Link data-testid="alert-rule-link" to={href} title={RULE_ALERTS_TITLE} className="text-accent hover:underline">
      {name}
    </Link>
  );
}

/** The verdict of a rule: the pill of the three verdicts, or the dim words of
 *  a rule that no investigation judged. */
function RuleVerdict({ verdict }: { verdict: CampaignRuleEvents['verdict'] }) {
  if (verdict === 'true_positive' || verdict === 'false_positive' || verdict === 'needs_more_info') {
    return <VerdictPill verdict={verdict} showConf={false} />;
  }
  return <span className="text-dim">{NOT_JUDGED}</span>;
}
