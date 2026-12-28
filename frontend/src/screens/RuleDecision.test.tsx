// The page "Rule decision" (round 3, RC2). Graphical first: one bar chart of
// the events for each UTC day with the two groups stacked, then the machines,
// then the two groups with their hold reasons and their samples.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RuleDecision } from './RuleDecision';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getRuleDecision: vi.fn() };
});
import { ApiError, getRuleDecision } from '../lib/api';
import { forbiddenWords } from '../test/analystWords';
import { RULE_KEY, ruleDetail } from '../test/ruleDecision';

function mount(key = RULE_KEY) {
  return render(
    <MemoryRouter initialEntries={[`/needs-you/rule/${key}`]}>
      <Routes>
        <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
      </Routes>
    </MemoryRouter>,
  );
}

const before = (a: Element, b: Element) =>
  (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;

beforeEach(() => {
  vi.mocked(getRuleDecision).mockReset().mockResolvedValue(ruleDetail());
});

describe('RuleDecision', () => {
  it('reads the rule of the key and states the count of each group', async () => {
    mount();
    expect(await screen.findByTestId('rule-name')).toHaveTextContent('ET POLICY Example TLS client');
    expect(getRuleDecision).toHaveBeenCalledWith(RULE_KEY);
    expect(screen.getByTestId('rule-summary')).toHaveTextContent(
      '471 open false positives of this rule: 470 with checked evidence, 1 with weak evidence.',
    );
    expect(screen.getByTestId('rule-open-alerts')).toHaveTextContent('The grid holds 1,204 open alerts of this rule.');
  });

  it('leads with the chart, then the machines, then the two groups', async () => {
    mount();
    const chart = await screen.findByTestId('rule-day-bars');
    const machines = screen.getByTestId('rule-machines');
    const confident = screen.getByTestId('rule-group-confident');
    const weak = screen.getByTestId('rule-group-weak');
    expect(before(chart, machines)).toBe(true);
    expect(before(machines, confident)).toBe(true);
    expect(before(confident, weak)).toBe(true);
  });

  it('draws one bar for each UTC day with the two groups stacked, and a gap day with no bar', async () => {
    mount();
    const days = await screen.findAllByTestId('rule-day');
    expect(days.map((d) => d.getAttribute('data-day'))).toEqual([
      '2026-11-10',
      '2026-11-11',
      '2026-11-12',
      '2026-11-13',
      '2026-11-14',
    ]);
    const gap = days[1];
    expect(gap.querySelector('[data-testid="rule-day-confident"]')).toBeNull();
    expect(gap.querySelector('[data-testid="rule-day-weak"]')).toBeNull();
    const mixed = days[3];
    const base = mixed.querySelector('[data-testid="rule-day-confident"]')!;
    const top = mixed.querySelector('[data-testid="rule-day-weak"]')!;
    // The weak part sits on top of the confident part.
    expect(Number(top.getAttribute('y')) + Number(top.getAttribute('height'))).toBeCloseTo(Number(base.getAttribute('y')));
    expect(within(mixed).getByRole('img')).toHaveAttribute(
      'aria-label',
      '2026-11-13 UTC: 151 investigations, 150 with checked evidence, 1 with weak evidence.',
    );
    // The keyboard reaches each bar, and the tooltip states its day.
    fireEvent.focus(within(mixed).getByRole('img'));
    expect(await screen.findByTestId('rule-day-tip')).toHaveTextContent('2026-11-13 UTC: 151 investigations');
    expect(screen.getByTestId('rule-day-legend')).toHaveTextContent('Checked evidence 470');
    expect(screen.getByTestId('rule-day-legend')).toHaveTextContent('Weak evidence 1');
  });

  it('lists the machines with their role and their count', async () => {
    mount();
    const rows = await screen.findAllByTestId('rule-machine');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveAttribute('data-role', 'source');
    expect(rows[0]).toHaveTextContent('Source');
    expect(rows[0]).toHaveTextContent('ws-1');
    expect(rows[0]).toHaveTextContent('192.0.2.10');
    expect(within(rows[1]).getByTestId('rule-machine-count')).toHaveTextContent('471 investigations');
    expect(within(rows[1]).getByRole('link', { name: 'web-1' })).toHaveAttribute('href', '/hosts/198.51.100.7');
  });

  it('states the hold reasons of each group with counts and shows its samples', async () => {
    mount();
    const confident = await screen.findByTestId('rule-group-confident');
    expect(within(confident).getByTestId('rule-group-confident-count')).toHaveTextContent('470');
    const reasons = within(confident).getAllByTestId('rule-reason');
    expect(reasons.map((r) => r.textContent)).toEqual([
      'The rule is high stakes468 investigations',
      'The automatic acknowledge failed2 investigations',
    ]);
    expect(confident).toHaveTextContent('4 source machines and 2 destination machines.');
    const samples = within(confident).getAllByTestId('rule-sample');
    expect(samples).toHaveLength(2);
    const first = samples[0];
    expect(within(first).getByTestId('rule-sample-time')).toHaveTextContent('2026-11-14 09:00 UTC');
    expect(within(first).getByTestId('rule-sample-machines')).toHaveTextContent('192.0.2.10');
    expect(within(first).getByTestId('rule-sample-machines')).toHaveTextContent('198.51.100.7');
    expect(first).toHaveTextContent('0.86');
    expect(within(first).getByTestId('rule-sample-summary')).toHaveTextContent(
      'The client fetched a known update file from the vendor host.',
    );
    expect(within(first).getByTestId('rule-sample-reason')).toHaveTextContent('Held: The rule is high stakes.');
    expect(within(first).getByRole('link', { name: /Open the investigation/ })).toHaveAttribute(
      'href',
      '/investigation/inv-a',
    );
    const weak = screen.getByTestId('rule-group-weak');
    expect(within(weak).getAllByTestId('rule-sample')).toHaveLength(1);
    expect(within(weak).getByTestId('rule-reason')).toHaveTextContent('The confidence is under the limit');
  });

  it('states a group with no open false positive', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ weak: { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null } }),
    );
    mount();
    const weak = await screen.findByTestId('rule-group-weak');
    expect(weak).toHaveTextContent('No open false positive of this rule has weak evidence.');
  });

  // Pilot item 3: a false positive on a machine with a confirmed infection
  // gave no warning, because the page read the true positives of this rule.
  it('warns above the decision when a true positive of another rule stands on a machine', async () => {
    const threat = {
      machine: '192.0.2.10',
      name: 'ws-1',
      address: '192.0.2.10',
      role: 'workstation',
      ruleName: 'ET MALWARE Example RAT CnC Checkin',
      investigationId: 'inv-rat',
      eventAt: '2026-11-13T08:00:00Z',
    };
    const second = { ...threat, ruleName: 'ET MALWARE Example Beacon', investigationId: 'inv-beacon' };
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ machineThreats: [threat, second], machineThreatMachines: 1 }),
    );
    mount();
    const box = await screen.findByTestId('rule-machine-threats');
    expect(box).toHaveTextContent(
      'True positives of other rules stand on 1 of these machines. Read them before you acknowledge.',
    );
    const rows = within(box).getAllByTestId('rule-machine-threat');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('ws-1 (workstation) 192.0.2.10: ET MALWARE Example RAT CnC Checkin');
    expect(within(rows[0]).getByRole('link', { name: /Open the investigation/ })).toHaveAttribute(
      'href',
      '/investigation/inv-rat',
    );
    expect(before(box, screen.getByTestId('rule-decision-section'))).toBe(true);
    // The list is whole, so no line states a bound.
    expect(screen.queryByTestId('rule-machine-threats-bound')).toBeNull();
    // The warning names no true positive of this rule.
    expect(screen.queryByTestId('rule-true-positives')).toBeNull();
  });

  it('states the bound of the list when the server left rows out', async () => {
    const machineThreats = Array.from({ length: 10 }, (_, n) => ({
      machine: `192.0.2.${n}`,
      name: null,
      address: `192.0.2.${n}`,
      role: null,
      ruleName: 'ET MALWARE Example',
      investigationId: `i-${n}`,
      eventAt: null,
    }));
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ machineThreats, machineThreatMachines: 12, machineThreatTotal: 14 }),
    );
    mount();
    expect(await screen.findByTestId('rule-machine-threats-bound')).toHaveTextContent(
      'The list shows the newest 10 of 14.',
    );
  });

  it('states one true positive in the singular, and nothing with no match', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        machineThreats: [
          { machine: 'ws-2', name: 'ws-2', address: null, role: null, ruleName: 'ET MALWARE Example', investigationId: 'i', eventAt: null },
        ],
        machineThreatMachines: 1,
      }),
    );
    const { unmount } = mount();
    expect(await screen.findByTestId('rule-machine-threats')).toHaveTextContent(
      'A true positive of another rule stands on 1 of these machines. Read it before you acknowledge.',
    );
    unmount();
    // NEGATIVE CONTROL: an empty answer and an older server give no warning.
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ machineThreats: [], machineThreatMachines: 0 }));
    mount();
    await screen.findByTestId('rule-name');
    expect(screen.queryByTestId('rule-machine-threats')).toBeNull();
  });

  it('states a true positive of the rule at the top in the danger color with the link', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ truePositives: [{ id: 'inv-tp', eventAt: '2026-11-09T22:00:00Z', title: 'ET POLICY Example TLS client' }] }),
    );
    mount();
    const alarm = await screen.findByTestId('rule-true-positives');
    expect(alarm).toHaveTextContent('This rule also holds 1 true positive verdict. Read it before a decision.');
    // The brief of the page takes the red rail of a threat.
    expect(screen.getByTestId('rule-brief')).toHaveAttribute('data-tone', 'threat');
    expect(within(alarm).getByRole('link', { name: /Open the investigation/ })).toHaveAttribute(
      'href',
      '/investigation/inv-tp',
    );
    expect(before(alarm, screen.getByTestId('rule-day-bars'))).toBe(true);
  });

  // Review D6: a rule with a true positive and no open false positive
  // showed a False positive pill, an empty section of open false positives,
  // an empty machine panel and two empty groups. The page leads with the
  // alarm of the true positive.
  it('leads with the true positive and leaves out the empty parts when no false positive is open', async () => {
    const none = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        confident: none,
        weak: none,
        machines: [],
        samples: [],
        histogram: [],
        truePositives: [{ id: 'inv-tp', eventAt: '2026-11-09T22:00:00Z', title: 'ET POLICY Example TLS client' }],
      } as never),
    );
    mount();
    await screen.findByTestId('rule-true-positives');
    const brief = screen.getByTestId('rule-brief');
    expect(within(brief).queryByText('False positive')).toBeNull();
    expect(within(brief).queryByText('Open false positives')).toBeNull();
    expect(screen.queryByTestId('rule-summary')).toBeNull();
    expect(screen.queryByText('Machines')).toBeNull();
    expect(screen.queryByTestId('rule-group-confident')).toBeNull();
    expect(screen.queryByTestId('rule-group-weak')).toBeNull();
    // The chart keeps the day mark of the true positive.
    expect(screen.getByTestId('rule-day-bars')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: keeps the pill and the open false positives beside a true positive', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ truePositives: [{ id: 'inv-tp', eventAt: '2026-11-09T22:00:00Z', title: 'ET POLICY Example TLS client' }] }),
    );
    mount();
    await screen.findByTestId('rule-true-positives');
    const brief = screen.getByTestId('rule-brief');
    expect(within(brief).getByText('False positive')).toBeInTheDocument();
    expect(screen.getByTestId('rule-summary')).toBeInTheDocument();
    expect(screen.getByTestId('rule-group-confident')).toBeInTheDocument();
  });

  // NEGATIVE CONTROL: no true positive, no alarm.
  it('shows no alarm for a rule with no true positive', async () => {
    mount();
    await screen.findByTestId('rule-day-bars');
    expect(screen.queryByTestId('rule-true-positives')).toBeNull();
  });

  it('states the read time of the grid when the grid did not answer', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ gridAnswered: false, openAlerts: null }));
    mount();
    expect(await screen.findByTestId('rule-grid-read')).toHaveTextContent(
      'The grid did not answer. The counts are from the read of 2026-11-14 11:58 UTC.',
    );
    expect(screen.queryByTestId('rule-open-alerts')).toBeNull();
  });

  it('states that soc-ai did not read the grid yet', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ readAt: null }));
    mount();
    expect(await screen.findByTestId('rule-grid-read')).toHaveTextContent(
      'soc-ai did not read the grid for these alerts yet. Each alert counts as open.',
    );
  });

  // Finding queue-14: after the last acknowledge the page said "did not read
  // the grid" and "Unknown" severity about a rule with nothing open.
  it('states no grid read and no severity when no false positive is open', async () => {
    const EMPTY = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ readAt: null, severity: null, confident: EMPTY, weak: EMPTY }),
    );
    mount();
    await screen.findByTestId('rule-brief');
    expect(screen.queryByTestId('rule-grid-read')).toBeNull();
    expect(screen.queryByTestId('severity-tag')).toBeNull();
    expect(screen.getByTestId('rule-summary')).toHaveTextContent('No open false positive of this rule waits on you.');
    expect(screen.getByTestId('rule-brief')).toHaveAttribute('data-tone', 'neutral');
    // The brief states the fact once. The chart, the machines and the two
    // groups each stated one empty sentence (review 2026-12-06, decide-f12).
    expect(screen.queryByTestId('rule-day-bars')).toBeNull();
    expect(screen.queryByTestId('rule-machines')).toBeNull();
    expect(screen.queryByTestId('rule-group-confident')).toBeNull();
    expect(screen.queryByTestId('rule-group-weak')).toBeNull();
  });

  it('NEGATIVE CONTROL: a rule with a true positive and no open false positive keeps the chart', async () => {
    const EMPTY = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        confident: EMPTY,
        weak: EMPTY,
        truePositives: [{ id: 'inv-tp', eventAt: '2026-11-13T22:00:00Z', title: 'ET POLICY Example TLS client' }],
      }),
    );
    mount();
    expect(await screen.findByTestId('rule-day-bars')).toBeInTheDocument();
    expect(screen.getByTestId('rule-true-positives')).toBeInTheDocument();
  });

  // Finding queue-14: the rule page had no way back.
  it('offers the way back to Needs you above the brief', async () => {
    mount();
    const back = await screen.findByTestId('rule-back');
    expect(back).toHaveAttribute('href', '/needs-you');
    expect(back).toHaveTextContent(/^Needs you$/);
    expect(screen.getByTestId('rule-brief')).toHaveAttribute('data-tone', 'waits');
  });

  // NEGATIVE CONTROL: a good read states no read time.
  it('states no read time when the grid answered', async () => {
    mount();
    await screen.findByTestId('rule-day-bars');
    expect(screen.queryByTestId('rule-grid-read')).toBeNull();
  });

  it('answers a key that no rule holds as not found', async () => {
    vi.mocked(getRuleDecision).mockRejectedValue(new ApiError('Not found', 404, 'rule_not_found'));
    mount('bm8tc3VjaC1ydWxl');
    expect(await screen.findByText('No such rule')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Back to Needs you/ })).toHaveAttribute('href', '/needs-you');
  });

  it('states that soc-ai acknowledges the rule by itself, and offers no standing choice', async () => {
    const sentence =
      'soc-ai acknowledges the false positives of this rule by itself since 2026-11-13 UTC. ' +
      'The 468 here are from before that date.';
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        selfAcknowledging: { since: '2026-11-13T23:40:38Z', acknowledged: 58, before: 468, sentence },
        canStanding: false,
        canStandingWhy:
          'soc-ai acknowledges the false positives of this rule by itself since 2026-11-13 UTC. ' +
          'A standing decision adds nothing.',
      }),
    );
    mount();
    expect(await screen.findByTestId('rule-self-ack')).toHaveTextContent(sentence);
    expect(screen.queryByTestId('rule-standing-choice')).toBeNull();
    expect(screen.getByTestId('rule-standing-refused')).toHaveTextContent('A standing decision adds nothing.');
  });

  // NEGATIVE CONTROL: a rule that the guard still holds states no such fact.
  it('states no acknowledge by itself for a rule that the guard holds', async () => {
    mount();
    await screen.findByTestId('rule-day-bars');
    expect(screen.queryByTestId('rule-self-ack')).toBeNull();
  });

  it('marks the day and the machines of a true positive, and states the false positives on its machines', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        truePositives: [{ id: 'inv-tp', eventAt: '2026-11-08T22:00:00Z', title: 'ET POLICY Example TLS client' }],
        truePositivePairs: { confident: 12, weak: 1 },
        machines: [
          { key: '192.0.2.10', name: 'ws-1', address: '192.0.2.10', role: 'source', count: 300, truePositive: true },
          { key: '198.51.100.7', name: 'web-1', address: '198.51.100.7', role: 'destination', count: 471 },
        ],
      }),
    );
    mount();
    expect(await screen.findByTestId('rule-true-positive-pairs')).toHaveTextContent(
      '13 of the open false positives are on the machines of a true positive. The main button leaves them out.',
    );
    const rows = screen.getAllByTestId('rule-machine');
    expect(within(rows[0]).getByTestId('rule-machine-true-positive')).toHaveTextContent('True positive');
    expect(within(rows[1]).queryByTestId('rule-machine-true-positive')).toBeNull();
    // The axis reaches the day of the true positive, before the first false positive.
    const marked = screen.getAllByTestId('rule-day').filter((d) => d.querySelector('[data-testid="rule-day-true-positive"]'));
    expect(marked.map((d) => d.getAttribute('data-day'))).toEqual(['2026-11-08']);
    expect(within(marked[0]).getByRole('img').getAttribute('aria-label')).toContain(
      'A true positive of this rule is on this day.',
    );
    expect(screen.getByTestId('rule-day-legend-true-positive')).toHaveTextContent('True positive');
  });

  it('ends the hold reason of a sample with one period', async () => {
    const detail = ruleDetail();
    detail.confident.reasons = detail.confident.reasons.map((r) =>
      r.code === 'high_stakes' ? { ...r, label: 'The alert is high or critical, or a malware or exploit alert.' } : r,
    );
    vi.mocked(getRuleDecision).mockResolvedValue(detail);
    mount();
    const reasons = await screen.findAllByTestId('rule-sample-reason');
    expect(reasons[0].textContent).toBe('Held: The alert is high or critical, or a malware or exploit alert.');
    for (const r of reasons) expect(r.textContent).not.toMatch(/\.\.$/);
  });

  it('gives the last day its label, and the label before it gives way', async () => {
    const days = Array.from({ length: 30 }, (_, i) => ({
      day: new Date(Date.UTC(2026, 9, 15 + i)).toISOString().slice(0, 10),
      confident: 1,
      weak: 0,
    }));
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ histogram: days }));
    mount();
    await screen.findByTestId('rule-day-bars');
    const shown = screen
      .getAllByTestId('rule-day')
      .map((g, i) => ({ i, label: g.querySelector('[data-testid="rule-day-label"]') }))
      .filter((d) => d.label !== null)
      .map((d) => d.i);
    expect(shown.length).toBeLessThan(30);
    expect(shown[shown.length - 1]).toBe(29);
    const gaps = shown.slice(1).map((i, k) => i - shown[k]);
    // Each gap is at least the regular step: no label sits on its neighbour.
    expect(Math.min(...gaps)).toBeGreaterThanOrEqual(gaps[0]);
  });

  it('cuts no text and holds no banned word', async () => {
    const { container } = mount();
    await screen.findByTestId('rule-day-bars');
    expect(container.querySelector('.truncate, [class*="line-clamp"], .text-ellipsis')).toBeNull();
    expect(forbiddenWords(container)).toEqual([]);
    expect(container.textContent).not.toMatch(/\bkinds?\b/i);
  });
});

// Walk 3 2026-12-06, decide-x15: the brief mixed a caps label and a
// sentence-case head, and the section "Decision" held only the Mute control
// on a page whose answer is that no decision waits.
describe('the sections of the rule brief', () => {
  const EMPTY = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
  const DONE = {
    id: 9,
    decision: 'acknowledge' as const,
    by: 'ana',
    at: '2026-11-14T12:00:00Z',
    note: null,
    state: 'done' as const,
    alerts: 12,
    failed: 0,
    endedAt: null,
    endCause: null,
  };

  it('names the section Mute when no false positive is open and no decision is in force, and gives the history its own section', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ confident: EMPTY, weak: EMPTY, history: [DONE] }));
    mount();
    const section = await screen.findByTestId('rule-decision-section');
    expect(section.firstElementChild).toHaveTextContent(/^Mute$/);
    expect(screen.getByText('Earlier decisions')).toHaveClass('label-caps');
    expect(screen.getByTestId('rule-history')).toHaveTextContent('ana acknowledged');
    expect(screen.queryByText('Decisions on this rule')).toBeNull();
  });

  it('NEGATIVE CONTROL: a rule with open false positives keeps the section name Decision', async () => {
    mount();
    const section = await screen.findByTestId('rule-decision-section');
    expect(section.firstElementChild).toHaveTextContent(/^Decision$/);
    expect(screen.queryByText('Earlier decisions')).toBeNull();
  });
});

/** The page that a link opens: it states the path and the router state that
 *  the link carried (triage-x4). */
function BackProbe() {
  const location = useLocation();
  return <div data-testid="back-probe">{`${location.pathname}|${JSON.stringify(location.state ?? null)}`}</div>;
}

describe('the back link of the rule page (triage-x4)', () => {
  it('carries the state of a Back, so the list opens at its place', async () => {
    render(
      <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
        <Routes>
          <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
          <Route path="/needs-you" element={<BackProbe />} />
        </Routes>
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByTestId('rule-back'));
    expect(await screen.findByTestId('back-probe')).toHaveTextContent('/needs-you|{"back":true}');
  });
});
