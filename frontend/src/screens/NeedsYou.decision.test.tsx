// The queue is the home page and the place of decision (design refresh
// 2026-11-22, work package 2 of the brief).
//
// The usability study of 2026-11-22 found that a queue row held no reason and
// no write button (B27), that one decision took about 5 clicks on 2 to 4
// pages (cause 2), that one activity held verdicts in two groups of the list
// with no link (B1), and that the page had no picture (owner rule: a timeline
// leads a page). This file covers the new parts of the page: the two counts,
// the situation strip, the timeline, the write buttons of a row, the row that
// expands in place and the links between the items of one activity.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getAlerts: vi.fn(),
    getHealth: vi.fn(),
    getPreflight: vi.fn(),
    getGridGaps: vi.fn().mockResolvedValue({ gaps: [] }),
    getRuleDecisions: vi.fn().mockResolvedValue({ standing: [], leftOpen: [] }),
    getInvestigation: vi.fn(),
    getActionScope: vi.fn(),
    executeAction: vi.fn(),
    dismissAction: vi.fn(),
    restoreAction: vi.fn(),
    getDismissScope: vi.fn(),
  };
});
import {
  dismissAction,
  emitNeedsYouChanged,
  executeAction,
  getActionScope,
  getAlerts,
  getDismissScope,
  getHealth,
  getInvestigation,
  getNeedsYouCount,
  getNeedsYouItems,
  getPreflight,
  restoreAction,
  type NeedsYouCount,
  type NeedsYouItem,
  type NeedsYouItems,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { queueOf } from '../test/alertQueue';
import { NEEDS_YOU_TOUR } from '../tours/content';
import { missingAnchors } from '../tours/testing';
import type { AlertGroup, Investigation } from '../lib/types';
import { DISMISS_LEFT_NEEDS_YOU, NeedsYou, activitySiblings, queueScrollKey, rowBottomLine } from './NeedsYou';

const NOW = new Date('2026-11-22T12:00:00Z');
const UP = { ok: true, detail: 'ok' };

const ESCALATE = {
  investigationId: 'run-tp',
  index: 0,
  actionId: 'a0',
  type: 'escalate',
  label: 'Escalate to case',
  writes: 'Opens a case in Security Onion.',
  target: 'ET EXPLOIT Example Upload Request',
  targetType: 'alert',
  alertCount: 1,
  alertCountFromScope: false,
  executable: true,
  reason: null,
};

/** A true positive of this week with one action that the row can execute. */
const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  since: '2026-11-22T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  confidence: 0.85,
  impact: 'succeeded',
  severity: 'high',
  machines: [
    { name: 'ws-1', address: '192.0.2.10' },
    { name: null, address: '198.51.100.7' },
  ],
  machinesDirected: true,
  eventAt: '2026-11-22T09:00:00Z',
  why: '1 recommended action waits for a person.',
  action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
  headline:
    'ws-1 uploaded a web shell to 198.51.100.7. The server answered 200 and stored the file. A second request ran a command.',
  actions: [ESCALATE],
  part: 'threat',
  ageGroup: 'week',
  relatedGroupId: 'run-tp',
  relatedCount: 1,
  verdictsDiffer: true,
  differingVerdicts: 1,
};

/** A "needs more info" verdict on the same activity. */
const NMI: NeedsYouItem = {
  type: 'investigation',
  id: 'run-nmi',
  title: 'ws-1 stored a file named shell.jsp',
  detail: 'The verdict needs more info.',
  since: '2026-11-22T10:30:00Z',
  href: '/investigation/run-nmi',
  stage: null,
  verdict: 'needs_more_info',
  confidence: 0.5,
  severity: 'high',
  machines: [{ name: 'ws-1', address: '192.0.2.10' }],
  eventAt: '2026-11-22T09:02:00Z',
  why: 'The verdict needs more info.',
  action: { label: 'Override verdict', writes: 'soc-ai stores the verdict. Nothing goes to Security Onion.' },
  part: 'threat',
  ageGroup: 'week',
  relatedGroupId: 'run-tp',
  relatedCount: 1,
  verdictsDiffer: true,
  differingVerdicts: 1,
};

/** A rule item with an event 40 days before the clock of the test. */
const OLD_RULE: NeedsYouItem = {
  type: 'rule',
  id: 'rule-old',
  title: 'ET POLICY Example Client',
  detail: '1 open false positive.',
  since: '2026-10-13T09:00:00Z',
  href: '/needs-you/rule/rule-old',
  stage: null,
  verdict: 'false_positive',
  eventAt: '2026-10-13T09:00:00Z',
  why: 'soc-ai holds the acknowledge of 1 false positive of this rule.',
  action: { label: 'Decide on the rule', writes: 'Acknowledge writes to Security Onion.' },
  part: 'housekeeping',
  ageGroup: 'older',
  count: 1,
  confident: 1,
  weak: 0,
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 1,
  pending_actions: 1,
  investigations_waiting: 2,
  rules_waiting: 1,
  decisions: 3,
  threat_decisions: 2,
  housekeeping_decisions: 1,
  review: 0,
  total: 3,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

const group = (o: Partial<AlertGroup>): AlertGroup =>
  ({
    id: 'g',
    name: 'ET EXAMPLE',
    kind: 'suricata',
    sev: 'high',
    count: 10,
    verdict: 'true_positive',
    conf: 0.9,
    latest: '1h',
    latestTs: '2026-11-22T11:00:00Z',
    inherited: false,
    events: [],
    ...o,
  }) as AlertGroup;

function mount(path = '/needs-you') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW);
  sessionStorage.clear();
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] });
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getAlerts)
    .mockReset()
    .mockResolvedValue(
      queueOf([
        group({ id: 'a', verdict: 'true_positive', count: 40 }),
        group({ id: 'b', verdict: 'false_positive', count: 7 }),
        group({ id: 'c', verdict: 'untriaged', conf: null, count: 3 }),
      ]),
    );
  vi.mocked(getHealth).mockReset().mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
  vi.mocked(getPreflight)
    .mockReset()
    .mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T11:00:00+00:00' });
  vi.mocked(getInvestigation).mockReset();
  vi.mocked(getActionScope).mockReset();
  vi.mocked(executeAction).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(restoreAction).mockReset();
  vi.mocked(getDismissScope).mockReset().mockResolvedValue({ leaves: [] });
});

describe('the header of the home page', () => {
  it('states the two parts of the count as plain numbers', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    const threat = screen.getByTestId('needs-you-count-threat');
    const housekeeping = screen.getByTestId('needs-you-count-housekeeping');
    expect(threat).toHaveTextContent(/^2Threat decisions/);
    expect(housekeeping).toHaveTextContent(/^1Housekeeping/);
    // Red is a threat only, never a count of decisions (design system
    // 2026-12-05, finding system-4).
    expect(threat.querySelector('.text-danger')).toBeNull();
    expect(housekeeping.querySelector('.text-danger')).toBeNull();
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('3 decisions wait on you.');
  });

  // Review 2026-11-23, R48: the server counts a part that it could not read
  // as 0. The header stated "74 Housekeeping" with no mark of a floor, while
  // the top bar marked the same floor with "+".
  it('marks a count with an unread part as a floor, and a count with no read part as unknown', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      untriaged_groups: null,
      investigations_waiting: null,
      campaigns: null,
      leads_needing_decision: null,
      threat_decisions: 0,
      housekeeping_decisions: 1,
      unknown: ['untriaged_groups', 'investigations_waiting', 'campaigns', 'leads_needing_decision'],
    });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^1\+Housekeeping/));
    expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^\?Threat decisions/);
    expect(screen.getByTestId('needs-you-count-threat').querySelector('.text-danger')).toBeNull();
  });

  it('marks the threat count as a floor when only the investigations are not read', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      investigations_waiting: null,
      threat_decisions: 0,
      unknown: ['investigations_waiting'],
    });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^0\+Threat decisions/));
    // NEGATIVE CONTROL: the part with each count read states no mark.
    expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^1Housekeeping/);
  });

  // Review 2026-11-23, X1: the Alerts read of the window stopped at the group
  // limit of the grid. The bell stated "200+ alert groups have no verdict",
  // and the header stated "201 Housekeeping" with no mark of a floor.
  const ALERTS: NeedsYouItem = {
    type: 'alerts',
    id: 'alerts',
    title: 'Alert groups with no verdict',
    detail: 'At least 200 alert groups have no verdict in the last 7 days.',
    since: null,
    href: '/alerts?range=7d&verdict=untriaged',
    stage: null,
    verdict: 'untriaged',
    why: 'At least 200 alert groups have no verdict in the last 7 days.',
    action: { label: 'Set a verdict on each group', writes: 'An investigation stores a verdict in soc-ai.' },
    part: 'housekeeping',
    ageGroup: 'week',
  };
  const LIMITED: NeedsYouCount = {
    ...COUNT,
    untriaged_groups: 200,
    housekeeping_decisions: 201,
    decisions: 203,
    total: 203,
    alert_floor: true,
  };

  it('marks each count that the alert read feeds as a floor when the grid stopped at its group limit', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(LIMITED);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, ALERTS, OLD_RULE], total: 203, unknown: [] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    const housekeeping = screen.getByTestId('needs-you-count-housekeeping');
    await waitFor(() => expect(housekeeping).toHaveTextContent(/^201\+Housekeeping/));
    expect(housekeeping.querySelector('[title]')).toHaveAttribute(
      'title',
      'The grid stopped at its group limit. The count is a floor.',
    );
    const part = screen.getByRole('region', { name: 'Housekeeping' });
    expect(within(part).getAllByTestId('needs-you-part-heading')[0]).toHaveTextContent(/^Housekeeping$/);
    expect(within(part).getByRole('region', { name: 'This week' })).toHaveTextContent('This week · 200+');
    expect(within(part).getByRole('region', { name: 'Alert groups with no verdict' })).toHaveTextContent(
      'Alert groups with no verdict · 200+',
    );
    expect(screen.getByTestId('needs-you-filter-alerts')).toHaveTextContent('Alert groups200+');
    // NEGATIVE CONTROL: a count that the alert read does not feed states no mark.
    expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/);
    expect(screen.getByTestId('needs-you-count-threat').querySelector('[title]')).toBeNull();
    expect(screen.getAllByTestId('needs-you-part-heading')[0]).toHaveTextContent(/^Threat decisions$/);
    expect(within(part).getByRole('region', { name: 'Older' })).toHaveTextContent('Older · 1');
    expect(within(part).getByRole('region', { name: 'Older' })).not.toHaveTextContent('Older · 1+');
    expect(within(part).getByRole('region', { name: 'Rules with open false positives' })).not.toHaveTextContent(
      'Rules with open false positives · 1+',
    );
    expect(screen.getByTestId('needs-you-filter-rule')).toHaveTextContent(/^Rules1$/);
  });

  it('NEGATIVE CONTROL: a whole alert read states each count with no mark', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...LIMITED, alert_floor: false });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, ALERTS, OLD_RULE], total: 203, unknown: [] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^201Housekeeping/));
    expect(screen.getByTestId('needs-you-count-housekeeping').querySelector('[title]')).toBeNull();
    expect(screen.getByRole('region', { name: 'Alert groups with no verdict' })).not.toHaveTextContent('200+');
    expect(screen.getByTestId('needs-you-filter-alerts')).toHaveTextContent(/^Alert groups200$/);
  });

  // Review 2026-11-23, Y3: the header parts stated "201+", and the total
  // sentence under the heading stated "203 decisions wait on you." with no
  // mark of the floor.
  it('states the total as a floor when the grid stopped at its group limit', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(LIMITED);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, ALERTS, OLD_RULE], total: 203, unknown: [] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('At least 203 decisions wait on you.'));
    expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^201\+Housekeeping/);
    // The floor is no unread type: the page states no unread line.
    expect(screen.queryByTestId('needs-you-unread')).toBeNull();
  });

  it('NEGATIVE CONTROL: states the total with no mark for a whole alert read, and for a list with no alert item', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...LIMITED, alert_floor: false });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, ALERTS, OLD_RULE], total: 203, unknown: [] });
    const first = mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^201Housekeeping/));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent(/^203 decisions wait on you\.$/);
    first.unmount();
    // The count read stopped at the limit, and the list read holds no alert
    // item: the total of the list sums no alert group.
    vi.mocked(getNeedsYouCount).mockResolvedValue(LIMITED);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^201\+Housekeeping/));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent(/^3 decisions wait on you\.$/);
  });

  // X1: a threat count of "0+" above a list of true positives. A floor can
  // hide a threat that waits: the count states the floor. The count takes no
  // red (design system 2026-12-05): the rows hold the threat.
  it('states a threat floor of 0 as a floor when the list holds a threat decision', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      investigations_waiting: null,
      threat_decisions: 0,
      unknown: ['investigations_waiting'],
    });
    mount();
    await screen.findAllByTestId('needs-you-item');
    const threat = screen.getByTestId('needs-you-count-threat');
    await waitFor(() => expect(threat).toHaveTextContent(/^0\+Threat decisions/));
    expect(threat.querySelector('.text-danger')).toBeNull();
    expect(threat).toHaveAttribute('href', '#queue-part-threat');
  });

  it('NEGATIVE CONTROL: a threat floor of 0 stays neutral when the list holds no threat decision', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      investigations_waiting: null,
      threat_decisions: 0,
      unknown: ['investigations_waiting'],
    });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OLD_RULE], total: 1, unknown: [] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    const threat = screen.getByTestId('needs-you-count-threat');
    await waitFor(() => expect(threat).toHaveTextContent(/^0\+Threat decisions/));
    expect(threat.querySelector('.text-danger')).toBeNull();
  });

  it('NEGATIVE CONTROL: an unread count outside the two parts marks no part', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, unread_shadow_hits: null, unknown: ['unread_shadow_hits'] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/));
    expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^1Housekeeping/);
  });

  it('finds every anchor of the page tour', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    // The gap strip is absent with no gap: the tour skips a step with no anchor.
    expect(missingAnchors(NEEDS_YOU_TOUR).filter((a) => a !== 'grid-gap')).toEqual([]);
  });
});

describe('the situation strip', () => {
  it('states the alert groups, the verdicts and the system state of the last 24 hours', async () => {
    mount();
    const strip = await screen.findByTestId('situation-strip');
    await waitFor(() => expect(within(strip).getByTestId('situation-groups')).toHaveTextContent('3'));
    // The strip has a fixed window and states it in each cell.
    expect(within(strip).getByTestId('situation-alerts')).toHaveTextContent('Alerts · last 24 hours · acknowledged hidden');
    expect(within(strip).getByTestId('situation-alerts')).toHaveTextContent('3 alert groups from 50 alert events');
    // Review N1: the strip counts as Alerts does, acknowledged and escalated
    // alerts hidden. It read 18 groups beside 16 on Alerts.
    expect(vi.mocked(getAlerts).mock.calls[0][0]).toEqual({ range: '24h', hideAcked: true });
    expect(within(strip).getByTestId('situation-verdict-true_positive')).toHaveTextContent('1 true positive');
    expect(within(strip).getByTestId('situation-verdict-false_positive')).toHaveTextContent('1 false positive');
    expect(within(strip).getByTestId('situation-verdict-untriaged')).toHaveTextContent('1 no verdict');
    // Each count opens the Alerts list with the window and its default
    // filter, so the list holds the number.
    expect(within(strip).getByTestId('situation-verdict-true_positive')).toHaveAttribute(
      'href',
      '/alerts?range=24h&verdict=true_positive',
    );
    expect(within(strip).getByRole('link', { name: /alert groups?/ })).toHaveAttribute('href', '/alerts?range=24h');
    await waitFor(() =>
      expect(within(strip).getByTestId('situation-system-sentence')).toHaveTextContent(
        'Each dependency answers. Each setup check passes.',
      ),
    );
    expect(within(strip).getByRole('link', { name: 'Open Status' })).toHaveAttribute('href', '/operate');
  });

  // A1 and B2: the landing screen said that nothing waited. A failed read is
  // not a zero, and a failure of the system is not green. A dependency that
  // is down is a fault, so the mark is red, as the health pill is (walk
  // 2026-12-12).
  it('states a dependency that is down and a check that warns, with a red mark', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: false, detail: 'connection refused' },
      llm: UP,
      so: UP,
      pcap: null,
    } as never);
    vi.mocked(getPreflight).mockResolvedValue({
      status: 'green',
      failing: 0,
      warned: 1,
      checked_at: '2026-11-22T11:00:00+00:00',
    });
    mount();
    const sentence = await screen.findByTestId('situation-system-sentence');
    await waitFor(() => expect(sentence).toHaveTextContent('The grid is not reachable. 1 setup check warns.'));
    expect(sentence).toHaveAttribute('data-state', 'down');
    expect(screen.getByTestId('situation-system-mark').getAttribute('class')).toContain('text-danger');
  });

  it('shows no zero for alert counts that the console could not read', async () => {
    vi.mocked(getAlerts).mockRejectedValue(new Error('grid down'));
    mount();
    const cell = await screen.findByTestId('situation-alerts');
    await waitFor(() => expect(cell).toHaveTextContent('The console could not read the alerts.'));
    expect(within(cell).getByTestId('situation-groups')).toHaveTextContent('?');
  });
});

describe('the timeline of the queue', () => {
  it('places an item of this week on the axis and an older item in the column Older', async () => {
    mount();
    const timeline = await screen.findByTestId('queue-timeline');
    const marks = within(timeline).getAllByTestId('queue-timeline-mark');
    expect(marks).toHaveLength(3);
    const older = within(timeline).getByTestId('queue-timeline-older');
    expect(older).toHaveTextContent('Older · 1');
    expect(within(older).getAllByTestId('queue-timeline-mark')).toHaveLength(1);
    expect(within(older).getByTestId('queue-timeline-mark')).toHaveAttribute('data-mark', 'rule');
    // A mark is a link to the row of its item, and names the item.
    const tp = marks.find((m) => m.getAttribute('data-mark') === 'true_positive')!;
    expect(tp).toHaveAttribute('href', '#queue-investigation-run-tp');
    expect(tp).toHaveAttribute(
      'aria-label',
      'Investigation: ET EXPLOIT Example Upload Request. Event 2026-11-22 09:00 UTC. Go to the row.',
    );
    expect(document.getElementById('queue-investigation-run-tp')).not.toBeNull();
  });

  // C5: the legend of a chart held marks that the chart did not draw.
  it('builds the legend from the marks in use', async () => {
    mount();
    const legend = within(await screen.findByTestId('queue-timeline')).getByTestId('queue-timeline-legend');
    expect(within(legend).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'True positive',
      'Needs more info',
      'Rule with open false positives',
    ]);
  });

  // Review 2026-11-23, R25: a lane of the column "Older" held every older
  // mark of its type on a line of 5. The 6th mark wrapped out of the lane,
  // into the lane below and over the filter chips. On the axis, marks a few
  // minutes apart covered each other, and a press reached one of them.
  it('keeps the column "Older" on one line for each type, and states the rest as a count', async () => {
    const scrolled: Element[] = [];
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this);
    };
    const older = Array.from({ length: 8 }, (_, i): NeedsYouItem => ({
      ...TP,
      id: `old-tp-${i}`,
      actions: [],
      relatedGroupId: null,
      eventAt: `2026-11-0${i + 1}T09:00:00Z`,
      ageGroup: 'older',
    }));
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [...older, OLD_RULE], total: 9, unknown: [] });
    mount();
    const column = within(await screen.findByTestId('queue-timeline')).getByTestId('queue-timeline-older');
    expect(column).toHaveTextContent('Older · 9');
    const lane = column.querySelector('[data-lane="true_positive"]') as HTMLElement;
    expect(within(lane).getAllByTestId('queue-timeline-mark')).toHaveLength(3);
    const more = within(lane).getByTestId('queue-timeline-older-more');
    expect(more).toHaveTextContent('+5');
    expect(more).toHaveAccessibleName('True positive: 5 more older items. Go to the older items of the list.');
    expect(fireEvent.click(more)).toBe(false);
    expect(scrolled).toContain(document.getElementById('queue-part-threat-older'));
    // NEGATIVE CONTROL: a lane with one older mark shows it, with no count.
    const rules = column.querySelector('[data-lane="rule"]') as HTMLElement;
    expect(within(rules).getAllByTestId('queue-timeline-mark')).toHaveLength(1);
    expect(within(rules).queryByTestId('queue-timeline-older-more')).toBeNull();
  });

  it('states one mark with a count for the marks of a lane that share a place on the axis', async () => {
    const rules = Array.from({ length: 30 }, (_, i): NeedsYouItem => ({
      ...OLD_RULE,
      id: `rule-${i}`,
      eventAt: new Date(NOW.getTime() - (i + 1) * 60_000).toISOString(),
      ageGroup: 'week',
    }));
    // NEGATIVE CONTROL: a mark a day before keeps a place of its own.
    const dayBefore = { ...OLD_RULE, id: 'rule-day', eventAt: '2026-11-21T09:00:00Z', ageGroup: 'week' as const };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [...rules, dayBefore], total: 31, unknown: [] });
    mount();
    const timeline = await screen.findByTestId('queue-timeline');
    const axis = within(timeline)
      .getAllByTestId('queue-timeline-mark')
      .filter((m) => !within(timeline).getByTestId('queue-timeline-older').contains(m));
    expect(axis).toHaveLength(2);
    const shared = axis.find((m) => m.getAttribute('data-count') === '30')!;
    expect(shared).toHaveTextContent('30');
    expect(shared.getAttribute('aria-label')).toMatch(
      /^Rule with open false positives: 30 items\. Events from 2026-11-22 11:30 UTC to 2026-11-22 11:59 UTC\. Go to the row of the first item\.$/,
    );
    expect(axis.find((m) => m !== shared)).toHaveAttribute('data-count', '1');
  });

  // Walk 2 2026-12-06, decide-w5: the chart showed every type while the
  // list under a type filter said that no item of that type waits.
  it('narrows the timeline to the items of a type filter', async () => {
    mount('/needs-you?type=rule');
    const timeline = await screen.findByTestId('queue-timeline');
    expect(within(timeline).getAllByTestId('queue-timeline-mark')).toHaveLength(1);
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: shows every item with no filter, and no chart for a filter with no item', async () => {
    mount('/needs-you');
    const timeline = await screen.findByTestId('queue-timeline');
    expect(within(timeline).getAllByTestId('queue-timeline-mark')).toHaveLength(3);
    cleanup();
    mount('/needs-you?type=campaign');
    await screen.findByTestId('needs-you-filter-campaign');
    await waitFor(() => expect(screen.queryByTestId('needs-you-list')).toBeNull());
    expect(screen.queryByTestId('queue-timeline')).toBeNull();
  });
});

describe('a row of the queue', () => {
  it('states the first sentence of the verdict as the bottom line, and no cut text', () => {
    expect(rowBottomLine(TP)).toEqual({
      line: 'ws-1 uploaded a web shell to 198.51.100.7.',
      rest: 'The server answered 200 and stored the file. A second request ran a command.',
      setBy: null,
    });
    expect(rowBottomLine({ headline: null })).toEqual({ line: '', rest: '', setBy: null });
  });

  // Finding queue-9: the stored form of an analyst verdict led the row in
  // the heaviest type: "Verdict set by anonymous: Same SMB exchange ...".
  it('states the verdict of an analyst first, and the person in the dim line', async () => {
    const set = { ...TP, headline: 'Verdict set by anonymous: same SMB exchange as the WMIExec true positive.' };
    expect(rowBottomLine(set)).toEqual({
      line: 'Same SMB exchange as the WMIExec true positive.',
      rest: '',
      setBy: 'anonymous',
    });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [set], total: 1, unknown: [] });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    expect(within(row).getByTestId('needs-you-item-headline')).toHaveTextContent(
      /^Same SMB exchange as the WMIExec true positive\.$/,
    );
    expect(within(row).getByTestId('needs-you-item-set-by')).toHaveTextContent('Verdict set by anonymous.');
    // The title keeps its own element: a check reads it whole.
    expect(within(row).getByTestId('needs-you-item-title')).toHaveTextContent(new RegExp(`^${TP.title}$`));
  });

  it('offers the write of each action in place, behind the confirm of the action card', async () => {
    vi.mocked(getActionScope).mockResolvedValue({
      tool: 'escalate',
      scope: 'alert',
      count: 1,
      hosts: 1,
      held: 0,
      rangeLabel: '',
      sentence: '',
      cases: [],
    } as never);
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'Case opened.', count: 1 } as never);
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    const actions = within(row).getByTestId('needs-you-item-actions');
    fireEvent.click(within(actions).getByRole('button', { name: /Escalate to case/ }));
    // The confirm states the write before the press that writes.
    const confirm = await within(actions).findByTestId('waiting-action-confirm');
    expect(confirm).toHaveTextContent('Open a Security Onion case for the alert of ET EXPLOIT Example Upload Request.');
    expect(executeAction).not.toHaveBeenCalled();
    // The read after the write never lands, so the row holds its receipt.
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    fireEvent.click(within(confirm).getByRole('button', { name: 'Open the case' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('run-tp', 0, undefined));
    // The list reads again after the write.
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(1));
    // Seam X7: the receipt of the write states what and when in UTC, as the
    // fold does. NEGATIVE CONTROL: a write to Security Onion has no undo.
    const receipt = await within(row).findByTestId('needs-you-item-written');
    expect(receipt).toHaveTextContent('Case opened.');
    expect(receipt.textContent).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/);
    expect(within(receipt).queryByRole('button')).toBeNull();
  });

  // w4: the dismissal of the only action took the true positive out of the
  // queue, and the confirm did not say so (lab round 2026-11-22, EX3a, X13).
  // The Dismiss of a row has an Undo, so it now writes on one press, as "Mark
  // as handled" does, and the receipt states the leave (finding queue-13).
  it('writes a Dismiss on one press, and the receipt is whole at the press', async () => {
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockResolvedValue({ items: [NMI, OLD_RULE], total: 2, unknown: [] });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    fireEvent.click(within(row).getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    // No confirm, and no read of the scope before the press.
    expect(within(row).queryByTestId('waiting-action-confirm')).toBeNull();
    expect(getDismissScope).not.toHaveBeenCalled();
    const receipt = await within(row).findByTestId('needs-you-item-dismissed');
    // The receipt is whole at the press: the read that drops the row adds no
    // sentence, so the undo does not move (walk 4 2026-12-07, decide-y3).
    const first = receipt.textContent;
    const undo = within(receipt).getByRole('button', { name: 'Undo the dismissal' });
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(1));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.'));
    // The page holds the row when the read has landed.
    await waitFor(() => expect(row).toHaveAttribute('data-held', 'true'));
    const after = within(row).getByTestId('needs-you-item-dismissed');
    expect(after.textContent).toBe(first);
    expect(after).not.toHaveTextContent(DISMISS_LEFT_NEEDS_YOU);
    expect(within(after).getByRole('button', { name: 'Undo the dismissal' })).toBe(undo);
    expect(row).toHaveAttribute('data-decided', 'true');
  });

  it('NEGATIVE CONTROL: states no leave while the server keeps the investigation in Needs you', async () => {
    const two = { ...TP, actions: [ESCALATE, { ...ESCALATE, index: 1, actionId: 'a1' }] };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [two], total: 1, unknown: [] });
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-1');
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 1));
    const receipt = await screen.findByTestId('needs-you-item-dismissed');
    expect(receipt).not.toHaveTextContent(DISMISS_LEFT_NEEDS_YOU);
    // The other action still waits: the row is not decided.
    expect(screen.getByTestId('needs-you-item')).not.toHaveAttribute('data-decided');
    expect(screen.getByTestId('waiting-action-run-tp-0')).toBeInTheDocument();
  });

  // Review 2026-11-23, R23: after a dismissal the line kept its live buttons
  // until the list read landed, and longer when that read failed. A press on
  // "Escalate to case" then opened a case for the dismissed action.
  it('takes the line of a dismissed action off the row at once, before the list reads again', async () => {
    const two = { ...TP, actions: [ESCALATE, { ...ESCALATE, index: 1, actionId: 'a1', type: 'comment', label: 'Add comment' }] };
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [two, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    vi.mocked(restoreAction).mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <ToastProvider>
          <NeedsYou />
        </ToastProvider>
      </MemoryRouter>,
    );
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    // The list read after the write has not answered.
    await waitFor(() => expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull());
    const row = screen.getAllByTestId('needs-you-item')[0];
    expect(within(row).queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    // NEGATIVE CONTROL: the other action of the row waits, and keeps its line.
    expect(within(row).getByTestId('waiting-action-run-tp-1')).toBeInTheDocument();
    // NEGATIVE CONTROL: the Undo puts the line back.
    expect(screen.queryByRole('region', { name: 'Notifications' })).toBeNull();
    // The row keeps the dismissed line and its Undo, and pushes no toast
    // (design system 2026-12-05, queue-2).
    fireEvent.click(await screen.findByRole('button', { name: 'Undo the dismissal' }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    expect(await screen.findByTestId('waiting-action-run-tp-0')).toBeInTheDocument();
  });

  // Review 2026-11-23, M1: the list read after the Dismiss failed, and the
  // page kept the old list. A press on "Escalate to case" and "Open the case"
  // then opened a case for the dismissed action. The server has no check for
  // a dismissed action on the execute route.
  it('starts no write for a dismissed action when the list read after the Dismiss fails', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockRejectedValueOnce(new Error('grid down'))
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'Case opened.', count: 1 } as never);
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    vi.mocked(restoreAction).mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <ToastProvider>
          <NeedsYou />
        </ToastProvider>
      </MemoryRouter>,
    );
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    // The list read after the Dismiss fails, and the page keeps the old list.
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(3));
    // Each press that can start the write of the action. None is on the page.
    for (const b of screen.queryAllByRole('button', { name: /Escalate to case/ })) fireEvent.click(b);
    for (const b of screen.queryAllByRole('button', { name: 'Open the case' })) fireEvent.click(b);
    expect(executeAction).not.toHaveBeenCalled();
    expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull();
    // NEGATIVE CONTROL: the Undo puts the action back, and its write works.
    // The row keeps the dismissed line and its Undo, and pushes no toast
    // (design system 2026-12-05, queue-2).
    fireEvent.click(await screen.findByRole('button', { name: 'Undo the dismissal' }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    const back = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(back).getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(await within(back).findByRole('button', { name: 'Open the case' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('run-tp', 0, undefined));
  });

  // Review 2026-11-23, X2: an ack that found no alert answers "executed" with
  // count 0 and records nothing, so the server still lists the action. The
  // page kept the key of the line while the server listed the action, and the
  // row showed no decision control for the life of the page.
  const ACK = {
    ...ESCALATE,
    actionId: 'a-ack',
    type: 'ack',
    label: 'Acknowledge alert',
    writes: 'Acknowledges the alert in Security Onion.',
  };
  const ACKED = { ...TP, actions: [ACK] };
  const NO_ALERT_SCOPE = {
    tool: 'ack',
    scope: 'group',
    count: 0,
    hosts: 0,
    held: 0,
    rangeLabel: 'last 7 days',
    sentence: 'No alert of this rule waits in the last 7 days.',
    cases: [],
  };

  /** Press "Acknowledge this alert" on the line of the ack, and wait for the
   *  write. The rule has no alert to acknowledge, so the rule button is off
   *  and the write of the one alert writes nothing. */
  async function ackNothing() {
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    await waitFor(() => expect(within(line).getByRole('button', { name: 'Acknowledge rule · 0 alerts' })).toBeDisabled());
    fireEvent.click(within(line).getByRole('button', { name: 'Acknowledge this alert' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('run-tp', 0, 'alert'));
    // M1: the line leaves until the list reads again.
    await waitFor(() => expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull());
  }

  it('gives the line of an ack that wrote nothing back at the next list read that lists the action', async () => {
    let answer: (v: NeedsYouItems) => void = () => {};
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [ACKED, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(getActionScope).mockResolvedValue(NO_ALERT_SCOPE as never);
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 } as never);
    mount();
    await ackNothing();
    // The read after the write starts in a later task when the page is under load.
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    // The list read after the write answers, and the server still lists the action.
    answer({ items: [{ ...ACKED }, NMI, OLD_RULE], total: 3, unknown: [] });
    const back = await screen.findByTestId('waiting-action-run-tp-0');
    const row = screen.getAllByTestId('needs-you-item')[0];
    expect(within(row).getByTestId('needs-you-item-actions')).toContainElement(back);
    expect(within(back).getByRole('button', { name: 'Acknowledge this alert' })).toBeEnabled();
    expect(within(back).getByRole('button', { name: /Dismiss/ })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: keeps the line of an ack that wrote nothing off the row when the list read after the write fails', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [ACKED, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockRejectedValueOnce(new Error('grid down'))
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(getActionScope).mockResolvedValue(NO_ALERT_SCOPE as never);
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 } as never);
    mount();
    await ackNothing();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(3));
    expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull();
    expect(screen.queryAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })).toHaveLength(0);
    expect(executeAction).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: keeps the line off the row when a list read that started before the write answers after it', async () => {
    let early: (v: NeedsYouItems) => void = () => {};
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [ACKED, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockReturnValueOnce(new Promise((resolve) => (early = resolve)))
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(getActionScope).mockResolvedValue(NO_ALERT_SCOPE as never);
    let wrote: (v: unknown) => void = () => {};
    vi.mocked(executeAction).mockReturnValue(new Promise((resolve) => (wrote = resolve)) as never);
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: 'Acknowledge this alert' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledTimes(1));
    // Another write of the console moves the count while the ack waits: a
    // list read starts before the answer of the ack.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    // The early read answers with the list from before the write, and then
    // the ack answers. The page renders the two answers in one pass.
    await act(async () => {
      early({ items: [{ ...ACKED }, NMI, OLD_RULE], total: 3, unknown: [] });
      await new Promise((resolve) => setTimeout(resolve, 0));
      wrote({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 });
    });
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(3);
    expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull();
    expect(screen.queryAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })).toHaveLength(0);
  });

  it('takes the line of an executed action off the row, and the row names no step for it', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'Case opened.', count: 1 } as never);
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(await within(line).findByRole('button', { name: 'Open the case' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('run-tp', 0, undefined));
    await waitFor(() => expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull());
    const row = screen.getAllByTestId('needs-you-item')[0];
    expect(within(row).queryByTestId('needs-you-item-actions')).toBeNull();
    // The step text of the server names the same write. The row states it
    // only for an item with no write button.
    expect(within(row).queryByTestId('needs-you-item-action')).toBeNull();
  });

  it('keeps the write button off, with the reason, for an action that the server marks not executable', async () => {
    const blocked = { ...TP, actions: [{ ...ESCALATE, executable: false, reason: 'The alert is already on a case.' }] };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [blocked], total: 1, unknown: [] });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    expect(within(row).getByRole('button', { name: /Escalate to case/ })).toBeDisabled();
    expect(within(row).getByTestId('waiting-action-reason')).toHaveTextContent('The alert is already on a case.');
  });

  it('expands in place: the rest of the verdict, the cited evidence and the other verdicts', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({
      id: 'run-tp',
      citations: [
        { text: 'x', kind: 'path', target: 'alert.http.http_user_agent', resolved: true, documentId: 'd1', value: 'curl/8.0' },
        { text: 'y', kind: 'path', target: 'alert.rule.name', resolved: false, documentId: null, value: null },
        { text: 'z', kind: 'tool', target: 't_enrich_ip', resolved: true },
        { text: 'tool t_origin_chain:10.1.10.40', kind: 'tool', target: 't_origin_chain', resolved: true },
        { text: 'wJnSaKABrLbNECWi6VwJ', kind: 'id', target: 'wJnSaKABrLbNECWi6VwJ', resolved: true },
        { text: 'ZZnYaKABrLbNECWi3G6D', kind: 'id', target: 'ZZnYaKABrLbNECWi3G6D', resolved: false },
      ],
      openQuestions: [],
      related: {
        items: [
          {
            type: 'investigation',
            id: 'run-nmi',
            href: '/investigation/run-nmi',
            title: 'ws-1 stored a file named shell.jsp',
            verdict: 'needs_more_info',
            confidence: 0.5,
            outcome: null,
            eventAt: '2026-11-22T09:02:00Z',
            relation: 'cites_alert',
            sentence: 'The finding cites this alert.',
            superseded: false,
          },
        ],
        more: 0,
        verdicts: ['true_positive', 'needs_more_info'],
        worstVerdict: 'true_positive',
        verdictsDiffer: true,
      },
    } as unknown as Investigation);
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    // A closed row reads no investigation.
    expect(getInvestigation).not.toHaveBeenCalled();
    const toggle = within(row).getByTestId('needs-you-item-expand');
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    // The label keeps one width for both words (decide-w11).
    const label = within(toggle).getByTestId('needs-you-item-expand-label');
    expect(label.className).toMatch(/\bmin-w-\[/);
    // Both labels end at the edge of the column, under the time above them
    // (walk 3 2026-12-06, decide-x10).
    expect(label).toHaveClass('text-right');
    expect(toggle).toHaveClass('-mr-2.5');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(toggle).toHaveTextContent('Hide the evidence');
    expect(within(toggle).getByTestId('needs-you-item-expand-label')).toBe(label);
    expect(within(row).getByTestId('needs-you-item-rest')).toHaveTextContent(
      'The server answered 200 and stored the file. A second request ran a command.',
    );
    const evidence = await within(row).findByTestId('needs-you-item-evidence');
    expect(getInvestigation).toHaveBeenCalledWith('run-tp');
    // One field: the resolved field with its value. A field that did not
    // resolve is no evidence here.
    expect(evidence.querySelectorAll('dt [title]')).toHaveLength(1);
    // A field of a stored document is a control that opens the document
    // (walk 3 2026-12-06, decide-x2).
    const field = within(evidence).getByTestId('needs-you-item-field');
    expect(field.querySelector('button')).toHaveTextContent('Http user agent');
    expect(evidence).toHaveTextContent('curl/8.0');
    // The value shows whole in mono, beside the words of the field.
    expect(within(evidence).getByText('curl/8.0').tagName).toBe('DD');
    // Finding rq-2: the verdicts on the range cite events by id and checks
    // by tool. A cited event is a token that opens the event, and a cited
    // check states its result. An event that did not resolve is left out.
    const events = within(evidence).getByTestId('needs-you-item-events');
    expect(within(events).getByRole('button', { name: 'wJnSaKABrLbNECWi6VwJ' })).toBeTruthy();
    expect(events).not.toHaveTextContent('ZZnYaKABrLbNECWi3G6D');
    const checks = within(evidence).getAllByTestId('needs-you-item-check');
    expect(checks).toHaveLength(2);
    expect(checks[1]).toHaveTextContent('10.1.10.40');
    expect(checks[1].previousElementSibling?.textContent).not.toMatch(/t_origin_chain/);
    // The row names the other verdict already: the expand repeats no block
    // of the other verdicts (finding queue-10).
    expect(within(row).getByTestId('needs-you-item-related')).toHaveTextContent('1 other verdict on this activity differs.');
    expect(within(row).queryByTestId('related-verdicts')).toBeNull();
    expect(within(row).queryByTestId('needs-you-item-related-links')).toBeNull();
  });
});

describe('the items of one activity', () => {
  it('finds the other items with the same related group', () => {
    expect(activitySiblings(TP, [TP, NMI, OLD_RULE])).toEqual([NMI]);
    expect(activitySiblings(OLD_RULE, [TP, NMI, OLD_RULE])).toEqual([]);
  });

  // B1 and the accepted rule of the owner: the worst verdict leads, and the
  // row states the disagreement.
  it('links each row to the other row of the activity, the worst verdict first', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const [tp, nmi] = rows;
    expect(within(tp).getByTestId('needs-you-item-related')).toHaveTextContent(
      '1 other verdict on this activity differs.',
    );
    const toNmi = within(within(tp).getByTestId('needs-you-item-siblings')).getByRole('link');
    expect(toNmi).toHaveAttribute('href', '#queue-investigation-run-nmi');
    expect(toNmi).toHaveTextContent('Needs more info');
    expect(toNmi).toHaveTextContent('ws-1 stored a file named shell.jsp');
    const toTp = within(within(nmi).getByTestId('needs-you-item-siblings')).getByRole('link');
    expect(toTp).toHaveAttribute('href', '#queue-investigation-run-tp');
    // NEGATIVE CONTROL: an item with no related group names no other item.
    expect(within(rows[2]).queryByTestId('needs-you-item-siblings')).toBeNull();
  });

  // Finding queue-19: the line left the sibling row after the read dropped
  // the decided row, and the rows above moved up 26 px.
  it('keeps the line of a row whose sibling this tab decided, and names the decision', async () => {
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T12:00:00Z' } as never);
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] })
      .mockResolvedValue({ items: [NMI, OLD_RULE], total: 2, unknown: [] });
    mount();
    const [tp] = await screen.findAllByTestId('needs-you-item');
    fireEvent.click(within(tp).getByRole('button', { name: /Dismiss/ }));
    await within(tp).findByTestId('needs-you-item-dismissed');
    await waitFor(() => expect(tp).toHaveAttribute('data-held', 'true'));
    const nmi = screen.getAllByTestId('needs-you-item')[1];
    const toTp = within(within(nmi).getByTestId('needs-you-item-siblings')).getByRole('link');
    expect(toTp).toHaveAttribute('href', '#queue-investigation-run-tp');
    expect(toTp).toHaveTextContent('Decided on this page');
  });

  // Browser walk 2026-11-23, Q5: the server now puts a lead item in the
  // group of the investigation of its observation. The two rows link, and
  // the link to the lead states no verdict: a lead holds none.
  it('links the row of a lead and the row of the investigation of its activity', async () => {
    const lead: NeedsYouItem = {
      type: 'lead',
      id: '9',
      title: 'Lead 9 on 192.0.2.10',
      detail: 'Observations: alert.',
      since: '2026-11-22T10:40:00Z',
      href: '/leads/9',
      stage: null,
      eventAt: '2026-11-22T09:01:00Z',
      why: 'No hunt read the lead, and the lead has no decision.',
      action: { label: 'Hunt the lead', writes: 'soc-ai starts a hunt. Nothing goes to Security Onion.' },
      part: 'threat',
      ageGroup: 'week',
      relatedGroupId: 'run-tp',
      relatedCount: null,
      verdictsDiffer: null,
      differingVerdicts: null,
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, lead, OLD_RULE], total: 3, unknown: [] });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const tp = rows.find((r) => r.getAttribute('data-type') === 'investigation')!;
    const leadRow = rows.find((r) => r.getAttribute('data-type') === 'lead')!;
    const toLead = within(within(tp).getByTestId('needs-you-item-siblings')).getByRole('link');
    expect(toLead).toHaveAttribute('href', '#queue-lead-9');
    expect(toLead).toHaveTextContent('Lead 9 on 192.0.2.10');
    expect(toLead).not.toHaveTextContent('No verdict');
    const toTp = within(within(leadRow).getByTestId('needs-you-item-siblings')).getByRole('link');
    expect(toTp).toHaveAttribute('href', '#queue-investigation-run-tp');
    // NEGATIVE CONTROL: the link to an investigation keeps its verdict.
    expect(toTp).toHaveTextContent('True positive');
  });

  // Review 2026-11-23, R44: the worst verdict leads also when the true
  // positive is older than the other verdict of the activity.
  it('shows the "needs more info" row after the older true positive of its activity', async () => {
    const oldTp = { ...TP, eventAt: '2026-11-13T09:00:00Z', ageGroup: 'older' as const };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [NMI, oldTp, OLD_RULE], total: 3, unknown: [] });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    expect(rows.map((r) => r.id)).toEqual([
      'queue-investigation-run-tp',
      'queue-investigation-run-nmi',
      'queue-rule-rule-old',
    ]);
    expect(rows[1].closest('section[data-age]')).toHaveAttribute('data-age', 'older');
    // The timeline keeps the event time of each item.
    const nmiMark = within(screen.getByTestId('queue-timeline'))
      .getAllByTestId('queue-timeline-mark')
      .find((m) => m.getAttribute('data-mark') === 'needs_more_info')!;
    expect(screen.getByTestId('queue-timeline-older').contains(nmiMark)).toBe(false);
  });
});

// Review 2026-11-23, R24: the Back button lost the place of the queue. The
// page stored the place while the short loading state was on screen, and the
// clamp of the scroll box to 0 wrote 0 over the place. A fresh open from the
// sidebar put back an old place.
describe('the place of the list for the Back button', () => {
  function mountRoutes(entries: string[], index = entries.length - 1) {
    render(
      <MemoryRouter initialEntries={entries} initialIndex={index}>
        <div className="overflow-y-auto" data-testid="scroll-box">
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/investigation/:id" element={<BackButton />} />
            <Route path="/hosts" element={<Link to="/needs-you">Needs you</Link>} />
          </Routes>
        </div>
      </MemoryRouter>,
    );
    const box = screen.getByTestId('scroll-box');
    Object.defineProperty(box, 'scrollTop', { value: 0, writable: true, configurable: true });
    return box;
  }
  function BackButton() {
    const navigate = useNavigate();
    return (
      <button type="button" onClick={() => navigate(-1)}>
        Back
      </button>
    );
  }
  function pendingList() {
    let answer: () => void = () => {};
    vi.mocked(getNeedsYouItems).mockReturnValue(
      new Promise((resolve) => (answer = () => resolve({ items: [TP, NMI, OLD_RULE], total: 3, unknown: [] }))),
    );
    return () => answer();
  }

  it('puts the place back on Back after the clamp of the loading state', async () => {
    sessionStorage.setItem(queueScrollKey(''), '2000');
    const land = pendingList();
    const box = mountRoutes(['/needs-you', '/investigation/run-tp']);
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    await screen.findByText('Reading what needs you');
    // The short loading page clamps the box, and the browser fires a scroll.
    box.scrollTop = 0;
    fireEvent.scroll(box);
    land();
    await screen.findAllByTestId('needs-you-item');
    expect(box.scrollTop).toBe(2000);
    // NEGATIVE CONTROL: a scroll of the analyst on the list still stores the
    // place. The wheel ends the restore (lib/pageScroll.ts).
    fireEvent.wheel(box);
    box.scrollTop = 1500;
    fireEvent.scroll(box);
    expect(sessionStorage.getItem(queueScrollKey(''))).toBe('1500');
  });

  it('opens at the top on a fresh open from the sidebar', async () => {
    sessionStorage.setItem(queueScrollKey(''), '3000');
    const box = mountRoutes(['/hosts']);
    fireEvent.click(screen.getByRole('link', { name: 'Needs you' }));
    await screen.findAllByTestId('needs-you-item');
    expect(box.scrollTop).toBe(0);
  });

  it('keeps one place for each filter of the list', async () => {
    sessionStorage.setItem(queueScrollKey(''), '3000');
    const box = mountRoutes(['/needs-you?type=rule', '/investigation/run-tp']);
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    await screen.findAllByTestId('needs-you-item');
    expect(box.scrollTop).toBe(0);
  });
});

// Review 2026-11-23, R26: under a type filter a mark of the timeline, a
// header count and a link to another item of the activity named a row that
// the filter hid. The press did nothing and wrote a hash to the address.
describe('a link to a row or a part that the type filter hides', () => {
  const scrolled: Element[] = [];
  beforeEach(() => {
    scrolled.length = 0;
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this);
    };
  });

  function Where() {
    const loc = useLocation();
    return <span data-testid="where">{`${loc.pathname}${loc.search}${loc.hash}`}</span>;
  }
  function mountAt(path: string) {
    render(
      <MemoryRouter initialEntries={[path]}>
        <NeedsYou />
        <Where />
      </MemoryRouter>,
    );
  }
  const mark = (name: string) =>
    within(screen.getByTestId('queue-timeline'))
      .getAllByTestId('queue-timeline-mark')
      .find((m) => m.getAttribute('data-mark') === name)!;

  // The timeline under a type filter holds the marks of that type only
  // (decide-w5). A mark goes to its row and keeps the filter.
  it('goes to the row of a mark under a type filter and keeps the filter', async () => {
    mountAt('/needs-you?type=rule');
    await screen.findByTestId('queue-timeline');
    const [row] = screen.getAllByTestId('needs-you-item');
    expect(fireEvent.click(mark('rule'))).toBe(false);
    await waitFor(() => expect(scrolled).toContain(row));
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/needs-you\?type=rule$/);
    expect(window.location.hash).toBe('');
  });

  it('shows every type and goes to the part of a header count that the filter hides', async () => {
    mountAt('/needs-you?type=rule');
    await screen.findByTestId('queue-timeline');
    const threat = await screen.findByTestId('needs-you-count-threat');
    expect(fireEvent.click(threat)).toBe(false);
    await waitFor(() => expect(scrolled).toContain(document.getElementById('queue-part-threat')));
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/needs-you$/);
  });

  it('shows every type and goes to the row of another item of the activity', async () => {
    const lead: NeedsYouItem = { ...NMI, type: 'lead', id: 'lead-1', href: '/leads/lead-1', verdict: null, actions: [] };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI, lead, OLD_RULE], total: 4, unknown: [] });
    mountAt('/needs-you?type=lead');
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    const toTp = within(within(row).getByTestId('needs-you-item-siblings')).getAllByRole('link')[0];
    expect(fireEvent.click(toTp)).toBe(false);
    await waitFor(() => expect(scrolled).toContain(document.getElementById('queue-investigation-run-tp')));
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/needs-you$/);
  });

  it('states a count of a part with no item in the list as no link', async () => {
    // The count holds both parts, and the list holds the rule only.
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OLD_RULE], total: 1, unknown: [] });
    mountAt('/needs-you');
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/));
    expect(screen.getByTestId('needs-you-count-threat').closest('a')).toBeNull();
    // NEGATIVE CONTROL: the part with items keeps its link.
    expect(screen.getByTestId('needs-you-count-housekeeping').closest('a')).not.toBeNull();
  });

  // Seams 2026-12-06, S7: with items in one part only, the part counts
  // repeat the total of the sentence, so they hide.
  it('hides the part counts when one part only holds items', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OLD_RULE], total: 1, unknown: [] });
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, threat_decisions: 0, investigations_waiting: 0 });
    mountAt('/needs-you');
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalled());
    expect(screen.queryByTestId('needs-you-parts')).toBeNull();
    expect(screen.queryByTestId('needs-you-count-housekeeping')).toBeNull();
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
  });

  // NEGATIVE CONTROL: a count that is a floor states more than the total,
  // so the counts stay with one part only.
  it('keeps the part counts when a count is a floor', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OLD_RULE], total: 1, unknown: [] });
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      threat_decisions: 0,
      investigations_waiting: 0,
      unknown: ['rules_waiting'],
    });
    mountAt('/needs-you');
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-count-housekeeping')).toHaveTextContent(/^1\+/));
  });

  it('NEGATIVE CONTROL: a mark whose row is on the page keeps the filter and the address', async () => {
    mountAt('/needs-you?type=rule');
    await screen.findByTestId('queue-timeline');
    expect(fireEvent.click(mark('rule'))).toBe(false);
    expect(scrolled).toContain(document.getElementById('queue-rule-rule-old'));
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/needs-you\?type=rule$/);
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1);
  });
});

// Walk 3 2026-12-06, decide-x6: an investigation row with a write button
// stated the action three times: the sentence "1 recommended action waits
// for a person.", the button and its consequence.
describe('the sentence of the wait on an investigation row with a write button', () => {
  it('drops the sentence of the wait: the button and its consequence state the action', async () => {
    mount();
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.getAttribute('data-type') === 'investigation' && within(r).queryByRole('button', { name: /Escalate to case/ }));
    expect(row).toBeDefined();
    expect(within(row!).queryByTestId('needs-you-item-detail')).toBeNull();
    expect(row).not.toHaveTextContent('1 recommended action waits for a person.');
  });
});
