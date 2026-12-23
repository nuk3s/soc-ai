// An alert inherits a false positive, and a blocklist lists an indicator of
// the alert itself. soc-ai leaves the alert open. A log line of the service
// named it, and no page did (audit sem-hold-2). The rule page, the row of
// Needs you, and the Alerts rows now state the hold and the indicator.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getRuleDecision: vi.fn(),
  postRuleDecision: vi.fn(),
  getNeedsYouItems: vi.fn(),
  getNeedsYouCount: vi.fn(),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  getMe: vi.fn(),
}));

import {
  getAlertGroupEvents,
  getAlerts,
  getMe,
  getNeedsYouCount,
  getNeedsYouItems,
  getRuleDecision,
  postRuleDecision,
  type NeedsYouItem,
} from '../lib/api';
import { bucketEvents } from '../lib/alertEventBuckets';
import { ruleCountWords, ruleSummaryWords } from '../lib/needsYouItems';
import { heldAlertHref } from '../lib/ruleDecision';
import { ShellProvider } from '../shell/ShellContext';
import { RULE_KEY, ruleDetail } from '../test/ruleDecision';
import { Alerts } from './Alerts';
import { NeedsYou } from './NeedsYou';
import { RuleDecision } from './RuleDecision';

const NAME = 'listed.example.test';
const WHY =
  `soc-ai leaves 1 alert of this rule with a false positive verdict open, because a blocklist or a MISP event lists ${NAME}. ` +
  'Examine the hit before you acknowledge it.';
const NOTE = `A blocklist or a MISP event lists ${NAME}. soc-ai leaves this alert open. Examine the hit before you acknowledge the alert.`;

const HELD = {
  alertId: 'ev-held-1',
  eventAt: '2026-11-14T09:00:00Z',
  src: '192.0.2.41',
  dst: '192.0.2.1',
  severity: 'low',
  reason: 'ioc_hit',
  indicators: [NAME],
  note: NOTE,
  investigationId: 'inv-source',
};

const RULE: NeedsYouItem = {
  type: 'rule',
  id: RULE_KEY,
  title: 'ET POLICY Example TLS client',
  detail: '1 held alert.',
  verdict: null,
  severity: 'low',
  machines: [],
  eventAt: '2026-11-14T09:00:00Z',
  since: '2026-11-14T09:00:00Z',
  count: 0,
  confident: 0,
  weak: 0,
  acknowledges: 0,
  heldAlerts: 1,
  why: WHY,
  action: { label: 'Examine the held alerts', writes: 'This opens the rule. It writes nothing to Security Onion.' },
  href: `/needs-you/rule/${RULE_KEY}`,
};

beforeEach(() => {
  vi.mocked(getAlerts).mockResolvedValue({ groups: [], truncated: false, other_docs: 0 } as never);
  vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail());
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' } as never);
  vi.mocked(getNeedsYouCount).mockResolvedValue({ decisions: 1, total: 1, unknown: [] } as never);
});

describe('the held alerts of a rule', () => {
  const empty = { ...ruleDetail().confident, count: 0, reasons: [] };

  it('names the feeds that list the indicator of a held alert', async () => {
    const listed = { ...HELD, feeds: ['abuse.ch ThreatFox', 'MISP'] };
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ confident: empty, weak: empty, samples: [], heldAlerts: [listed], heldAlertsTotal: 1, heldAlertsWhy: WHY }),
    );
    render(
      <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
        <Routes>
          <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByTestId('rule-held-feeds')).toHaveTextContent('Listed by abuse.ch ThreatFox, MISP');
  });

  it('lists each held alert on the rule page with its indicator and two links', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ confident: empty, weak: empty, samples: [], heldAlerts: [HELD], heldAlertsTotal: 1, heldAlertsWhy: WHY }),
    );
    render(
      <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
        <Routes>
          <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
        </Routes>
      </MemoryRouter>,
    );
    const section = await screen.findByTestId('rule-held-alerts');
    expect(within(section).getByTestId('rule-held-why')).toHaveTextContent(WHY);
    const row = within(section).getByTestId('rule-held-alert');
    expect(within(row).getByTestId('rule-held-indicators')).toHaveTextContent(NAME);
    // An older server sends no feeds, and the row then states none.
    expect(within(row).queryByTestId('rule-held-feeds')).toBeNull();
    const alert = new URL(within(row).getByRole('link', { name: 'Open the alert' }).getAttribute('href')!, 'http://x');
    expect(alert.pathname).toBe('/alerts');
    expect(alert.searchParams.get('q')).toBe('_id:"ev-held-1"');
    expect(within(row).getByRole('link', { name: 'Open the investigation of the verdict' })).toHaveAttribute(
      'href',
      '/investigation/inv-source',
    );
  });

  it('offers Leave open on the page of a rule with held alerts alone', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        confident: empty, weak: empty, samples: [], heldAlerts: [HELD], heldAlertsTotal: 1, heldAlertsWhy: WHY,
        canLeaveOpen: true,
      }),
    );
    // The next step after the press reads the list.
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 } as never);
    vi.mocked(postRuleDecision).mockResolvedValue({
      id: 12, decision: 'leave_open', state: 'done', alerts: 0, failed: 0, note: '', at: '2026-11-14T12:00:00Z', by: 'ana',
    } as never);
    render(
      <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
        <Routes>
          <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
        </Routes>
      </MemoryRouter>,
    );
    const section = await screen.findByTestId('rule-decision-section');
    expect(section).toHaveTextContent(/^Decision/);
    // No false positive is open, so the page offers no acknowledge.
    expect(within(section).queryByTestId('rule-acknowledge')).toBeNull();
    fireEvent.click(within(section).getByTestId('rule-leave-open'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'leave_open', includeWeak: false, note: '' }),
    );
  });

  it('shows no section for a rule with no held alert', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail());
    render(
      <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
        <Routes>
          <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByTestId('rule-summary');
    expect(screen.queryByTestId('rule-held-alerts')).toBeNull();
  });

  it('gives no link for an alert with no event time or an id that breaks the clause', () => {
    expect(heldAlertHref('ev-1', null)).toBeNull();
    expect(heldAlertHref('ev"1', HELD.eventAt)).toBeNull();
  });

  it('counts the held alerts in the words of the row and of the section', () => {
    expect(ruleCountWords({ count: 0, heldAlerts: 2 })).toBe('2 held alerts');
    expect(ruleCountWords({ count: 1, confident: 1, heldAlerts: 2 })).toBe('1 investigation: 1 with checked evidence');
    const facts = { rules: 2, false_positives: 3, top_rules: 2, top_share: 100, reasons: {}, auto_ack_failed: null };
    expect(ruleSummaryWords({ ...facts, held_alerts: 1 })).toBe('2 rules, 3 open false positives and 1 held alert.');
    expect(ruleSummaryWords(facts)).toBe('2 rules, 3 open false positives.');
  });

  it('states the hold on the row of Needs you and offers no acknowledge there', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [RULE], total: 1 } as never);
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByTestId('needs-you-rules-show'));
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'rule')!;
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent(WHY);
    expect(within(row).getByTestId('needs-you-rule-count')).toHaveTextContent('1 held alert');
    expect(within(row).getByTestId('needs-you-item-action')).toHaveTextContent('Examine the held alerts');
    expect(within(row).queryByTestId('needs-you-rule-ack')).toBeNull();
    expect(within(row).getByTestId('needs-you-item-marks')).not.toHaveTextContent(/verdict|false positive/i);
  });

  it('states the hold on the Alerts row and on the row of the alert', async () => {
    vi.mocked(getAlerts).mockResolvedValue({
      groups: [
        {
          id: 'g1', name: 'ET POLICY Example TLS client', kind: 'suricata', sev: 'low', count: 2, verdict: 'false_positive',
          conf: 0.9, latest: '2m ago', inherited: false, events: [], heldAlerts: 1, heldHit: true, heldNote: WHY,
        },
      ],
      truncated: false,
      other_docs: 0,
    } as never);
    const ev = { ts: '2026-11-14T09:00:00Z', ago: '3m', sev: 'low', src: '192.0.2.41', dst: '192.0.2.1', host: 'sensor-1' };
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      { ...ev, id: 'ev-held-1', holdReason: 'ioc_hit', holdNote: NOTE },
      { ...ev, id: 'ev-2' },
    ]);
    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByTestId('alert-held-g1')).toHaveTextContent(WHY);
    fireEvent.click(screen.getByText('ET POLICY Example TLS client'));
    const holds = await screen.findAllByTestId('event-hold');
    expect(holds).toHaveLength(1);
    expect(holds[0]).toHaveTextContent(NOTE);
    // The event table is wider than the card on a phone: the line has the width of the view.
    expect(holds[0].className).toContain('max-w-[calc(100vw-8rem)]');
  });

  it('keeps a held alert out of a folded row of alerts with no hold', () => {
    const ev = { ts: '2026-11-14T09:00:00Z', sev: 'low', src: '192.0.2.41', dst: '192.0.2.1', host: 'sensor-1' };
    const buckets = bucketEvents([
      { ...ev, id: 'a', holdNote: NOTE },
      { ...ev, id: 'b' },
      { ...ev, id: 'c' },
    ]);
    expect(buckets.map((b) => b.events.map((e) => e.id))).toEqual([['a'], ['b', 'c']]);
  });
});
