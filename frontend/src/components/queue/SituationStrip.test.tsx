// The verdict cell of the situation strip (design refresh review, R10).
//
// A group with no investigation in the window counts under the verdict of its
// newest earlier investigation, and the panel states how many groups do (owner
// rule, 2026-10-14). The chart of the Alerts page states it. The strip counted
// two inherited false positives as "2 false positive" with no line, and the
// cell read as two verdicts of the last 24 hours.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getAlerts: vi.fn(),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' }),
}));

import { getAlerts, getHealth } from '../../lib/api';
import type { AlertGroup } from '../../lib/types';
import { queueOf } from '../../test/alertQueue';
import { SITUATION_FLOOR, SituationStrip } from './SituationStrip';

const HOUR = 3_600_000;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

const group = (o: Partial<AlertGroup>): AlertGroup =>
  ({
    id: 'g',
    name: 'ET EXAMPLE',
    kind: 'suricata',
    sev: 'high',
    count: 10,
    verdict: 'false_positive',
    conf: 0.9,
    latest: '1h',
    latestTs: ago(HOUR),
    inherited: false,
    events: [],
    ...o,
  }) as AlertGroup;

/** A group with an investigation inside the window. */
const inWindow = (id: string, v: AlertGroup['verdict']) =>
  group({ id, verdict: v, windowVerdict: v, windowConf: 0.9 } as Partial<AlertGroup>);
/** A group with no investigation in the window. Its verdict is 3 days old. */
const inheritedFrom = (id: string, v: AlertGroup['verdict']) =>
  group({ id, verdict: v, windowVerdict: null, verdictAt: ago(72 * HOUR) } as Partial<AlertGroup>);

function mount() {
  return render(
    <MemoryRouter>
      <SituationStrip />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getAlerts).mockReset();
});

describe('the verdict cell of the situation strip', () => {
  it('states how many groups inherit a verdict from before the window', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([
        inheritedFrom('a', 'false_positive'),
        inheritedFrom('b', 'false_positive'),
        inWindow('c', 'true_positive'),
      ]),
    );
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-groups')).toHaveTextContent('3'));
    expect(screen.getByTestId('situation-verdict-false_positive')).toHaveTextContent('2 false positive');
    expect(screen.getByTestId('situation-verdict-true_positive')).toHaveTextContent('1 true positive');
    expect(screen.getByTestId('situation-inherited').textContent).toBe(
      '2 of 3 groups: verdict inherited from an investigation before this window.',
    );
  });

  // NEGATIVE CONTROL. Each group has an investigation in the window, or no
  // verdict at all. No group inherits, and the line does not show.
  it('shows no inherited line when no group inherits a verdict', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([
        inWindow('a', 'false_positive'),
        inWindow('b', 'true_positive'),
        group({ id: 'c', verdict: 'untriaged', conf: null, windowVerdict: null } as Partial<AlertGroup>),
      ]),
    );
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-groups')).toHaveTextContent('3'));
    expect(screen.getByTestId('situation-verdict-untriaged')).toHaveTextContent('1 no verdict');
    expect(screen.queryByTestId('situation-inherited')).toBeNull();
  });
});

// Review 2026-11-23, N1 (the open half of R42): the chart of the Alerts page
// marks each count with "+" when the grid stopped at its group limit. The
// strip read the same counts and stated each number as a total.
describe('the counts of the strip when the grid stopped at its group limit', () => {
  it('marks each count as a floor and states the limit', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([inheritedFrom('a', 'false_positive'), inheritedFrom('b', 'false_positive'), inWindow('c', 'true_positive')], {
        truncated: true,
      }),
    );
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-groups').textContent).toBe('3+'));
    expect(screen.getByTestId('situation-alerts')).toHaveTextContent('3+ alert groups from 30+ alert events');
    expect(screen.getByTestId('situation-alerts')).toHaveTextContent(SITUATION_FLOOR);
    expect(screen.getByTestId('situation-verdict-false_positive')).toHaveTextContent('2+ false positive');
    expect(screen.getByTestId('situation-verdict-true_positive')).toHaveTextContent('1+ true positive');
    expect(screen.getByTestId('situation-inherited').textContent).toBe(
      '2+ of 3+ groups: verdict inherited from an investigation before this window.',
    );
  });

  it('states one group as a floor in the plural', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([group({ id: 'a', count: 1 })], { truncated: true }));
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-alerts')).toHaveTextContent('1+ alert groups from 1+ alert events'));
  });

  it('NEGATIVE CONTROL: a full read states each count with no mark', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([inheritedFrom('a', 'false_positive'), inWindow('c', 'true_positive')]));
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-groups').textContent).toBe('2'));
    expect(screen.getByTestId('situation-alerts')).toHaveTextContent('2 alert groups from 20 alert events');
    expect(screen.getByTestId('situation-alerts')).not.toHaveTextContent(SITUATION_FLOOR);
    expect(screen.getByTestId('situation-verdicts').textContent).not.toContain('+');
  });
});

describe('the strip while the alerts load (finding system-15)', () => {
  it('holds a dim bar of fixed width for each count, and no word', async () => {
    vi.mocked(getAlerts).mockReturnValue(new Promise(() => {}));
    mount();
    const groups = screen.getByTestId('situation-groups');
    expect(groups.querySelector('[role="img"][aria-label="counting"]')).not.toBeNull();
    expect(screen.getByTestId('situation-strip')).not.toHaveTextContent(/counting/i);
  });
});

// Walk 2 2026-12-06, decide-w12: the bar of the verdicts had no label and
// read as a loading bar. At 1100 px the three cells wrapped.
describe('the bar and the layout of the strip', () => {
  it('names the share of each verdict on the bar', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([inWindow('a', 'false_positive')]));
    mount();
    const bar = await screen.findByTestId('situation-verdict-bar');
    expect(bar).toHaveAttribute('role', 'img');
    expect(bar).toHaveAccessibleName('Share of the 1 group by verdict: 1 false positive.');
    expect(bar).toHaveAttribute('title', 'Share of the 1 group by verdict: 1 false positive.');
  });

  it('NEGATIVE CONTROL: a window with no group has no bar', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount();
    await waitFor(() => expect(screen.getByTestId('situation-groups')).toHaveTextContent('0'));
    expect(screen.queryByTestId('situation-verdict-bar')).toBeNull();
  });

  it('puts the three cells in three columns only on an xl screen', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount();
    const strip = screen.getByTestId('situation-strip');
    expect(strip.className).toContain('md:grid-cols-2');
    expect(strip.className).toMatch(/\bxl:grid-cols-\[/);
    expect(strip.className).not.toMatch(/\bmd:grid-cols-\[/);
    // Below xl the verdicts take the second line.
    expect(screen.getByTestId('situation-verdicts').className).toContain('md:col-span-2');
    await waitFor(() => expect(screen.getByTestId('situation-groups')).toHaveTextContent('0'));
  });
});

// Walk 2026-12-12, state C: a failing audit trail showed with the amber
// triangle, the same look as six setup warnings, while the health pill beside
// it was red "1 down". A dependency that is down is a fault: the mark is red,
// in the form of the pill. A degraded dependency stays amber.
describe('the colour of the system cell', () => {
  const UP = { ok: true, detail: 'ok' };
  const mountWith = async (audit: unknown) => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    vi.mocked(getHealth).mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null, audit } as never);
    mount();
    const sentence = await screen.findByTestId('situation-system-sentence');
    await waitFor(() => expect(sentence.dataset.state).not.toBe('unknown'));
    await waitFor(() => expect(sentence.dataset.state).not.toBe('ok'));
    return sentence;
  };

  it('marks a dependency that is down in red, with the sentence of the bell', async () => {
    const sentence = await mountWith({ ok: false, detail: 'The grid has no free shard.', kind: 'failing' });
    expect(sentence.dataset.state).toBe('down');
    expect(sentence.textContent).toContain(
      'soc-ai cannot write the audit trail. Each acknowledge, escalation and comment stops until an audit write succeeds.',
    );
    const icon = screen.getByTestId('situation-system-mark');
    expect(icon.getAttribute('class')).toContain('text-danger');
  });

  it('NEGATIVE CONTROL: a degraded dependency stays amber', async () => {
    const sentence = await mountWith({ ok: false, detail: 'older index', kind: 'fallback' });
    expect(sentence.dataset.state).toBe('warn');
    const icon = screen.getByTestId('situation-system-mark');
    expect(icon.getAttribute('class')).toContain('text-warn');
    expect(icon.getAttribute('class')).not.toContain('text-danger');
  });
});
