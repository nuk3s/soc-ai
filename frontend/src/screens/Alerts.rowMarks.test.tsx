// The marks of an alert row (panel 1.6.2, M7). The drawer stated that a verdict
// rests on citations that are not in the evidence, and that a lead holds the
// alert. The row stated neither, and an analyst acknowledges from the row.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  listSavedViews: vi.fn().mockResolvedValue([]),
}));

import { getAlerts } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';

const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'g1',
  name: 'ET MALWARE Cobalt Strike Beacon Observed',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'false_positive',
  conf: 0.85,
  latest: '1h',
  inherited: false,
  events: [],
  invId: 'INV-1',
  windowVerdict: 'false_positive',
  windowConf: 0.85,
  windowInvId: 'INV-1',
  headline: 'The flow is a software update.',
  windowHeadline: 'The flow is a software update.',
  ...o,
});

async function row(o: Partial<AlertGroup>, query = '') {
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group(o)]));
  render(
    <MemoryRouter initialEntries={[`/alerts?range=24h&hide_acked=false${query}`]}>
      <ShellProvider>
        <Routes>
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/leads/:id" element={<div data-testid="lead-page" />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
  return screen.findByTestId('alert-row-g1');
}

const both = (resolved: number, total: number) => ({
  citations: { resolved, total },
  windowCitations: { resolved, total },
});

describe('the citation note of a row', () => {
  it('states how many citations are not in the evidence, with the warning icon', async () => {
    const note = within(await row(both(8, 13))).getByTestId('alert-citations-g1');
    expect(note.textContent).toBe('5 of 13 citations are not in the evidence.');
    expect(note.querySelector('svg.text-warn')).not.toBeNull();
  });

  it('reads in the singular for one citation', async () => {
    const note = within(await row(both(3, 4))).getByTestId('alert-citations-g1');
    expect(note.textContent).toBe('1 of 4 citations is not in the evidence.');
  });

  it('reads the counts of the run behind the pill', async () => {
    const r = await row({
      verdict: 'false_positive',
      invId: 'INV-2',
      citations: { resolved: 1, total: 4 },
      windowVerdict: 'true_positive',
      windowInvId: 'INV-1',
      windowCitations: { resolved: 2, total: 4 },
    });
    expect(within(r).getByTestId('alert-citations-g1').textContent).toBe('2 of 4 citations are not in the evidence.');
  });

  it('reads the counts of the standing verdict when no run is in the window', async () => {
    const r = await row({
      windowVerdict: null,
      windowConf: null,
      windowInvId: null,
      citations: { resolved: 1, total: 4 },
      windowCitations: null,
    });
    expect(within(r).getByTestId('alert-citations-g1').textContent).toContain('3 of 4');
  });

  it.each<[string, Partial<AlertGroup>]>([
    ['each citation is in the evidence', both(13, 13)],
    ['the server sends no count', { citations: null, windowCitations: null }],
    ['the server is older', {}],
    ['the group is in triage', { ...both(8, 13), triaging: true }],
    ['the group is untriaged', { ...both(8, 13), verdict: 'untriaged', windowVerdict: null, windowInvId: null }],
  ])('NEGATIVE CONTROL: no note when %s', async (_why, o) => {
    expect(within(await row(o)).queryByTestId('alert-citations-g1')).toBeNull();
  });
});

describe('the lead chip of a row', () => {
  const lead = { id: 4, more: 0 };

  it('names the lead and opens it', async () => {
    const r = await row({ verdict: 'true_positive', windowVerdict: 'true_positive', lead, windowLead: lead });
    const chip = within(within(r).getByTestId('alert-tags-g1')).getByRole('link', { name: /^Lead 4\b/ });
    expect(chip.textContent).toBe('Lead 4');
    expect(chip).toHaveAttribute('href', '/leads/4');
    expect(chip).toHaveAttribute('title', 'Lead 4 holds an observation of the alert behind this verdict.');
    fireEvent.click(chip);
    expect(screen.getByTestId('lead-page')).toBeInTheDocument();
  });

  it('does not expand the row on a press that opens the lead in a new tab', async () => {
    const r = await row({ verdict: 'true_positive', windowVerdict: 'true_positive', lead, windowLead: lead });
    const expander = r.querySelector('[aria-expanded]')!;
    expect(expander).toHaveAttribute('aria-expanded', 'false');
    // With Ctrl the router leaves the page in place, so the row stays.
    fireEvent.click(within(r).getByRole('link', { name: /^Lead 4\b/ }), { ctrlKey: true });
    expect(screen.queryByTestId('lead-page')).toBeNull();
    expect(expander).toHaveAttribute('aria-expanded', 'false');
    // Control: a press on the row itself expands it.
    fireEvent.click(r);
    expect(r.querySelector('[aria-expanded]')).toHaveAttribute('aria-expanded', 'true');
  });

  it('counts the other leads', async () => {
    const r = await row({ verdict: 'true_positive', windowVerdict: 'true_positive', windowLead: { id: 6, more: 2 } });
    const chip = within(r).getByTestId('alert-lead-g1');
    expect(chip.textContent).toBe('Lead 6 and 2 more');
  });

  it('NEGATIVE CONTROL: a row with no lead has no chip', async () => {
    expect(within(await row({ windowLead: null })).queryByTestId('alert-lead-g1')).toBeNull();
  });

  it('NEGATIVE CONTROL: the lead of another run is not on the row', async () => {
    const r = await row({ invId: 'INV-2', lead, windowInvId: 'INV-1', windowLead: null });
    expect(within(r).queryByTestId('alert-lead-g1')).toBeNull();
  });
});
