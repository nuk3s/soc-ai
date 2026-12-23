// The card of the new machines obeys the page window of Hosts (bulk plan,
// decision 45; lane D, edit 9). It counts `new_in_window` and names the
// window. An older server sends `new_7d` only, and the card reads it.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { listHref } from '../lib/hostsList';
import type { MachineSummary } from '../lib/types';
import { HostsSummary, newCardWords } from './HostsSummary';

/** The number of a card: the one mono line of the Kpi. */
const valueOf = (card: HTMLElement): string => card.querySelector('.font-mono')?.textContent ?? '';

const SUMMARY: MachineSummary = {
  machines: 10,
  addresses: 12,
  with_agent: 2,
  without_agent: 8,
  new_7d: 4,
  named: 5,
  unnamed: 5,
  roles: { unknown: 10 },
  needs_attention: 0,
  conflicts: 0,
  never_built: 0,
  last_sweep_at: null,
  stale_hours: null,
};

const mount = (summary: MachineSummary, windowLabel?: string) =>
  render(
    <MemoryRouter>
      <HostsSummary summary={summary} failed={false} linkFor={(p) => listHref(p)} windowLabel={windowLabel} />
    </MemoryRouter>,
  );

describe('HostsSummary: the card of the new machines', () => {
  it('counts the machines of the page window and names the window', () => {
    mount({ ...SUMMARY, new_in_window: 1 }, 'last 24 hours');
    const card = screen.getByTestId('sum-new');
    expect(card.textContent).toMatch(/New in the last 24 hours/);
    expect(card.textContent).toMatch(/first seen in the last 24 hours/);
    expect(valueOf(card)).toBe('1');
    expect(screen.getByTestId('card-new').getAttribute('aria-label')).toBe(
      'New in the last 24 hours: 1. Show these machines.',
    );
  });

  it('reads new_7d from an older server, under the default label', () => {
    mount(SUMMARY);
    const card = screen.getByTestId('sum-new');
    expect(card.textContent).toMatch(/New in the last 7 days/);
    expect(valueOf(card)).toBe('4');
  });

  it('names a custom window in the sub line', () => {
    const label = 'window 2026-11-01 00:00 to 2026-11-02 00:00 UTC';
    expect(newCardWords(label)).toEqual({
      label: 'New in the window',
      sub: `first seen in the ${label}`,
    });
    mount({ ...SUMMARY, new_in_window: 0 }, label);
    expect(screen.getByTestId('sum-new').textContent).toMatch(/first seen in the window 2026-11-01 00:00/);
  });
});
