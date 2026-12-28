// Review 2026-12-05, hunt-17: the lead queue had no row keys. Lead decisions
// repeat down a queue, so the list takes j/k, Enter, d, h and x through
// lib/triageKeys.ts. Every address is a documentation address.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  dismissLead: vi.fn(),
  huntLead: vi.fn(),
  reopenLead: vi.fn(),
}));

import { getLeads, huntLead, type Lead } from '../lib/api';
import { resolveLeadKey } from '../lib/triageKeys';
import { LEAD_KEYS_SENTENCE } from './HowLeadsWork';
import { LEAD_ACTION, LeadsStrip } from './LeadsStrip';
import { onRow } from '../test/rowNames';
import { ShellProvider } from '../shell/ShellContext';
import { ShortcutSheet } from '../shell/ShortcutSheet';
import { flushEffects } from '../test/flushEffects';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const base = {
  formed_at: iso(5 * HOUR),
  updated_at: iso(5 * HOUR),
  kinds: ['off_hours'],
  weight_at_formation: 1,
  scope_count: 1,
  shadow: false,
  single_signal: false,
  observations: [],
};
const HUNTED: Lead = {
  ...base,
  id: 14,
  status: 'hunting',
  entities: [['host', '192.0.2.14']] as [string, string][],
  hunt_id: 'H-14',
  hunt_status: 'complete',
  hunt_outcome: 'clean',
  hunt_outcome_label: 'No threat found',
} as Lead;
const FRESH: Lead = { ...base, id: 15, status: 'open', entities: [['host', '192.0.2.15']] as [string, string][], hunt_id: null } as Lead;

function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname}</div>;
}

const mount = (rowKeys = true) =>
  render(
    <MemoryRouter initialEntries={['/hunts']}>
      <ShellProvider>
        <Routes>
          <Route path="*" element={<LeadsStrip paramBound rowKeys={rowKeys} />} />
        </Routes>
        <LocationProbe />
        <ShortcutSheet />
      </ShellProvider>
    </MemoryRouter>,
  );

const press = (key: string) => fireEvent.keyDown(window, { key });

/** The list renders, and the effect that listens for the row keys runs. On a
 *  loaded runner a key pressed before that effect reaches no listener. */
async function ready() {
  await screen.findByTestId('lead-14');
  flushEffects();
}

/** Press a move key and wait for the highlight, then run the effects of that
 *  render, so the next key reads the new highlight. */
async function moveTo(key: string, id: number) {
  press(key);
  await waitFor(() => expect(screen.getByTestId(`lead-${id}`).getAttribute('data-active')).toBe('true'));
  flushEffects();
}

beforeEach(() => {
  vi.mocked(getLeads).mockReset().mockResolvedValue([HUNTED, FRESH]);
  vi.mocked(huntLead).mockReset();
});

describe('resolveLeadKey', () => {
  const ctx = {
    paletteOpen: false,
    modalOpen: false,
    targetIsEditable: false,
    rowCount: 2,
    hasFocusedRow: true,
  };
  const ev = (key: string) => ({ key, metaKey: false, ctrlKey: false, altKey: false });
  it('maps the keys of a lead', () => {
    expect(resolveLeadKey(ev('j'), ctx)).toEqual({ kind: 'move', delta: 1 });
    expect(resolveLeadKey(ev('ArrowUp'), ctx)).toEqual({ kind: 'move', delta: -1 });
    expect(resolveLeadKey(ev('Enter'), ctx)).toEqual({ kind: 'open' });
    expect(resolveLeadKey(ev('d'), ctx)).toEqual({ kind: 'dismiss' });
    expect(resolveLeadKey(ev('h'), ctx)).toEqual({ kind: 'hunt-again' });
    expect(resolveLeadKey(ev('x'), ctx)).toEqual({ kind: 'toggle-select' });
  });
  it('NEGATIVE CONTROL: no key fires in a field, over a modal, or with no highlighted row', () => {
    expect(resolveLeadKey(ev('d'), { ...ctx, targetIsEditable: true })).toBeNull();
    expect(resolveLeadKey(ev('j'), { ...ctx, modalOpen: true })).toBeNull();
    expect(resolveLeadKey(ev('h'), { ...ctx, keyHelpOpen: true })).toBeNull();
    expect(resolveLeadKey(ev('d'), { ...ctx, hasFocusedRow: false })).toBeNull();
    expect(resolveLeadKey(ev('?'), ctx)).toBeNull();
    expect(resolveLeadKey({ ...ev('j'), ctrlKey: true }, ctx)).toBeNull();
  });
});

describe('the row keys of the lead list', () => {
  it('moves the highlight and reads the hunt on Enter', async () => {
    mount();
    await ready();
    await moveTo('j', 14);
    await moveTo('j', 15);
    await moveTo('k', 14);
    press('Enter');
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts/H-14'));
  });

  it('opens the confirm on h and starts no hunt', async () => {
    mount();
    await ready();
    await moveTo('j', 14);
    press('h');
    expect(await screen.findByTestId('lead-hunt-again-confirm-14')).toBeTruthy();
    expect(huntLead).not.toHaveBeenCalled();
  });

  it('opens the Dismiss form on d', async () => {
    mount();
    await ready();
    await moveTo('j', 14);
    press('d');
    const row = screen.getByTestId('lead-14');
    await waitFor(() => expect(within(row).getByRole('combobox')).toBeTruthy());
  });

  // hunt-w4, shell-w8: each row that waits holds its primary, as on Needs
  // you. The keyboard place is the accent rail of the row, and the fill of
  // a button does not move with it.
  it('holds one primary in each row, and the rail marks the keyboard place', async () => {
    mount();
    await ready();
    const read = within(screen.getByTestId('lead-14')).getByRole('link', { name: onRow(LEAD_ACTION.readHunt) });
    const hunt = within(screen.getByTestId('lead-15')).getByRole('button', { name: onRow(LEAD_ACTION.hunt) });
    expect(read.getAttribute('data-variant')).toBe('primary');
    expect(hunt.getAttribute('data-variant')).toBe('primary');
    for (const id of ['lead-14', 'lead-15']) {
      expect(screen.getByTestId(id).querySelectorAll('[data-variant="primary"]')).toHaveLength(1);
    }
    await moveTo('j', 14);
    await moveTo('j', 15);
    expect(screen.getByTestId('lead-15').getAttribute('data-active')).toBe('true');
    expect(screen.getByTestId('lead-14').getAttribute('data-active')).toBeNull();
    // NEGATIVE CONTROL: the row off the keyboard place keeps its primary.
    expect(
      within(screen.getByTestId('lead-14')).getByRole('link', { name: onRow(LEAD_ACTION.readHunt) }).getAttribute('data-variant'),
    ).toBe('primary');
  });

  it('lists the keys in the shell sheet, and the fold points to the sheet', async () => {
    mount();
    await screen.findByTestId('lead-14');
    expect(screen.getByTestId('leads-keys').textContent).toBe(LEAD_KEYS_SENTENCE);
    press('?');
    const page = await screen.findByTestId('keys-page');
    expect(page.textContent).toContain('Open the confirm of Hunt again');
    expect(screen.getByRole('dialog', { name: 'Keyboard shortcuts' }).textContent).toContain('starts no hunt');
  });

  // Review 2026-12-06, shell-r2: the bulk confirm is a modal dialog. The row
  // keys of the list fired under it: j moved the highlight and Enter opened
  // the hunt of the row behind the confirm.
  it('stops the row keys under the bulk confirm, and they work again after it closes', async () => {
    mount();
    await ready();
    await moveTo('j', 14);
    press('x');
    // Hunt keeps a confirm of its own. Dismiss is a press of the bulk bar
    // with no dialog (bulk plan, decision 19).
    fireEvent.click(await within(await screen.findByTestId('leads-bulk-bar')).findByRole('button', { name: /^Hunt \(/ }));
    await screen.findByTestId('lead-bulk-confirm');
    flushEffects();
    press('j');
    press('Enter');
    expect(screen.getByTestId('lead-14').getAttribute('data-active')).toBe('true');
    expect(screen.getByTestId('lead-15').getAttribute('data-active')).toBeNull();
    expect(screen.getByTestId('loc').textContent).toBe('/hunts');
    // NEGATIVE CONTROL: Escape closes the confirm, and j moves the highlight.
    press('Escape');
    await waitFor(() => expect(screen.queryByTestId('lead-bulk-confirm')).toBeNull());
    flushEffects();
    await moveTo('j', 15);
  });

  it('NEGATIVE CONTROL: a list without row keys takes no key', async () => {
    mount(false);
    await ready();
    press('j');
    press('Enter');
    expect(screen.getByTestId('lead-14').getAttribute('data-active')).toBeNull();
    expect(screen.getByTestId('loc').textContent).toBe('/hunts');
    expect(screen.queryByTestId('leads-keys')).toBeNull();
    // The sheet lists no lead key for a list without row keys.
    press('?');
    await screen.findByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(screen.queryByTestId('keys-page')).toBeNull();
  });
});
