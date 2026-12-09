// triage-5: after a decision on the investigation page, the page offers the
// next item that waits on the analyst. The page ended at the model notes.
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NeedsYouItem } from '../lib/api';

const listeners = new Set<() => void>();
const getNeedsYouItems = vi.fn();
vi.mock('../lib/api', () => ({
  getNeedsYouItems: (...a: unknown[]) => getNeedsYouItems(...a),
  onNeedsYouChanged: (l: () => void) => {
    listeners.add(l);
    return () => listeners.delete(l);
  },
}));

import { NextWaitsBar, nextTypeWord, nextWaitingItem, waitsHere } from './NextWaitsBar';

const item = (id: string, title: string): NeedsYouItem =>
  ({ type: 'investigation', id, title, detail: '', since: null, href: `/investigation/${id}` }) as NeedsYouItem;

const decide = () => act(() => listeners.forEach((l) => l()));

beforeEach(() => {
  listeners.clear();
  getNeedsYouItems.mockReset();
});

// Review 2026-12-05, triage-f15: the bar names the type of the next item.
describe('nextTypeWord', () => {
  it('names the type before a title that does not name it', () => {
    const campaign = { ...item('C', '10.99.0.40 against 10.99.0.30'), type: 'campaign' } as NeedsYouItem;
    expect(nextTypeWord(campaign)).toBe('campaign');
  });

  it('NEGATIVE CONTROL: a title that starts with the type word gets no second word', () => {
    const lead = { ...item('L', 'Lead 12 on 10.99.0.10'), type: 'lead' } as NeedsYouItem;
    expect(nextTypeWord(lead)).toBeNull();
  });
});

describe('nextWaitingItem', () => {
  it('skips the object of the page', () => {
    expect(nextWaitingItem([item('A', 'a'), item('B', 'b')], 'A')?.id).toBe('B');
    expect(nextWaitingItem([item('A', 'a')], 'A')).toBeNull();
  });

  it('knows when the object of the page still waits', () => {
    expect(waitsHere([item('A', 'a'), item('B', 'b')], 'A')).toBe(true);
    expect(waitsHere([item('B', 'b')], 'A')).toBe(false);
  });
});

// hunt-x1: the lead page names its lead by type and id. A lead id "16" is a
// substring of many links, so the match is exact.
describe('nextWaitingItem with a type', () => {
  const lead = (id: string) =>
    ({ type: 'lead', id, title: `Lead ${id}`, detail: '', since: null, href: `/leads/${id}` }) as NeedsYouItem;
  const campaign = (id: string) =>
    ({ type: 'campaign', id, title: `Campaign ${id}`, detail: '', since: null, href: `/campaigns/${id}` }) as NeedsYouItem;
  it('skips the lead of the page and keeps a lead with a longer id', () => {
    expect(nextWaitingItem([lead('16'), lead('160')], '16', 'lead')?.id).toBe('160');
    expect(waitsHere([lead('160')], '16', 'lead')).toBe(false);
    expect(waitsHere([lead('16')], '16', 'lead')).toBe(true);
  });
  it('skips the campaign of the page and keeps a lead whose link holds its id (objects-x1)', () => {
    // The id "1" of campaign 1 is also in "/leads/11".
    const items = [lead('11'), campaign('1'), campaign('12')];
    expect(waitsHere(items, '1', 'campaign')).toBe(true);
    expect(nextWaitingItem(items, '1', 'campaign')?.href).toBe('/leads/11');
    expect(waitsHere([lead('11'), campaign('12')], '1', 'campaign')).toBe(false);
  });
  it('NEGATIVE CONTROL: an item of another type with the same id is not the lead', () => {
    expect(nextWaitingItem([campaign('16')], '16', 'lead')?.type).toBe('campaign');
    expect(waitsHere([campaign('16')], '16', 'lead')).toBe(false);
  });
});

describe('NextWaitsBar', () => {
  it('shows nothing before a decision (negative control)', () => {
    render(
      <MemoryRouter>
        <NextWaitsBar currentId="A" />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
    expect(getNeedsYouItems).not.toHaveBeenCalled();
  });

  it('offers the next item after a decision, with one primary', async () => {
    getNeedsYouItems.mockResolvedValue({ items: [item('B', 'ET SCAN on 10.0.0.5')], total: 1 });
    render(
      <MemoryRouter>
        <NextWaitsBar currentId="A" />
      </MemoryRouter>,
    );
    decide();
    await waitFor(() => expect(screen.getByTestId('next-waits-title').textContent).toBe('ET SCAN on 10.0.0.5'));
    expect(screen.getByTestId('next-waits-type').textContent?.trim()).toBe('investigation');
    const open = screen.getByRole('link', { name: 'Open' });
    expect(open.getAttribute('href')).toBe('/investigation/B');
    expect(open.getAttribute('data-variant')).toBe('primary');
    // hunt-x1: the bar also offers the way back to the queue, as a link.
    const back = screen.getByRole('link', { name: /Back to Needs you/ });
    expect(back.getAttribute('href')).toBe('/needs-you');
    expect(back.getAttribute('data-variant')).not.toBe('primary');
  });

  // triage-w14 (review 2026-12-06). A wide bar in the center covered the
  // timeline and the alert details. The bar is the toast slot: bottom right,
  // at most 360 px wide.
  it('sits at the bottom right in the toast slot, at most 360 px wide', async () => {
    getNeedsYouItems.mockResolvedValue({ items: [item('B', 'ET SCAN on 10.0.0.5')], total: 1 });
    render(
      <MemoryRouter>
        <NextWaitsBar currentId="A" />
      </MemoryRouter>,
    );
    decide();
    const bar = await screen.findByTestId('next-waits-bar');
    expect(screen.getByTestId('next-waits-slot').className).toContain('justify-end');
    expect(screen.getByTestId('next-waits-slot').className).not.toContain('justify-center');
    expect(bar.className).toContain('w-[360px]');
    expect(bar.className).toContain('max-w-full');
  });

  it('says that nothing else waits when the list is empty', async () => {
    getNeedsYouItems.mockResolvedValue({ items: [], total: 0 });
    render(
      <MemoryRouter>
        <NextWaitsBar currentId="A" />
      </MemoryRouter>,
    );
    decide();
    expect(await screen.findByText('Nothing else waits on you.')).toBeTruthy();
  });

  // Review N2: an override from false positive to true positive opens an
  // Escalate action on this page. The bar offered a second primary, Open,
  // that sent the analyst to another item.
  it('shows nothing while this page still waits on the analyst', async () => {
    getNeedsYouItems.mockResolvedValue({ items: [item('A', 'This one'), item('B', 'ET SCAN on 10.0.0.5')], total: 2 });
    render(
      <MemoryRouter>
        <NextWaitsBar currentId="A" />
      </MemoryRouter>,
    );
    decide();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalled());
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
  });
});
