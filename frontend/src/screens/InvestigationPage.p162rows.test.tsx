// The page of an investigation after a verdict write and after a new
// investigation (dogfood of 1.6.3, CI-09 and campaigns-investigations:obs-4).
import { act, fireEvent, render, screen } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';
import { LINK } from '../test/campaign';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
}));
vi.mock('../components/NextWaitsBar', () => ({ NextWaitsBar: () => null }));
vi.mock('./Investigation', () => ({
  Investigation: ({ inv, onVerdictApplied, onReHunt }: { inv: Inv; onVerdictApplied?: () => void; onReHunt?: (id: string) => void }) => (
    <div>
      <h1>{inv.name}</h1>
      <button type="button" onClick={() => onVerdictApplied?.()}>
        Set the verdict
      </button>
      <button type="button" onClick={() => onReHunt?.('INV-2')}>
        Investigate again
      </button>
    </div>
  ),
}));

import { getInvestigation } from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import { InvestigationPage } from './InvestigationPage';

const A = {
  id: 'INV-1', groupId: 'ev-1', name: 'Rule A', kind: 'suricata', host: '192.0.2.10', ip: '198.51.100.7',
  verdict: 'true_positive', conf: 0.8, rationale: '', summary: [], status: 'complete', elapsedLabel: '1m',
  actions: [], timeline: [], nodes: [], edges: [], seedChat: [], campaign: LINK,
} as unknown as Inv;
const B = { ...A, id: 'INV-2', name: 'Rule B', campaign: null } as Inv;
const OUT = { ...A, verdict: 'false_positive', campaign: null } as Inv;

let now: Record<string, Inv>;
const reads = (id = 'INV-1') => vi.mocked(getInvestigation).mock.calls.filter(([x]) => x === id).length;
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const press = async (name: string) => {
  const button = screen.getByRole('button', { name });
  button.focus();
  await act(async () => { fireEvent.click(button); });
  await tick(0);
};
const strip = () => screen.queryByTestId('investigation-campaign');
const left = () => screen.queryByTestId('investigation-campaign-left');

// The shell mounts the page again for each address (AppShell.tsx).
function Shell() {
  const { pathname } = useLocation();
  return <InvestigationPage key={pathname} />;
}

const mount = async () => {
  render(
    <MemoryRouter initialEntries={['/investigation/INV-1']}>
      <Link to="/investigation/INV-2">Open B</Link>
      <Link to="/investigation/INV-1">Open A</Link>
      <Routes>
        <Route path="/investigation/:id" element={<Shell />} />
      </Routes>
    </MemoryRouter>,
  );
  await tick(0);
};

beforeEach(() => {
  vi.useFakeTimers();
  now = { 'INV-1': A, 'INV-2': B };
  vi.mocked(getInvestigation).mockReset().mockImplementation((id: string) => Promise.resolve(now[id]));
});
afterEach(() => vi.useRealTimers());

describe('CI-09: the campaign strip after a verdict write', () => {
  it('states that the investigation left the campaign, and reads no more', async () => {
    await mount();
    await press('Set the verdict');
    expect(strip()).not.toBeNull();
    // The rebuild of the campaigns ends after the read of the write.
    now['INV-1'] = OUT;
    await tick(3100);
    expect(strip()).toBeNull();
    expect(left()).toHaveTextContent(
      'This investigation is not in the campaign actor-a against web-1 now. The verdict changed.',
    );
    expect(screen.getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', `/campaigns/${LINK.id}`);
    const n = reads();
    await tick(30_000);
    expect(reads()).toBe(n);
  });

  it('claims no change of the verdict for a write that kept it', async () => {
    await mount();
    await press('Set the verdict');
    now['INV-1'] = { ...A, campaign: null };
    await tick(3100);
    expect(left()).toHaveTextContent(/^This investigation is not in the campaign actor-a against web-1 now\.Open the campaign$/);
  });

  it('shows the new stage of the campaign', async () => {
    await mount();
    await press('Set the verdict');
    await tick(3100);
    now['INV-1'] = { ...A, campaign: { ...LINK, stage: 'reconnaissance' } };
    await tick(3000);
    expect(screen.getByTestId('investigation-campaign-stage')).toHaveTextContent('Stage reached: Reconnaissance');
    expect(left()).toBeNull();
  });

  it('follows the undo of the verdict back into the campaign', async () => {
    await mount();
    await press('Set the verdict');
    now['INV-1'] = OUT;
    await tick(3100);
    await press('Set the verdict');
    expect(left()).not.toBeNull();
    now['INV-1'] = A;
    await tick(3100);
    expect(strip()).not.toBeNull();
    expect(left()).toBeNull();
  });

  it('NEGATIVE CONTROL: stops at the limit when the campaign stays the same', async () => {
    await mount();
    await press('Set the verdict');
    expect(reads()).toBe(2);
    await tick(12_100);
    expect(reads()).toBe(5);
    await tick(60_000);
    expect(reads()).toBe(5);
  });

  it('NEGATIVE CONTROL: reads no more after a move, and with no campaign at the write', async () => {
    await mount();
    await press('Set the verdict');
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open B' })); });
    await tick(0);
    const n = vi.mocked(getInvestigation).mock.calls.length;
    await tick(20_000);
    expect(vi.mocked(getInvestigation).mock.calls.length).toBe(n);
    await press('Set the verdict');
    await tick(20_000);
    expect(reads('INV-2')).toBe(2);
  });

  // Review round 1: a card of the chat changes the investigation too.
  it('reads the campaign again after a press of a chat card', async () => {
    await mount();
    now['INV-1'] = { ...A, verdict: 'false_positive' } as Inv;
    act(() => emitChatActionDone());
    await tick(0);
    expect(strip()).not.toBeNull();
    now['INV-1'] = OUT;
    await tick(3100);
    expect(strip()).toBeNull();
    expect(left()).toHaveTextContent(
      'This investigation is not in the campaign actor-a against web-1 now. The verdict changed.',
    );
    const n = reads();
    await tick(30_000);
    expect(reads()).toBe(n);
  });

  it('follows a chat card that brings the investigation back into the campaign', async () => {
    await mount();
    act(() => emitChatActionDone());
    now['INV-1'] = OUT;
    await tick(3100);
    expect(left()).not.toBeNull();
    act(() => emitChatActionDone());
    await tick(0);
    now['INV-1'] = A;
    await tick(3100);
    expect(strip()).not.toBeNull();
    expect(left()).toBeNull();
  });

  it('keeps the verdict of the first write when a card follows it', async () => {
    await mount();
    now['INV-1'] = { ...A, verdict: 'false_positive' } as Inv;
    await press('Set the verdict');
    act(() => emitChatActionDone());
    await tick(0);
    now['INV-1'] = OUT;
    await tick(3100);
    expect(left()).toHaveTextContent('The verdict changed.');
  });

  it('NEGATIVE CONTROL: a card on an investigation with no campaign starts no later read', async () => {
    now['INV-1'] = { ...A, campaign: null } as Inv;
    await mount();
    act(() => emitChatActionDone());
    await tick(30_000);
    expect(reads()).toBe(2);
  });

  it('removes the sentence after a refresh and after a new address', async () => {
    await mount();
    await press('Set the verdict');
    now['INV-1'] = OUT;
    await tick(3100);
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open B' })); });
    await tick(0);
    expect(left()).toBeNull();
    now['INV-1'] = A;
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open A' })); });
    await tick(0);
    await press('Set the verdict');
    now['INV-1'] = OUT;
    await tick(3100);
    expect(left()).not.toBeNull();
    act(() => emitChatActionDone());
    await tick(0);
    expect(left()).toBeNull();
  });
});

describe('campaigns-investigations:obs-4: the focus after Investigate again', () => {
  it('is on the container of the title of the new investigation', async () => {
    await mount();
    await press('Investigate again');
    const title = screen.getByRole('heading', { name: 'Rule B' });
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement).toContainElement(title);
    expect(document.activeElement).toHaveAttribute('tabindex', '-1');
  });

  it('NEGATIVE CONTROL: a link and a later read move no focus', async () => {
    await mount();
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open B' })); });
    await tick(0);
    expect(document.body).toHaveFocus();
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open A' })); });
    await tick(0);
    await press('Investigate again');
    (document.activeElement as HTMLElement).blur();
    act(() => emitChatActionDone());
    await tick(3000);
    expect(document.body).toHaveFocus();
  });

  it('NEGATIVE CONTROL: a control that the analyst focused keeps the focus', async () => {
    let answer: (inv: Inv) => void = () => {};
    vi.mocked(getInvestigation).mockImplementation((id: string) =>
      id === 'INV-2' ? new Promise<Inv>((r) => (answer = r)) : Promise.resolve(now[id]),
    );
    await mount();
    await press('Investigate again');
    const link = screen.getByRole('link', { name: 'Open A' });
    link.focus();
    await act(async () => answer(B));
    expect(link).toHaveFocus();
  });
});
