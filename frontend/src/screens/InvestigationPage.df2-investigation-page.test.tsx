// The page around an investigation, second repair wave of the visual dogfood:
// the place of the campaign strip on a phone (CI-42) and the back link from
// one investigation to another (CI-34).
import { act, cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { ApiError, getInvestigation } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { PreviousPageTracker } from '../shell/PreviousPageTracker';
import { ShellProvider } from '../shell/ShellContext';
import { InvestigationPage } from './InvestigationPage';

const inv = (id: string): Inv =>
  ({
    id,
    groupId: 'ev-1',
    name: 'ET SCAN Example Scan in Progress',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '192.0.2.20',
    verdict: 'true_positive',
    conf: 0.8,
    rationale: 'The host scanned the target.',
    summary: [{ t: 'text', v: 'The host scanned the target.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    campaign: { id: 2, title: 'Attack on ws-1', status: 'open', stage: 'attempt', differs: false },
  }) as unknown as Inv;

let go: (to: string) => void = () => {};
function Nav() {
  go = useNavigate();
  return null;
}
const mount = (start: string) =>
  render(
    <MemoryRouter initialEntries={[start]}>
      <ToastProvider>
        <ShellProvider>
          <PreviousPageTracker />
          <Nav />
          <Routes>
            <Route path="/investigation/:id" element={<InvestigationPage />} />
            <Route path="*" element={<p>other</p>} />
          </Routes>
        </ShellProvider>
      </ToastProvider>
    </MemoryRouter>,
  );

const width = (px: number) =>
  vi.spyOn(window, 'matchMedia').mockImplementation(
    (query: string) =>
      ({
        matches: px >= Number(/min-width: (\d+)px/.exec(query)?.[1] ?? 0),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
let spy: ReturnType<typeof width> | null = null;

beforeEach(() => {
  vi.mocked(getInvestigation).mockReset();
  vi.mocked(getInvestigation).mockImplementation((id) => Promise.resolve(inv(id)));
});
afterEach(() => {
  cleanup();
  spy?.mockRestore();
  spy = null;
});

describe('CI-42: the place of the campaign strip', () => {
  it.each([
    [390, true],
    [639, true],
    [640, false],
    [1440, false],
  ])('at %i px the strip follows the brief: %s', async (px, follows) => {
    spy = width(px);
    mount('/investigation/INV-1');
    const strips = await screen.findAllByTestId('investigation-campaign');
    expect(strips).toHaveLength(1);
    const brief = screen.getByTestId('investigation-brief');
    expect(Boolean(brief.compareDocumentPosition(strips[0]) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(follows);
  });
});

describe('CI-34: the back link of an investigation', () => {
  const back = async (from: string) => {
    mount(from);
    await act(async () => go('/investigation/INV-2'));
    await screen.findAllByTestId('investigation-campaign');
    return document.querySelector('[data-tour="investigation-header"] a')!;
  };

  it('names the previous investigation', async () => {
    const link = await back('/investigation/INV-1');
    expect(link.textContent?.trim()).toBe('Previous investigation');
    expect(link).toHaveAttribute('href', '/investigation/INV-1');
  });

  it('names it in the sentence of an address with no investigation', async () => {
    mount('/investigation/INV-1');
    await screen.findByTestId('investigation-brief');
    vi.mocked(getInvestigation).mockRejectedValue(new ApiError('Not found', 404));
    await act(async () => go('/investigation/INV-9'));
    expect(await screen.findByText('Back to the previous investigation')).toHaveAttribute('href', '/investigation/INV-1');
  });

  it.each([
    ['/investigations', 'Investigations'],
    ['/hunts/H-1', 'Hunt'],
    ['/leads/18', 'Lead 18'],
  ])('NEGATIVE CONTROL: from %s it names the page', async (from, words) => {
    expect((await back(from)).textContent?.trim()).toBe(words);
  });
});
