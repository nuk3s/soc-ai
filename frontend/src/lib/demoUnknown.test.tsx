// The page of the demo before the first answer of /demo-status. The limit of
// requests refuses that read too, so the state can last. The page then says
// nothing that is false in one of the two forms of the demo.
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ getMe: vi.fn(), previewBulk: vi.fn() }));
vi.mock('./api', async (importOriginal) => ({ ...(await importOriginal<typeof import('./api')>()), getMe: api.getMe }));
vi.mock('./bulkApi', async (importOriginal) => ({ ...(await importOriginal<typeof import('./bulkApi')>()), previewBulk: api.previewBulk }));

import { BulkBar } from '../components/BulkBar';
import { DemoDisabledState } from '../components/DemoDisabledState';
import { DemoOriginChip } from '../components/DemoOriginChip';
import { copySentence } from '../components/DemoCopyBar';
import { IntroCard } from '../tours/IntroCard';
import { adminRead } from './adminRead';
import { DEMO_ACTION_NOTE, DEMO_CLOSED_NOTE, DemoBanner, DemoListNote, DemoProvider, actionsClosed, demoBlocked, useDemoStatus } from './demo';
import { NO_COPY, demoCopy, markedCopy, setDemoCopy } from './demoCopy';
import { ToastProvider } from './toast';

const metas = () => document.head.querySelectorAll('meta[name="soc-ai-demo"]');
function mark(content: string) {
  const meta = document.createElement('meta');
  meta.name = 'soc-ai-demo';
  meta.content = content;
  document.head.appendChild(meta);
}
const refuse = () =>
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{"detail":{"reason":"demo_rate","hint":"x"}}', { status: 429 })));

beforeEach(() => api.getMe.mockResolvedValue({ role: 'demo' }));
afterEach(() => {
  cleanup();
  metas().forEach((m) => m.remove());
  setDemoCopy(NO_COPY);
  vi.unstubAllGlobals();
});

function Page() {
  return (
    <ToastProvider>
      <DemoProvider demo={useDemoStatus()}>
        <DemoBanner />
        <DemoOriginChip type="investigation" id="01DEMOFA11BACKSYNTHERR0000" />
        <BulkBar scope="needs_you" targets={[]} allMatching={{ types: ['rule'] }} matchingTotal={1} verbs={['acknowledge']} />
        <DemoListNote show />
        <DemoDisabledState what="Settings" />
        <IntroCard demo onExample={() => {}} onClose={() => {}} />
      </DemoProvider>
    </ToastProvider>
  );
}

describe('a page that does not know the form of the demo', () => {
  it('says nothing about actions, a copy, or a recording', async () => {
    mark('');
    refuse();
    render(<Page />, { wrapper: MemoryRouter });
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(demoCopy().mode).toBe('unknown');
    expect(screen.getByTestId('intro-card-demo')).toHaveTextContent(/^This is sample data\.$/);
    expect(screen.getByTestId('demo-banner')).toHaveTextContent(/A person or a script wrote the rest\.$/);
    expect(screen.getByTestId('bulk-line')).toHaveTextContent('This press counts the alerts. It acknowledges no alert.');
    expect(document.body.textContent).not.toMatch(/own copy|records no write|actions are off|[Rr]ead-only|recorded investigation|Nothing here is live/);
    expect(demoBlocked(true)).toBe(DEMO_CLOSED_NOTE);
    await expect(adminRead(vi.fn())).rejects.toThrow('The demo does not show the admin settings.');
  });

  it('NEGATIVE CONTROL: the demo with no copies has the words of before', () => {
    render(
      <DemoProvider demo>
        <DemoBanner />
        <DemoListNote show />
        <DemoOriginChip type="investigation" id="01DEMOFA11BACKSYNTHERR0000" />
      </DemoProvider>,
    );
    expect(screen.getByTestId('demo-banner')).toHaveTextContent(/The rest\. Nothing here is live\.$/i);
    expect(screen.getByTestId('demo-list-note')).toBeInTheDocument();
    expect(screen.getByText('sample investigation')).toBeInTheDocument();
  });
});

describe('the mark of the server', () => {
  it('names the demo with copies before the first answer, and claims no state of the copy', async () => {
    mark('copies');
    refuse();
    render(<Page />, { wrapper: MemoryRouter });
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(demoCopy().mode).toBe('open');
    expect(screen.getByTestId('intro-card-demo')).toHaveTextContent('your actions change only your own copy');
    expect(copySentence(demoCopy())).toBe('The demo did not state the condition of your copy yet.');
  });

  it('names the demo that refuses each action, with a status read that does not answer', async () => {
    mark('true');
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(() => {})));
    render(<Page />, { wrapper: MemoryRouter });
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(demoCopy().mode).toBe('closed');
    expect(actionsClosed(true)).toBe(DEMO_ACTION_NOTE);
    expect(demoBlocked(true)).toBe(DEMO_ACTION_NOTE);
    expect(screen.getByTestId('demo-banner')).toHaveTextContent(/Nothing here is live\.$/);
    expect(screen.getByTestId('demo-list-note')).toBeInTheDocument();
    expect(screen.getByTestId('intro-card-demo')).toHaveTextContent('actions are off');
    expect(document.body.textContent).not.toMatch(/Count the alerts|This press counts/);
    expect(api.previewBulk).not.toHaveBeenCalled();
  });

  it('with no mark is a real deployment', () => {
    expect(markedCopy()).toBe(NO_COPY);
  });
});
