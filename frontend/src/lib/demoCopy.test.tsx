// The demo with private copies in the console: which action is open, what a
// refusal does, and what the browser remembers of a copy. Each case has its
// control in the demo with no copies, which refuses each action as before.
import { readFileSync } from 'node:fs';
import { cleanup, render, renderHook, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PressError } from '../components/PressError';
import { ErrorState } from '../components/States';
import { dismissAction, getAlerts, overrideVerdict, postChat, postGeneralChat, resetDemoCopy, startHuntConsole } from './api';
import { DEMO_ACTION_NOTE, DEMO_CLOSED_NOTE, actionsClosed, demoBlocked, demoRefusal, useDemoStatus } from './demo';
import { DEMO_ENDED, NO_COPY, demoCopy, readDemoStatus, rememberCopy, setDemoCopy } from './demoCopy';
import { withCaseNote } from './demoWords';
import { ToastProvider, useToast } from './toast';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refusal = (status: number, reason: string, hint: string) => json({ detail: { reason, hint } }, status);
const status = (copy: string, endsAt: string | null = null) =>
  json({ demo: true, interactive: true, copy, endsAt });
const OPEN = { mode: 'open', copy: 'none', endsAt: null } as const;

/** A server that answers each path from its own list, the last answer again. */
function server(routes: Record<string, (() => Response)[]>) {
  const seen: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      const path = url.split('?')[0].replace('/api/v1', '');
      seen.push(path);
      const answers = routes[path];
      if (!answers) return Promise.reject(new TypeError(`no route ${path}`));
      const answer = answers.length > 1 ? answers.shift()! : answers[0];
      return Promise.resolve(answer());
    }),
  );
  return seen;
}

beforeEach(() => rememberCopy(false));
afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
  rememberCopy(false);
  document.head.querySelector('meta[name="soc-ai-demo"]')?.remove();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('the guards of an action', () => {
  it('open an open action and keep a closed one closed, with the words of each demo', () => {
    // The demo with no copies: both are closed, with the words of before.
    expect(actionsClosed(true)).toBe(DEMO_ACTION_NOTE);
    expect(demoBlocked(true)).toBe(DEMO_ACTION_NOTE);
    setDemoCopy(OPEN);
    expect(actionsClosed(true)).toBeNull();
    expect(demoBlocked(true)).toBe(DEMO_CLOSED_NOTE);
  });

  it('let a real deployment through in each state', () => {
    for (const mode of ['closed', 'open', 'unknown'] as const) {
      setDemoCopy({ ...NO_COPY, mode });
      expect(actionsClosed(false)).toBeNull();
      expect(demoBlocked(false)).toBeNull();
    }
  });
});

describe('the status of the copy', () => {
  it.each([[{ demo: true }], [{ demo: false }]])('leaves the console as before for %o', async (body) => {
    server({ '/demo-status': [() => json(body)] });
    expect(await readDemoStatus()).toBe(body.demo);
    expect(demoCopy()).toBe(NO_COPY);
  });

  it('reads an active copy and its end', async () => {
    server({ '/demo-status': [() => status('active', '2026-12-23T10:00:00Z')] });
    await readDemoStatus();
    expect(demoCopy()).toEqual({ mode: 'open', copy: 'active', endsAt: '2026-12-23T10:00:00Z' });
  });

  it('knows after a restart of the demo that this browser had a copy', async () => {
    server({ '/demo-status': [() => status('none'), () => status('active'), () => status('none')] });
    await readDemoStatus();
    expect(demoCopy().copy).toBe('none'); // control: the first visit had none
    await readDemoStatus();
    await readDemoStatus();
    expect(demoCopy().copy).toBe('ended');
  });

  it('keeps the banner of a marked page when the read fails, and asks again', async () => {
    vi.useFakeTimers();
    const meta = document.createElement('meta');
    meta.name = 'soc-ai-demo';
    document.head.appendChild(meta);
    const seen = server({ '/demo-status': [() => refusal(503, 'demo_overload', 'x'), () => status('none')] });
    const { result } = renderHook(() => useDemoStatus());
    // The server decides a press until the page knows which demo this is.
    expect(demoCopy().mode).toBe('unknown');
    expect(actionsClosed(true)).toBeNull();
    await vi.advanceTimersByTimeAsync(1);
    expect(result.current).toBe(true);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(seen).toHaveLength(2);
    expect(demoCopy().mode).toBe('open');
  });
});

// Each refusal of the server, from its source. A new one is in this list with no
// change here, so a refusal that the console cannot show fails.
const REFUSALS = [
  ...readFileSync('../soc_ai/demo/guard.py', 'utf8').matchAll(
    /^(REFUSE_\w+) = DemoRefusal\(\s*(\d+),\s*"(\w+)",\s*((?:f?"[^"\n]*"\s*|DEMO_\w+\s*)+)/gm,
  ),
]
  .map(([, name, code, reason, words]) => ({
    name,
    code: Number(code),
    reason,
    // The value of a limit is a number, so 3 takes the place of each one.
    hint: words.startsWith('DEMO_')
      ? DEMO_CLOSED_NOTE
      : [...words.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join('').replace(/\{[^}]*\}/g, '3'),
  }));

describe('each refusal of soc_ai/demo/guard.py', () => {
  it('is in the list of this test', () => {
    const guard = readFileSync('../soc_ai/demo/guard.py', 'utf8');
    const all = /DEMO_REFUSALS: tuple\[DemoRefusal, \.\.\.\] = \(([^)]*)\)/.exec(guard)?.[1].match(/REFUSE_\w+/g);
    expect(REFUSALS.map((r) => r.name).sort()).toEqual([...(all ?? [])].sort());
    expect(REFUSALS.length).toBeGreaterThan(15);
  });

  it.each(REFUSALS)('$name shows its words after a press and in the card of a page', async ({ code, reason, hint }) => {
    setDemoCopy(OPEN);
    server({ '/demo/reset': [() => refusal(code, reason, hint)], '/demo-status': [() => status('none')] });
    const error = await resetDemoCopy().then(
      () => new Error('The reset went through.'),
      (e: Error) => e,
    );
    expect(error).toMatchObject({ status: code, reason, message: hint });
    render(<PressError text={error.message} className="text-danger" />);
    expect(screen.getByTestId('demo-refusal')).toHaveTextContent(hint);
    render(<ErrorState error={error} label="the alerts" reason="The grid did not answer." />);
    expect(screen.getByTestId('error-reason')).toHaveTextContent(hint);
  });
});

describe('a refusal of the demo', () => {
  it.each(['demo_mode', 'demo_cookie', 'demo_origin', 'demo_ended', 'demo_too_large', 'demo_limit', 'demo_rate', 'demo_busy', 'demo_full', 'demo_overload'])(
    '%s gives its hint',
    (reason) => {
      expect(demoRefusal(Object.assign(new Error('The demo says why.'), { reason }))).toBe('The demo says why.');
    },
  );

  it('for the cookie reads the status one time and sends the request again', async () => {
    const seen = server({
      '/demo/reset': [() => refusal(403, 'demo_cookie', 'The demo needs a cookie.'), () => json({ ok: true })],
      '/demo-status': [() => status('none')],
    });
    await expect(resetDemoCopy()).resolves.toEqual({ ok: true });
    expect(seen.slice(0, 3)).toEqual(['/demo/reset', '/demo-status', '/demo/reset']);
  });

  it('for a browser with no cookies stops after one repeat', async () => {
    const seen = server({
      '/demo/reset': [() => refusal(403, 'demo_cookie', 'The demo needs a cookie.')],
      '/demo-status': [() => status('none')],
    });
    await expect(resetDemoCopy()).rejects.toMatchObject({ reason: 'demo_cookie', message: 'The demo needs a cookie.' });
    expect(seen).toEqual(['/demo/reset', '/demo-status', '/demo/reset']);
  });

  it('does not repeat a press on a page of a copy that a restart ended', async () => {
    rememberCopy(true);
    const seen = server({
      '/demo/reset': [() => refusal(403, 'demo_cookie', 'The demo needs a cookie.')],
      '/demo-status': [() => status('none')],
    });
    await expect(resetDemoCopy()).rejects.toMatchObject({ reason: 'demo_ended', message: DEMO_ENDED });
    expect(seen).toEqual(['/demo/reset', '/demo-status']);
    expect(demoCopy().copy).toBe('ended');
  });

  it('for an ended copy tells the banner', async () => {
    setDemoCopy({ ...OPEN, copy: 'active' });
    rememberCopy(true);
    server({
      '/demo/reset': [() => refusal(409, 'demo_ended', DEMO_ENDED)],
      '/demo-status': [() => status('ended')],
    });
    await expect(resetDemoCopy()).rejects.toMatchObject({ reason: 'demo_ended' });
    expect(demoCopy().copy).toBe('ended');
  });

  it('for a full demo keeps its words and tells the banner that the copy ended', async () => {
    setDemoCopy({ ...OPEN, copy: 'active' });
    rememberCopy(true);
    const seen = server({
      '/demo/reset': [() => refusal(503, 'demo_full', 'The demo has no free copy now.')],
      '/demo-status': [() => status('ended')],
    });
    await expect(resetDemoCopy()).rejects.toMatchObject({ reason: 'demo_full', message: 'The demo has no free copy now.' });
    expect(seen).toEqual(['/demo/reset', '/demo-status']);
    expect(demoCopy().copy).toBe('ended');
  });

  it('of another type sends nothing more', async () => {
    const seen = server({ '/demo/reset': [() => refusal(429, 'demo_limit', 'The demo stops here.')] });
    await expect(resetDemoCopy()).rejects.toMatchObject({ reason: 'demo_limit' });
    expect(seen).toEqual(['/demo/reset']);
  });
});

// The status read of the banner uses up the one refusal of the server, and the
// next press then got a false 404 or made a new copy with no message.
describe('a press after the copy ended', () => {
  const answers = (...copies: string[]) => ({
    '/demo-status': copies.map((copy) => () => status(copy)),
    '/investigations/A1/override': [() => json({ ok: true })],
    '/investigations/A1/actions/0/dismiss': [() => json({ dismissed: true })],
    '/investigations/A1/chat': [() => refusal(404, 'not_found', 'soc-ai has no investigation with this id.')],
    '/chat': [() => json({ messages: [], pending: false })],
    '/hunts/chat': [() => json({ hunt_id: 'H1' })],
    '/demo/reset': [() => json({})],
    '/alerts': [() => json({ groups: [] })],
  });
  const reads = async (n: number) => {
    for (let i = 0; i < n; i += 1) await readDemoStatus();
  };

  it('gets the message of the server, and sends no request', async () => {
    const seen = server(answers('active', 'ended'));
    await reads(2);
    expect(demoCopy().copy).toBe('ended');
    seen.length = 0;
    for (const press of [() => overrideVerdict('A1', 'false_positive'), () => dismissAction('A1', 0)]) {
      await expect(press()).rejects.toMatchObject({ status: 409, reason: 'demo_ended', message: DEMO_ENDED });
    }
    expect(seen).toEqual([]);
  });

  it('lets a read, the chat, a sample hunt, and the reset through', async () => {
    const seen = server(answers('active', 'ended'));
    await reads(2);
    seen.length = 0;
    await getAlerts({}).catch(() => {});
    await postGeneralChat('What datasets do I have?');
    await startHuntConsole('Find new services.');
    await resetDemoCopy();
    expect(seen.filter((path) => path !== '/demo-status')).toEqual(['/alerts', '/chat', '/hunts/chat', '/demo/reset']);
  });

  it('names the end of the copy for a question about a record of that copy', async () => {
    server(answers('active', 'ended'));
    // Control: with a copy the 404 keeps its words.
    await reads(1);
    await expect(postChat('A1', 'Why?')).rejects.toMatchObject({ status: 404 });
    await reads(1);
    await expect(postChat('A1', 'Why?')).rejects.toMatchObject({ reason: 'demo_ended', message: DEMO_ENDED });
  });

  it('goes through on a page that loaded after the end, and makes a new copy', async () => {
    rememberCopy(true);
    const seen = server(answers('ended', 'ended', 'active', 'ended'));
    await reads(2);
    expect(demoCopy().copy).toBe('ended');
    await overrideVerdict('A1', 'false_positive');
    expect(seen).toContain('/investigations/A1/override');
    await waitFor(() => expect(demoCopy().copy).toBe('active'));
    // The new copy ends too.
    await reads(1);
    await expect(overrideVerdict('A1', 'false_positive')).rejects.toMatchObject({ reason: 'demo_ended' });
  });

  it('gets the message in a second tab after the first tab dropped the memory of the copy', async () => {
    server(answers('active', 'none'));
    await reads(1);
    rememberCopy(false);
    await reads(2);
    expect(demoCopy().copy).toBe('ended');
    await expect(overrideVerdict('A1', 'false_positive')).rejects.toMatchObject({ reason: 'demo_ended' });
  });

  it('goes through in the demo with no copies and in a real deployment', async () => {
    for (const demo of [true, false]) {
      const seen = server({ ...answers(), '/demo-status': [() => json({ demo })] });
      rememberCopy(true);
      await reads(2);
      await overrideVerdict('A1', 'false_positive');
      expect(seen).toContain('/investigations/A1/override');
    }
  });
});

describe('a stored write', () => {
  it('reads the status after the write that made the copy, and not after a read', async () => {
    setDemoCopy(OPEN);
    const seen = server({
      '/demo/reset': [() => json({})],
      '/alerts': [() => json({ groups: [] })],
      '/demo-status': [() => status('active')],
    });
    await getAlerts({}).catch(() => {});
    expect(seen).toEqual(['/alerts']);
    await resetDemoCopy();
    await waitFor(() => expect(demoCopy().copy).toBe('active'));
    await resetDemoCopy();
    expect(seen.filter((p) => p === '/demo-status')).toHaveLength(1);
  });

  it('sends no status read outside the interactive demo', async () => {
    const seen = server({ '/demo/reset': [() => json({})] });
    await resetDemoCopy();
    expect(seen).toEqual(['/demo/reset']);
  });
});

describe('the words of a result', () => {
  it('name the sample case after an Escalate in a copy only', () => {
    expect(withCaseNote('soc-ai created case 4.', true)).toBe('soc-ai created case 4.');
    setDemoCopy(OPEN);
    expect(withCaseNote('soc-ai created case 4.', true)).toContain('The demo opened a sample case in your copy.');
    expect(withCaseNote('The alert is already on case 4.', true)).toBe('The alert is already on case 4.');
    expect(withCaseNote('1 alert is acknowledged.', false)).toBe('1 alert is acknowledged.');
  });

  it('show a refusal in the neutral tone of a toast, and it stays', async () => {
    vi.useFakeTimers();
    setDemoCopy(OPEN);
    function Press() {
      const { toast } = useToast();
      return <button onClick={() => toast({ message: 'The demo stops here.', tone: 'danger' })}>go</button>;
    }
    render(
      <ToastProvider>
        <Press />
      </ToastProvider>,
    );
    screen.getByText('go').click();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(screen.getByText('The demo stops here.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
