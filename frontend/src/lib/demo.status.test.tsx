// The demo flag has three states: the backend did not answer yet, the demo, and
// no demo. A failure reads as no demo.
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider, useDemo, useDemoKnown, useDemoStatus } from './demo';

function Flags() {
  return <p data-testid="flags">{`demo ${useDemo()}, known ${useDemoKnown()}`}</p>;
}
function Probe() {
  return (
    <DemoProvider demo={useDemoStatus()}>
      <Flags />
    </DemoProvider>
  );
}
const flags = () => screen.getByTestId('flags').textContent;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('the demo status', () => {
  it('is unknown until the backend answers', async () => {
    let answer: (r: Response) => void = () => {};
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((r) => (answer = r))));
    render(<Probe />);
    expect(flags()).toBe('demo false, known false');
    answer(json({ demo: true }));
    await waitFor(() => expect(flags()).toBe('demo true, known true'));
  });

  it.each([
    ['no demo', () => Promise.resolve(json({ demo: false }))],
    ['a backend with no such route', () => Promise.resolve(json({}, 404))],
    ['a backend that does not answer', () => Promise.reject(new TypeError('down'))],
  ])('reads %s as no demo', async (_name, fetcher) => {
    vi.stubGlobal('fetch', vi.fn(fetcher));
    render(<Probe />);
    await waitFor(() => expect(flags()).toBe('demo false, known true'));
  });

  it('is known outside a provider', () => {
    render(<Flags />);
    expect(flags()).toBe('demo false, known true');
  });
});
