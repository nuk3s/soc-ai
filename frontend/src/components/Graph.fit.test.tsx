// WK-04: the Peers map of a phone showed half of the graph. React Flow reads
// the size of the panel in an observer of its own. The fit ran before that
// read, so it placed the drawing for the first height of the panel. These
// tests hold the size read back, as a busy browser does.
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { peerGraphView } from '../lib/peerGraph';

const fitView = vi.fn(() => Promise.resolve(true));
vi.mock('@xyflow/react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xyflow/react')>();
  return { ...actual, useReactFlow: () => ({ ...actual.useReactFlow(), fitView }) };
});

import { Graph } from './Graph';

const WIDTH = 340;
const FIRST_HEIGHT = 510;
let size = { width: WIDTH, height: FIRST_HEIGHT };
const VIEW = peerGraphView('192.168.10.5', [
  { ip: '192.168.10.1', hostname: 'gw', direction: 'both', ports: [53], events: 900, alerted: false },
  { ip: '198.51.100.7', hostname: null, direction: 'out', ports: [443], events: 40, alerted: true },
]);
const mount = () =>
  render(
    <MemoryRouter>
      <Graph view={VIEW} ariaLabel="Peers" emptyText="Nothing to draw." />
    </MemoryRouter>,
  );
const frames = () => act(() => new Promise((r) => setTimeout(r, 60)));

beforeEach(() => {
  size = { width: WIDTH, height: FIRST_HEIGHT };
  vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(() => size.width);
  vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(() => size.height);
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(
    () => ({ x: 0, y: 0, left: 0, top: 0, right: WIDTH, bottom: size.height, ...size, toJSON: () => ({}) }) as DOMRect,
  );
});
afterEach(() => {
  vi.restoreAllMocks();
  fitView.mockClear();
});

describe('Graph: the fit and the size of the panel', () => {
  it('fits after React Flow reads the new height, and not before', async () => {
    mount();
    await frames();
    const height = parseInt(screen.getByTestId('graph-canvas').style.height, 10);
    expect(height).not.toBe(FIRST_HEIGHT);
    expect(fitView).not.toHaveBeenCalled();
    // React Flow reads its size again on a resize of the window.
    size = { width: WIDTH, height };
    act(() => void window.dispatchEvent(new Event('resize')));
    await waitFor(() => expect(fitView).toHaveBeenCalledTimes(1));
  });
});

describe('Graph: the words under the drawing', () => {
  const HINT = 'Drag to move. Hold Ctrl or Cmd and scroll to zoom.';
  const TOUCH = 'Drag to move. Pinch to zoom.';
  const pointer = (coarse: boolean) =>
    vi.spyOn(window, 'matchMedia').mockImplementation(
      (query: string) =>
        ({ matches: coarse && query === '(pointer: coarse)', media: query, addEventListener() {}, removeEventListener() {} }) as unknown as MediaQueryList,
    );

  it('puts the hint under the drawing, not on it', () => {
    pointer(false);
    mount();
    const hint = screen.getByText(HINT);
    const canvas = screen.getByTestId('graph-canvas');
    expect(canvas.contains(hint)).toBe(false);
    expect(canvas.compareDocumentPosition(hint) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByText(TOUCH)).toBeNull();
  });

  it('prints the touch words on a touch device', () => {
    pointer(true);
    mount();
    expect(screen.getByText(TOUCH)).toBeInTheDocument();
    expect(screen.queryByText(HINT)).toBeNull();
  });
});
