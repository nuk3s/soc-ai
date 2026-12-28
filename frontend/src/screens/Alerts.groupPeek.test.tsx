// The drawer peek of an alert group (triage-5), review 2026-12-06.
//
// triage-r4: a poll gave the group an investigation while the peek was open.
// The peek still said "soc-ai has not investigated this alert group" beside
// Investigate, and a press started a duplicate investigation.
// triage-r7: the peek stated the newest event as a relative age with no UTC
// time.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AlertEvent, AlertGroup } from '../lib/types';
import { GroupPeek, pressPlan, ACK_CAP } from './Alerts';

const group = (over: Partial<AlertGroup> = {}): AlertGroup =>
  ({
    id: 'es-2',
    name: 'Rule 2',
    kind: 'suricata',
    sev: 'high',
    count: 4,
    verdict: 'untriaged',
    conf: null,
    latest: '4m',
    latestTs: '2026-12-06T10:16:00Z',
    inherited: false,
    events: [],
    ...over,
  }) as AlertGroup;

type Extra = Partial<Pick<Parameters<typeof GroupPeek>[0], 'feed' | 'ack'>>;
const mount = (g: AlertGroup, onInvestigate = vi.fn(), onOpen = vi.fn(), extra: Extra = {}) => {
  render(
    <MemoryRouter>
      <GroupPeek g={g} pending={false} onInvestigate={onInvestigate} onOpen={onOpen} {...extra} />
    </MemoryRouter>,
  );
  return { onInvestigate, onOpen };
};

describe('the peek of a group that gets an investigation (triage-r4)', () => {
  it('offers Open investigation and no Investigate once the group has one', () => {
    const { onOpen, onInvestigate } = mount(group({ invId: 'inv-2' }));
    expect(screen.queryByTestId('group-peek-investigate')).toBeNull();
    expect(screen.getByTestId('group-peek-answer').textContent).not.toContain('has not investigated');
    // Each label of the brief is a heading (panel of 1.6.2, L15).
    expect(screen.getByRole('heading', { level: 2, name: 'What waits on you' })).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('group-peek-open'));
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onInvestigate).not.toHaveBeenCalled();
  });

  it('turns Investigate off while an investigation is in progress', () => {
    mount(group({ triaging: true }));
    expect(screen.getByTestId('group-peek-investigate')).toBeDisabled();
    expect(screen.getByTestId('group-peek-answer').textContent).toBe('soc-ai investigates this alert group now.');
  });

  it('NEGATIVE CONTROL: a group with no investigation keeps Investigate', () => {
    const { onInvestigate } = mount(group());
    fireEvent.click(screen.getByTestId('group-peek-investigate'));
    expect(onInvestigate).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('group-peek-open')).toBeNull();
    expect(screen.getByTestId('group-peek-answer').textContent).toBe('soc-ai has not investigated this alert group.');
  });
});

describe('the newest event of the peek (triage-r7)', () => {
  it('holds the UTC time in its hover', () => {
    mount(group());
    const newest = screen.getByTestId('group-peek-newest');
    expect(newest.textContent).toBe('4m ago');
    expect(newest.getAttribute('title')).toContain('2026-12-06 10:16');
    expect(newest.getAttribute('title')).toContain('UTC');
  });
});

// Panel 1.6.2, M21: the drawer of a group with no verdict showed no events, no
// port and no Acknowledge.
describe('the events and the Acknowledge of the peek (M21)', () => {
  const ev = (n: number, o: Partial<AlertEvent> = {}): AlertEvent => ({
    id: `ev-${n}`,
    src: '192.0.2.10',
    dst: `198.51.100.${n}`,
    port: 8443,
    host: 'sensor-a',
    ts: `2026-12-06T10:0${n}:00Z`,
    ...o,
  });
  const feed = (events: AlertEvent[] | undefined, o = {}) => ({
    events,
    loading: false,
    more: false,
    loadingMore: false,
    acks: {},
    onRetry: vi.fn(),
    onMore: vi.fn(),
    ...o,
  });
  const ackOf = (g: AlertGroup, o = {}) => ({ plan: pressPlan([g], [g], ACK_CAP), onAck: vi.fn(), ...o });
  const show = (g: AlertGroup, extra: Extra) => mount(g, vi.fn(), vi.fn(), extra);

  it('shows the time, the endpoints with the port, and the host of each event', () => {
    show(group(), { feed: feed([ev(1), ev(2, { host: 'web-1', hostIp: '192.0.2.77', src: '—', dst: '—', port: null })]) });
    const [first, host] = screen.getAllByTestId('peek-event');
    expect(first.textContent).toContain('2026-12-06 10:01:00 UTC');
    expect(first.textContent).toContain('192.0.2.10');
    expect(first.textContent).toContain('198.51.100.1:8443');
    expect(first.textContent).toContain('sensor-a');
    // A host detection has no flow. Its line names the machine and no dash.
    expect(host.textContent).toContain('web-1');
    expect(host.textContent).toContain('192.0.2.77');
    expect(host.textContent).not.toContain('—');
  });

  it('states which events are acknowledged, and counts the identical ones apart', () => {
    const same = (n: number, o = {}) => ev(1, { id: `same-${n}`, ...o });
    show(group(), {
      feed: feed([same(1), same(2), same(3, { acknowledged: true }), same(4, { escalated: true, acknowledged: true })], {
        acks: { 'same-2': 'done' },
      }),
    });
    const lines = screen.getAllByTestId('peek-event');
    expect(lines).toHaveLength(3);
    expect(lines[0].textContent).not.toMatch(/Acknowledged|×/);
    expect(lines[1].textContent).toContain('×2');
    expect(lines[1].textContent).toContain('Acknowledged');
    expect(lines[2].textContent).toContain('On a case');
  });

  it('states an escalation with no answer, and why an alert stays open', () => {
    const same = (n: number, o = {}) => ev(1, { id: `same-${n}`, ...o });
    const lost = 'Security Onion did not answer the escalation of this alert. A case can exist.';
    const hold = 'A blocklist lists 198.51.100.1. Investigate this alert.';
    show(group(), {
      feed: feed([same(1), same(2, { escalationNote: lost }), same(3, { holdNote: hold }), same(4, { holdNote: hold })], {
        acks: { 'same-4': 'done' },
      }),
    });
    const lines = screen.getAllByTestId('peek-event');
    expect(lines).toHaveLength(4);
    expect(within(lines[1]).getByText('Escalation not confirmed').getAttribute('title')).toBe(lost);
    expect(lines[2].textContent).toContain(hold);
    // NEGATIVE CONTROL: a plain event has no note, and an acknowledged one holds nothing open.
    expect(lines[0].textContent).not.toMatch(/not confirmed|blocklist/);
    expect(lines[3].textContent).not.toMatch(/not confirmed|blocklist/);
  });

  it('shows five lines, then the others, then the next page', () => {
    const f = feed(Array.from({ length: 7 }, (_, i) => ev(i + 1)), { more: true });
    show(group(), { feed: f });
    expect(screen.getAllByTestId('peek-event')).toHaveLength(5);
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Show 2 more lines' }));
    expect(screen.getAllByTestId('peek-event')).toHaveLength(7);
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(f.onMore).toHaveBeenCalledTimes(1);
  });

  it('keeps the addresses of the group and a Retry when the read fails', () => {
    const f = feed(undefined, { error: 'The grid did not answer.' });
    show(group({ src: '192.0.2.10', dst: '198.51.100.7' }), { feed: f });
    expect(screen.getByTestId('group-peek').textContent).toContain('198.51.100.7');
    expect(within(screen.getByRole('alert')).getByText(/The grid did not answer\./)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(f.onRetry).toHaveBeenCalledTimes(1);
  });

  it('says that it reads the events, and NEGATIVE CONTROL: that a read found none', () => {
    const { unmount } = render(
      <MemoryRouter>
        <GroupPeek g={group()} pending={false} onInvestigate={vi.fn()} feed={feed(undefined)} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Loading events')).toBeTruthy();
    unmount();
    show(group(), { feed: feed([]) });
    expect(screen.getByText('No events in window.')).toBeTruthy();
  });

  it('offers Acknowledge with its count and its key beside the one primary', () => {
    const g = group({ count: 16, ackedCount: 10, escalatedCount: 0 });
    const ack = ackOf(g);
    show(g, { ack });
    const button = screen.getByTestId('group-peek-ack');
    expect(button.textContent).toBe('Acknowledge 1 group · 6 alerts');
    expect(button.getAttribute('title')).toContain('Key: a.');
    expect(button.getAttribute('data-variant')).toBe('secondary');
    expect(screen.getByTestId('group-peek-investigate').getAttribute('data-variant')).toBe('primary');
    fireEvent.click(button);
    expect(ack.onAck).toHaveBeenCalledTimes(1);
    expect(screen.getByText('soc-ai investigates the most representative event of the alert group.')).toBeTruthy();
  });

  it('turns Acknowledge off while the write is on its way, and shows the mark', () => {
    const g = group();
    show(g, { ack: ackOf(g, { mark: { state: 'pending' }, out: true }) });
    expect(screen.getByTestId('group-peek-ack')).toBeDisabled();
    expect(screen.getByTestId('group-ack-mark').getAttribute('data-state')).toBe('pending');
  });

  it('turns Acknowledge off when a press writes nothing, and keeps it on after a write', () => {
    const handled = group({ count: 4, ackedCount: 4, escalatedCount: 0 });
    const { unmount } = render(
      <MemoryRouter>
        <GroupPeek g={handled} pending={false} onInvestigate={vi.fn()} ack={ackOf(handled)} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('group-peek-ack')).toBeDisabled();
    expect(screen.getByTestId('group-peek-ack').getAttribute('title')).toContain('A press writes nothing.');
    unmount();
    const g = group({ ackedCount: null, escalatedCount: null });
    show(g, { ack: ackOf(g, { mark: { state: 'done' } }) });
    expect(screen.getByTestId('group-peek-ack')).toBeEnabled();
  });

  it('offers no Acknowledge once the group has an investigation', () => {
    const g = group({ invId: 'inv-2' });
    show(g, { ack: ackOf(g) });
    expect(screen.queryByTestId('group-peek-ack')).toBeNull();
  });
});
