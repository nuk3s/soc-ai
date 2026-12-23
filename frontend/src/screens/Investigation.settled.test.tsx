// A pipeline-fallback run failed BEFORE reaching a verdict — the red panel says
// "re-run it to get a real verdict". Rendering "VERDICT SETTLED — TAKE ACTION"
// (ack/escalate) directly under it contradicts that guidance (dogfood
// 2026-07-15): there is no settled verdict to act on.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  ackGroup: vi.fn(),
  escalateGroup: vi.fn(),
}));

import { ackGroup, escalateGroup } from '../lib/api';
import { Investigation } from './Investigation';

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'GPL ICMP Large ICMP Packet',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'needs_more_info',
    conf: 0.3,
    rationale: 'pipeline fallback',
    summary: [{ t: 'text', v: 'fallback' }],
    status: 'complete',
    elapsedLabel: '4m 5s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

describe('settled-action bar vs pipeline fallback', () => {
  it('suppresses the settled bar on a fallback run', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ fallback: { provenance: 'pipeline_fallback' } })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByText('No automatic action')).toBeNull();
    expect(screen.getByText(/failed before it reached a verdict/i)).toBeTruthy();
  });

  it('keeps the settled bar on a genuine actionless complete run', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ fallback: null, verdict: 'false_positive' })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.getByText('No automatic action')).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------
// What the bar reports back. These two buttons call the SAME endpoints the
// Alerts console does, and those endpoints learned to distinguish their
// outcomes while this bar went on reading `escalated`/`total` and discarding
// everything else. So it called an empty case a successful escalate, and an
// ack that changed nothing visible read as a button that did not work.
//
// Rendered in the drawer layout deliberately: that is where an analyst
// finishing a triage actually presses these.

const mountDrawer = () =>
  render(
    <MemoryRouter>
      <Investigation inv={baseInv({ fallback: null, verdict: 'false_positive' })} layout="drawer" />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(ackGroup).mockReset();
  vi.mocked(escalateGroup).mockReset();
});

describe('what the settled-action bar reports', () => {
  it('names an empty case rather than calling it an escalate', async () => {
    // Security Onion created the case and attached nothing, so the alert is on
    // no case and an empty one is now sitting in the queue under a title that
    // reads like an incident. The old bar rendered "Escalated 0 of 1 event to
    // a case" and never named case-9f3, which only a human can close.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0,
      failed: 1,
      total: 1,
      capped: false,
      empty_cases: ['case-9f3'],
    });
    mountDrawer();
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
    const msg = await screen.findByText(/no alert on it/i);
    expect(msg).toHaveTextContent('Security Onion created case case-9f3 with no alert on it.');
    expect(msg).toHaveTextContent(/^soc-ai opened no case for GPL ICMP Large ICMP Packet\. The escalation of 1 alert failed\./);
  });

  it('says why a press opened nothing, instead of reporting it as a clean escalate', async () => {
    // The three reasons a press withholds a case, each with its own source and
    // its own sentence. Summed into one number they produced the original
    // defect: seventeen "already escalated" alerts, not one of which had a
    // case.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 1,
      failed: 0,
      total: 20,
      capped: false,
      already_escalated: 3,
      already_acked: 5,
      unresolved: 2,
    });
    mountDrawer();
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
    const msg = await screen.findByText(/already on a case/i);
    expect(msg).toHaveTextContent(/3 alerts of .* are already on a case\. soc-ai opened no second case\./);
    expect(msg).toHaveTextContent(/5 alerts of .* are already acknowledged\./);
    expect(msg).toHaveTextContent(/2 alerts of .* have an earlier escalate with an unknown outcome\./);
  });

  it('tells the analyst when acknowledged alerts will stay on screen anyway', async () => {
    // The index cannot hide an alert Security Onion has already acknowledged,
    // so those rows do not go away however many times the button is pressed.
    // Unsaid, a working button reads as a broken one.
    vi.mocked(ackGroup).mockResolvedValue({
      acked: 1,
      failed: 0,
      total: 18,
      capped: false,
      already_acked: 17,
    });
    mountDrawer();
    fireEvent.click(screen.getByTestId('settled-ack'));
    const msg = await screen.findByText(/already acknowledged in Security Onion/i);
    expect(msg).toHaveTextContent(/so they stay listed/i);
  });

  it('a clean press says only what happened', async () => {
    // NEGATIVE CONTROL. Every clause is conditional, so a press with nothing
    // withheld, nothing empty and nothing left must not manufacture a caveat —
    // a message that always carries one is a message nobody reads.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 2,
      failed: 0,
      total: 2,
      capped: false,
    });
    mountDrawer();
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
    await waitFor(() => expect(escalateGroup).toHaveBeenCalledTimes(1));
    const msg = await screen.findByText(/soc-ai opened 2 cases/i);
    expect(msg.textContent).toBe('soc-ai opened 2 cases for GPL ICMP Large ICMP Packet.');
  });
});

// Dogfood 2026-10-19, R2-D15: a press that wrote nothing read like a write.
describe('a settled-bar press that wrote nothing', () => {
  it('reads in the info tone and counts as no action', async () => {
    vi.mocked(ackGroup).mockResolvedValue({
      acked: 0,
      failed: 0,
      total: 0,
      capped: false,
      already_acked: 2,
    });
    mountDrawer();
    fireEvent.click(screen.getByTestId('settled-ack'));
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.dataset.tone).toBe('info');
    expect(screen.getByTestId('flow-step-action').dataset.state).not.toBe('done');
  });

  it('control: a press that wrote reads in the ok tone', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 2, failed: 0, total: 2, capped: false });
    mountDrawer();
    fireEvent.click(screen.getByTestId('settled-ack'));
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.dataset.tone).toBe('ok');
  });
});

// Walk 2026-12-12, state C: the audit trail refused each write. A press where
// every write failed counted as a write: the line read in the ok tone, and the
// Alerts list hid the rule.
describe('a settled-bar press where the writes failed', () => {
  it('reads as a fault with the reason, and hides nothing on the Alerts list', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 0, failed: 5, total: 5, capped: false, failed_cause: 'audit' });
    const onAcked = vi.fn();
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ fallback: null, verdict: 'false_positive' })}
          layout="drawer"
          onAcked={onAcked}
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByTestId('settled-ack'));
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.dataset.tone).toBe('err');
    expect(msg).toHaveTextContent('soc-ai acknowledged no alert of GPL ICMP Large ICMP Packet.');
    expect(msg).toHaveTextContent('soc-ai cannot write the audit trail.');
    expect(onAcked).not.toHaveBeenCalled();
    expect(screen.getByTestId('flow-step-action').dataset.state).not.toBe('done');
  });

  it('an escalate where every write failed reads as a fault', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 0, failed: 2, total: 2, capped: false, failed_cause: 'grid' });
    mountDrawer();
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.dataset.tone).toBe('err');
    expect(msg).toHaveTextContent('Security Onion did not accept the escalation.');
  });
});

// Dogfood 2026-10-06, investigation S2: the settled bar asked nothing before
// it wrote to the whole detection group. The escalate asks first.
describe('the settled bar confirm step', () => {
  it('writes no escalate on the first click or on Cancel', () => {
    vi.mocked(escalateGroup).mockClear();
    mountDrawer();
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    expect(escalateGroup).not.toHaveBeenCalled();
    expect(screen.getByTestId('settled-confirm').textContent).toContain(
      'Open one Security Onion case for each alert of this rule.',
    );
    // RU3f: no route removes the write, and the form says so.
    expect(screen.getByTestId('settled-confirm').textContent).toContain(
      'soc-ai has no undo for this write. Change it in Security Onion.',
    );
    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
    expect(screen.queryByTestId('settled-confirm')).toBeNull();
    expect(escalateGroup).not.toHaveBeenCalled();
  });
});

// Owner rule: the console Acknowledge never asks first. The settled bar asked
// "Confirm acknowledge" before its group write (round 2 integration). The
// button states the write in the words of the row buttons, and one press
// writes.
describe('the Acknowledge of the settled bar', () => {
  it('writes the group on one press with no confirm, and states the write on the button', async () => {
    vi.mocked(ackGroup).mockClear().mockResolvedValue({ acked: 2, failed: 0, total: 2, capped: false });
    mountDrawer();
    const button = screen.getByRole('button', { name: 'Acknowledge rule · alert count not known' });
    expect(button.getAttribute('title')).toBe(
      'This writes to Security Onion. Acknowledge every unacknowledged alert of this rule. ' +
        'soc-ai has no undo for this write. Change it in Security Onion.',
    );
    fireEvent.click(button);
    expect(screen.queryByTestId('settled-confirm')).toBeNull();
    await waitFor(() => expect(ackGroup).toHaveBeenCalledTimes(1));
  });
});

// Review of the design refresh, M5 (CS3). The bar named the case ids of its
// escalate as plain text, and the url of each case went unused. When the
// message goes away, the bar has no record to read. Each case id of the
// result is a link to its case in Security Onion, as on the action card.
describe('the case of an escalate from the settled bar', () => {
  const press = () => {
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
  };

  it('links each case that the escalate opened', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 2,
      failed: 0,
      total: 2,
      capped: false,
      cases: [
        { id: 'case-7a1', url: 'https://so.example/#/case/case-7a1' },
        { id: 'case-7a2', url: 'https://so.example/#/case/case-7a2' },
      ],
    });
    mountDrawer();
    press();
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.textContent).toBe('soc-ai opened 2 cases for GPL ICMP Large ICMP Packet: case-7a1, case-7a2.');
    expect(within(msg).getByRole('link', { name: 'case-7a1' })).toHaveAttribute('href', 'https://so.example/#/case/case-7a1');
    expect(within(msg).getByRole('link', { name: 'case-7a2' })).toHaveAttribute('href', 'https://so.example/#/case/case-7a2');
  });

  it('links the case that an alert is already on', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0,
      failed: 0,
      total: 1,
      capped: false,
      already_escalated: 1,
      existing_cases: [{ id: 'case-3c9', url: 'https://so.example/#/case/case-3c9' }],
    });
    mountDrawer();
    press();
    const msg = await screen.findByTestId('settled-msg');
    expect(msg).toHaveTextContent('The alert of GPL ICMP Large ICMP Packet is already on case case-3c9.');
    expect(within(msg).getByRole('link', { name: 'case-3c9' })).toHaveAttribute('href', 'https://so.example/#/case/case-3c9');
  });

  it('NEGATIVE CONTROL: a case with no page reads as its id, and an ack names no link', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 1,
      failed: 0,
      total: 1,
      capped: false,
      cases: [{ id: 'case-7a1', url: null }],
    });
    mountDrawer();
    press();
    const msg = await screen.findByTestId('settled-msg');
    expect(msg.textContent).toBe('soc-ai opened 1 case for GPL ICMP Large ICMP Packet: case-7a1.');
    expect(within(msg).queryByRole('link')).toBeNull();
  });
});

describe('the settled bar while a guard holds the acknowledge', () => {
  const HOLD =
    'Auto-ack is on. An indicator of this alert matched a blocklist or a MISP event. ' +
    'Examine the hit before you acknowledge the alert.';

  it('states the hold, asks for no acknowledge, and makes no button the primary one', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ fallback: null, verdict: 'false_positive', ackHold: HOLD })} layout="page" />
      </MemoryRouter>,
    );
    const bar = screen.getByTestId('settled-bar');
    expect(within(bar).getByTestId('settled-hold')).toHaveTextContent(HOLD);
    expect(bar).not.toHaveTextContent('Acknowledge this detection to close it.');
    expect(within(bar).getByTestId('settled-ack').className).not.toContain('bg-accent');
    // The analyst can still acknowledge after the look at the hit.
    expect(within(bar).getByTestId('settled-ack')).toBeEnabled();
  });

  it('keeps the primary Acknowledge with no hold', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ fallback: null, verdict: 'false_positive', ackHold: null })} layout="page" />
      </MemoryRouter>,
    );
    const bar = screen.getByTestId('settled-bar');
    expect(bar).toHaveTextContent('Acknowledge this detection to close it.');
    expect(within(bar).queryByTestId('settled-hold')).toBeNull();
    expect(within(bar).getByTestId('settled-ack').className).toContain('bg-accent');
  });
});
