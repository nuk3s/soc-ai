// Wave 2 Task 7 — detection tuning stays reachable from alert context.
//
// The Operate hub (Task 6) now owns Detection Tuning as a Config panel, but
// noise NOMINATIONS still start on THIS screen: an analyst staring at a group
// that fires constantly needs a way to the tuning panel without hunting
// through the nav first. This file pins the regression the Operate-group move
// must not cause — detection tuning going unreachable from the place noise
// actually gets noticed — and that the link is a per-GROUP affordance, not
// one that multiplies across a group's expanded events.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';

const { GROUP_A, GROUP_B, navigate } = vi.hoisted(() => ({
  navigate: vi.fn(),
  GROUP_A: {
    id: 'g1',
    name: 'ET SCAN Test Detection A',
    kind: 'suricata',
    sev: 'high',
    count: 3,
    verdict: 'untriaged',
    conf: null,
    latest: '2m ago',
    inherited: false,
    events: [],
  },
  GROUP_B: {
    id: 'g2',
    name: 'ET SCAN Test Detection B',
    kind: 'suricata',
    sev: 'medium',
    count: 1,
    verdict: 'untriaged',
    conf: null,
    latest: '5m ago',
    inherited: false,
    events: [],
  },
}));

vi.mock('react-router-dom', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [GROUP_A, GROUP_B], truncated: false, other_docs: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  getAlertGroupEvents: vi.fn().mockResolvedValue([
    { id: 'ev1', src: '—', dst: '—', host: '—', sev: 'high', ts: '2026-08-18T00:00:00Z', ago: '2m' },
    { id: 'ev2', src: '—', dst: '—', host: '—', sev: 'high', ts: '2026-08-18T00:01:00Z', ago: '1m' },
  ]),
}));

import { ruleKeyOf } from '../lib/api';
import { tuneRule } from '../lib/ruleDecision';
import { Alerts } from './Alerts';

function mount() {
  return render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
}

describe('Alerts — tune-rule deep-link into detection tuning', () => {
  beforeEach(() => navigate.mockClear());

  // RU2: mute and the rule decision are one place. The link opens the
  // decision page of the rule of the row, which holds the mute.
  it('offers a tune-rule link on an alert group that opens the decision page of that rule', async () => {
    mount();
    await screen.findByText(GROUP_A.name);
    fireEvent.click(screen.getByText(GROUP_A.name));
    fireEvent.click(screen.getByText(GROUP_B.name));
    // A link in the console is a NavArrow: the label and a right arrow
    // (design system, 2026-12-05).
    const [link, second] = screen.getAllByRole('link', { name: /tune rule/i });
    // Quiet, so the least used action is not the only accent of the row
    // (triage-x9).
    expect(link.getAttribute('data-tone')).toBe('quiet');
    expect(link).toHaveAttribute('title', 'Open the rule decision');
    expect(link).toHaveAttribute('href', `/needs-you/rule/${ruleKeyOf(GROUP_A.name)}`);
    // Each row opens the page of its own rule.
    expect(second).toHaveAttribute('href', `/needs-you/rule/${ruleKeyOf(GROUP_B.name)}`);
  });

  // NEGATIVE CONTROL: a group with no rule name has no rule to decide on.
  it('keeps Detection tuning for a group that names no rule', () => {
    expect(tuneRule('suricata.alert', 'unnamed')).toEqual({
      href: '/config#detection-tuning',
      title: 'Open Detection tuning',
    });
    expect(tuneRule('  ', 'suricata').href).toBe('/config#detection-tuning');
    expect(tuneRule(GROUP_A.name, 'notice').href).toBe(`/needs-you/rule/${ruleKeyOf(GROUP_A.name)}`);
  });

  it('does not also toggle the group row when the link is clicked', async () => {
    mount();
    await screen.findByText(GROUP_A.name);
    fireEvent.click(screen.getByText(GROUP_A.name));
    fireEvent.click(screen.getByRole('link', { name: /tune rule/i }));
    // The row stays open: its own onClick never ran behind the link's.
    expect(screen.getByRole('link', { name: /tune rule/i })).toBeInTheDocument();
  });

  // Panel 1.6.2, O7: the link stood on every row of the list.
  it('shows no rule link on a closed row, and one after the row opens, not one per event', async () => {
    mount();
    await screen.findByText(GROUP_A.name);
    await screen.findByText(GROUP_B.name);
    expect(screen.queryAllByRole('link', { name: /tune rule/i })).toHaveLength(0);
    fireEvent.click(screen.getByText(GROUP_A.name));
    await waitFor(() => expect(screen.queryByText('Loading events')).toBeNull());
    expect(screen.getAllByRole('link', { name: /tune rule/i })).toHaveLength(1);
  });

  // The row opened with a pointer only, so the link needs a button that the
  // keyboard reaches.
  it('opens and closes the row from a button that names the rule', async () => {
    mount();
    await screen.findByText(GROUP_A.name);
    const open = screen.getByRole('button', { name: `Show the events of ${GROUP_A.name}` });
    expect(open).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(open);
    expect(open).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByRole('link', { name: /tune rule/i })).toBeInTheDocument();
    fireEvent.click(open);
    expect(open).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('link', { name: /tune rule/i })).toBeNull();
  });
});
