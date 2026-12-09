// Dogfood 2026-10-06 C5: the lead 6 hunt found no DCSync and showed
// T1003.006. A hunt that found no traffic showed "Affected hosts 2". The
// recommended actions held steps the analyst cannot take from the console.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHunts: vi.fn().mockResolvedValue([]),
  getLead: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  postHuntChat: vi.fn(),
  getAbout: vi.fn(),
}));

import { getAbout, getHunt } from '../lib/api';
import { huntHosts } from '../lib/huntGraph';
import { HuntDetail } from './HuntDetail';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: false,
};

function hunt(over: Partial<HuntDetailData>): HuntDetailData {
  return {
    id: 'H-6',
    objective: 'hunt for dcsync',
    kind: 'chat',
    status: 'complete',
    narrative: 'n',
    findings: [],
    affectedHosts: ['10.1.10.11', '10.1.10.12'],
    mitreTechniques: ['T1003.006'],
    recommendedActions: [{ title: 'Promote finding F1', rationale: 'r' }],
    operatorActions: [{ title: 'Re-extend the events window beyond 30 days', rationale: 'r2' }],
    confidence: 0.6,
    startedBy: 'analyst',
    elapsedLabel: '6m',
    elapsedSec: 360,
    ts: '2026-10-06T00:00:00Z',
    timeline: [],
    diff: null,
    ...over,
  };
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/hunts/H-6']}>
      <Routes>
        <Route path="/hunts/:id" element={<HuntDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('HuntDetail right rail', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAbout).mockResolvedValue(about);
  });

  it('names hosts and no technique when the hunt found no threat', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_threat' }));
    mount();
    expect(await screen.findByText('Hosts named')).toBeInTheDocument();
    expect(screen.queryByText('Affected hosts')).toBeNull();
    expect(screen.queryByText('MITRE ATT&CK')).toBeNull();
  });

  it('keeps affected hosts and the technique beside a threat', async () => {
    // Negative control: a threat finding supports both.
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        outcome: 'threat_found',
        findings: [
          {
            title: 'replication request',
            detail: 'd',
            severity: 'medium',
            category: 'threat',
            hosts: [],
            citations: [],
            validatorNote:
              'Severity held at medium. The finding cites alerts only. An investigation can raise it.',
          },
        ],
      }),
    );
    mount();
    // The report of a threat hunt marks its hosts affected. The panel names
    // the hosts and marks the affected ones (AB3).
    expect(await screen.findByText('Hosts named')).toBeInTheDocument();
    expect(screen.getByTestId('hunt-hosts-affected').textContent).toBe(
      '2 affected: a threat finding or the report names them.',
    );
    expect(screen.getByText('MITRE ATT&CK')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Severity held at medium. The finding cites alerts only. An investigation can raise it.',
      ),
    ).toBeInTheDocument();
  });

  it('counts the hosts of the findings and of the report in one list with the map', async () => {
    // Dogfood 2026-11-17, AB3: "Hosts named 12" from the report stood beside
    // a map of 18 hosts from the findings.
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        outcome: 'no_threat',
        affectedHosts: ['10.1.10.11', '10.1.10.12'],
        findings: [
          {
            title: 'beacon is ntp',
            detail: 'd',
            severity: 'info',
            category: 'observation',
            hosts: ['10.1.10.11', '10.1.10.21', '10.1.10.22'],
            citations: [],
          },
        ],
      }),
    );
    mount();
    expect(await screen.findByText('Hosts named')).toBeInTheDocument();
    expect(screen.getByTestId('hunt-hosts-count').textContent).toBe('4');
    // A count is no control, so it wears no accent (review 2026-12-06, hunt-x10).
    expect(screen.getByTestId('hunt-hosts-count').className).not.toContain('text-accent');
    // One column at every width. The rail is one band after the pictures
    // and before the findings, and its cards stand side by side from the xl
    // width (hunt-x10, hunt-x14, hunt-y5).
    const columns = screen.getByTestId('hunt-columns');
    expect(columns.className).not.toMatch(/(xl|lg):grid-cols-/);
    expect(screen.getByTestId('hunt-rail').className).toContain('xl:grid-cols-[repeat(auto-fit');
    // The prose of a finding holds to 80ch at the full width.
    expect(screen.getByText('d').className).toContain('max-w-[80ch]');
    expect(screen.getByTestId('hunt-rail').className).toContain('order-2');
    expect(screen.getByTestId('hunt-main-band').className).toContain('order-3');
    expect(huntHosts(
      [{ title: 't', detail: 'd', severity: 'info', category: 'observation', hosts: ['10.1.10.11', '10.1.10.21', '10.1.10.22'], citations: [] }],
      ['10.1.10.11', '10.1.10.12'],
    ).length).toBe(4);
    // NEGATIVE CONTROL: a hunt that found no threat marks no host affected.
    expect(screen.queryByTestId('hunt-hosts-affected')).toBeNull();
  });

  it('marks a host that a threat finding names, whatever the stored outcome word', async () => {
    // The demo hunt read "threats_confirmed", and the panel marked nothing.
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        outcome: 'threats_confirmed',
        affectedHosts: [],
        findings: [
          { title: 'beacon', detail: 'd', severity: 'high', category: 'threat', hosts: ['10.1.10.31'], citations: [] },
        ],
      }),
    );
    mount();
    expect((await screen.findByTestId('hunt-hosts-affected')).textContent).toBe(
      '1 affected: a threat finding or the report names it.',
    );
  });

  it('lists the operator steps apart from the console actions', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_threat' }));
    mount();
    expect(await screen.findByText('Promote finding F1')).toBeInTheDocument();
    expect(screen.queryByText('Re-extend the events window beyond 30 days')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '1 step needs the operator' }));
    expect(screen.getByText('Re-extend the events window beyond 30 days')).toBeInTheDocument();
  });
});

// Review 2026-12-06. N4: the split Lead 22 hunt said "No malicious
// indication" over three red affected hosts, one of them the grid node.
// hunt-11: the same validator note repeated on four cards. hunt-20: the
// text "reports found:false" reached the analyst.
describe('the hunt page after the review of 2026-12-06', () => {
  beforeEach(() => {
    vi.mocked(getAbout).mockResolvedValue(about);
  });

  const SPLIT = hunt({
    outcome: 'threats_confirmed',
    outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
    assessment: 'no_malicious_indication',
    affectedHosts: ['192.0.2.26', 'securityonion', '198.51.100.46'],
    findings: [
      {
        title: 'Single failed SSH login',
        detail: 'The host record lookup reports found:false for 192.0.2.26.',
        severity: 'low',
        category: 'threat',
        hosts: ['192.0.2.26', 'securityonion'],
        citations: [],
        verdict: 'true_positive',
      },
      {
        title: 'No network record',
        detail: 'd',
        severity: 'low',
        category: 'visibility_gap',
        hosts: ['192.0.2.26'],
        citations: [],
        validatorNote: 'The citations name no gathered evidence.',
      },
      {
        title: 'No dossier',
        detail: 'd',
        severity: 'low',
        category: 'visibility_gap',
        hosts: [],
        citations: [],
        validatorNote: 'The citations name no gathered evidence.',
      },
      {
        title: 'Feeds not loaded',
        detail: 'd',
        severity: 'low',
        category: 'visibility_gap',
        hosts: [],
        citations: [],
        validatorNote: 'The citations name no gathered evidence.',
      },
    ],
  });

  it('marks no host affected when the verdicts oppose the answer, and draws neutral tokens', async () => {
    vi.mocked(getHunt).mockResolvedValue(SPLIT);
    mount();
    expect(await screen.findByText('Hosts named')).toBeInTheDocument();
    expect(screen.queryByTestId('hunt-hosts-affected')).toBeNull();
    const chips = document.querySelectorAll('[data-affected="true"]');
    expect(chips.length).toBe(0);
  });

  it('NEGATIVE CONTROL: a threat hunt marks its hosts with a marker, not a red box', async () => {
    vi.mocked(getHunt).mockResolvedValue({ ...SPLIT, assessment: 'malicious' });
    mount();
    expect((await screen.findByTestId('hunt-hosts-affected')).textContent).toBe(
      '3 affected: a threat finding or the report names them.',
    );
    const chip = document.querySelector('[data-affected="true"]') as HTMLElement;
    expect(chip.className).not.toMatch(/border-danger|text-danger/);
    expect(chip.querySelector('.bg-danger')).not.toBeNull();
  });

  it('states a shared validator note once and names the other cards', async () => {
    vi.mocked(getHunt).mockResolvedValue(SPLIT);
    mount();
    await screen.findByText('Hosts named');
    const notes = screen.getAllByTestId('finding-validator-note');
    expect(notes).toHaveLength(1);
    expect(notes[0].textContent).toBe('The citations name no gathered evidence. The same note holds for F3 and F4.');
  });

  it('reads a raw result flag of a tool in words', async () => {
    vi.mocked(getHunt).mockResolvedValue(SPLIT);
    mount();
    expect(await screen.findByText(/reports no record for 192\.0\.2\.26/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/found:false/);
  });
});
