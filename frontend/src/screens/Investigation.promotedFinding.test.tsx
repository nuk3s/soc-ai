// A promoted investigation names its finding first (dogfood 2026-10-06,
// hunting C4). The page read as a hunt of the whole lead, marked no finding,
// and showed the raw model prompt as the objective. The control: a hunt
// subject with no promoted finding keeps its objective open.
//
// Change E (2026-10-30): a new finding run judges the claim of its finding,
// and the record says so with `judges: 'finding'`. Its page names the finding
// as the subject and the hunt as context. A row stored before the change
// judged the whole hunt and keeps the old labels.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import {
  CHIP_SUBJECT_HUNT,
  SUBJECT_FINDING,
  SUBJECT_HUNT_CONTEXT,
  SUBJECT_OBJECTIVE_CONTEXT,
} from '../lib/tooltips';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { Investigation } from './Investigation';

const PROMPT = 'Read each document id with get_event_raw.';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'doc-1',
    name: 'HTTP service executes id command as root',
    kind: 'hunt',
    host: '192.0.2.30',
    ip: '192.0.2.40',
    verdict: 'true_positive',
    conf: 0.75,
    rationale: 'The response holds uid=0.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '4m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    huntId: 'H1',
    subject: {
      type: 'hunt',
      hunt_id: 'H1',
      objective: PROMPT,
      finding_ordinals: [0, 1],
      finding_titles: ['Port scan', 'HTTP service executes id command as root'],
      lead_id: 16,
      document_ids: ['doc-1', 'doc-2'],
      observation_ids: [],
    },
    promotedFinding: {
      ordinal: 1,
      label: 'F2',
      title: 'HTTP service executes id command as root',
      detail: 'The response from 192.0.2.40 holds uid=0.',
      hosts: ['192.0.2.40', '198.51.100.30'],
      citations: ['doc-1', 'doc-2'],
      attacker: '198.51.100.30',
      victim: '192.0.2.40',
      huntId: 'H1',
      huntTitle: 'Command execution on the web server',
    },
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );

const judged = (): Inv => inv({ subject: { ...inv().subject!, judges: 'finding' } });

describe('an investigation that judges one finding', () => {
  it('names the finding as the subject when the run judges it', () => {
    mount(judged());
    // K3: the finding by its number, with no code label. The title of the
    // brief is the title of the finding, and the block does not repeat it
    // (system-5: the title showed three times in 300 px).
    // Review N3: one line names the finding, the hunt and its lead.
    expect(screen.getByTestId('promoted-line').textContent).toBe('Finding 2 from the hunt of lead 16.Open the hunt');
    expect(screen.getByTestId('promoted-hunt-link').getAttribute('href')).toBe('/hunts/H1');
    expect(screen.queryByTestId('verdict-lead')).toBeNull();
    expect(screen.queryByTestId('promoted-from-hunt')).toBeNull();
    expect(screen.getByTestId('investigation-page-title').textContent).toBe('HTTP service executes id command as root');
    expect(within(screen.getByTestId('investigation-brief')).getAllByText(/HTTP service executes id command as root/)).toHaveLength(1);
    expect(screen.getByText('Context: hunt').getAttribute('title')).toBe(SUBJECT_HUNT_CONTEXT);
    expect(screen.queryByText('Subject: hunt')).toBeNull();
    expect(screen.getByTestId('subject-promoted').textContent).toBe('subject');
    expect(screen.getByText('Finding 2').getAttribute('title')).toBe(SUBJECT_FINDING);
    expect(screen.queryByTestId('verdict-subject')).toBeNull();
    fireEvent.click(screen.getByTestId('show-objective'));
    const objective = screen.getByTestId('subject-objective');
    expect(objective.textContent).toBe(PROMPT);
    expect(objective.getAttribute('title')).toBe(SUBJECT_OBJECTIVE_CONTEXT);
  });

  it('states the name note of the finding under its text (AA2)', () => {
    const note = 'The text names web-2. The hosts of this finding do not include web-2.';
    mount(inv({ promotedFinding: { ...inv().promotedFinding!, nameNote: note } }));
    const block = screen.getByTestId('promoted-finding');
    fireEvent.click(within(block).getByRole('button', { name: 'The finding' }));
    expect(within(block).getByTestId('finding-name-note')).toHaveTextContent(note);
    // The model text stays as it is.
    expect(block).toHaveTextContent('The response from 192.0.2.40 holds uid=0.');
  });

  it('shows no name note for a finding with none (NEGATIVE CONTROL)', () => {
    mount(inv({ promotedFinding: { ...inv().promotedFinding!, nameNote: null } }));
    expect(screen.queryByTestId('finding-name-note')).toBeNull();
  });

  it('names the finding after an admin deleted the hunt', () => {
    // The API reads the finding from the stored subject: the ordinal and the
    // title, with no hosts, no detail and no evidence (routes_hunts
    // _promoted_finding_from_subject). The page named no finding before.
    mount(
      inv({
        subject: { ...inv().subject!, judges: 'finding' },
        promotedFinding: {
          ordinal: 1,
          label: 'F2',
          title: 'HTTP service executes id command as root',
          hosts: [],
          attacker: null,
          victim: null,
          huntId: 'H1',
          huntTitle: 'Command execution on the web server',
        },
      }),
    );
    // No paragraph and no evidence, so no fold.
    expect(screen.getByTestId('promoted-finding').textContent).toBe('Finding 2 from the hunt of lead 16.Open the hunt');
    expect(screen.queryByTestId('promoted-finding-fold')).toBeNull();
    expect(screen.getByTestId('investigation-page-title').textContent).toBe('HTTP service executes id command as root');
    expect(screen.queryByTestId('verdict-subject')).toBeNull();
    expect(screen.getByText('Finding 2').getAttribute('title')).toBe(SUBJECT_FINDING);
    expect(screen.getByTestId('subject-promoted').textContent).toBe('subject');
    expect(screen.queryByTestId('promoted-direction')).toBeNull();
    expect(screen.queryByTestId('promoted-hosts')).toBeNull();
    expect(screen.queryByTestId('promoted-evidence')).toBeNull();
  });
});

describe('a promoted investigation', () => {
  it('names the finding first, with its evidence and its direction', () => {
    // A legacy row: no `judges` key. The run judged the whole hunt.
    mount(inv());
    const panel = screen.getByTestId('promoted-finding');
    expect(screen.getByTestId('promoted-line').textContent).toBe('Promoted finding 2 from the hunt of lead 16.Open the hunt');
    // The paragraph and the evidence are in a closed fold (review N3).
    expect(within(panel).queryByText('The response from 192.0.2.40 holds uid=0.')).toBeNull();
    expect(screen.queryByTestId('promoted-evidence')).toBeNull();
    fireEvent.click(within(panel).getByRole('button', { name: 'The finding' }));
    expect(within(panel).getByText(/holds uid=0/)).toBeTruthy();
    expect(screen.getByText('Subject: hunt').getAttribute('title')).toBe(CHIP_SUBJECT_HUNT);
    expect(screen.getByTestId('subject-promoted').textContent).toBe('promoted');
    // The finding block names the subject. The first sentence of the
    // objective shows only on a hunt run with no finding.
    expect(screen.queryByTestId('verdict-subject')).toBeNull();
    expect(within(screen.getByTestId('promoted-direction')).getAllByTestId('entity-link').map((a) => a.textContent)).toEqual([
      '198.51.100.30',
      '192.0.2.40',
    ]);
    expect(within(screen.getByTestId('promoted-evidence')).getAllByRole('button').length).toBe(2);
    expect(screen.getByTestId('subject-promoted')).toBeTruthy();
  });

  it('puts the prompt behind "Show objective"', () => {
    mount(inv());
    expect(screen.queryByTestId('subject-objective')).toBeNull();
    expect(screen.queryByTestId('subject-objective-lead')).toBeNull();
    fireEvent.click(screen.getByTestId('show-objective'));
    expect(screen.getByTestId('subject-objective').textContent).toBe(PROMPT);
  });

  // QU4 (usability study 2026-11-22, B5). The finding names the internal
  // machine, and the anchor flow goes out from it. The block shows the flow.
  it('shows the direction of the anchor flow, the rule of the Investigations list', () => {
    mount(
      inv({
        promotedFinding: {
          ...inv().promotedFinding!,
          attacker: '198.51.100.30',
          victim: '192.0.2.40',
          source: '192.0.2.40',
          target: '198.51.100.30',
        },
      }),
    );
    expect(within(screen.getByTestId('promoted-direction')).getAllByTestId('entity-link').map((a) => a.textContent)).toEqual([
      '192.0.2.40',
      '198.51.100.30',
    ]);
  });

  it('shows no arrow when the run holds no flow direction (NEGATIVE CONTROL)', () => {
    // The finding still names an attacker and a victim. The page draws no
    // arrow from them.
    mount(inv({ promotedFinding: { ...inv().promotedFinding!, source: null, target: null } }));
    expect(screen.queryByTestId('promoted-direction')).toBeNull();
    expect(screen.getByTestId('promoted-hosts').textContent).toContain('Hosts the finding names:');
  });

  it('lists the hosts when the finding states no direction', () => {
    mount(inv({ promotedFinding: { ...inv().promotedFinding!, attacker: null, victim: null } }));
    expect(screen.queryByTestId('promoted-direction')).toBeNull();
    expect(screen.getByTestId('promoted-hosts').textContent).toContain('Hosts the finding names:');
  });

  it('control: a one-line objective with no promoted finding shows whole, with no fold', () => {
    mount(inv({ promotedFinding: null }));
    expect(screen.queryByTestId('promoted-finding')).toBeNull();
    expect(screen.queryByTestId('show-objective')).toBeNull();
    expect(screen.getByTestId('subject-objective-lead').textContent).toBe(PROMPT);
    expect(screen.getByText('Subject: hunt')).toBeTruthy();
  });

  // Review 2026-12-05, shell-f13: the raw prompt of a lead hunt folds behind
  // its first paragraph, as on the hunt page.
  it('folds a long objective behind its first paragraph', () => {
    const objective = '[lead 10] Investigate 10.1.10.40.\n- lead 13 on 10.99.0.20: same analytic within 24 h\n' + PROMPT;
    const base = inv({ promotedFinding: null });
    mount({ ...base, subject: { ...base.subject!, objective } } as Inv);
    expect(screen.getByTestId('subject-objective-lead').textContent).toBe('Investigate 10.1.10.40.');
    expect(screen.queryByTestId('subject-objective')).toBeNull();
    expect(screen.queryByText(/get_event_raw/)).toBeNull();
    fireEvent.click(screen.getByTestId('show-objective'));
    expect(screen.getByTestId('subject-objective').textContent).toContain('get_event_raw');
    expect(screen.queryByTestId('subject-objective-lead')).toBeNull();
  });
});
