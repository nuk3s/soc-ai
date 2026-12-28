// The lists of a campaign after the visual dogfood of 1.6.3, lane campaign-rows:
// CI-21, CI-23, CI-08, CI-22 and the part of CI-06.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  undoCampaignOverride: vi.fn(),
}));

import { undoCampaignOverride, type CampaignChange, type CampaignDetail, type CampaignMember } from '../../lib/api';
import { INCLUDE_CONFIRM, RELATED_EMPTY } from '../../lib/campaignWords';
import { CAMPAIGN, CAMPAIGN_WAITS, EVENTS, MEMBER, PAIR, PARTIES } from '../../test/campaign';
import { forbiddenWords } from '../../test/analystWords';
import { CampaignChanges } from './CampaignChanges';
import { CampaignMembers } from './CampaignMembers';
import { CampaignVerdictsDiffer } from './CampaignVerdictsDiffer';
import { CampaignView } from './CampaignView';

const view = (campaign: CampaignDetail, open: string) =>
  render(
    <MemoryRouter initialEntries={[`/campaigns/1?open=${open}`]}>
      <CampaignView campaign={campaign} />
    </MemoryRouter>,
  );

const change = (id: number, type: string, detail: Record<string, unknown> = {}): CampaignChange =>
  ({ id, type, at: `2026-11-15T09:0${id}:00Z`, detail }) as CampaignChange;

const words = () => screen.getAllByTestId('campaign-change-words').map((w) => w.textContent);

describe('CI-21: the Changes fold', () => {
  const PRESS = [
    change(3, 'case', { intentId: 'p-1', caseId: 'case-0c41', alerts: 2, by: 'analyst-1' }),
    change(2, 'case_intent', { intentId: 'p-1', by: 'analyst-1' }),
    change(1, 'formed'),
  ];

  it('gives one row to one press, and counts its rows', () => {
    view({ ...CAMPAIGN_WAITS, changes: PRESS, memberActions: [] }, 'changes');
    expect(words()).toEqual([
      'analyst-1 opened the case case-0c41 in Security Onion with 2 alerts.',
      'soc-ai formed the campaign.',
    ]);
    expect(screen.getByTestId('fold-changes-count')).toHaveTextContent('2');
  });

  it('NEGATIVE CONTROL: a press with no answer and a press that failed keep their row', () => {
    render(
      <CampaignChanges
        changes={[
          change(5, 'case_intent', { intentId: 'p-3', by: 'analyst-1' }),
          change(4, 'case_failed', { intentId: 'p-2', reason: 'Security Onion answered 503.' }),
          change(3, 'case_intent', { intentId: 'p-2', by: 'analyst-1' }),
          // Two changes with no id are not one press.
          change(2, 'case', { caseId: 'c-1', alerts: 1 }),
          change(1, 'case_intent', { by: 'analyst-1' }),
        ]}
      />,
    );
    expect(words()).toHaveLength(5);
  });

  it('states the reason of an include and of an exclude', () => {
    const labels = { 'run-1': 'ET SCAN Nmap' };
    render(
      <CampaignChanges
        labels={labels}
        changes={[
          change(4, 'included', { runId: 'run-1', by: 'analyst-1', reason: 'The same scanner.' }),
          change(3, 'excluded', { runId: 'run-1', by: 'analyst-1', reason: 'A backup job' }),
          // A change of an earlier release holds no reason.
          change(2, 'included', { runId: 'run-1', by: 'analyst-1' }),
          change(1, 'excluded', { runId: 'run-1', by: 'analyst-1', reason: '  ' }),
        ]}
      />,
    );
    expect(words()).toEqual([
      'analyst-1 included the investigation "ET SCAN Nmap" in the campaign. Reason: The same scanner.',
      'analyst-1 excluded the investigation "ET SCAN Nmap" from the campaign. Reason: A backup job.',
      'analyst-1 included the investigation "ET SCAN Nmap" in the campaign.',
      'analyst-1 excluded the investigation "ET SCAN Nmap" from the campaign.',
    ]);
  });
});

const differs = (runId: string, over: Partial<CampaignMember> = {}): CampaignMember => ({
  ...MEMBER,
  runId,
  label: `Rule of ${runId}`,
  verdict: 'needs_more_info',
  link: 'session',
  verdictDiffers: true,
  ...over,
});
const BY = { included: true, includedBy: 'analyst-1', includedAt: '2026-11-15T09:04:00Z' };

describe('CI-23 and CI-08: the fold "Verdicts that differ"', () => {
  const list = (members: CampaignMember[], writes?: { campaignId: number; onChanged: () => void }) =>
    render(
      <MemoryRouter>
        <CampaignVerdictsDiffer members={members} writes={writes} embedded />
      </MemoryRouter>,
    );

  it('states one time that the verdicts stand', () => {
    const { container } = list([differs('r-1'), differs('r-2')]);
    expect(screen.getByTestId('differs-note')).toHaveTextContent(
      /^These investigations are on a connection of the campaign\. Each verdict stands\.$/,
    );
    expect(container.textContent?.match(/on a connection/g)).toHaveLength(1);
    expect(forbiddenWords(container)).toEqual([]);
  });

  it('gives an included row the person and the time, also with a proven link', () => {
    list([differs('r-1'), differs('r-in', BY)]);
    expect(screen.getByTestId('differs-note')).toHaveTextContent(
      /^Each investigation with no note is on a connection of the campaign\. Each verdict stands\.$/,
    );
    expect(screen.getByTestId('differs-r-in')).toHaveTextContent(
      'analyst-1 included this investigation on 2026-11-15 09:04 UTC. Its verdict stands.',
    );
    // NEGATIVE CONTROL: the other row has no note.
    expect(screen.getByTestId('differs-r-1')).not.toHaveTextContent('included');
  });

  it('has no general sentence with only included rows, and names no person that the server did not send', () => {
    list([differs('r-in', { link: 'included' })]);
    expect(screen.queryByTestId('differs-note')).toBeNull();
    expect(screen.getByTestId('differs-r-in')).toHaveTextContent(
      'An analyst included this investigation. Its verdict stands.',
    );
  });

  it('offers the Undo of the include on its row only', async () => {
    vi.mocked(undoCampaignOverride).mockResolvedValue(CAMPAIGN_WAITS);
    const onChanged = vi.fn();
    list([differs('r-1'), differs('r-in', BY)], { campaignId: 7, onChanged });
    expect(within(screen.getByTestId('differs-r-1')).queryByRole('button')).toBeNull();
    fireEvent.click(within(screen.getByTestId('differs-r-in')).getByRole('button', { name: /^Undo/ }));
    const confirm = screen.getByTestId('differs-undo-confirm');
    expect(confirm).toHaveTextContent('Undo clears the include.');
    fireEvent.click(within(confirm).getByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith(CAMPAIGN_WAITS));
    expect(undoCampaignOverride).toHaveBeenCalledWith(7, 'r-in');
  });

  it('is named in the confirm of Include', () => {
    expect(INCLUDE_CONFIRM).toBe(
      'Include adds this investigation to the campaign. It then shows under Verdicts that differ. The verdict and the stage stay the same. The investigation stays an item of its own in Needs you until a person decides on it. soc-ai writes an audit record.',
    );
  });
});

describe('CI-22: the rules with an investigation that no list holds', () => {
  const rule = (name: string, verdict: string) => ({ ...PAIR.rules![0], name, verdict });
  const alerts = (rules: ReturnType<typeof rule>[], over: Partial<CampaignDetail> = {}) =>
    view({ ...CAMPAIGN, ...over, events: { ...EVENTS, pairs: [{ ...PAIR, rules }] } } as CampaignDetail, 'alerts');

  it('states the count over the table', () => {
    alerts([
      rule('ET SCAN Nmap', 'true_positive'),
      rule('ET POLICY  curl user agent', 'false_positive'),
      rule('Rule with no list', 'false_positive'),
    ]);
    expect(screen.getByTestId('alerts-unlisted')).toHaveTextContent(
      /^1 rule has a verdict from an investigation that is in no list on this page\. Open the rule to see its alerts\.$/,
    );
  });

  // Review round 1: the investigation of such a rule can share a connection
  // with an included investigation, and the page does not know it.
  it('claims nothing about the connections of the investigation', () => {
    alerts([rule('Rule with no list', 'false_positive')], {
      members: [MEMBER, differs('r-in', { link: 'included', included: true })],
    });
    expect(screen.getByTestId('alerts-unlisted')).not.toHaveTextContent('connection');
  });

  it('counts a rule one time', () => {
    const rules = [rule('Rule A', 'false_positive'), rule('Rule B', 'needs_more_info')];
    view(
      {
        ...CAMPAIGN,
        events: { ...EVENTS, pairs: [{ ...PAIR, rules }, { ...PAIR, source: PAIR.target, target: PAIR.source, rules }] },
      } as CampaignDetail,
      'alerts',
    );
    expect(screen.getByTestId('alerts-unlisted')).toHaveTextContent(
      '2 rules have a verdict from an investigation that is in no list on this page.',
    );
  });

  it('NEGATIVE CONTROL: no line for a rule with no verdict, a confirmed rule and a listed investigation', () => {
    alerts(
      [
        rule('Not judged by soc-ai', 'not_judged'),
        // The confirmed rule of a finding: the label of the finding is no rule name.
        rule('Rule of a finding', 'true_positive'),
        rule('ET POLICY curl user agent', 'false_positive'),
        rule('Rule of a related investigation', 'needs_more_info'),
        rule('Rule of an excluded investigation', 'needs_more_info'),
      ],
      {
        related: {
          ...CAMPAIGN.related,
          needsMoreInfo: [
            { runId: 'x', label: 'Rule of a related investigation', finishedAt: null, sourceAddress: null, targetAddress: null },
          ],
        },
        excluded: [{ runId: 'y', label: 'Rule of an excluded investigation', by: 'analyst-1', at: '2026-11-14T21:00:00Z', reason: 'A test.' }],
      },
    );
    expect(screen.queryByTestId('alerts-unlisted')).toBeNull();
  });
});

describe('CI-06: the impact on a row of the campaign', () => {
  it.each([
    ['reconnaissance', 'The scan got answers', false],
    ['attempt', 'The target answered', false],
    ['access', 'Attack succeeded', true],
    [null, 'Attack succeeded', true],
  ] as const)('at the stage %s reads "%s"', (stage, label, threat) => {
    render(
      <MemoryRouter>
        <CampaignMembers members={[{ ...MEMBER, impact: 'succeeded', stage }]} parties={PARTIES} />
      </MemoryRouter>,
    );
    const chip = screen.getByTestId('impact-chip');
    expect(chip).toHaveTextContent(label);
    expect(chip.className.includes('text-dim')).toBe(!threat);
  });
});

beforeEach(() => vi.mocked(undoCampaignOverride).mockReset());

describe('CI-15: the empty fold of the related work', () => {
  it('names a connection, a host and an investigation', () => {
    expect(RELATED_EMPTY).toBe('soc-ai found no related investigation, connection, or host.');
  });
});
