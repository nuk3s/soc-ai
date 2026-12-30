// CI2-11 and P-10: one impact has one sentence. A scan that got answers read
// "Attack succeeded" on the Investigations list and, in a campaign at Access,
// on its own page. The campaign page read "The scan got answers". Both pages
// now read the stage of the investigation.
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationCampaign } from '../lib/api';
import type { Investigation as Inv, InvestigationRow } from '../lib/types';

const { listInvestigations } = vi.hoisted(() => ({ listInvestigations: vi.fn() }));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews: vi.fn().mockResolvedValue([]),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation } from './Investigation';
import { Investigations } from './Investigations';

type Impact = 'succeeded' | 'attempted' | 'none';

const link = (over: Partial<InvestigationCampaign> = {}): InvestigationCampaign => ({
  id: 2,
  title: 'A campaign',
  status: 'open',
  stage: 'access',
  differs: false,
  ...over,
});

const base = (campaign: InvestigationCampaign | null, impact: Impact) => ({
  id: 'INV-1',
  name: 'ET SCAN Example Scan in Progress',
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.85,
  status: 'complete',
  host: '192.0.2.10',
  impact,
  campaign,
});

/** The words of the investigation page after "True positive.". */
function pageWords(campaign: InvestigationCampaign | null, impact: Impact): string {
  render(
    <MemoryRouter>
      <Investigation
        layout="page"
        inv={
          {
            ...base(campaign, impact),
            groupId: 'ev-1',
            ip: '192.0.2.20',
            rationale: 'The host scanned the target.',
            summary: [{ t: 'text', v: 'The host scanned the target.' }],
            firstLine: `True positive. Impact: ${impact}. 192.0.2.10 to 192.0.2.20.`,
            elapsedLabel: '5s',
            actions: [],
            timeline: [],
            nodes: [],
            edges: [],
            seedChat: [],
          } as unknown as Inv
        }
      />
    </MemoryRouter>,
  );
  const text = screen.getByTestId('first-line').textContent ?? '';
  cleanup();
  return text.replace('True positive. ', '').replace('. 192.0.2.10 to 192.0.2.20.', '');
}

/** The words of the row of the list, and the tone of the threat chip or null. */
async function listWords(campaign: InvestigationCampaign | null, impact: Impact) {
  listInvestigations.mockResolvedValue({
    rows: [
      {
        ...base(campaign, impact),
        dst: '192.0.2.20',
        when: '1h',
        ts: new Date().toISOString(),
        alertId: 'alert-1',
        isPrimary: true,
      } as unknown as InvestigationRow,
    ],
    total: 1,
    running: 0,
    truePositives: 1,
    totalAll: 1,
    active: false,
    limit: 50,
    offset: 0,
  });
  render(
    <MemoryRouter initialEntries={['/investigations']}>
      <Investigations />
    </MemoryRouter>,
  );
  const chip = await screen.findByTestId('impact-chip');
  const out = { words: chip.textContent, tone: chip.getAttribute('data-tone') };
  cleanup();
  return out;
}

afterEach(cleanup);

describe('CI2-11, P-10: the two pages state one impact with one sentence', () => {
  it.each([
    ['a scan in a campaign at Access', link({ investigationStage: 'reconnaissance' }), 'The scan got answers'],
    ['a scan in a campaign at Attempt', link({ stage: 'attempt', investigationStage: 'reconnaissance' }), 'The scan got answers'],
    ['an attempt in a campaign at Access', link({ investigationStage: 'attempt' }), 'The target answered'],
    ['an earlier server that sends no field', link({ stage: 'attempt' }), 'The target answered'],
  ])('%s', async (_name, campaign, words) => {
    expect(pageWords(campaign, 'succeeded')).toBe(words);
    const row = await listWords(campaign, 'succeeded');
    expect(row.words).toBe(words);
    // No threat tone: the evidence shows no access.
    expect(row.tone).not.toBe('threat');
  });

  it.each([
    ['an attack that worked', link({ investigationStage: 'access' })],
    ['an investigation in no campaign', null],
    // The campaign page reads the same null and says the same words.
    ['an investigation that proves no stage', link({ stage: 'attempt', investigationStage: null })],
  ])('NEGATIVE CONTROL: %s keeps "Attack succeeded" in the threat tone', async (_name, campaign) => {
    expect(pageWords(campaign, 'succeeded')).toBe('Attack succeeded');
    expect(await listWords(campaign, 'succeeded')).toEqual({ words: 'Attack succeeded', tone: 'threat' });
  });

  it('NEGATIVE CONTROL: an attempted attack keeps its words and its neutral chip', async () => {
    const campaign = link({ investigationStage: 'reconnaissance' });
    expect(pageWords(campaign, 'attempted')).toBe('Attack attempted');
    expect(await listWords(campaign, 'attempted')).toEqual({ words: 'Attack attempted', tone: 'neutral' });
  });
});
