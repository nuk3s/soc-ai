// Dogfood 2, the lane campaign-page: what a person wrote on a reopen and on a
// revoke, the changes that left no line, the key of the timeline, the chip of
// a decided campaign and the dialog of an authorization.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignSinceDecision } from '../../lib/api';
import { changeSentence, sinceReopenSentence, sinceStageSentence } from '../../lib/campaignWords';
import { huntChanges } from '../../lib/campaignViz';
import { CampaignChanges } from './CampaignChanges';
import { SinceDecisionLines } from './SinceDecision';

const SINCE: CampaignSinceDecision = {
  earlier: { decision: 'closed', reason: 'test_over', label: 'Test that is over', note: null, noteKnown: true, by: 'casey', at: '2026-11-15T01:01:12Z' },
  cause: 'analyst',
  reopenedAt: '2026-11-18T13:02:28Z',
  reopenedBy: 'morgan',
  reopenedNote: 'New traffic.',
  boundary: '2026-11-15T01:01:12Z',
  boundarySource: 'decision',
  runIds: [],
  investigations: 0,
  verdicts: [],
  authorized: 0,
  actors: [],
  targets: [],
  rules: 0,
  firstEvent: null,
  lastEvent: null,
  stage: null,
  stageBefore: 'attempt',
  stageNow: 'attempt',
  stageRose: false,
  newMachines: [],
};

describe('what a person wrote on a reopen (CI2-04, CI2-05)', () => {
  // The same lines as tests/test_df2_campaign_page.py.
  it.each([
    [{}, 'Opened again on 2026-11-18 13:02 UTC by morgan. Note of morgan: New traffic.'],
    [{ reopenedNote: 'Is it over?' }, 'Opened again on 2026-11-18 13:02 UTC by morgan. Note of morgan: Is it over?'],
    [
      { cause: 'revoked', reopenedBy: 'admin', reopenedNote: 'The test ended early' },
      'Opened again on 2026-11-18 13:02 UTC. admin revoked the authorization. Reason: The test ended early.',
    ],
    // NEGATIVE CONTROL: an older change holds no note.
    [{ reopenedNote: undefined }, 'Opened again on 2026-11-18 13:02 UTC by morgan.'],
    [
      { cause: 'revoked', reopenedBy: null, reopenedNote: null },
      'Opened again on 2026-11-18 13:02 UTC. An analyst revoked the authorization.',
    ],
  ] as [Partial<CampaignSinceDecision>, string][])('states it in the head: %j', (over, words) => {
    expect(sinceReopenSentence({ ...SINCE, ...over })).toBe(words);
  });

  it('draws the note in the lines of the decision', () => {
    render(<MemoryRouter><SinceDecisionLines since={SINCE} /></MemoryRouter>);
    expect(within(screen.getByTestId('campaign-since')).getByTestId('campaign-since-earlier')).toHaveTextContent(
      'by morgan. Note of morgan: New traffic. casey closed it on 2026-11-15',
    );
  });

  it('states it in Changes', () => {
    expect(changeSentence({ type: 'reopened', detail: { cause: 'analyst', by: 'morgan', note: 'New traffic.' } })).toBe(
      'morgan opened the campaign again. Note: New traffic.',
    );
    expect(
      changeSentence({ type: 'reopened', detail: { cause: 'revoked', by: 'admin', reason: 'The test ended early.' } }),
    ).toBe('admin revoked the authorization. Reason: The test ended early. The campaign waits on a decision again.');
  });
});

describe('the changes that left no line (CI2-07)', () => {
  it('states a fall of the stage, with a neutral dot', () => {
    const fall = { id: 1, type: 'stage_lowered' as const, at: '2026-11-18T13:02:28Z', detail: { from: 'attempt' as const, to: 'reconnaissance' as const } };
    render(<CampaignChanges changes={[fall]} />);
    expect(screen.getByTestId('campaign-change-words')).toHaveTextContent('The stage went from Attempt to Reconnaissance.');
    expect(screen.getByTestId('campaign-change-dot').getAttribute('style')).toContain('--dim');
    expect(changeSentence({ ...fall, detail: { from: 'attempt', to: null } })).toBe('The stage was Attempt. No stage has proof now.');
    // The change starts no hunt, so the hunt marks do not read it.
    expect(huntChanges([fall])).toEqual([]);
  });

  it('states the fall in the head, so the head and Changes agree', () => {
    expect(sinceStageSentence({ stageRose: false, stageBefore: 'access', stageNow: 'attempt' })).toBe(
      'The stage went from Access to Attempt.',
    );
    // NEGATIVE CONTROL: the same stage.
    expect(sinceStageSentence({ stageRose: false, stageBefore: 'attempt', stageNow: 'attempt' })).toBe('The stage did not change.');
  });

  it('states the label and the expiry of an authorization', () => {
    const detail = { decision: 'authorized' as const, by: 'admin', label: 'Backup copy test', expiresAt: '2027-01-26T08:08:00Z' };
    expect(changeSentence({ type: 'decided', detail })).toBe(
      'admin authorized the campaign: Backup copy test. The authorization expires at 2027-01-26 08:08 UTC.',
    );
    // NEGATIVE CONTROL: a change of an earlier release holds the label alone, or nothing.
    expect(changeSentence({ type: 'decided', detail: { ...detail, expiresAt: undefined } })).toBe(
      'admin authorized the campaign: Backup copy test.',
    );
    expect(changeSentence({ type: 'decided', detail: { decision: 'authorized', by: 'admin' } })).toBe('admin authorized the campaign.');
  });
});
