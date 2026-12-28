// The marks of the timeline and of the stage ladder with the lighter stage
// colors (dogfood of 1.6.3, WK-10, decision D-15).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { CAMPAIGN, EVENTS, MEMBERS, PARTIES } from '../../test/campaign';
import { CampaignTimeline } from './CampaignTimeline';
import { StageLadder } from './StageLadder';

describe('WK-10: the marks of the timeline and of the ladder', () => {
  it('draws a count beside its mark with a halo in the color of the panel', () => {
    const at = '2026-10-24T01:11:05Z';
    render(
      <MemoryRouter>
        <CampaignTimeline
          events={{
            ...EVENTS,
            timeline: { bucketSeconds: 60, lanes: [{ machineKey: PARTIES[0].machineKey, buckets: [{ at, alerts: 1 }] }] },
          }}
          members={MEMBERS}
          parties={PARTIES}
          ladder={CAMPAIGN.ladder}
          selection={null}
          onSelect={() => {}}
        />
      </MemoryRouter>,
    );
    const count = within(screen.getByTestId('timeline-mark')).getByText('1');
    expect(count.getAttribute('stroke')).toBe('rgb(var(--surface-1))');
    expect(count.getAttribute('paint-order')).toBe('stroke');
  });

  it('prints the number of a step in the dark tone from the second stage', () => {
    render(
      <MemoryRouter>
        <StageLadder ladder={CAMPAIGN.ladder.map((s) => ({ ...s, reached: true, heldBy: null }))} />
      </MemoryRouter>,
    );
    const tone = (stage: string) =>
      (screen.getByTestId(`ladder-${stage}`).querySelector('span[aria-hidden]') as HTMLElement).style.color;
    expect(tone('reconnaissance')).toBe('rgb(var(--text))');
    expect(tone('attempt')).toBe('rgb(var(--surface-1))');
    expect(tone('access')).toBe('rgb(var(--surface-1))');
  });
});
