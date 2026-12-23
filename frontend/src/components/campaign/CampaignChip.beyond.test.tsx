// Final review F6, walker D1: the row of the web shell investigation read
// "Campaign 2 · Authorized" on Alerts and Investigations, while Needs you, the
// bell, the campaign page and the investigation page said that the
// authorization does not cover it and that it waits.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { InvestigationCampaign } from '../../lib/api';
import { CampaignChip } from './CampaignChip';

const AUTHORIZED: InvestigationCampaign = {
  id: 2,
  title: 'ws-ops-01 against app01',
  status: 'open',
  stage: 'access',
  differs: false,
  decision: 'authorized',
  state: 'authorized',
};

function chip(c: InvestigationCampaign) {
  render(
    <MemoryRouter>
      <CampaignChip campaign={c} />
    </MemoryRouter>,
  );
  return screen.getByTestId('campaign-chip');
}

describe('CampaignChip of an investigation beyond the authorization', () => {
  it('states the fact in the warning tone and names the wait in the hover', () => {
    const el = chip({ ...AUTHORIZED, beyondAuthorization: true, beyondWaits: true });
    expect(el).toHaveTextContent('Campaign 2');
    expect(screen.getByTestId('campaign-chip-state')).toHaveTextContent('Beyond the authorization');
    expect(screen.getByTestId('campaign-chip-state').className).toContain('text-warn');
    expect(el.getAttribute('title')).toBe(
      'Campaign 2 · Beyond the authorization: ws-ops-01 against app01. The authorization does not cover this investigation. It waits on a decision. Stage reached: Access, 3 of 5.',
    );
  });

  // After an Escalate the chip stayed amber and said "It waits on a decision.",
  // while the campaign page said that the investigation waits on nothing.
  it('keeps the state in the neutral tone and names no wait after the decision', () => {
    const el = chip({ ...AUTHORIZED, beyondAuthorization: true, beyondWaits: false });
    expect(screen.getByTestId('campaign-chip-state')).toHaveTextContent('Beyond the authorization');
    expect(screen.getByTestId('campaign-chip-state').className).not.toContain('text-warn');
    expect(el.getAttribute('title')).toBe(
      'Campaign 2 · Beyond the authorization: ws-ops-01 against app01. The authorization does not cover this investigation. Stage reached: Access, 3 of 5.',
    );
  });

  it('NEGATIVE CONTROL: an investigation inside the authorization keeps "Authorized"', () => {
    const el = chip({ ...AUTHORIZED, beyondAuthorization: false });
    expect(screen.getByTestId('campaign-chip-state')).toHaveTextContent('Authorized');
    expect(screen.getByTestId('campaign-chip-state').className).not.toContain('text-warn');
    expect(el.getAttribute('title')).not.toContain('does not cover');
  });
});
