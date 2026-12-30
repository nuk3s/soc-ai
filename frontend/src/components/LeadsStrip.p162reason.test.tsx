// The line that names the activity of a hunted lead (visual dogfood of 1.6.2, HHC-19).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { HUNT_START, HUNTED, LEAD, obs } from '../test/leadRow';
import { LeadsStrip } from './LeadsStrip';

const mount = async (lead: Lead) => {
  vi.mocked(getLeads).mockResolvedValue([lead]);
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
  return screen.findByTestId(`lead-${lead.id}`);
};

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou)
    .mockReset()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: false });
});

describe('the line that names the activity (HHC-19)', () => {
  it('stands over the answer of a hunted lead, with no old verdict', async () => {
    const row = await mount(HUNTED);
    const reason = within(row).getByTestId('lead-reason-12');
    expect(reason.textContent).toBe('One of the 2 observations that the hunt read: ET SCAN Nikto Web App Scan in Progress');
    const answer = within(row).getByTestId('lead-hunt-result-12');
    expect(reason.compareDocumentPosition(answer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('stands on a closed lead that a hunt read', async () => {
    const row = await mount({ ...HUNTED, status: 'dismissed', dismissed_reason: 'hunt_clean', observations: [obs('SMB')] });
    expect(within(row).getByTestId('lead-reason-12').textContent).toBe('Hunted on: SMB');
  });

  it('NEGATIVE CONTROL: shows on no lead without a finished hunt or without an observation', async () => {
    const row = await mount(LEAD);
    expect(within(row).getByTestId('lead-hunt-result-12').textContent).toMatch(/^(soc-ai saw|This lead formed from) /);
    expect(within(row).queryByTestId('lead-reason-12')).toBeNull();
  });

  it('NEGATIVE CONTROL: a hunted lead with no observation shows no empty line', async () => {
    expect(within(await mount({ ...HUNTED, observations: [] })).queryByTestId('lead-reason-12')).toBeNull();
  });

  // Review round 1: the line named an observation that joined after the hunt.
  const at = (sec: number) => new Date(Date.parse(HUNT_START) + sec * 1000).toISOString();
  const seen = (summary: string, born: number, observed: number | null = null, first = born) =>
    obs(summary, {
      born_at: at(born),
      first_seen_at: at(first),
      observed_at: observed === null ? null : at(observed),
    });
  const line = async (observations: Lead['observations'], more: Partial<Lead> = {}) =>
    within(await mount({ ...HUNTED, ...more, observations })).queryByTestId('lead-reason-12')?.textContent;

  it('names and counts no observation that is newer than the hunt', async () => {
    expect(await line([seen('Nikto', 30), seen('Tilde', -30)])).toBe('Hunted on: Tilde');
  });

  it('holds on a closed lead', async () => {
    const closed = { status: 'dismissed', dismissed_reason: 'hunt_clean' };
    expect(await line([seen('OpenVAS', 30), seen('passwd', -20), seen('Tilde', -30)], closed)).toBe(
      'One of the 2 observations that the hunt read: passwd',
    );
  });

  it('takes the order of the objective of the hunt: the event time, then the record time', async () => {
    // The list sends the newest record first. The newest event is "Passwd".
    const catalog = [seen('Nikto', -10, -900), seen('SMB', -20), seen('Passwd', -30, -15)];
    expect(await line(catalog.map((o) => ({ ...o, source: 'catalog' })))).toBe('One of the 3 observations that the hunt read: Passwd');
  });

  it.each(['alert', 'hunt'])('orders an observation of the source %s by its record time', async (source) => {
    // The store holds no event time for the two sources. The list route adds
    // the time of the investigation, and the objective does not read it.
    const rows = [seen('Nikto', -10, -900), seen('Tilde', -30, -600)];
    expect(await line(rows.map((o) => ({ ...o, source })))).toBe('One of the 2 observations that the hunt read: Nikto');
  });

  it('states no count when a repeat moved the record time past the start', async () => {
    const repeat = seen('SMB', 30, 30, -40);
    expect(await line([repeat, seen('Passwd', -20), seen('Tilde', -30)])).toBe('One of the observations: Passwd');
  });

  it('states no count when the start of the attached hunt is not on record', async () => {
    const two = [seen('Passwd', -20), seen('Tilde', -30)];
    expect(await line(two, { newest_hunt: undefined })).toBe('One of the observations: Passwd');
  });

  it('does not read the start of another hunt', async () => {
    const two = [seen('Passwd', -20), seen('Tilde', -30)];
    const other = { ...HUNTED.newest_hunt!, id: 'H-2', started_at: at(-25) };
    expect(await line(two, { newest_hunt: other })).toBe('One of the observations: Passwd');
  });

  it('shows no line when each observation is newer than the hunt', async () => {
    expect(await line([seen('Nikto', 30)])).toBeUndefined();
  });
});
