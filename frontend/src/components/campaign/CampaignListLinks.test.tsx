// C19 (dogfood 2026-11-22): the Alerts table and the Machines table of a
// campaign gave no way to the Alerts and Investigations pages (CB5).
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { localInput } from '../../lib/timeRange';
import { CAMPAIGN } from '../../test/campaign';
import { ruleAlertsHref } from './CampaignAlerts';
import { CampaignView } from './CampaignView';

const view = () =>
  render(
    <MemoryRouter>
      <CampaignView campaign={CAMPAIGN} />
    </MemoryRouter>,
  );

describe('the links from a campaign to the lists', () => {
  it('opens the Alerts page on a rule over the period of the campaign', () => {
    const href = ruleAlertsHref('ET WEB PHP shell request', '2026-10-24T00:40:30Z', '2026-10-28T22:44:56Z');
    expect(href).not.toBeNull();
    const url = new URL(href as string, 'http://console.test');
    expect(url.pathname).toBe('/alerts');
    expect(url.searchParams.get('range')).toBe('custom');
    // The window rounds out to the minute.
    expect(url.searchParams.get('from')).toBe(localInput(Date.parse('2026-10-24T00:40:00Z')));
    expect(url.searchParams.get('to')).toBe(localInput(Date.parse('2026-10-28T22:45:00Z')));
    expect(url.searchParams.get('hide_acked')).toBe('false');
    expect(url.searchParams.get('q')).toBe('rule.name:"ET WEB PHP shell request"');
  });

  it('gives no link for a rule name that cannot sit in the quoted clause', () => {
    // NEGATIVE CONTROL.
    expect(ruleAlertsHref('ET "quoted" rule', '2026-10-24T00:40:00Z', '2026-10-28T22:44:56Z')).toBeNull();
    expect(ruleAlertsHref('ET back\\slash', '2026-10-24T00:40:00Z', '2026-10-28T22:44:56Z')).toBeNull();
    expect(ruleAlertsHref('ET SCAN Nmap', 'not a time', '2026-10-28T22:44:56Z')).toBeNull();
  });

  it('makes each rule row of the Alerts fold a link', () => {
    view();
    fireEvent.click(screen.getByRole('button', { name: 'Expand Alerts' }));
    const rows = screen.getAllByTestId('alert-row');
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      const rule = row.getAttribute('data-rule') ?? '';
      const link = within(row).getByTestId('alert-rule-link');
      expect(link).toHaveTextContent(rule);
      expect(link.getAttribute('href')).toBe(ruleAlertsHref(rule, CAMPAIGN.firstEvent, CAMPAIGN.lastActivity ?? CAMPAIGN.lastEvent));
    }
  });

  it('opens the Investigations list with the filter of the campaign from the Machines fold', () => {
    view();
    fireEvent.click(screen.getByRole('button', { name: 'Expand Machines' }));
    const link = screen.getByTestId('campaign-open-investigations');
    expect(link).toHaveTextContent('Open in Investigations');
    expect(link).toHaveAttribute('href', `/investigations?campaign=${CAMPAIGN.id}&range=all`);
  });
});
