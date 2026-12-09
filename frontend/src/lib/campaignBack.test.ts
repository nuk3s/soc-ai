// Walk 4, objects-y2: the way between the Campaigns list, a campaign page and
// a host page names the page that it goes back to.
import { describe, expect, it } from 'vitest';
import { backLabel } from './campaignWords';
import { fromCampaignState } from './hostsList';

const PARTIES = [
  { machineKey: 'agent:abc', name: 'sr-dc01', addresses: ['10.99.0.10'] },
  { machineKey: 'ip:10.99.0.50', name: null, addresses: ['10.99.0.50'] },
];

describe('fromCampaignState', () => {
  it('names the Campaigns list for a party link of a list row', () => {
    expect(fromCampaignState('/campaigns', '?show=all')).toEqual({
      fromCampaign: { to: '/campaigns?show=all', label: 'Campaigns' },
    });
  });

  it('names the campaign for a party link of a campaign page', () => {
    expect(fromCampaignState('/campaigns/1', '')).toEqual({
      fromCampaign: { to: '/campaigns/1', label: 'Campaign 1' },
    });
  });

  it('gives no origin on another page', () => {
    // NEGATIVE CONTROL: the Hosts list and an investigation are no campaign pages.
    expect(fromCampaignState('/hosts', '')).toBeUndefined();
    expect(fromCampaignState('/investigation/1', '')).toBeUndefined();
  });
});

describe('backLabel of the campaign page', () => {
  it('names a host page by the machine and never by the word "Host"', () => {
    expect(backLabel({ path: '/hosts/ip%3A10.99.0.50', label: 'Host' }, PARTIES)).toBe('10.99.0.50');
    expect(backLabel({ path: '/hosts/agent%3Aabc?range=7d', label: 'Host' }, PARTIES)).toBe('sr-dc01');
    expect(backLabel({ path: '/hosts/ip%3A10.1.1.1', label: 'Host' }, [])).toBe('10.1.1.1');
  });

  it('keeps the label of a page that is no host page', () => {
    // NEGATIVE CONTROL: the other pages keep the label of the tracker.
    expect(backLabel({ path: '/campaigns', label: 'Campaigns' }, PARTIES)).toBe('Campaigns');
    expect(backLabel({ path: '/needs-you', label: 'Needs you' }, PARTIES)).toBe('Needs you');
    // A key with no address and no party keeps the word of the tracker.
    expect(backLabel({ path: '/hosts/agent%3Azzz', label: 'Host' }, PARTIES)).toBe('Host');
  });
});
