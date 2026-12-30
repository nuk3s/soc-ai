// Dogfood 2, CI2-12: the button was off and no text said that the label is
// required, "1 of them" stood for one investigation, and "0 are outside." wore
// the amber box with a warning sign.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CampaignAuthorizeDraft } from '../../lib/api';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getCampaignAuthorizeDraft: vi.fn(),
  authorizeCampaign: vi.fn(),
}));

import { getCampaignAuthorizeDraft } from '../../lib/api';
import { insideSentence } from '../../lib/campaignWords';
import { DemoProvider } from '../../lib/demo';
import { ACTOR, CAMPAIGN_WAITS, TARGET, expiryIn } from '../../test/campaign';
import { AuthorizeCampaignDialog } from './AuthorizeCampaignDialog';

async function mount(over: Partial<CampaignAuthorizeDraft>) {
  vi.mocked(getCampaignAuthorizeDraft).mockResolvedValue({
    label: '',
    expiresAt: expiryIn(7),
    maxExpiresAt: expiryIn(30),
    startsAt: CAMPAIGN_WAITS.firstEvent,
    parties: [
      { machineKey: ACTOR.machineKey, role: 'actor', name: 'actor-a', address: '192.0.2.10', listed: true },
      { machineKey: TARGET.machineKey, role: 'target', name: 'web-1', address: '192.0.2.20', listed: true },
    ],
    inside: 1,
    outside: 0,
    waiting: 1,
    earlier: null,
    ...over,
  });
  render(
    <DemoProvider demo={false}>
      <AuthorizeCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={() => {}} onAuthorized={() => {}} />
    </DemoProvider>,
  );
  await screen.findByTestId('authorize-picture');
}
const outside = () => screen.getByTestId('authorize-outside');

afterEach(cleanup);

describe('the dialog of an authorization (CI2-12)', () => {
  it('marks the label as required, and the name of the field stays "Label"', async () => {
    await mount({});
    const field = screen.getByLabelText('Label');
    expect(field).toHaveAccessibleName('Label');
    expect(field).toHaveAccessibleDescription('required · recorded');
    expect(field).toHaveAttribute('aria-required', 'true');
  });

  it('states one investigation inside in the singular', async () => {
    await mount({});
    expect(screen.getByTestId('authorize-inside')).toHaveTextContent(
      /^1 investigation is inside\. It waits on a decision today\.\s*Its actions stop waiting\. It raises no bell row, no webhook and no lead\.$/,
    );
    expect(insideSentence(1, 0)).toBe('1 investigation is inside. It waits on no decision today.');
    expect(insideSentence(4, 1)).toBe('4 investigations are inside. 1 of them waits on a decision today.');
  });

  it('states zero outside in the neutral box, with no warning sign and no tail', async () => {
    await mount({});
    expect(outside().textContent).toBe('0 are outside.');
    expect(outside().className).not.toContain('warn');
    expect(outside().innerHTML).not.toContain('warn');
  });

  it('NEGATIVE CONTROL: keeps the amber box for one outside, and for a machine that is not listed', async () => {
    await mount({ outside: 1 });
    expect(outside().className).toContain('bg-warn');
    expect(outside()).toHaveTextContent(/1 is outside\.\s*Each one waits on you/);
    cleanup();
    await mount({});
    fireEvent.click(screen.getByRole('checkbox', { name: /web-1/ }));
    expect(outside().className).toContain('bg-warn');
  });
});
