import { fireEvent, render, screen, within, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CloseCampaignDialog } from './CloseCampaignDialog';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getCampaignCloseScope: vi.fn(), closeCampaign: vi.fn() };
});
import { ApiError, closeCampaign, getCampaignCloseScope, type CampaignDetail } from '../../lib/api';
import { DEMO_ACTION_NOTE, DemoProvider } from '../../lib/demo';
import { forbiddenWords } from '../../test/analystWords';
import { CAMPAIGN_CLOSED, CAMPAIGN_WAITS, EVENTS, PAIR } from '../../test/campaign';

function mount(opts: { demo?: boolean; campaign?: CampaignDetail } = {}) {
  const onClose = vi.fn();
  const onClosed = vi.fn();
  render(
    <DemoProvider demo={opts.demo ?? false}>
      <CloseCampaignDialog campaign={opts.campaign ?? CAMPAIGN_WAITS} open onClose={onClose} onClosed={onClosed} />
    </DemoProvider>,
  );
  return { onClose, onClosed };
}

const submit = () => screen.getByRole('button', { name: 'Close the campaign' });

beforeEach(() => {
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 1083, rules: 7, capped: false });
  vi.mocked(closeCampaign).mockReset().mockResolvedValue(CAMPAIGN_CLOSED);
});

describe('CloseCampaignDialog', () => {
  // Review 2026-12-06, objects-r1: a stored grid read put 903 alerts on a
  // machine that is no party. The gap sentence said that the close takes no
  // alert that is acknowledged or on a case, which was a false reason.
  // Walk 3, objects-x12: at 1100 by 800 a campaign dialog put its primary
  // under the visible area. The button row sticks to the foot, and it stays
  // the last part of the dialog, so the focus order does not change.
  it('keeps the button row at the foot of the dialog', async () => {
    mount();
    const footer = await screen.findByTestId('dialog-footer');
    expect(footer.className.split(' ')).toContain('sticky');
    expect(within(footer).getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
    const dialog = screen.getByRole('dialog');
    expect(dialog.lastElementChild).toBe(footer);
  });

  // Walk 3, objects-x12: the native grey radio marks read as disabled and
  // drew a square focus ring.
  it('draws the reason marks with the tokens and a round focus ring', async () => {
    mount();
    const radios = await screen.findAllByRole('radio');
    expect(radios).toHaveLength(4);
    for (const r of radios) {
      expect(r.className).toContain('appearance-none');
      expect(r.className).toContain('rounded-full');
      expect(r.className).toContain('checked:bg-accent');
      expect(r.className).toContain('focus-visible:ring-accent');
    }
  });

  it('names the machine that is no party in place of the gap reason', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 40, rules: 2, capped: false });
    const outside = { ...PAIR, target: 'ip:10.99.0.50', alerts: 903, otherAlerts: 0, rules: [{ ...PAIR.rules[0], alerts: 903 }] };
    const events = { ...EVENTS, alerts: 947, pairs: [PAIR, outside] };
    mount({ campaign: { ...CAMPAIGN_WAITS, events } });
    const gap = await screen.findByTestId('close-scope-gap');
    expect(gap).toHaveTextContent(
      '903 alerts of the confirmed rules go to 10.99.0.50. 10.99.0.50 is not a party of this campaign.',
    );
    expect(gap).toHaveTextContent('The close takes no alert of a machine that is no party.');
    expect(gap).not.toHaveTextContent('acknowledged or on a case');
  });

  it('keeps the gap reason when each end of each pair is a party', async () => {
    // NEGATIVE CONTROL: the header counts more than the scope, and no
    // machine is outside the parties.
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 40, rules: 2, capped: false });
    mount();
    expect(await screen.findByTestId('close-scope-gap')).toHaveTextContent(
      'The close takes no alert that is acknowledged or on a case.',
    );
  });

  it('offers the four reasons, the note and the acknowledgement with its count', async () => {
    mount();
    const dialog = screen.getByRole('dialog', { name: 'Close the campaign' });
    expect(getCampaignCloseScope).toHaveBeenCalledWith(CAMPAIGN_WAITS.id);
    const radios = screen.getAllByRole('radio');
    expect(radios.map((r) => r.closest('label')?.textContent)).toEqual([
      'Handled outside soc-ai',
      'Accepted risk',
      'Test that is over',
      'False positive',
    ]);
    expect(radios.every((r) => !(r as HTMLInputElement).checked)).toBe(true);
    const ack = await screen.findByRole('checkbox', {
      name: 'Acknowledge 1,083 alerts of 7 rules in Security Onion',
    });
    expect(ack).toBeChecked();
    expect(dialog).toHaveTextContent('New activity opens this campaign again.');
    expect(dialog).toHaveTextContent('A close changes no verdict.');
    expect(screen.getByLabelText('Note')).toBeInTheDocument();
    expect(forbiddenWords(dialog)).toEqual([]);
    expect(dialog.textContent).not.toMatch(/\bkinds?\b/i);
  });

  it('states what the press writes and holds the press until a reason is chosen', async () => {
    mount();
    await screen.findByRole('checkbox');
    expect(submit()).toBeDisabled();
    fireEvent.click(screen.getByRole('radio', { name: 'Test that is over' }));
    expect(submit()).toBeEnabled();
    expect(screen.getByTestId('close-writes')).toHaveTextContent(
      'soc-ai stores the close and an audit record. Then soc-ai acknowledges 1,083 alerts in Security Onion.',
    );
    fireEvent.click(screen.getByRole('checkbox'));
    expect(screen.getByTestId('close-writes')).toHaveTextContent('soc-ai stores the close and an audit record.');
    expect(screen.getByTestId('close-writes')).not.toHaveTextContent('Security Onion');
    // The consequence is plain dim text with no amber box (review
    // 2026-12-06, objects-f6).
    const consequence = screen.getByTestId('close-consequence');
    expect(consequence.className).toContain('text-dim');
    expect(consequence.className).not.toMatch(/warn/);
    expect(screen.getByRole('dialog').querySelectorAll('[class*="warn"]')).toHaveLength(0);
  });

  it('sends the reason, the note and the acknowledgement, and gives back the answer', async () => {
    const { onClose, onClosed } = mount();
    await screen.findByRole('checkbox');
    fireEvent.click(screen.getByRole('radio', { name: 'Accepted risk' }));
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: '  Known scanner.  ' } });
    fireEvent.click(submit());
    await waitFor(() => expect(onClosed).toHaveBeenCalledWith(CAMPAIGN_CLOSED));
    expect(closeCampaign).toHaveBeenCalledWith(CAMPAIGN_WAITS.id, {
      reason: 'accepted_risk',
      note: 'Known scanner.',
      acknowledge: true,
    });
    expect(onClose).toHaveBeenCalled();
  });

  it('sends the reason false positive', async () => {
    const { onClosed } = mount();
    await screen.findByRole('checkbox');
    fireEvent.click(screen.getByRole('radio', { name: 'False positive' }));
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(submit());
    await waitFor(() => expect(onClosed).toHaveBeenCalledWith(CAMPAIGN_CLOSED));
    expect(closeCampaign).toHaveBeenCalledWith(CAMPAIGN_WAITS.id, {
      reason: 'false_positive',
      note: '',
      acknowledge: false,
    });
  });

  it('states that soc-ai cannot read the count when the grid did not answer', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: null, rules: null, capped: false });
    mount();
    expect(await screen.findByTestId('close-scope-unread')).toHaveTextContent('soc-ai cannot read the count.');
    // An unknown count is no zero: the box stays, and it starts clear.
    const ack = screen.getByRole('checkbox', {
      name: 'Acknowledge the alerts of the confirmed rules in Security Onion',
    });
    expect(ack).not.toBeChecked();
    expect(screen.getByRole('dialog')).not.toHaveTextContent(/\b0 alerts\b/);
  });

  it('treats a failed scope read as an unknown count', async () => {
    vi.mocked(getCampaignCloseScope).mockRejectedValue(new Error('boom'));
    mount();
    expect(await screen.findByTestId('close-scope-unread')).toBeInTheDocument();
  });

  it('offers no acknowledgement when no alert waits for one', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 0, rules: 0, capped: false });
    mount();
    expect(await screen.findByTestId('close-scope-none')).toHaveTextContent(
      'No alert of this campaign waits for an acknowledge.',
    );
    expect(screen.queryByRole('checkbox')).toBeNull();
    fireEvent.click(screen.getByRole('radio', { name: 'Handled outside soc-ai' }));
    fireEvent.click(submit());
    await waitFor(() => expect(closeCampaign).toHaveBeenCalled());
    expect(vi.mocked(closeCampaign).mock.calls[0][1].acknowledge).toBe(false);
  });

  it('states the cap of the count', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 2000, rules: 9, capped: true });
    mount();
    expect(await screen.findByTestId('close-scope-capped')).toHaveTextContent(
      'The count stops at 2,000 alerts. More alerts can exist.',
    );
  });

  it('states the refusal of the server and stays open', async () => {
    vi.mocked(closeCampaign).mockRejectedValue(
      new ApiError('The campaign holds a decision.', 409, 'campaign_decided'),
    );
    const { onClose, onClosed } = mount();
    await screen.findByRole('checkbox');
    fireEvent.click(screen.getByRole('radio', { name: 'Test that is over' }));
    fireEvent.click(submit());
    expect(await screen.findByRole('alert')).toHaveTextContent('The campaign holds a decision.');
    expect(onClosed).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('sends no request in the demo', async () => {
    mount({ demo: true });
    await screen.findByRole('checkbox');
    fireEvent.click(screen.getByRole('radio', { name: 'Test that is over' }));
    fireEvent.click(submit());
    expect(screen.getByTestId('demo-refusal')).toHaveTextContent(DEMO_ACTION_NOTE);
    expect(closeCampaign).not.toHaveBeenCalled();
  });

  it('closes on Escape and on Cancel', async () => {
    const { onClose } = mount();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});
