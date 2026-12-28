// The edits of the integration of wave 2 (2026-12-15) in the bulk bar: a
// disabled option with its sentence, the announce of a change of Needs you,
// the plan for the page, the reason of the leads in a mixed Dismiss, the
// part of the alert cap in the label and the cap of the inherited alerts.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { onNeedsYouChanged } from '../lib/api';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { bulkEffectLine, bulkLabel, RULE_ACK_CAP_LINE, RULE_ACK_CAP_UNKNOWN_LINE } from '../lib/bulkWords';
import { ToastProvider } from '../lib/toast';
import { BulkBar, LEAD_REASON_LABEL, planCount } from './BulkBar';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../lib/bulkApi', () => api);

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

function preview(plans: BulkPlan[], extra: Partial<BulkPreview> = {}): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count: 5,
    total: 5,
    cap: 2000,
    by_type: { rule: 5 },
    digest: 'd',
    sample: [],
    plans,
    ...extra,
  };
}

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 5,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 5,
    total: 5,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

function renderBar(props: Partial<Parameters<typeof BulkBar>[0]> = {}) {
  render(
    <ToastProvider>
      <BulkBar
        scope="needs_you"
        targets={[{ type: 'rule', id: 'r1' }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
        {...props}
      />
    </ToastProvider>,
  );
}

const STANDING_OFF =
  'A standing decision acts on the whole rule. Set the time filter to all and clear the reason to offer it.';

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

describe('a disabled option of a plan', () => {
  it('shows a disabled checkbox with the sentence of the server', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('acknowledge', 5, { alerts: 40, options: { standing: { disabled: STANDING_OFF } } })]),
    );
    renderBar({ verbs: ['acknowledge'] });
    await screen.findByText('Acknowledge 5 rules · 40 alerts');
    const box = screen.getByTestId('bulk-option-standing');
    expect(box).toBeDisabled();
    expect(box).not.toBeChecked();
    expect(screen.getByTestId('bulk-option-standing-disabled')).toHaveTextContent(STANDING_OFF);
  });

  // NEGATIVE CONTROL: an option that applies is a live checkbox with no sentence.
  it('keeps an option that applies live', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 5, { alerts: 40, options: { standing: {} } })]));
    renderBar({ verbs: ['acknowledge'] });
    await screen.findByText('Acknowledge 5 rules · 40 alerts');
    expect(screen.getByTestId('bulk-option-standing')).not.toBeDisabled();
    expect(screen.queryByTestId('bulk-option-standing-disabled')).toBeNull();
  });

  it('adds nothing to the count and goes to the server as off', () => {
    const p = plan('acknowledge', 5, {
      alerts: 40,
      options: { include_weak: { adds_items: 1, adds_alerts: 9, disabled: 'No.' } },
    });
    expect(planCount(p, { include_weak: true })).toEqual({ items: 5, alerts: 40, alertsTotal: null });
  });
});

describe('the announce of a change of Needs you', () => {
  it('announces the change after each press, after onDone', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 5)]));
    api.executeBulk.mockResolvedValue(press());
    const order: string[] = [];
    const stop = onNeedsYouChanged(() => order.push('announce'));
    try {
      renderBar({ verbs: ['archive'], onDone: () => order.push('done') });
      fireEvent.click(await screen.findByText('Archive 5 rules'));
      await waitFor(() => expect(order).toEqual(['done', 'announce']));
    } finally {
      stop();
    }
  });

  // NEGATIVE CONTROL: a preview with no press announces nothing.
  it('announces nothing for a preview alone', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 5)]));
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    try {
      renderBar({ verbs: ['archive'] });
      await screen.findByText('Archive 5 rules');
      expect(heard).not.toHaveBeenCalled();
    } finally {
      stop();
    }
  });
});

describe('the plan for the page', () => {
  it('gives each preview of the server to onPreview', async () => {
    const answer = preview([plan('archive', 5)]);
    api.previewBulk.mockResolvedValue(answer);
    const onPreview = vi.fn();
    renderBar({ verbs: ['archive'], onPreview });
    await waitFor(() => expect(onPreview).toHaveBeenLastCalledWith(answer));
  });
});

describe('the reason of the leads in a mixed Dismiss', () => {
  const LEAD_REASONS = [
    { value: 'benign', label: 'Benign' },
    { value: 'duplicate', label: 'Duplicate' },
  ];
  const CAMPAIGN_REASONS = [{ value: 'false_positive', label: 'False positive' }];

  it('asks a reason for each type and sends the lead reason as an option', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('dismiss', 3, { options: { reasons: CAMPAIGN_REASONS, lead_reasons: LEAD_REASONS } })], {
        by_type: { lead: 2, campaign: 1 },
        count: 3,
        total: 3,
      }),
    );
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss' }));
    renderBar({
      targets: [
        { type: 'lead', id: '4' },
        { type: 'campaign', id: '9' },
      ],
      verbs: ['dismiss'],
    });
    await screen.findByText('Dismiss 3 items');
    const button = screen.getByTestId('bulk-dismiss');
    const lead = screen.getByLabelText(LEAD_REASON_LABEL);
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'false_positive' } });
    // One reason is not enough: the leads need their own.
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', 'Pick a reason for the leads and a reason for the other items.');
    fireEvent.change(lead, { target: { value: 'duplicate' } });
    expect(button).not.toBeDisabled();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalled());
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({
      reason: 'false_positive',
      options: { lead_reason: 'duplicate' },
    });
  });

  it('reads the campaign reasons from their own key and sends the campaign reason', async () => {
    api.previewBulk.mockResolvedValue(
      preview(
        [
          plan('dismiss', 3, {
            // The merge put the lead reasons in `reasons`: the bar reads the
            // campaign reasons from their own key.
            options: { reasons: LEAD_REASONS, lead_reasons: LEAD_REASONS, campaign_reasons: CAMPAIGN_REASONS },
          }),
        ],
        { by_type: { lead: 2, campaign: 1 }, count: 3, total: 3 },
      ),
    );
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss' }));
    renderBar({
      targets: [
        { type: 'lead', id: '4' },
        { type: 'campaign', id: '9' },
      ],
      verbs: ['dismiss'],
    });
    await screen.findByText('Dismiss 3 items');
    const main = screen.getByTestId('bulk-dismiss-reason');
    expect([...main.querySelectorAll('option')].map((o) => o.getAttribute('value'))).toEqual(['', 'false_positive']);
    fireEvent.change(main, { target: { value: 'false_positive' } });
    fireEvent.change(screen.getByLabelText(LEAD_REASON_LABEL), { target: { value: 'benign' } });
    fireEvent.click(screen.getByTestId('bulk-dismiss'));
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalled());
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({
      reason: 'false_positive',
      options: { lead_reason: 'benign', campaign_reason: 'false_positive' },
    });
  });

  // NEGATIVE CONTROL: a Dismiss of leads only keeps one select.
  it('shows no second select for leads alone', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('dismiss', 2, { options: { reasons: LEAD_REASONS, lead_reasons: LEAD_REASONS } })], {
        by_type: { lead: 2 },
        count: 2,
        total: 2,
      }),
    );
    renderBar({ targets: [{ type: 'lead', id: '4' }], verbs: ['dismiss'] });
    await screen.findByText('Dismiss 2 leads');
    expect(screen.queryByTestId('bulk-dismiss-lead-reason')).toBeNull();
  });
});

describe('the alert cap in the label', () => {
  it('states the part of the alerts that one press takes', () => {
    const p = plan('acknowledge', 1, { alerts: 2000, alerts_total: 2400 });
    expect(bulkLabel('acknowledge', p, { byType: { rule: 1 } })).toBe('Acknowledge 1 rule · 2,000 of 2,400 alerts');
  });

  // NEGATIVE CONTROL: a plan under the cap states one count.
  it('states one count under the cap', () => {
    const p = plan('acknowledge', 2, { alerts: 40, alerts_total: 40 });
    expect(bulkLabel('acknowledge', p, { byType: { rule: 2 } })).toBe('Acknowledge 2 rules · 40 alerts');
  });

  it('adds the weak alerts to both counts with the option', () => {
    const p = plan('acknowledge', 1, {
      alerts: 1990,
      alerts_total: 2400,
      options: { include_weak: { adds_items: 0, adds_alerts: 10, adds_alerts_total: 30 } },
    });
    expect(planCount(p, { include_weak: true })).toEqual({ items: 1, alerts: 2000, alertsTotal: 2430 });
  });
});

describe('the cap of the inherited alerts', () => {
  it('states the cap for an Acknowledge of rules', () => {
    const p = plan('acknowledge', 2, { alerts: 40 });
    expect(bulkEffectLine('acknowledge', p, { rule: 2 })).toContain(RULE_ACK_CAP_LINE);
    // The rows of the rules add up to less than the count (panel 1.6.2, L17).
    expect(RULE_ACK_CAP_LINE).toBe(
      'The count includes the alerts that inherit the verdict of a rule, up to 2,000 alerts.',
    );
  });

  it('makes no claim on the count when the grid did not answer', () => {
    const p = plan('acknowledge', 2, { alerts: 40, alerts_known: false });
    const line = bulkEffectLine('acknowledge', p, { rule: 2 });
    expect(line).toContain(`The alert count is not known. ${RULE_ACK_CAP_UNKNOWN_LINE}`);
    expect(line).not.toContain(RULE_ACK_CAP_LINE);
  });

  // NEGATIVE CONTROL: an Acknowledge of campaigns has no inherited alerts.
  it('states no such cap for other types', () => {
    const p = plan('acknowledge', 2, { alerts: 40 });
    expect(bulkEffectLine('acknowledge', p, { campaign: 2 })).not.toContain(RULE_ACK_CAP_LINE);
    expect(bulkEffectLine('acknowledge', p)).not.toContain(RULE_ACK_CAP_LINE);
  });
});
