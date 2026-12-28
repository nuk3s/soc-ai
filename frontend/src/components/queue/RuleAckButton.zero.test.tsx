// A rule row with nothing to acknowledge (visual dogfood, NY-17). The row held
// an off button "Acknowledge 0 false positives", with the reason in its hover.
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPreview } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
import { RuleAckButton } from './NeedsYouRules';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../../lib/bulkApi', () => api);
vi.mock('../../lib/needsYou', async () => {
  const actual = await vi.importActual<typeof import('../../lib/needsYou')>('../../lib/needsYou');
  return { ...actual, refreshNeedsYou: vi.fn() };
});

const PLAN: BulkPlan = {
  verb: 'acknowledge',
  applies: 1,
  alerts: 9,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
};

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-16T10:15:00Z',
  count: 1,
  total: 1,
  cap: 2000,
  by_type: { rule: 1 },
  digest: 'd',
  sample: [],
  plans: [PLAN],
};

function row(props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) {
  return (
    <ToastProvider>
      <div tabIndex={-1} data-testid="row">
        <RuleAckButton ruleName="ET INFO Telegram" count={2} confident={2} bulkWindow={{}} reasons={[]} {...props} />
        <a href="#rule">Decide on the rule</a>
      </div>
    </ToastProvider>
  );
}
const mount = (props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) => render(row(props));
const ack = () => screen.getByTestId('needs-you-rule-ack') as HTMLButtonElement;
const plans = (plan: Partial<BulkPlan>) => ({ ...PREVIEW, plans: [{ ...PLAN, ...plan }] });

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(plans({ alerts: 8 }));
});

describe('a rule that the button cannot acknowledge (NY-17, D-27)', () => {
  it.each([
    ['weak evidence', { confident: 0 }, 'Each open false positive of this rule has weak evidence. Decide on the rule.'],
    [
      'a true positive',
      { confident: 3, onTruePositive: 3 },
      'Each open false positive with checked evidence is on the machines of a true positive of the rule. Decide on the rule.',
    ],
    [
      'a feed hit',
      { confident: 3, onTruePositive: 1 },
      'A blocklist or a MISP event lists an indicator of each open false positive that the press can take. Acknowledge one of them on the Alerts page.',
    ],
  ])('states the reason in view in place of the button: %s', (_name, props, words) => {
    mount({ count: 0, ...props });
    expect(screen.queryByTestId('needs-you-rule-ack')).toBeNull();
    expect(screen.getByTestId('needs-you-rule-ack-reason').textContent).toBe(words);
    expect(screen.queryByText(/Acknowledge 0/)).toBeNull();
  });

  it('NEGATIVE CONTROL: a count of 1 shows the button and no reason', () => {
    mount({ count: 1 });
    expect(ack().disabled).toBe(false);
    expect(ack().textContent).toBe('Acknowledge 1 false positive');
    expect(screen.queryByTestId('needs-you-rule-ack-reason')).toBeNull();
  });
});
