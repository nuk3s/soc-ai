// QU5 (usability study 2026-11-22, B9). The failed rows read "Failed. No
// investigation reached a verdict." and stated no cause. No surface said
// whether soc-ai retries the alert, or whether a later investigation already
// gave it a verdict. The row states the cause and a later verdict, and the
// view states the retry rule in force.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const row = (over: Partial<InvestigationRow>): InvestigationRow => ({
  id: 'INV-1',
  name: 'ET POLICY Example Outbound Session',
  kind: 'suricata',
  subjectType: 'alert',
  verdict: 'untriaged',
  conf: null,
  host: '10.20.30.5',
  dst: '10.40.50.7',
  status: 'error',
  when: '2h ago',
  ts: '2026-11-22T01:00:00+00:00',
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
  noVerdict: true,
  ...over,
});

const RULE = {
  enabled: true,
  sweepMinutes: 5,
  sweepWindow: '24h',
  firstWaitMinutes: 15,
  slowWaitHours: 6,
  limit: 2,
  sentence:
    'Continuous Auto-Investigate is on. A sweep starts every 5 minutes and reads the alerts of the last 24 hours.',
};

const list = (rows: InvestigationRow[], retryRule: InvestigationList['retryRule'] = null): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: 0,
  totalAll: rows.length,
  active: false,
  limit: 50,
  offset: 0,
  retryRule,
});

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
}));

import { Investigations, laterVerdictWords } from './Investigations';

const mount = (path = '/investigations?view=failed') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Investigations />
    </MemoryRouter>,
  );

beforeEach(() => {
  listInvestigations.mockReset().mockResolvedValue(list([]));
  listSavedViews.mockReset().mockResolvedValue([]);
});

describe('the failed view', () => {
  it('states the cause of each row and the verdict of a later investigation', async () => {
    listInvestigations.mockResolvedValue(
      list(
        [
          row({
            failureKind: 'gateway',
            failureCause: 'The model gateway did not answer.',
            laterVerdict: {
              investigationId: 'INV-2',
              verdict: 'false_positive',
              confidence: 0.9,
              source: 'pair',
              at: '2026-11-22T02:00:00+00:00',
            },
          }),
          row({ id: 'INV-3', alertId: 'ev-3', failureKind: 'grid', failureCause: 'The grid did not answer.' }),
        ],
        RULE,
      ),
    );
    mount();
    expect(await screen.findByTestId('inv-failure-INV-1')).toHaveTextContent(
      'The model gateway did not answer. A later investigation gave a verdict: false positive. The alert inherits it by its rule and its two machines.',
    );
    // NEGATIVE CONTROL. A row with no later verdict states the cause alone.
    expect(screen.getByTestId('inv-failure-INV-3').textContent).toBe('The grid did not answer.');
    expect(screen.getByTestId('inv-retry-rule')).toHaveTextContent(RULE.sentence);
  });

  it('states no cause and no retry rule on a view that holds no failed row', async () => {
    // NEGATIVE CONTROL. A row of another view carries no cause.
    listInvestigations.mockResolvedValue(list([row({ status: 'complete', verdict: 'false_positive', noVerdict: false })]));
    mount('/investigations');
    await screen.findByTestId('investigations-count');
    expect(screen.queryByTestId('inv-failure-INV-1')).toBeNull();
    expect(screen.queryByTestId('inv-retry-rule')).toBeNull();
  });

  it('words a later verdict of the same alert in one sentence', () => {
    expect(laterVerdictWords({ verdict: 'true_positive', source: 'alert' })).toBe(
      'A later investigation gave a verdict: true positive.',
    );
  });
});
