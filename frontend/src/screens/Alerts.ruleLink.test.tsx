// Review D6: each Alerts row offered "Tune rule", also a row whose verdict is
// true positive. A rule that caught a threat needs no tuning. The link of a
// true positive row reads "Rule", and each other row keeps "Tune rule".
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));

import { getAlerts } from '../lib/api';
import { RULE_LINK_TP_TITLE, ruleLinkLabel } from '../lib/ruleDecision';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';

const group = (o: Partial<AlertGroup>): AlertGroup => ({
  id: 'g',
  name: 'ET EXAMPLE',
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'true_positive',
  conf: 0.9,
  latest: '1h ago',
  inherited: false,
  events: [],
  invId: 'INV-1',
  ...o,
});

describe('the rule link of an Alerts row', () => {
  it('reads Rule on a true positive row and Tune rule on a false positive row', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([
        group({ id: 'tp', name: 'ET MALWARE Example Beacon', verdict: 'true_positive', invId: 'INV-TP' }),
        group({ id: 'fp', name: 'ET POLICY Example Update', verdict: 'false_positive', invId: 'INV-FP' }),
      ]),
    );
    render(
      <MemoryRouter initialEntries={['/alerts?range=30d']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>,
    );
    const tp = (await screen.findByText('ET MALWARE Example Beacon')).closest('[data-group-key]') as HTMLElement;
    const fp = screen.getByText('ET POLICY Example Update').closest('[data-group-key]') as HTMLElement;
    // The link is in the open row (panel 1.6.2, O7).
    fireEvent.click(screen.getByText('ET MALWARE Example Beacon'));
    fireEvent.click(screen.getByText('ET POLICY Example Update'));
    const tpLink = within(tp).getByRole('link', { name: /^Rule/ });
    expect(tpLink).toHaveAttribute('title', RULE_LINK_TP_TITLE);
    expect(within(tp).queryByRole('link', { name: /Tune rule/ })).toBeNull();
    // NEGATIVE CONTROL: a false positive row keeps "Tune rule".
    expect(within(fp).getByRole('link', { name: /Tune rule/ })).toBeInTheDocument();
  });

  it('words the link from the verdict', () => {
    expect(ruleLinkLabel('true_positive')).toBe('Rule');
    expect(ruleLinkLabel('false_positive')).toBe('Tune rule');
    expect(ruleLinkLabel(null)).toBe('Tune rule');
  });
});
