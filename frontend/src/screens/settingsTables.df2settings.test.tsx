// SS2-10 and SS2-11 of the second visual dogfood: the Egress policy table and
// the Data sources table.
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { EgressDestination } from '../lib/api';

const api = vi.hoisted(() => ({ getEgressPolicy: vi.fn(), getDataSources: vi.fn() }));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  ...api,
}));

import { DataSourcesPanel } from './DataSourcesPanel';
import { EgressPolicyPanel } from './EgressPolicyPanel';

afterEach(cleanup);

const dest = (over: Partial<EgressDestination>): EgressDestination => ({
  id: 'misp', label: 'MISP', enabled: false, redaction: 'none.', detail: 'A lookup.', count_7d: null, count_reason: null, ...over,
});
const open = async (destinations: EgressDestination[]) => {
  api.getEgressPolicy.mockResolvedValue({
    zero_egress: true, gateway_host: 'litellm', gateway_local: true, destinations,
  });
  render(<MemoryRouter><EgressPolicyPanel /></MemoryRouter>);
  return screen.findByTestId('egress-intro');
};

describe('the Egress policy table (SS2-10)', () => {
  it('states one time under the table that soc-ai does not count a row', async () => {
    const under = await open([dest({}), dest({ id: 'crawl' }), dest({ id: 'oracle', count_7d: 2 })]);
    expect(screen.getAllByText('no count')).toHaveLength(2);
    expect(under).toHaveTextContent('soc-ai does not count the calls of a row that says "no count".');
    expect(document.querySelectorAll('[data-testid^="egress-count-reason-"]')).toHaveLength(0);
  });

  it('keeps the reason of a failed count in its row, and separates it from an uncounted row', async () => {
    const reason = 'The audit count failed: ConnectionError.';
    const under = await open([dest({}), dest({ id: 'oracle', count_reason: reason })]);
    expect(screen.getByTestId('egress-count-reason-oracle')).toHaveTextContent(reason);
    expect(under).toHaveTextContent(
      'soc-ai does not count the calls of a row that says "no count" and gives no reason.',
    );
  });

  it('says nothing about "no count" when each row has a count', async () => {
    const under = await open([dest({ count_7d: 0 })]);
    expect(under).not.toHaveTextContent('no count');
  });
});

describe('the Data sources intro (SS2-11)', () => {
  it('names the three types of the column Type', async () => {
    api.getDataSources.mockResolvedValue({ sources: [] });
    const { container } = render(<MemoryRouter><DataSourcesPanel /></MemoryRouter>);
    expect(container).toHaveTextContent(
      'soc-ai uses three types of source for enrichment. A local feed sends nothing out of this network. ' +
        'An online lookup is opt-in. A MISP server is optional, and soc-ai sends each lookup to its URL.',
    );
  });
});
