// The breadcrumb of an investigation (review 2026-12-05, shell-f4). The top
// bar read "Investigation / 01M35RHYHYZSHCK4WDZJ798FET": a singular page
// name and a raw ULID, where every other object page reads "plural list
// name / name of the record".
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  deleteInvestigation: vi.fn(),
}));

// The report body is not under test here.
vi.mock('./Investigation', () => ({
  Investigation: ({ inv }: { inv: Inv }) => <h1 data-testid="investigation-page-title">{inv.name}</h1>,
}));

import { getInvestigation } from '../lib/api';
import { TOPBAR_NAME_CHARS } from '../lib/huntBrief';
import { ToastProvider } from '../lib/toast';
import { ShellProvider, useShell } from '../shell/ShellContext';
import { crumbFor } from '../shell/pages';
import { InvestigationPage } from './InvestigationPage';

const ID = '01M35RHYHYZSHCK4WDZJ798FET';

const inv = (name: string): Inv =>
  ({
    id: ID,
    groupId: 'ev-1',
    name,
    kind: 'alert',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'false_positive',
    conf: 0.8,
    rationale: '',
    summary: [],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

/** The name that the top bar reads from the shell. */
function CrumbProbe() {
  const { crumbName } = useShell();
  return (
    <div data-testid="crumb-probe">
      {crumbName ? `${crumbName.key}|${crumbName.name}|${crumbName.title ?? ''}` : ''}
    </div>
  );
}

function mount() {
  return render(
    <MemoryRouter initialEntries={[`/investigation/${ID}`]}>
      <ToastProvider>
        <ShellProvider>
          <Routes>
            <Route path="/investigation/:id" element={<InvestigationPage />} />
          </Routes>
          <CrumbProbe />
        </ShellProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getInvestigation).mockReset();
});

describe('the breadcrumb of an investigation', () => {
  it('starts with the list, as on every object page', () => {
    expect(crumbFor(`/investigation/${ID}`)).toEqual({ crumb: 'Investigations', crumb2: ID });
  });

  it('names the investigation by its rule and keeps the id in the hover text', async () => {
    vi.mocked(getInvestigation).mockResolvedValue(inv('Security Onion - SOC Login Failure'));
    mount();
    await waitFor(() =>
      expect(screen.getByTestId('crumb-probe').textContent).toBe(`${ID}|Security Onion - SOC Login Failure|${ID}`),
    );
  });

  // NEGATIVE CONTROL: a name longer than two lines of the top bar would
  // leave the bar, so the top bar keeps the id.
  it('keeps the id for a name too long for the top bar', async () => {
    const long = 'A'.repeat(TOPBAR_NAME_CHARS + 1);
    vi.mocked(getInvestigation).mockResolvedValue(inv(long));
    mount();
    await screen.findByText(long);
    expect(screen.getByTestId('crumb-probe').textContent).toBe('');
  });

  // A rule name of 120 characters takes the rule of the hunt name: the page
  // keeps it from the top bar, and the bar reads the id (review 2026-12-06,
  // shell S1). The top bar also measures a shorter name and falls back to the
  // id after two lines (shell/Topbar.crumbFit.test.tsx).
  it('keeps the id for a rule name of 120 characters', async () => {
    const rule = 'ET WEB_SPECIFIC_APPS JetBrains TeamCity Authentication Bypass Attempt (CVE-2024-27198) - Admin User Creation Attempt 012';
    expect(rule).toHaveLength(120);
    vi.mocked(getInvestigation).mockResolvedValue(inv(rule));
    mount();
    await screen.findByText(rule);
    expect(screen.getByTestId('crumb-probe').textContent).toBe('');
  });
});
