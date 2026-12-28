// One name per page, for the breadcrumb, the sidebar and a back link. The nav
// said "Config" over a page the guide called "Settings", "Operate" named the
// group and its first page, and the lead, status and entity pages had no
// breadcrumb (dogfood 2026-10-06). A back link names the page the analyst
// came from: the investigation page said "Back to Alerts" to an analyst who
// came from Investigations.
import { act, render, screen } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import { crumbFor, entityNavSection, pageLabel } from './pages';
import { PreviousPageTracker } from './PreviousPageTracker';
import { ShortcutSheet } from './ShortcutSheet';
import { ShellProvider, useShell } from './ShellContext';

describe('crumbFor', () => {
  it.each([
    ['/leads/18', 'Hunts', 'Lead 18'],
    ['/operate', 'Status', undefined],
    ['/config', 'Settings', undefined],
    ['/entity/198.51.100.7', 'Hosts', '198.51.100.7'],
    ['/hunts/01HUNT', 'Hunts', '01HUNT'],
    // The list, as on every object page (review 2026-12-05, shell-f4).
    ['/investigation/01INV', 'Investigations', '01INV'],
    ['/campaigns', 'Campaigns', undefined],
    ['/campaigns/7', 'Campaigns', '7'],
    ['/needs-you', 'Needs you', undefined],
    // The rule page names its type (walk 4, shell-y11).
    ['/needs-you/rule/ET%20SCAN', 'Needs you', 'Rule'],
  ])('names %s', (path, crumb, crumb2) => {
    expect(crumbFor(path)).toEqual(crumb2 ? { crumb, crumb2 } : { crumb });
  });

  it('decodes the record it names', () => {
    expect(crumbFor('/hosts/agent%3A7f3a').crumb2).toBe('agent:7f3a');
  });

  // Dogfood 2026-10-19, R4-D23: the page of a user account read
  // "Hosts / svc-backup" beside a server icon.
  it('names a user and a domain page by their type', () => {
    expect(crumbFor('/entity/svc-backup', '?type=user')).toEqual({ crumb: 'User', crumb2: 'svc-backup' });
    expect(crumbFor('/entity/corp.example', '?type=domain')).toEqual({ crumb: 'Domain', crumb2: 'corp.example' });
    // NEGATIVE CONTROL: an address keeps the Hosts crumb.
    expect(crumbFor('/entity/198.51.100.7', '?view=entity')).toEqual({ crumb: 'Hosts', crumb2: '198.51.100.7' });
    expect(pageLabel('/entity/svc-backup?type=user')).toBe('User');
    expect(pageLabel('/entity/198.51.100.7')).toBe('Host');
  });

  it('lights the Hosts entry for an address page and no entry for a user page', () => {
    expect(entityNavSection('/entity/198.51.100.7', '')).toBe('/hosts');
    expect(entityNavSection('/entity/svc-backup', '?type=user')).toBeNull();
    expect(entityNavSection('/entity/corp.example', '?type=domain')).toBeNull();
    // NEGATIVE CONTROL: a page that is no entity page is not this rule's.
    expect(entityNavSection('/investigations', '')).toBeUndefined();
  });

  // An unknown path says so in the top bar (review 2026-12-06, round 4).
  // NEGATIVE CONTROL: the root, which leads to Needs you, names nothing.
  it('names a path that is no page "No page", and the root nothing', () => {
    expect(crumbFor('/no-such-page')).toEqual({ crumb: 'No page' });
    expect(crumbFor('/')).toEqual({ crumb: '' });
    expect(crumbFor('/dashboard')).toEqual({ crumb: '' });
  });

  // A back link and the login page do not offer to return to no page.
  it('gives a back link no label for a path that is no page', () => {
    expect(pageLabel('/no-such-page')).toBe('');
    expect(pageLabel('/alerts')).toBe('Alerts');
  });
});

describe('pageLabel', () => {
  it('names the page a back link returns to', () => {
    expect(pageLabel('/investigations?range=7d')).toBe('Investigations');
    expect(pageLabel('/alerts')).toBe('Alerts');
    // One investigation: the crumb names the list, the back link the page.
    expect(pageLabel('/investigation/01INV')).toBe('Investigation');
    expect(pageLabel('/hunts/01HUNT')).toBe('Hunt');
    expect(pageLabel('/leads/18')).toBe('Lead 18');
    expect(pageLabel('/hosts/10.0.0.4')).toBe('Host');
    expect(pageLabel('/campaigns')).toBe('Campaigns');
    expect(pageLabel('/campaigns/7')).toBe('Campaign');
  });

  // Panel of 1.6.2, L5: the back link "Needs you" opened a rule page.
  it('names the rule page', () => {
    expect(pageLabel('/needs-you/rule/ET%20SCAN')).toBe('Rule');
    // NEGATIVE CONTROL: the list keeps its name.
    expect(pageLabel('/needs-you')).toBe('Needs you');
    expect(pageLabel('/needs-you?type=rule')).toBe('Needs you');
  });
});

function Probe() {
  const { previousPage } = useShell();
  const navigate = useNavigate();
  return (
    <>
      <div data-testid="previous">{previousPage ? `${previousPage.label}|${previousPage.path}` : 'none'}</div>
      <button onClick={() => navigate('/investigations?range=7d')}>to list</button>
      <button onClick={() => navigate('/investigations?range=30d')}>widen</button>
      <button onClick={() => navigate('/investigation/01INV')}>to run</button>
    </>
  );
}

describe('previousPage', () => {
  it('holds the page the analyst left, with its search', () => {
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <ShellProvider>
          <PreviousPageTracker />
          <Probe />
        </ShellProvider>
      </MemoryRouter>,
    );
    // The first page of a visit has no page before it.
    expect(screen.getByTestId('previous').textContent).toBe('none');
    act(() => screen.getByText('to list').click());
    expect(screen.getByTestId('previous').textContent).toBe('Needs you|/needs-you');
    // A change of search on one page is not a change of page.
    act(() => screen.getByText('widen').click());
    expect(screen.getByTestId('previous').textContent).toBe('Needs you|/needs-you');
    act(() => screen.getByText('to run').click());
    expect(screen.getByTestId('previous').textContent).toBe('Investigations|/investigations?range=30d');
  });
});

function OpenSheet() {
  const { openShortcuts } = useShell();
  return <button onClick={openShortcuts}>open sheet</button>;
}

describe('ShortcutSheet', () => {
  it('opens from the shell and closes on its own button', () => {
    render(
      <MemoryRouter>
        <ShellProvider>
          <OpenSheet />
          <ShortcutSheet />
        </ShellProvider>
      </MemoryRouter>,
    );
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
    act(() => screen.getByText('open sheet').click());
    expect(screen.getByRole('dialog', { name: 'Keyboard shortcuts' })).toBeTruthy();
    act(() => screen.getByRole('button', { name: 'Close' }).click());
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
  });
});
