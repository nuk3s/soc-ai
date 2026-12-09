// The tab title of every page (usability study 2026-11-22, A10). Most tabs
// read the one title of index.html. The shell names the page with the name
// of the breadcrumb and the sidebar: one name for one page.
import { describe, expect, it } from 'vitest';
import { tabTitle } from '../lib/useTabTitle';
import { shellTabTitle } from './AppShell';

describe('shellTabTitle', () => {
  it.each([
    ['/needs-you', 'Needs you'],
    ['/alerts', 'Alerts'],
    ['/investigations', 'Investigations'],
    ['/investigation/01INV', 'Investigation'],
    ['/campaigns', 'Campaigns'],
    ['/hosts', 'Hosts'],
    ['/hunts', 'Hunts'],
    ['/operate', 'Status'],
    ['/notifications', 'Notifications'],
    ['/runbooks', 'Runbooks'],
    ['/backtest', 'Backtest'],
    ['/config', 'Settings'],
  ])('names %s with the name of its page', (path, name) => {
    expect(shellTabTitle(path, '')).toBe(name);
    expect(tabTitle(shellTabTitle(path, ''))).toBe(`${name} · soc·ai`);
  });

  it('names the record of a host page and of an entity page', () => {
    expect(shellTabTitle('/hosts/ws-1', '')).toBe('ws-1');
    expect(shellTabTitle('/entity/198.51.100.7', '')).toBe('198.51.100.7');
    expect(shellTabTitle('/entity/alice', '?type=user')).toBe('alice');
  });

  // A machine key is no name. The host page sets the name of the machine.
  it('names the page for a host address that holds a machine key', () => {
    expect(shellTabTitle('/hosts/agent%3A6fcd1e93-2c3f', '')).toBe('Hosts');
    expect(shellTabTitle('/hosts/mac:00:00:5e:00:53:c2', '')).toBe('Hosts');
  });

  // An address that is no page says so in the top bar and in the tab, as
  // every page names itself (review 2026-12-06, round 4). It read nothing.
  it('names an unknown address "No page"', () => {
    expect(tabTitle(shellTabTitle('/no-such-page', ''))).toBe('No page · soc·ai');
  });

  // NEGATIVE CONTROL. The root leads to Needs you and keeps the title of
  // index.html while it does.
  it('names no page for the root', () => {
    expect(tabTitle(shellTabTitle('/', ''))).toBe('');
  });
});
