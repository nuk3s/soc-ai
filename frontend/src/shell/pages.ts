// ---------------------------------------------------------------------------
// The name of each page, for the breadcrumb and for a back link.
//
// One map, so the breadcrumb, the sidebar and a back link that names the page
// the analyst came from all say the same word. The nav said "Config" over a
// page the docs called "Settings", and "Operate" named a group and a page.
// ---------------------------------------------------------------------------

/** The console guide: docs/WEBUI_GUIDE.md on the docs site. The link opened
 *  /app/guide/, a copy the build takes from a folder outside the repository,
 *  and on 2026-11-12 that copy was the 1.5.0 release note under a 1.6.0
 *  console. The release notes have their own entry (lib/docsSite.ts). */
export { CONSOLE_GUIDE_URL as GUIDE_URL } from '../lib/docsSite';

/** The breadcrumb of a path: the page, and the record on it when there is one. */
export interface Crumb {
  crumb: string;
  crumb2?: string;
}

/** The type an entity page shows, from its `?type=` hint. A user and a
 *  domain are no host, and their page says so in the chrome. */
function entityHint(search: string): 'user' | 'domain' | null {
  const hint = new URLSearchParams(search).get('type');
  return hint === 'user' || hint === 'domain' ? hint : null;
}

/** The sidebar entry an entity page lights: Hosts for an address or a host
 *  name, none for a user or a domain. `undefined` for a path that is no
 *  entity page. */
export function entityNavSection(pathname: string, search: string): string | null | undefined {
  if (!pathname.startsWith('/entity/')) return undefined;
  return entityHint(search) ? null : '/hosts';
}

/** The page a path belongs to, and the record it names. `search` is the
 *  query string. The entity page reads its `?type=` hint from it. */
export function crumbFor(pathname: string, search = ''): Crumb {
  const [, first = '', second] = pathname.split('/');
  const record = second ? decodeURIComponent(second) : undefined;
  switch (first) {
    case 'alerts':
      return { crumb: 'Alerts' };
    case 'investigations':
      return { crumb: 'Investigations' };
    // The crumb names the list, as on every other object page. The
    // investigation page names its record with `setCrumbName` (review
    // 2026-12-05, shell-f4: the top bar read "Investigation / <ULID>").
    case 'investigation':
      return { crumb: 'Investigations', crumb2: record };
    case 'hunts':
      return record ? { crumb: 'Hunts', crumb2: record } : { crumb: 'Hunts' };
    // A lead lives on the Hunts page, so its breadcrumb starts there.
    case 'leads':
      return record ? { crumb: 'Hunts', crumb2: `Lead ${record}` } : { crumb: 'Hunts' };
    // The campaign page names its title with `setCrumbName`.
    case 'campaigns':
      return record ? { crumb: 'Campaigns', crumb2: record } : { crumb: 'Campaigns' };
    case 'hosts':
      return record ? { crumb: 'Hosts', crumb2: record } : { crumb: 'Hosts' };
    // The entity page shows an address the host list does not hold, a user
    // or a domain. A user page read "Hosts / <account>" (dogfood
    // 2026-10-19, R4-D23).
    case 'entity': {
      const hint = entityHint(search);
      const page = hint === 'user' ? 'User' : hint === 'domain' ? 'Domain' : 'Hosts';
      return record ? { crumb: page, crumb2: record } : { crumb: page };
    }
    case 'notifications':
      return { crumb: 'Notifications' };
    // The rule page names its type, as each other object page names its
    // object (walk 4, 2026-12-07, shell-y11).
    case 'needs-you':
      return second === 'rule' ? { crumb: 'Needs you', crumb2: 'Rule' } : { crumb: 'Needs you' };
    case 'operate':
      return { crumb: 'Status' };
    case 'backtest':
      return { crumb: 'Backtest' };
    case 'runbooks':
      return { crumb: 'Runbooks' };
    case 'config':
      return { crumb: 'Settings' };
    // The root and the old Dashboard address lead to Needs you.
    case '':
    case 'dashboard':
      return { crumb: '' };
    // An address that is no page. The top bar read nothing at its left, and
    // every other page names itself there (review 2026-12-06, round 4).
    default:
      return { crumb: NO_PAGE_CRUMB };
  }
}

/** The breadcrumb of an address that is no page of the console. */
export const NO_PAGE_CRUMB = 'No page';

/**
 * Whether the page of a path reports the name of its record to the top bar
 * (`setCrumbName`): an investigation, a hunt, a campaign and a host. While
 * such a page shows its skeleton, the top bar shows a dim bar in place of
 * the raw id (review 2026-12-06, shell-w2). A lead and an entity page take
 * the name from the route ("Lead 23", the address), so the top bar shows it
 * at once.
 */
export function crumbNameFromPage(pathname: string): boolean {
  const [, first = '', second] = pathname.split('/');
  return !!second && ['investigation', 'hunts', 'campaigns', 'hosts'].includes(first);
}

/** The words a back link uses for a path: "Alerts", "Hunt", "Lead 18". */
export function pageLabel(path: string): string {
  const pathname = path.split(/[?#]/, 1)[0];
  const search = path.includes('?') ? path.slice(path.indexOf('?')).split('#', 1)[0] : '';
  const { crumb, crumb2 } = crumbFor(pathname, search);
  // A lead and a rule page name themselves: "Lead 18", "Rule".
  if (/^\/(leads|needs-you)\//.test(pathname) && crumb2) return crumb2;
  if (pathname.startsWith('/investigation/')) return 'Investigation';
  if (pathname.startsWith('/hunts/')) return 'Hunt';
  if (pathname.startsWith('/campaigns/')) return 'Campaign';
  if (pathname.startsWith('/entity/') && entityHint(search)) return crumb;
  if (/^\/(hosts|entity)\//.test(pathname)) return 'Host';
  // An address that is no page is no place to return to.
  return crumb === NO_PAGE_CRUMB ? '' : crumb;
}
