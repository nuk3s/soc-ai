// The text of "Copy test report" in the Help menu.
//
// The text goes out of the console into a report that other people read. So
// each line is built from a known form: a route pattern, a setting name, an
// id of soc-ai. A value that does not fit its form is left out. The message of
// an error never reaches this file (lib/lastError.ts).
//
// The Help menu loads this file on its first open, so the route list stays
// out of the entry chunk.
import type { LastError } from './lastError';
import API_ROUTES from './testReportRoutes.json';

/** The pages of App.tsx. testReport.test.ts holds the two lists equal. */
export const PAGE_ROUTES = [
  '/login',
  '/dashboard',
  '/alerts',
  '/investigations',
  '/investigation/:id',
  '/notifications',
  '/needs-you',
  '/needs-you/rule/:ruleKey',
  '/hunts',
  '/hunts/:id',
  '/leads/:id',
  '/campaigns',
  '/campaigns/:id',
  '/entity/:value',
  '/hosts',
  '/hosts/:key',
  '/operate',
  '/backtest',
  '/runbooks',
  '/config',
  '/',
].map((p) => p.replace(/:(\w+)/g, '{$1}'));

const NOT_AVAILABLE = 'not available';

function segments(path: string): string[] {
  return path.split(/[?#]/)[0].split('/').filter(Boolean);
}

/** The pattern of `path` in `patterns`, or null. A pattern with more fixed
 *  segments wins, so /hosts/summary is not /hosts/{key}. */
export function routePattern(path: string, patterns: readonly string[]): string | null {
  const parts = segments(path);
  let best: string | null = null;
  let bestFixed = -1;
  for (const pattern of patterns) {
    const want = segments(pattern);
    if (want.length !== parts.length) continue;
    if (!want.every((w, i) => w.startsWith('{') || w === parts[i])) continue;
    const fixed = want.filter((w) => !w.startsWith('{')).length;
    if (fixed > bestFixed) {
      best = pattern;
      bestFixed = fixed;
    }
  }
  return best;
}

/** A call as its route pattern: /api/v1/investigations/{inv_id}. */
export function apiRoute(path: string): string {
  const pattern = routePattern(path, API_ROUTES);
  return pattern === null ? 'a route that the console does not know' : `/api/v1${pattern}`;
}

/** The form of an API error code such as `not_found`. soc-ai writes each code as
 *  a constant, so a code holds no host name. The form is a second check: it
 *  drops an address, a domain name and a name with no underscore. A host name
 *  such as `file_server` has the form too. */
const CODE = /^[a-z]+(_[a-z0-9]+)+$/;

export function errorLine(error: LastError | null): string {
  if (!error) return 'none';
  const at = utc(error.at);
  if (error.type === 'page') {
    const name = /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'Error';
    return `the page stopped, ${name}, ${at}`;
  }
  const code = error.code && CODE.test(error.code) ? ` ${error.code}` : '';
  const status = error.status === null ? 'no answer' : String(error.status);
  return `${status}${code}, ${error.method} ${apiRoute(error.path)}, ${at}`;
}

/** The browser, by name and version, from the user agent. The rest of the
 *  user agent stays out. The order matters: Edge and Opera name Chrome too. */
export function browserName(userAgent: string): string {
  const forms: Array<[string, RegExp]> = [
    ['Edge', /\bEdg(?:A|iOS)?\/([\d.]+)/],
    ['Opera', /\bOPR\/([\d.]+)/],
    ['Firefox', /\b(?:Firefox|FxiOS)\/([\d.]+)/],
    ['Chrome', /\b(?:HeadlessChrome|Chrome|CriOS)\/([\d.]+)/],
    ['Safari', /\bVersion\/([\d.]+).*\bSafari\//],
  ];
  for (const [name, form] of forms) {
    const m = form.exec(userAgent);
    if (m) return `${name} ${m[1]}`;
  }
  return 'not known';
}

/** The names of the query keys, with no value. A key that is no plain name is
 *  text that somebody put in the address, so it stays out. */
export function queryKeys(search: string): string {
  const names = new Set<string>();
  for (const [key, value] of new URLSearchParams(search)) {
    // "?192.0.2.7" and "?fileserver" have no value: that text is no key.
    if (value !== '' && /^[A-Za-z][A-Za-z_]{0,30}$/.test(key)) names.add(key);
  }
  return names.size ? [...names].join(', ') : 'none';
}

const ULID = /^[0-7][0-9A-Z]{25}$/;
const NUMBER = /^\d{1,12}$/;

/** The pages that show one record of soc-ai, and the form of its id. An alert
 *  id can stand in the address of an investigation. It is no ULID. */
const RECORDS: Record<string, [string, RegExp]> = {
  '/investigation/{id}': ['Investigation', ULID],
  '/hunts/{id}': ['Hunt', ULID],
  '/leads/{id}': ['Lead', NUMBER],
  '/campaigns/{id}': ['Campaign', NUMBER],
};

function utc(at: Date): string {
  return `${at.toISOString().slice(0, 19)}Z`;
}

export interface TestReportFacts {
  /** Null when the console could not read the fact. */
  version: string | null;
  /** Undefined when the read failed, null when the build recorded no commit. */
  commit: string | null | undefined;
  role: string | null;
  changedSettings: string[] | null;
  /** The path and the query of the page, below the base of the console. */
  pathname: string;
  search: string;
  userAgent: string;
  width: number;
  height: number;
  lastError: LastError | null;
  now: Date;
}

/** The report: plain text, one fact on each line. */
export function testReportText(facts: TestReportFacts): string {
  const page = routePattern(facts.pathname, PAGE_ROUTES);
  const record = page ? RECORDS[page] : undefined;
  const id = segments(facts.pathname)[1] ?? '';
  const names = facts.changedSettings?.filter((n) => /^[a-z][a-z0-9_]*$/.test(n));
  return [
    'soc-ai test report',
    `Version: ${facts.version ?? NOT_AVAILABLE}`,
    `Commit: ${facts.commit === undefined ? NOT_AVAILABLE : (facts.commit ?? 'not recorded')}`,
    `Page: ${page ?? 'no page at this address'}`,
    `Query keys: ${queryKeys(facts.search)}`,
    ...(record ? [`${record[0]}: ${record[1].test(id) ? id : 'not known'}`] : []),
    `Browser: ${browserName(facts.userAgent)}`,
    `Window: ${facts.width} x ${facts.height}`,
    `Role: ${facts.role ?? NOT_AVAILABLE}`,
    `Changed settings: ${names ? names.join(', ') || 'none' : NOT_AVAILABLE}`,
    `Last error: ${errorLine(facts.lastError)}`,
    `Time: ${utc(facts.now)}`,
  ].join('\n');
}
