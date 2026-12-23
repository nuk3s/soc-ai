// The text of "Copy test report" goes into a report that other people read.
// So no address, no host name, no user name and no value of a setting is in it.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import APP_SOURCE from '../App.tsx?raw';
import {
  downloadInvestigationExport,
  getAnalystRedactionPreview,
  getAuthStatus,
  getInvestigation,
  getSweepHealth,
  listSavedViews,
  login,
  logout,
} from './api';
import { clearLastError, lastError, noteFailedCall, notePageError } from './lastError';
import { PAGE_ROUTES, apiRoute, browserName, errorLine, queryKeys, routePattern, testReportText, type TestReportFacts } from './testReport';

const AT = new Date('2026-12-22T10:11:12.345Z');
const CHROME =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.58 Safari/537.36';
const ULID = '01KXCD4YXTRPFFW7HBRZWEXQ90';

function facts(over: Partial<TestReportFacts> = {}): TestReportFacts {
  return {
    version: '1.6.1',
    commit: 'c0fb789d',
    role: 'analyst',
    changedSettings: ['oracle_enabled', 'so_ssh_host'],
    pathname: `/investigation/${ULID}`,
    search: '?from=2026-12-01&q=source.ip:192.0.2.7',
    userAgent: CHROME,
    width: 1440,
    height: 900,
    lastError: null,
    now: AT,
    ...over,
  };
}

beforeEach(clearLastError);
afterEach(() => vi.unstubAllGlobals());

describe('the text of the test report', () => {
  it('states one fact on each line', () => {
    expect(testReportText(facts()).split('\n')).toEqual([
      'soc-ai test report',
      'Version: 1.6.1',
      'Commit: c0fb789d',
      'Page: /investigation/{id}',
      'Query keys: from, q',
      `Investigation: ${ULID}`,
      'Browser: Chrome 130.0.6723.58',
      'Window: 1440 x 900',
      'Role: analyst',
      'Changed settings: oracle_enabled, so_ssh_host',
      'Last error: none',
      'Time: 2026-12-22T10:11:12Z',
    ]);
  });

  it('holds no address and no host name of a failed request', async () => {
    const message = 'The host dc01.corp.example at 192.0.2.7 did not answer jdoe.';
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ detail: { reason: 'grid_down', hint: message } }), { status: 502 })),
    );
    // The error that the console shows does hold the text.
    await expect(getInvestigation('dc01.corp.example')).rejects.toThrow(message);
    const text = testReportText(facts({ lastError: lastError() }));
    expect(text).toMatch(/^Last error: 502 grid_down, GET \/api\/v1\/investigations\/\{inv_id\}, 20/m);
    for (const secret of ['dc01', 'corp.example', '192.0.2.7', 'jdoe', 'did not answer']) {
      expect(text).not.toContain(secret);
    }
  });

  it('holds no address, host name or rule name of the page', () => {
    for (const [pathname, page] of [
      ['/hosts/fileserver', '/hosts/{key}'],
      ['/entity/192.0.2.7', '/entity/{value}'],
      ['/needs-you/rule/ET%20MALWARE%20Beacon', '/needs-you/rule/{ruleKey}'],
      ['/no/such/fileserver', 'no page at this address'],
    ]) {
      const text = testReportText(facts({ pathname, search: '?192.0.2.7&fileserver&q=fileserver' }));
      expect(text).toContain(`Page: ${page}\nQuery keys: q\n`);
      expect(text).not.toMatch(/fileserver|192\.0\.2\.7|MALWARE/);
    }
  });

  it('names the record of the page only by an id of soc-ai', () => {
    expect(testReportText(facts({ pathname: `/hunts/${ULID}` }))).toContain(`Hunt: ${ULID}`);
    expect(testReportText(facts({ pathname: '/campaigns/14' }))).toContain('Campaign: 14');
    expect(testReportText(facts({ pathname: '/leads/9' }))).toContain('Lead: 9');
    expect(testReportText(facts({ pathname: '/investigation/fileserver' }))).toContain('Investigation: not known');
    expect(testReportText(facts({ pathname: '/alerts' }))).not.toMatch(/Investigation|Hunt|Lead|Campaign/);
  });

  it('keeps the names of settings and no value', () => {
    const text = testReportText(facts({ changedSettings: ['so_ssh_host', 'so_ssh_host=so-manager', '192.0.2.7'] }));
    expect(text).toContain('Changed settings: so_ssh_host\n');
    expect(testReportText(facts({ changedSettings: [] }))).toContain('Changed settings: none\n');
  });

  it('states a fact that the console could not read', () => {
    const text = testReportText(facts({ version: null, commit: undefined, role: null, changedSettings: null }));
    for (const name of ['Version', 'Commit', 'Role', 'Changed settings']) expect(text).toContain(`${name}: not available`);
    expect(testReportText(facts({ commit: null }))).toContain('Commit: not recorded');
  });
});

describe('the last error', () => {
  it('drops a code that can be a host name', () => {
    noteFailedCall('POST', '/config/setting', 422, 'dc01');
    expect(errorLine(lastError())).toMatch(/^422, POST \/api\/v1\/config\/setting, /);
  });

  it('states a request with no answer', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('fetch failed: 192.0.2.7'))));
    await expect(getInvestigation(ULID)).rejects.toThrow('Network error');
    expect(errorLine(lastError())).toMatch(/^no answer network_error, GET \/api\/v1\/investigations\/\{inv_id\}, /);
  });

  it.each<[string, () => Promise<unknown>]>([
    ['GET /api/v1/dossiers/sweep-health', getSweepHealth],
    ['GET /api/v1/auth-status', getAuthStatus],
    ['POST /api/v1/login', () => login('jdoe', 'changeme')],
    ['POST /api/v1/logout', logout],
    ['GET /api/v1/investigations/{inv_id}/export', () => downloadInvestigationExport(ULID)],
    ['GET /api/v1/analyst/redaction-preview/{inv_id}', () => getAnalystRedactionPreview(ULID)],
  ])('states a failed %s, with an answer and with none', async (call, send) => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 500 })));
    await send().catch(() => undefined);
    expect(errorLine(lastError()).startsWith(`500, ${call}, `)).toBe(true);
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('fetch failed: 192.0.2.7'))));
    await send().catch(() => undefined);
    expect(errorLine(lastError()).startsWith(`no answer network_error, ${call}, `)).toBe(true);
  });

  it('takes the 401 of the saved views as an answer', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 401 })));
    await expect(listSavedViews()).rejects.toThrow();
    expect(lastError()).toBeNull();
  });

  it('states the class of a page error and not its message', () => {
    notePageError(new TypeError('no field on dc01.corp.example'));
    expect(errorLine(lastError())).toMatch(/^the page stopped, TypeError, 20/);
  });
});

describe('the route patterns', () => {
  it('puts the pattern in the place of a value', () => {
    expect(apiRoute('/dossiers/192.0.2.7/activity?hours=24')).toBe('/api/v1/dossiers/{ip}/activity');
    expect(apiRoute('/hosts/fileserver')).toBe('/api/v1/hosts/{key}');
    expect(apiRoute('/nothing/fileserver')).toBe('a route that the console does not know');
  });

  it('prefers a fixed segment to a parameter', () => {
    expect(apiRoute('/hosts/summary')).toBe('/api/v1/hosts/summary');
    expect(routePattern('/a/b', ['/{x}/{y}', '/a/{y}'])).toBe('/a/{y}');
    expect(routePattern('/a/b/c', ['/a/{y}'])).toBeNull();
  });

  it('knows each page of the console', () => {
    const inApp = [...APP_SOURCE.matchAll(/<Route path="([^"*]+)"/g)].map((m) => m[1].replace(/:(\w+)/g, '{$1}'));
    expect(inApp.length).toBeGreaterThan(15);
    expect([...PAGE_ROUTES].sort()).toEqual([...inApp].sort());
  });
});

describe('the browser and the query keys', () => {
  it('names the browser and its version', () => {
    expect(browserName(`${CHROME} Edg/130.0.2849.46`)).toBe('Edge 130.0.2849.46');
    expect(browserName('Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0')).toBe('Firefox 132.0');
    expect(browserName('Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15')).toBe('Safari 18.1');
    expect(browserName('fileserver-agent')).toBe('not known');
  });

  it('keeps each key one time, with no value', () => {
    expect(queryKeys('?q=a&q=b&range=24h')).toBe('q, range');
    expect(queryKeys('')).toBe('none');
  });
});
