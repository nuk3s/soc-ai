// @vitest-environment node
//
// The one left edge of the console (review 2026-12-05, shell-f3). At 1920 px
// the object pages were centered and the list pages were not, so the left
// edge jumped 166 px on a click from a list to an object. Campaigns used
// another gutter, and three object pages another top offset.
import { describe, expect, it } from 'vitest';
import { OBJECT_FRAME, PAGE_FRAME, pageFrame } from './PageFrame';

const SOURCES = import.meta.glob<string>('../../screens/*.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const APP = import.meta.glob<string>('../../App.tsx', { query: '?raw', import: 'default', eager: true });

function source(name: string): string {
  const s = SOURCES[`../../screens/${name}.tsx`];
  if (s == null) throw new Error(`no screen ${name}`);
  return s;
}

const LIST_SCREENS = ['NeedsYou', 'Alerts', 'Investigations', 'Hosts', 'Hunts', 'Notifications', 'Campaigns'];
const OBJECT_SCREENS = ['InvestigationPage', 'HuntDetail', 'LeadDetail', 'HostDetail', 'Entity', 'CampaignDetail'];

/** True when the source frames its page with the frame of its kind. */
function usesFrame(src: string, kind: 'list' | 'object'): boolean {
  if (src.includes(`pageFrame('${kind}'`)) return true;
  // A list page may keep the literal gutter of the frame on its root.
  return kind === 'list' && src.includes(`className="${PAGE_FRAME}"`);
}

describe('pageFrame', () => {
  it('gives every page the same gutter and the same top offset', () => {
    for (const kind of ['list', 'object'] as const) {
      const classes = pageFrame(kind).split(' ');
      for (const c of PAGE_FRAME.split(' ')) expect(classes).toContain(c);
    }
  });

  it('holds an object page to the workstation width at the left, not centered', () => {
    const object = pageFrame('object', 'font-sans');
    expect(object).toContain('max-w-workstation');
    // The gutter stays outside the width, as on a list page.
    expect(object).toContain('box-content');
    expect(object).not.toContain('mx-auto');
    expect(object).toContain('font-sans');
    expect(OBJECT_FRAME).not.toContain('mx-auto');
  });

  it('lets a list page fill the width', () => {
    expect(pageFrame('list')).not.toContain('max-w');
  });
});

describe('the screens use the frame', () => {
  it.each(LIST_SCREENS)('%s is a list page in the frame', (name) => {
    expect(usesFrame(source(name), 'list')).toBe(true);
  });

  it.each(OBJECT_SCREENS)('%s is an object page in the frame', (name) => {
    expect(usesFrame(source(name), 'object')).toBe(true);
  });

  // Settings holds to the workstation width at the left, as an object page.
  // It was centered, so its edge moved at a wide window. Runbooks used
  // another top offset (review 2026-12-06, shell S2). Status and Backtest
  // keep their own wrapper.
  it('frames Settings as an object page and Runbooks as a list page', () => {
    expect(usesFrame(source('Config'), 'object')).toBe(true);
    expect(source('Config')).not.toContain('mx-auto flex max-w-workstation');
    expect(usesFrame(source('Runbooks'), 'list')).toBe(true);
  });

  // Every page title stands at one y: the h1 of the list pages, of Status,
  // Backtest, Settings and Runbooks measured 74 px at 1440 and at 1100 on
  // the range. The not-found page had no title and its own wrapper (review
  // 2026-12-06, round 4, shell-w13).
  it('frames Status, Backtest and the not-found page as list pages', () => {
    expect(usesFrame(source('Operate'), 'list')).toBe(true);
    expect(usesFrame(source('Backtest'), 'list')).toBe(true);
    const app = APP['../../App.tsx'];
    const unknown = app.slice(app.indexOf('function UnknownRoute'), app.indexOf('export const HOME_PAGE'));
    expect(usesFrame(unknown, 'list')).toBe(true);
    expect(unknown).toContain('<PageHeader');
  });

  it('rejects the old roots (negative control)', () => {
    // The gutter of Campaigns before the fix, and the centered object page.
    expect(usesFrame('return (\n    <div className="p-5">', 'list')).toBe(false);
    expect(usesFrame('<div className="px-6 pb-12 pt-4">\n<div className="mx-auto max-w-workstation">', 'object')).toBe(false);
    // The literal list gutter does not frame an object page.
    expect(usesFrame(`<div className="${PAGE_FRAME}">`, 'object')).toBe(false);
  });
});
