// The panels of Settings (lane settings-panels of the 1.6.2 dogfood):
// SS-07, SS-08, SS-31 (Egress policy), SS-12 (section list), SS-26 (set
// buttons), SS-27 (Redaction preview), SS-28 (Feed files and backups),
// SS-40 (Detection tuning) and SS-41 (Internal identifiers).
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DetectionNomination, EgressDestination, EgressPolicy, IdentifierRow } from '../lib/api';

const api = vi.hoisted(() => ({
  getEgressPolicy: vi.fn(),
  getRedactionPreview: vi.fn(),
  getNotifyWebhook: vi.fn(),
  getApiKeys: vi.fn(),
  getDetectionTuning: vi.fn(),
  getMaintenance: vi.fn(),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  ...api,
}));

import { ManagedList } from '../components/ManagedList';
import { PANELS } from '../lib/configLayout';
import { ApiKeysPanel } from './ApiKeysPanel';
import { ConfigNav, type ConfigNavGroup } from './ConfigNav';
import { DetectionTuningPanel } from './DetectionTuningPanel';
import { EgressPolicyPanel } from './EgressPolicyPanel';
import { MaintenancePanel } from './MaintenancePanel';
import { NotificationsPanel } from './NotificationsPanel';
import { RedactionPreviewPanel } from './RedactionPreviewPanel';

afterEach(() => {
  cleanup();
  for (const mock of Object.values(api)) mock.mockReset();
});

const inRouter = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);
const follows = (a: Element, b: Element) =>
  !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

describe('Egress policy', () => {
  const REASON = 'soc-ai writes no audit record type for this destination, so it cannot count it.';
  const dest = (over: Partial<EgressDestination>): EgressDestination => ({
    id: 'misp',
    label: 'MISP',
    enabled: false,
    redaction: 'external indicators only.',
    detail: 'A lookup.',
    count_7d: null,
    count_reason: REASON,
    ...over,
  });
  const open = async (over: Partial<EgressPolicy> = {}) => {
    api.getEgressPolicy.mockResolvedValue({
      zero_egress: false,
      gateway_host: 'litellm',
      gateway_local: true,
      destinations: [
        dest({}),
        dest({ id: 'oracle', label: 'The Oracle', count_7d: 0, count_reason: null }),
        dest({ id: 'crawl', label: 'Page fetch', enabled: true }),
      ],
      ...over,
    });
    inRouter(<EgressPolicyPanel />);
    return screen.findByTestId('egress-banner');
  };
  const row = (id: string) => screen.getByTestId(`egress-row-${id}`);

  it('states the bottom line first and the limits of the table last', async () => {
    const banner = await open();
    expect(follows(banner, row('misp'))).toBe(true);
    expect(follows(row('crawl'), screen.getByTestId('egress-intro'))).toBe(true);
  });

  it('prints the reason of a row with no count and no window', async () => {
    await open();
    expect(row('misp')).toHaveTextContent('no count');
    expect(within(row('misp')).getByText(REASON)).toBeVisible();
    expect(row('misp')).not.toHaveTextContent('last 7 days');
    expect(row('misp').querySelector('[title]')).toBeNull();
    expect(screen.getByTestId('egress-intro')).toHaveTextContent(
      'A row shows the calls of the last 7 days when the audit trail records that path.',
    );
    expect(screen.getByTestId('egress-intro')).not.toHaveTextContent('Each row counts');
  });

  it('keeps the count 0 with its window', async () => {
    await open();
    expect(within(row('oracle')).getByText('0')).toBeVisible();
    expect(row('oracle')).toHaveTextContent('last 7 days');
    expect(row('oracle')).not.toHaveTextContent('no count');
  });

  it('prints no empty line for a server that sends no reason', async () => {
    await open({ destinations: [dest({ count_reason: undefined })] });
    expect(row('misp')).toHaveTextContent('no count');
    expect(screen.queryByTestId('egress-count-reason-misp')).toBeNull();
  });

  it('draws "off" in the neutral tone, and an active path in the danger tone', async () => {
    await open();
    expect(screen.getByTestId('egress-state-misp').getAttribute('style')).toContain('--dim');
    expect(screen.getByTestId('egress-state-crawl').getAttribute('style')).toContain('--danger');
  });
});

describe('the section list', () => {
  const groups: ConfigNavGroup[] = [
    { label: 'Models & Reasoning', children: [{ id: 'agent', label: 'Agent' }] },
    { label: 'System', children: [{ id: 'about', label: 'About' }, { id: 'users', label: 'Users' }] },
  ];

  // jsdom has no layout, so the test gives each box a place. The browser test
  // (tests/browser/test_p162_settings_panels.py) measures the real one.
  const withLayout = (tops: Record<string, number>, run: () => void) => {
    const top = vi.spyOn(HTMLElement.prototype, 'offsetTop', 'get').mockImplementation(function (this: HTMLElement) {
      return tops[this.textContent ?? ''] ?? 0;
    });
    const height = vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(28);
    const client = vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(300);
    try {
      run();
    } finally {
      for (const spy of [top, height, client]) spy.mockRestore();
    }
  };

  it('scrolls to the active entry when the page opens and when the section changes', () => {
    withLayout({ Agent: 40, About: 700, Users: 900 }, () => {
      const { rerender } = render(<ConfigNav groups={groups} activeId="users" />);
      const nav = screen.getByRole('navigation');
      const inView = (top: number) => nav.scrollTop <= top && nav.scrollTop + 300 >= top + 28;
      expect(inView(900)).toBe(true);
      rerender(<ConfigNav groups={groups} activeId="agent" />);
      expect(inView(40)).toBe(true);
    });
  });

  it('does not move the list for an entry in view, or for a new read of the same sections', () => {
    withLayout({ Agent: 40, About: 100, Users: 900 }, () => {
      const { rerender } = render(<ConfigNav groups={groups} activeId="agent" />);
      const nav = screen.getByRole('navigation');
      rerender(<ConfigNav groups={groups} activeId="about" />);
      expect(nav.scrollTop).toBe(0);
      nav.scrollTop = 600;
      rerender(<ConfigNav groups={groups.map((g) => ({ ...g }))} activeId="about" />);
      expect(nav.scrollTop).toBe(600);
    });
  });

  it('marks the active entry, and no other one', () => {
    render(<ConfigNav groups={groups} activeId="users" />);
    const marked = screen.getAllByRole('link').filter((a) => a.hasAttribute('aria-current'));
    expect(marked.map((a) => a.textContent)).toEqual(['Users']);
  });
});

describe('the set buttons', () => {
  const webhook = (isSet: boolean) =>
    api.getNotifyWebhook.mockResolvedValue({ isSet, source: isSet ? 'db' : 'unset', can_store: true });

  it('names what the button of the webhook sets, and no button that is not there', async () => {
    webhook(false);
    const { container } = inRouter(<NotificationsPanel />);
    expect(await screen.findByRole('button', { name: 'Set the URL' })).toBeEnabled();
    expect(container).not.toHaveTextContent('Send test');
    expect(container).not.toHaveTextContent('The test does not need');
  });

  it('explains Send test when a URL is set', async () => {
    webhook(true);
    const { container } = inRouter(<NotificationsPanel />);
    expect(await screen.findByRole('button', { name: 'Send test' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Replace' })).toBeEnabled();
    expect(container).toHaveTextContent('Use Send test to check the destination first.');
    expect(container).toHaveTextContent('The test does not need "Notifications enabled".');
  });

  it('names what the button of an API key sets', async () => {
    const key = { key: 'shodan_api_key', label: 'Shodan', help: 'A key.', isSet: false, source: 'unset' };
    api.getApiKeys.mockResolvedValue([key, { ...key, key: 'misp_api_key', label: 'MISP', isSet: true, source: 'db' }]);
    inRouter(<ApiKeysPanel />);
    expect(await screen.findByRole('button', { name: 'Set the key' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Replace' })).toBeEnabled();
  });
});

describe('Redaction preview', () => {
  const rep = (value: string, label: string) => ({ value, label, category: label.split('_')[0] });
  const open = async (replacements: ReturnType<typeof rep>[]) => {
    api.getRedactionPreview.mockResolvedValue({
      note: 'A note.',
      original: {},
      sanitized: {},
      summary: {},
      replacements,
    });
    const { container } = render(<RedactionPreviewPanel />);
    await screen.findByText('A note.');
    return container;
  };

  it('counts two values with one label as one identifier', async () => {
    const panel = await open([rep('dc01.lan', 'HOST_01'), rep('dc01', 'HOST_01')]);
    expect(panel).toHaveTextContent(
      'soc-ai redacts 1 identifier. One identifier can have more than one highlight. ' +
        'Hover over a highlight to see its counterpart.',
    );
  });

  it('counts two labels as two identifiers', async () => {
    const panel = await open([rep('dc01.lan', 'HOST_01'), rep('10.0.0.15', 'IP_01')]);
    expect(panel).toHaveTextContent('soc-ai redacts 2 identifiers.');
  });

  it('has the name of the section list', async () => {
    await open([]);
    const name = PANELS.find((p) => p.id === 'redaction-preview')!.label;
    expect(screen.getByText(name)).toBeVisible();
  });
});

describe('Feed files and backups', () => {
  it('does not claim a schedule in its name, and keeps the id of the links', async () => {
    api.getMaintenance.mockResolvedValue({
      backups: [], backups_dir: '/data/backups', blocklists_dir: '/data/feeds', blocklists_refreshed: null, blocklist_files: 0,
    });
    const { container } = render(<MaintenancePanel onToggleCollapse={() => {}} />);
    await screen.findByText('soc-ai finds no blocklist file.');
    const panel = PANELS.find((p) => p.id === 'maintenance')!;
    expect(panel.label).toBe('Feed files and backups');
    expect(panel.keywords).toContain('maintenance');
    expect(screen.getByText(panel.label)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Toggle Feed files and backups' })).toBeVisible();
    expect(container.querySelector('#maintenance')).not.toBeNull();
    expect(container).not.toHaveTextContent('Scheduled');
  });
});

describe('Detection tuning', () => {
  const nom = (over: Partial<DetectionNomination>): DetectionNomination => ({
    rule_name: 'ET A', alert_count: 40, investigations: 1, fp: 1, tp: 0, nmi: 0,
    recommendation: 'none', reason: 'fired 40×', already_muted: false,
    override_fp: 1, chat_resolved: 0, manual_resolved: 1, ...over,
  });
  const open = async (over: Partial<DetectionNomination>) => {
    api.getDetectionTuning.mockResolvedValue({ nominations: [nom(over)], overrides: [] });
    const { container } = render(<DetectionTuningPanel />);
    await screen.findByText('ET A');
    return container;
  };
  const times = (el: Element, text: string) => (el.textContent ?? '').split(text).length - 1;

  it('says in the intro which rules the list holds', async () => {
    const panel = await open({});
    expect(panel).toHaveTextContent(
      'soc-ai nominates a rule that fires often, or a rule whose verdict an analyst changed to false positive.',
    );
    expect(panel).not.toHaveTextContent('each time');
    // A rule with a true positive is in the list when an analyst changed
    // another verdict of it. soc-ai suggests no mute for it.
    expect(panel).toHaveTextContent('soc-ai never suggests a mute for a rule that caught a true positive.');
  });

  it('prints the override count one time when the reason names it', async () => {
    const panel = await open({ reason: 'fired 40×, below the floor; an analyst changed 1 verdict to false positive' });
    expect(times(panel, 'an analyst changed 1 verdict to false positive')).toBe(1);
    expect(panel).toHaveTextContent('1 analyst-resolved · 1 manual');
  });

  it('prints the override count when the reason does not name it', async () => {
    const panel = await open({ reason: 'fired 40×; 1 true positive: keep, it caught real signal', tp: 1 });
    expect(times(panel, 'an analyst changed 1 verdict to false positive')).toBe(1);
  });
});

describe('Internal identifiers', () => {
  const row = (over: Partial<IdentifierRow>): IdentifierRow => ({
    id: 1, value: 'a.example', source: 'detected', state: 'active', evidence: null, mutable: true, ...over,
  });

  it('states "always on" one time on a row that cannot change, and keeps the origin of the others', () => {
    const { container } = render(
      <ManagedList
        title="Domain suffixes"
        rows={[
          row({ id: null, value: '.lan', source: 'reserved', mutable: false }),
          row({ id: 2, value: 'b.example', source: 'manual' }),
          row({ id: 3, value: 'c.example' }),
        ]}
        onAdd={vi.fn()}
        onSetActive={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    expect(container.textContent?.match(/always.on/gi)).toEqual(['always on']);
    expect(screen.getByText('manual')).toBeVisible();
    expect(screen.getByText('auto-detected')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Add' })).toBeVisible();
  });
});
