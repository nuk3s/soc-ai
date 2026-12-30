// The cited records as readable lines (plan 1.7.0-rc2, P-10). Every time is an
// offset from now.
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEvent: vi.fn(),
}));

import { getEvent } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { CitedLines, sourceTypeWords, type CitedLineEntry, type CitedLinesProps } from './CitedLines';

const BASE = Math.floor((Date.now() - 86_400_000) / 1000) * 1000;
const iso = (ms: number) => new Date(ms).toISOString();
const utc = (ms: number) => `${iso(ms).slice(0, 19).replace('T', ' ')} UTC`;

const HTTP: CitedLineEntry = {
  id: 'docHttp00000001',
  at: iso(BASE + 60_000),
  dataset: 'zeek.http',
  source: '192.0.2.10',
  destination: '198.51.100.20:80',
  label: 'GET /index.html, status 200',
};
const DNS: CitedLineEntry = {
  id: 'docDns000000001',
  at: iso(BASE),
  dataset: 'zeek.dns',
  source: '192.0.2.10',
  label: 'DNS query www.example.com',
};

const show = (props: CitedLinesProps) =>
  render(
    <ShellProvider>
      <CitedLines {...props} />
    </ShellProvider>,
  );

beforeEach(() => {
  vi.mocked(getEvent).mockReset();
  vi.mocked(getEvent).mockReturnValue(new Promise(() => {}));
});

describe('CitedLines', () => {
  it('shows one line for each cited record, oldest first', () => {
    show({ ids: [HTTP.id, DNS.id, HTTP.id], entries: [HTTP, DNS, { ...DNS, id: 'docNotCited0001' }] });
    const list = screen.getByRole('list', { name: 'Cited records' });
    expect(within(list).getAllByRole('button').map((b) => b.textContent)).toEqual([
      `${utc(BASE)}, DNS, from 192.0.2.10, query www.example.com`,
      `${utc(BASE + 60_000)}, HTTP, 192.0.2.10 to 198.51.100.20:80, GET /index.html, status 200`,
    ]);
  });

  it('names the control with the whole line, and opens the record from the keyboard', async () => {
    const user = userEvent.setup();
    show({ ids: [HTTP.id], entries: [HTTP], observationId: 7 });
    const line = screen.getByRole('button');
    // The name library puts a space after an inner element. A browser does not.
    expect(line).toHaveAccessibleName(
      new RegExp(
        `^${utc(BASE + 60_000)} ?, HTTP, 192\\.0\\.2\\.10 to 198\\.51\\.100\\.20:80 ?, GET /index\\.html, status 200$`,
      ),
    );
    await user.tab();
    expect(line).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('dialog', { name: 'Document' })).toBeInTheDocument();
    expect(screen.getByTestId('document-id')).toHaveTextContent(HTTP.id);
    expect(vi.mocked(getEvent).mock.calls[0].slice(0, 2)).toEqual([HTTP.id, HTTP.at]);
  });

  it('keeps the chip of an id with no entry, after the lines', () => {
    show({ ids: ['docUnknown00001', DNS.id], entries: [DNS] });
    const items = screen.getAllByRole('listitem');
    expect(items.map((li) => li.dataset.testid)).toEqual(['cited-line', 'cited-bare']);
    expect(within(items[1]).getByRole('button', { name: 'docUnknown00001' })).toBeInTheDocument();
  });

  it('leaves out a fact that the record does not have', () => {
    const at = iso(BASE);
    show({
      ids: ['docHost00000001', 'docBare00000001'],
      entries: [
        { id: 'docHost00000001', at, dataset: 'windows.security', host: 'host-1', label: 'windows.security' },
        { id: 'docBare00000001', at, destination: '198.51.100.20' },
      ],
    });
    expect(screen.getAllByRole('button').map((b) => b.textContent)).toEqual([
      `${utc(BASE)}, windows.security, on host-1`,
      `${utc(BASE)}, to 198.51.100.20`,
    ]);
  });

  it('shows a long text of the network whole, and as text', () => {
    const label = `GET /${'a'.repeat(400)}?q=<b>x</b>`;
    show({ ids: [HTTP.id], entries: [{ ...HTTP, label }] });
    expect(screen.getByRole('button')).toHaveTextContent(label);
    expect(document.querySelector('b')).toBeNull();
  });

  it('states the source type one time when the label starts with it', () => {
    const at = iso(BASE);
    const ends = { at, source: '192.0.2.10', destination: '198.51.100.20' };
    const labels: [string, string, string][] = [
      ['zeek.dns', 'DNS query www.example.com', 'DNS, 192.0.2.10 to 198.51.100.20, query www.example.com'],
      ['zeek.conn', 'Connection, state SF', 'Connection, 192.0.2.10 to 198.51.100.20, state SF'],
      ['zeek.ssh', 'SSH login failed', 'SSH, 192.0.2.10 to 198.51.100.20, login failed'],
      ['zeek.files', 'File application/pdf', 'File, 192.0.2.10 to 198.51.100.20, application/pdf'],
      ['zeek.ssh', 'SSH', 'SSH, 192.0.2.10 to 198.51.100.20'],
      // NEGATIVE CONTROL: a longer word, and a label with other words.
      ['zeek.ssh', 'SSHv1 session', 'SSH, 192.0.2.10 to 198.51.100.20, SSHv1 session'],
      ['suricata.alert', 'ET DNS Example query', 'Suricata alert, 192.0.2.10 to 198.51.100.20, ET DNS Example query'],
    ];
    const entries = labels.map(([dataset, label], i) => ({ ...ends, id: `docLabel000000${i}`, dataset, label }));
    show({ ids: entries.map((e) => e.id), entries });
    expect(screen.getAllByRole('button').map((b) => b.textContent)).toEqual(
      labels.map(([, , words]) => `${utc(BASE)}, ${words}`),
    );
  });

  it('draws nothing for a verdict that cites no record', () => {
    show({ ids: [], entries: [HTTP] });
    expect(screen.queryByRole('list')).toBeNull();
  });

  it('names a source type in words, and an unknown one by its dataset', () => {
    expect(sourceTypeWords('suricata.alert')).toBe('Suricata alert');
    expect(sourceTypeWords('zeek.dce_rpc')).toBe('DCE-RPC');
    expect(sourceTypeWords('constructor')).toBe('constructor');
  });
});
