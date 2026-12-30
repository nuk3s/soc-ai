// Who acted on an alert group, and when (P-09).
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { utcStamp } from '../lib/timeRange';
import type { AlertGroup } from '../lib/types';
import { GroupWho, groupActs } from './GroupWho';

const at = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();
const [OWNED, SET, ACKED, CASED, DELETED] = [1, 2, 3, 4, 5].map(at);

const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'Rule 1',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'true_positive',
  conf: 0.9,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId: 'INV-1',
  windowVerdict: 'true_positive',
  windowInvId: 'INV-1',
  ...o,
});
const lines = (g: AlertGroup) => {
  render(<GroupWho acts={groupActs(g)} />);
  return screen.queryAllByRole('listitem').map((li) => li.textContent);
};

describe('the acts on an alert group', () => {
  it('states the name and the time of each act', () => {
    const got = lines(
      group({
        owner: 'analyst2',
        ownedAt: OWNED,
        windowBy: 'analyst1',
        windowSetAt: SET,
        ackedBy: 'token:ci',
        ackedAt: ACKED,
        cases: [{ id: '7', url: 'https://so.example.test/case/7', escalatedBy: 'analyst3', escalatedAt: CASED }],
        deletedBy: 'admin',
        deletedAt: DELETED,
      }),
    );
    expect(got).toEqual([
      `analyst2 owns this alert group since ${utcStamp(OWNED)}.`,
      `analyst1 set the verdict to true positive at ${utcStamp(SET)}.`,
      `API token ci made the last acknowledge press in soc-ai at ${utcStamp(ACKED)}.`,
      `analyst3 opened case 7 at ${utcStamp(CASED)}.`,
      `admin deleted an investigation of this alert group at ${utcStamp(DELETED)}.`,
    ]);
    expect(screen.getByRole('link', { name: 'case 7' }).getAttribute('href')).toBe('https://so.example.test/case/7');
  });

  it('names a person whose verdict a newer investigation hides', () => {
    const got = lines(
      group({
        verdict: 'false_positive',
        windowVerdict: 'false_positive',
        invId: 'INV-2',
        windowInvId: 'INV-2',
        analystVerdict: 'true_positive',
        analystBy: 'analyst2',
        analystSetAt: SET,
        analystInvId: 'INV-1',
      }),
    );
    expect(got).toEqual([`analyst2 set the verdict of another investigation to true positive at ${utcStamp(SET)}.`]);
  });

  it('states no time that the server does not give', () => {
    expect(lines(group({ owner: 'analyst2' }))).toEqual(['analyst2 owns this alert group.']);
  });

  it('NEGATIVE CONTROL: the work of soc-ai gives no line', () => {
    expect(lines(group({ cases: [{ id: '7', url: null }] }))).toEqual([]);
    expect(screen.queryByTestId('group-acts')).toBeNull();
  });
});
