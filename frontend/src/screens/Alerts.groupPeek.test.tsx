// The drawer peek of an alert group (triage-5), review 2026-12-06.
//
// triage-r4: a poll gave the group an investigation while the peek was open.
// The peek still said "soc-ai has not investigated this alert group" beside
// Investigate, and a press started a duplicate investigation.
// triage-r7: the peek stated the newest event as a relative age with no UTC
// time.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { GroupPeek } from './Alerts';

const group = (over: Partial<AlertGroup> = {}): AlertGroup =>
  ({
    id: 'es-2',
    name: 'Rule 2',
    kind: 'suricata',
    sev: 'high',
    count: 4,
    verdict: 'untriaged',
    conf: null,
    latest: '4m',
    latestTs: '2026-12-06T10:16:00Z',
    inherited: false,
    events: [],
    ...over,
  }) as AlertGroup;

const mount = (g: AlertGroup, onInvestigate = vi.fn(), onOpen = vi.fn()) => {
  render(
    <MemoryRouter>
      <GroupPeek g={g} pending={false} onInvestigate={onInvestigate} onOpen={onOpen} />
    </MemoryRouter>,
  );
  return { onInvestigate, onOpen };
};

describe('the peek of a group that gets an investigation (triage-r4)', () => {
  it('offers Open investigation and no Investigate once the group has one', () => {
    const { onOpen, onInvestigate } = mount(group({ invId: 'inv-2' }));
    expect(screen.queryByTestId('group-peek-investigate')).toBeNull();
    expect(screen.getByTestId('group-peek-answer').textContent).not.toContain('has not investigated');
    fireEvent.click(screen.getByTestId('group-peek-open'));
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onInvestigate).not.toHaveBeenCalled();
  });

  it('turns Investigate off while an investigation is in progress', () => {
    mount(group({ triaging: true }));
    expect(screen.getByTestId('group-peek-investigate')).toBeDisabled();
    expect(screen.getByTestId('group-peek-answer').textContent).toBe('soc-ai investigates this alert group now.');
  });

  it('NEGATIVE CONTROL: a group with no investigation keeps Investigate', () => {
    const { onInvestigate } = mount(group());
    fireEvent.click(screen.getByTestId('group-peek-investigate'));
    expect(onInvestigate).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('group-peek-open')).toBeNull();
    expect(screen.getByTestId('group-peek-answer').textContent).toBe('soc-ai has not investigated this alert group.');
  });
});

describe('the newest event of the peek (triage-r7)', () => {
  it('holds the UTC time in its hover', () => {
    mount(group());
    const newest = screen.getByTestId('group-peek-newest');
    expect(newest.textContent).toBe('4m');
    expect(newest.getAttribute('title')).toContain('2026-12-06 10:16');
    expect(newest.getAttribute('title')).toContain('UTC');
  });
});
