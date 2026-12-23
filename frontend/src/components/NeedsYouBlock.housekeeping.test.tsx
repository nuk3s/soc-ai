// Final review F13, walker D10. The bell block said "Needs you 10" and listed
// five lines that add up to 19: 1 campaign, 7 investigations, 2 leads, 6 rules
// and 3 alert groups. Then it said of the shadow hits "It is not in the sum."
// The rules and the alert groups now stand under their own "Housekeeping 9",
// as the Needs you page states the two parts.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { NeedsYouCount } from '../lib/api';
import { notificationSummary } from '../shell/Topbar';
import { NeedsYouBlock } from './NeedsYouBlock';

const DATA: NeedsYouCount = {
  campaigns: 1,
  investigations_waiting: 7,
  leads_needing_decision: 2,
  rules_waiting: 6,
  untriaged_groups: 3,
  unread_shadow_hits: 4,
  needs_more_info: 0,
  pending_actions: 0,
  decisions: 19,
  threat_decisions: 10,
  housekeeping_decisions: 9,
  review: 4,
  total: 23,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

function mount(showTotal = true) {
  render(
    <MemoryRouter>
      <NeedsYouBlock state={{ data: DATA, failed: false } as never} showTotal={showTotal} />
    </MemoryRouter>,
  );
}

describe('NeedsYouBlock: the two parts of the decisions', () => {
  it('lists the threat lines under Needs you and the housekeeping lines under their own heading', () => {
    mount();
    expect(screen.getByTestId('needs-you-page-link')).toHaveTextContent('Needs you10');
    const threat = screen.getByTestId('needs-you-threat-lines');
    expect(within(threat).queryByTestId('needs-you-part-rules_waiting')).toBeNull();
    expect(within(threat).queryByTestId('needs-you-part-untriaged_groups')).toBeNull();
    const house = screen.getByTestId('needs-you-housekeeping');
    expect(within(house).getByTestId('needs-you-housekeeping-heading')).toHaveTextContent('Housekeeping9');
    expect(within(house).getByTestId('needs-you-part-rules_waiting')).toBeInTheDocument();
    expect(within(house).getByTestId('needs-you-part-untriaged_groups')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: with no housekeeping part, no housekeeping heading shows', () => {
    render(
      <MemoryRouter>
        <NeedsYouBlock
          state={{ data: { ...DATA, rules_waiting: 0, untriaged_groups: 0, housekeeping_decisions: 0 }, failed: false } as never}
        />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('needs-you-housekeeping')).toBeNull();
  });
});

describe('notificationSummary of a cut list', () => {
  it('states the loaded rows and the count of the window', () => {
    expect(notificationSummary(10, 12, false, true, 33)).toBe('12 loaded of 33 notifications');
  });

  it('says "loaded" for a cut list with no count of the window', () => {
    expect(notificationSummary(10, 12, false, true, null, true)).toBe('12 notifications loaded');
  });

  it('NEGATIVE CONTROL: a whole list keeps its count', () => {
    expect(notificationSummary(10, 12, false, true, 12)).toBe('12 notifications');
    expect(notificationSummary(10, 12, false, true)).toBe('12 notifications');
  });
});
