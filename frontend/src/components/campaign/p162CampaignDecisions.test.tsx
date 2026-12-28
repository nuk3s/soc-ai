// The decision bar, the dialogs and the header of a campaign (dogfood of
// 1.6.2, lane campaign-decisions).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return {
    ...actual,
    getCampaign: vi.fn(),
    getCampaignCaseScope: vi.fn(),
    getCampaignCloseScope: vi.fn(),
    getCampaignAuthorizeDraft: vi.fn(),
    openCampaignCase: vi.fn(),
    closeCampaign: vi.fn(),
    getNeedsYouItems: vi.fn(),
  };
});
import {
  closeCampaign,
  getCampaign,
  getCampaignAuthorizeDraft,
  getCampaignCaseScope,
  getCampaignCloseScope,
  getNeedsYouItems,
  openCampaignCase,
  type CampaignDetail as Campaign,
  type CampaignMemberAction,
} from '../../lib/api';
import {
  CHIP_DIFFERS,
  NOT_A_PARTY_TITLE,
  VERDICT_STANDS,
  campaignStripWords,
  caseLaterVerdictsWords,
  shownBottomLine,
  stateChipTitle,
} from '../../lib/campaignWords';
import { NO_COPY, setDemoCopy } from '../../lib/demoCopy';
import { DemoProvider } from '../../lib/demo';
import { CampaignDetail } from '../../screens/CampaignDetail';
import { ShellProvider } from '../../shell/ShellContext';
import { forbiddenWords } from '../../test/analystWords';
import {
  CAMPAIGN,
  CAMPAIGN_AUTHORIZED,
  CAMPAIGN_CASE,
  CAMPAIGN_CASE_READY,
  CAMPAIGN_CLOSED,
  CAMPAIGN_WAITS,
  CASE_AT,
  CASE_ID,
  expiryIn,
} from '../../test/campaign';
import { AuthorizeCampaignDialog } from './AuthorizeCampaignDialog';
import { CampaignActivity } from './CampaignActivity';
import { CampaignHeader } from './CampaignHeader';
import { CloseCampaignDialog } from './CloseCampaignDialog';
import { DecisionBar } from './DecisionBar';
import { OpenCaseDialog } from './OpenCaseDialog';
import { RowConfirm } from './RowWrite';

const nextTask = () => act(async () => void (await new Promise((r) => setTimeout(r, 0))));
const nop = () => {};

beforeEach(() => {
  vi.mocked(getCampaign).mockReset();
  vi.mocked(getCampaignCaseScope).mockReset().mockResolvedValue({
    title: 'soc-ai campaign: actor-a against web-1',
    alerts: 2,
    capped: false,
    skipped: { acknowledged: 0, escalated: 0, noAlert: 0 },
    existing: null,
  });
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 2, rules: 2, capped: false });
  vi.mocked(getCampaignAuthorizeDraft).mockReset().mockResolvedValue({
    label: 'Red team test',
    expiresAt: expiryIn(7),
    maxExpiresAt: expiryIn(30),
    startsAt: CAMPAIGN.firstEvent,
    parties: [],
    inside: 1,
    outside: 0,
    waiting: 1,
    earlier: null,
  });
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({ items: [] } as never);
});

const BEFORE = '2026-11-15T08:00:00Z';
const AFTER = '2026-11-15T10:00:00Z';
const LATER = '2026-11-15T11:00:00Z';
const act_ = (over: Partial<CampaignMemberAction> = {}): CampaignMemberAction => ({
  runId: 'run-1',
  label: 'ET EXPLOIT SMB probe',
  action: 'verdict',
  at: AFTER,
  by: 'analyst2',
  verdict: 'false_positive',
  // The case of the campaign holds the alert of the investigation.
  caseId: CASE_ID,
  ...over,
});

describe('CI-20: the verdicts after the case', () => {
  const words = (...actions: CampaignMemberAction[]) => caseLaterVerdictsWords(actions, { id: CASE_ID, openedAt: CASE_AT });
  const bar = (memberActions?: CampaignMemberAction[]) =>
    render(
      <MemoryRouter>
        <DecisionBar campaign={{ ...CAMPAIGN_CASE, memberActions }} onCloseRequest={nop} onDecided={nop} />
      </MemoryRouter>,
    );

  it('stands under the count of the alerts of the case', () => {
    bar([act_()]);
    const line = screen.getByTestId('campaign-case-later-verdicts');
    expect(line.textContent).toBe(
      'analyst2 set 1 investigation to false positive after the case opened. The case keeps its alerts.',
    );
    expect(
      screen.getByTestId('campaign-case-alerts').compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(forbiddenWords(line)).toEqual([]);
  });

  it.each([
    ['a verdict before the case', [act_({ at: BEFORE })]],
    ['a verdict of true positive', [act_({ verdict: 'true_positive' })]],
    ['a newer verdict of true positive', [act_({ at: LATER, verdict: 'true_positive' }), act_()]],
    ['another act', [act_({ action: 'acknowledged', verdict: null })]],
    ['a verdict that the record does not state', [act_({ verdict: null })]],
    // A related investigation: the case never held its alert, so the two counts agree.
    ['an investigation whose alert is on no case', [act_({ caseId: null })]],
    ['an investigation whose alert is on another case', [act_({ caseId: 'case-other' })]],
    ['an older server that names no case for a verdict', [act_({ caseId: undefined })]],
    ['no act', []],
    ['an older server', undefined],
  ] as [string, CampaignMemberAction[] | undefined][])('NEGATIVE CONTROL: %s gives no line', (_, actions) => {
    bar(actions);
    expect(screen.getByTestId('campaign-case-alerts')).toBeInTheDocument();
    expect(screen.queryByTestId('campaign-case-later-verdicts')).toBeNull();
  });

  it('counts each investigation one time, by its newest verdict', () => {
    expect(words(act_(), act_({ at: LATER, verdict: 'needs_more_info' }), act_({ runId: 'run-2' }))).toBe(
      'analyst2 set 1 investigation to false positive and 1 investigation to needs more info after the case opened. The case keeps its alerts.',
    );
    expect(words(act_(), act_({ runId: 'run-2' }))).toContain('analyst2 set 2 investigations to false positive');
  });

  it('counts no related investigation beside one of the case', () => {
    expect(words(act_(), act_({ runId: 'run-2', by: 'analyst1', at: LATER, caseId: null }))).toBe(
      'analyst2 set 1 investigation to false positive after the case opened. The case keeps its alerts.',
    );
  });

  it('gives no line when the campaign names no case', () => {
    expect(caseLaterVerdictsWords([act_({ caseId: null })], { id: null, openedAt: CASE_AT })).toBe('');
  });

  it('names no person when two persons set the verdicts, or the record names none', () => {
    expect(words(act_(), act_({ runId: 'run-2', by: 'analyst1' }))).toMatch(/^Analysts set 2 investigations/);
    expect(words(act_({ by: null }))).toMatch(/^An analyst set 1 investigation/);
  });
});

describe('CI-48: the words of the case dialog', () => {
  const mount = () =>
    render(
      <MemoryRouter>
        <OpenCaseDialog campaign={CAMPAIGN_CASE_READY} open onClose={nop} onOpened={nop} />
      </MemoryRouter>,
    );

  it('shows the case that soc-ai sends, and states the write one time', async () => {
    mount();
    await screen.findByTestId('case-alerts');
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('The press writes one case to Security Onion. The box shows the case that soc-ai sends.');
    expect(screen.getByRole('region', { name: 'The case for Security Onion' })).toBeInTheDocument();
    expect(dialog).not.toHaveTextContent('as Security Onion holds it');
    expect(dialog.textContent!.match(/The press writes/g)).toHaveLength(1);
    expect([...screen.getByTestId('case-writes').children].map((c) => c.textContent)).toEqual([
      'soc-ai writes one case, 2 alerts acknowledged and escalated, and one audit record.',
      'A higher stage or a new machine adds one comment to the case.',
      'A case changes no verdict.',
    ]);
  });

  it('keeps the heading and the first line for a case that Security Onion holds', async () => {
    vi.mocked(getCampaignCaseScope).mockResolvedValue({
      title: 'x',
      alerts: 0,
      capped: false,
      skipped: { acknowledged: 0, escalated: 0, noAlert: 0 },
      existing: { id: 'case-1', url: null },
    });
    mount();
    await screen.findByTestId('case-existing');
    expect(screen.getByRole('region', { name: 'The case in Security Onion' })).toBeInTheDocument();
    expect(screen.getByTestId('case-writes')).toHaveTextContent('The press opens no second case in Security Onion.');
  });

  it('keeps each line of the write in the demo with copies', async () => {
    setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });
    mount();
    await screen.findByTestId('case-alerts');
    expect(screen.getByTestId('case-writes').children).toHaveLength(3);
    expect(screen.getByTestId('case-writes')).toHaveTextContent('soc-ai writes one case, 2 alerts');
    setDemoCopy(NO_COPY);
  });
});

describe('CI-26: the mark of a required reason', () => {
  const MARK = 'required · recorded';
  const FORM = { formRef: { current: null }, onKeyDown: nop, cancel: nop, landed: nop, refused: nop } as never;
  const row = (needsReason: boolean) =>
    render(
      <RowConfirm testId="row" sentence="s" action="Include" needsReason={needsReason} write={vi.fn()} onDone={nop} form={FORM} />,
    );

  it('stands beside the reason of Include and Exclude, and describes the field', () => {
    row(true);
    // The accessible name stays "Reason".
    const field = screen.getByRole('textbox', { name: 'Reason' });
    expect(field).toHaveAccessibleDescription(MARK);
    expect(field).toHaveAttribute('aria-required', 'true');
    expect(screen.getByText(MARK)).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: a write with no reason shows no mark', () => {
    row(false);
    expect(screen.queryByText(MARK)).toBeNull();
  });

  it('stands beside the reasons of the close', async () => {
    render(<CloseCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={nop} onClosed={nop} />);
    await screen.findByRole('checkbox');
    expect(screen.getByRole('group', { name: 'Reason' })).toHaveAccessibleDescription(MARK);
  });

  it('stands beside the reason of Revoke', () => {
    render(
      <MemoryRouter>
        <DecisionBar campaign={CAMPAIGN_AUTHORIZED} onCloseRequest={nop} onDecided={nop} />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    expect(screen.getByRole('textbox', { name: 'Reason' })).toHaveAccessibleDescription(MARK);
  });
});

describe('CI-45 and obs-3: the first focus of the dialogs', () => {
  it('is on the first reason of the close, and chooses none', async () => {
    render(<CloseCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={nop} onClosed={nop} />);
    await nextTask();
    const radios = screen.getAllByRole('radio');
    expect(radios[0]).toHaveFocus();
    for (const r of radios) {
      expect(r).not.toBeChecked();
      // The outline of a control: 3 to 1 on the card.
      expect(r.className.split(' ')).toContain('border-border-input');
      expect(r.className.split(' ')).not.toContain('border-border-strong');
    }
    // D-11, option A: a known count starts with the box on.
    expect(await screen.findByRole('checkbox')).toBeChecked();
  });

  it('is on the box of the case dialog', async () => {
    render(
      <MemoryRouter>
        <OpenCaseDialog campaign={CAMPAIGN_CASE_READY} open onClose={nop} onOpened={nop} />
      </MemoryRouter>,
    );
    await nextTask();
    expect(screen.getByRole('dialog')).toHaveFocus();
  });

  it('is on the box of the authorization dialog', async () => {
    render(
      <DemoProvider demo={false}>
        <AuthorizeCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={nop} onAuthorized={nop} />
      </DemoProvider>,
    );
    await nextTask();
    expect(screen.getByRole('dialog')).toHaveFocus();
  });
});

describe('obs-2: the focus after a decision', () => {
  const mount = (c: Campaign) => {
    vi.mocked(getCampaign).mockResolvedValue(c);
    render(
      <MemoryRouter initialEntries={['/campaigns/7']}>
        <ShellProvider>
          <Routes>
            <Route path="/campaigns/:id" element={<CampaignDetail />} />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );
  };
  const press = async (name: string) => {
    const opener = await screen.findByRole('button', { name });
    opener.focus();
    fireEvent.click(opener);
    await nextTask();
  };
  const header = () => screen.getByTestId('campaign-header').parentElement!;

  it('is on the header after "Open one case"', async () => {
    vi.mocked(openCampaignCase).mockResolvedValue(CAMPAIGN_CASE);
    mount(CAMPAIGN_CASE_READY);
    await press('Open one case');
    await screen.findByTestId('case-alerts');
    fireEvent.click(within(screen.getByTestId('case-actions')).getByRole('button', { name: 'Open one case' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The focus moves in the effect after the dialog leaves the page.
    await waitFor(() => expect(document.activeElement).toBe(header()));
  });

  it('is on the header after a close, and on the button after Escape', async () => {
    vi.mocked(closeCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount(CAMPAIGN_WAITS);
    await press('Close with a reason');
    fireEvent.keyDown(window, { key: 'Escape' });
    await nextTask();
    expect(screen.getByRole('button', { name: 'Close with a reason' })).toHaveFocus();
    await press('Close with a reason');
    await screen.findByRole('checkbox');
    fireEvent.click(screen.getByRole('radio', { name: 'Accepted risk' }));
    fireEvent.click(screen.getByRole('button', { name: 'Close the campaign' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The focus moves in the effect after the dialog leaves the page.
    await waitFor(() => expect(document.activeElement).toBe(header()));
  });
});

describe('CI-24, D-13: the state chip', () => {
  const mount = (c: Campaign) =>
    render(
      <MemoryRouter>
        <CampaignHeader campaign={c} />
      </MemoryRouter>,
    );

  it.each([
    ['Waits', CAMPAIGN_WAITS],
    ['Closed', CAMPAIGN_CLOSED],
    ['Case', CAMPAIGN_CASE],
    ['Authorized', CAMPAIGN_AUTHORIZED],
    ['Merged', { ...CAMPAIGN_WAITS, status: 'merged', state: 'merged', mergedInto: 3 }],
    ['Withdrawn', { ...CAMPAIGN_CLOSED, status: 'withdrawn', state: 'withdrawn' }],
  ] as [string, Campaign][])('stands beside the stage one time: %s', (word, c) => {
    mount(c);
    const chip = screen.getByTestId('campaign-state');
    expect(chip).toHaveTextContent(word);
    expect(chip.parentElement).toContainElement(screen.getByTestId('campaign-stage'));
    const row = screen.getByTestId('campaign-row-decision');
    expect(within(row).queryByTestId('campaign-state')).toBeNull();
    // The part still states the decision, or that none is in force.
    expect(row.textContent!.replace('Decision in force', '').trim()).not.toBe('');
  });

  it('shows no empty part for a server that sends no decision', () => {
    mount({ ...CAMPAIGN, decision: undefined, state: undefined, authorizations: [] });
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Open');
    expect(screen.queryByTestId('campaign-row-decision')).toBeNull();
  });
});

describe('CI-11, D-12: the state in the fold of the activity', () => {
  const mount = (over: Partial<Campaign>) =>
    render(
      <MemoryRouter>
        <CampaignActivity campaign={{ ...CAMPAIGN_CLOSED, ...over }} />
      </MemoryRouter>,
    );

  it.each([
    ['open', 'Ends'],
    ['ended', 'Ended'],
  ] as const)('a closed campaign with the status %s shows the row %s and no State', (status, label) => {
    mount({ status, endsAt: '2026-11-07T14:09:00Z' });
    const facts = screen.getByTestId('campaign-facts');
    expect(within(facts).getByText(label)).toBeInTheDocument();
    expect(within(facts).queryByText('State')).toBeNull();
    expect(within(facts).queryByText('Open')).toBeNull();
  });

  it.each([
    ['a server with no end time', { status: 'open', endsAt: null }, 'Open'],
    ['a merged campaign', { status: 'merged', endsAt: '2026-11-07T14:09:00Z' }, 'Merged'],
  ] as [string, Partial<Campaign>, string][])('NEGATIVE CONTROL: %s keeps its state word', (_, over, word) => {
    mount(over);
    expect(screen.getByTestId('campaign-activity-state')).toHaveTextContent(word);
  });
});

describe('the words of the campaign', () => {
  const HEAD = 'actor-a acted against web-1 on 2026-10-24. Stage reached: Attempt.';

  it.each(['No activity beyond the target.', 'soc-ai has no proof of activity beyond the target.'])(
    'WK-32: drops "%s" beside a machine outside the parties',
    (last) => {
      expect(shownBottomLine(`${HEAD} ${last}`, 'A note.')).toBe(HEAD);
      // NEGATIVE CONTROL: with no note the line stays whole.
      expect(shownBottomLine(`${HEAD} ${last}`, '')).toBe(`${HEAD} ${last}`);
    },
  );

  it('needs-you:obs-13: the end rule counts in days', () => {
    for (const state of ['open', 'ended'] as const) {
      const title = stateChipTitle({ state, waits: true });
      expect(title).toContain('in the last 8.6 days');
      expect(title).not.toContain('hours');
    }
  });

  it('CI-15: a connection has one name', () => {
    expect(VERDICT_STANDS).toBe('This investigation is on a connection of the campaign. Its verdict stands.');
    expect(campaignStripWords(true).before).toBe('Listed in the campaign ');
    expect(CHIP_DIFFERS).toBe('Listed in this campaign. The verdict differs.');
  });

  it('NY-12: no text names the grid read', () => {
    expect(NOT_A_PARTY_TITLE).toBe('This machine is not a party of this campaign. soc-ai counted alerts on it.');
  });
});
