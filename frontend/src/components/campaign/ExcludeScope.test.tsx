// The scope read of the Exclude confirm (lab round, X8, X12, X18). The
// confirm reads what the exclude does to the campaign. A failed read says so
// and keeps the press. A campaign that changes under an open confirm makes
// the confirm read again, so the sentence of a withdraw is never the sentence
// of an older campaign.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  excludeFromCampaign: vi.fn(),
  getCampaign: vi.fn(),
  getCampaignExcludeScope: vi.fn(),
}));

import { excludeFromCampaign, getCampaign, getCampaignExcludeScope, type CampaignDetail } from '../../lib/api';
import { CampaignDetail as CampaignScreen } from '../../screens/CampaignDetail';
import { forbiddenWords } from '../../test/analystWords';
import { CAMPAIGN_AUTHORIZED, CAMPAIGN_WAITS } from '../../test/campaign';
import { CampaignView } from './CampaignView';

const WITHDRAWS_ONLY = 'This is the only investigation of the campaign. The campaign is then withdrawn.';
const READING = 'soc-ai checks what the exclude does to the campaign.';
const FAILED =
  'soc-ai could not check what the exclude does to the campaign. The exclude can withdraw the campaign.';

const scope = vi.mocked(getCampaignExcludeScope);

function tree(c: CampaignDetail, onDecided: (next: CampaignDetail) => void) {
  return (
    <MemoryRouter>
      <CampaignView campaign={c} onDecided={onDecided} />
    </MemoryRouter>
  );
}

/** The page with the fold Investigations open and the Exclude confirm of one row open. */
function openConfirm(c: CampaignDetail, runId: string) {
  const onDecided = vi.fn();
  const view = render(tree(c, onDecided));
  fireEvent.click(
    within(screen.getByTestId('fold-investigations')).getByRole('button', { name: 'Investigations', expanded: false }),
  );
  fireEvent.click(within(screen.getByTestId(`member-${runId}`)).getByRole('button', { name: /^Exclude/ }));
  const confirm = screen.getByTestId('member-exclude-confirm');
  fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'A test.' } });
  return { confirm, onDecided, show: (next: CampaignDetail) => view.rerender(tree(next, onDecided)) };
}

const press = (confirm: HTMLElement) => within(confirm).getByRole('button', { name: 'Exclude' });
const note = (confirm: HTMLElement) => within(confirm).queryByTestId('member-exclude-confirm-note');

/** The campaign after another exclude: it holds `run-seed` and no other investigation. */
const ALONE: CampaignDetail = {
  ...CAMPAIGN_AUTHORIZED,
  members: CAMPAIGN_AUTHORIZED.members.filter((m) => m.runId === 'run-seed'),
};

afterEach(() => {
  scope.mockReset();
  vi.mocked(excludeFromCampaign).mockReset();
  vi.mocked(getCampaign).mockReset();
});

describe('a scope read that fails', () => {
  it('says that the exclude can withdraw the campaign, and keeps the press', async () => {
    scope.mockRejectedValue(new Error('Request timed out after 20s'));
    const { confirm } = openConfirm(CAMPAIGN_AUTHORIZED, 'run-seed');
    await waitFor(() => expect(note(confirm)).toHaveTextContent(FAILED));
    // The analyst can still exclude: a failed read holds the press no longer.
    expect(press(confirm)).toBeEnabled();
    expect(forbiddenWords(confirm)).toEqual([]);
    vi.mocked(excludeFromCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    fireEvent.click(press(confirm));
    await waitFor(() =>
      expect(excludeFromCampaign).toHaveBeenCalledWith(CAMPAIGN_AUTHORIZED.id, { runId: 'run-seed', reason: 'A test.' }),
    );
  });

  it('adds no sentence when the read answers that the campaign stays', async () => {
    // NEGATIVE CONTROL: only a failed read states a doubt. An answer of the
    // server that the campaign stays adds no sentence.
    scope.mockResolvedValue({ withdraws: false, only: false });
    const { confirm } = openConfirm(CAMPAIGN_AUTHORIZED, 'run-seed');
    await waitFor(() => expect(press(confirm)).toBeEnabled());
    expect(note(confirm)).toBeNull();
  });
});

describe('a campaign that changes under an open confirm', () => {
  it('reads the scope again, holds the press, and states the withdraw', async () => {
    scope.mockResolvedValue({ withdraws: false, only: false });
    const { confirm, show } = openConfirm(CAMPAIGN_AUTHORIZED, 'run-seed');
    await waitFor(() => expect(press(confirm)).toBeEnabled());
    expect(note(confirm)).toBeNull();
    expect(scope).toHaveBeenCalledTimes(1);

    // Another exclude lands: the campaign now holds this investigation alone.
    let answer: (s: { withdraws: boolean; only: boolean }) => void = () => {};
    scope.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    show(ALONE);
    await waitFor(() => expect(scope).toHaveBeenCalledTimes(2));
    expect(scope).toHaveBeenLastCalledWith(CAMPAIGN_AUTHORIZED.id, 'run-seed');
    // The press waits for the new answer, and the reason stays.
    expect(note(confirm)).toHaveTextContent(READING);
    expect(press(confirm)).toBeDisabled();
    expect(within(confirm).getByLabelText('Reason')).toHaveValue('A test.');
    await act(async () => answer({ withdraws: true, only: true }));
    expect(note(confirm)).toHaveTextContent(WITHDRAWS_ONLY);
    expect(press(confirm)).toBeEnabled();
  });

  it('drops a withdraw sentence that is true no longer', async () => {
    // The other direction: an Include adds an investigation, so the exclude
    // withdraws the campaign no longer.
    scope.mockResolvedValue({ withdraws: true, only: true });
    const { confirm, show } = openConfirm(ALONE, 'run-seed');
    await waitFor(() => expect(note(confirm)).toHaveTextContent(WITHDRAWS_ONLY));
    scope.mockResolvedValue({ withdraws: false, only: false });
    show(CAMPAIGN_AUTHORIZED);
    await waitFor(() => expect(scope).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(note(confirm)).toBeNull());
    expect(press(confirm)).toBeEnabled();
  });

  it('reads the scope one time for a re-read that brings the same campaign', async () => {
    // NEGATIVE CONTROL: the page reads the campaign again each minute. The
    // same investigations give the same scope, so the confirm reads nothing
    // and the press stays enabled.
    scope.mockResolvedValue({ withdraws: true, only: true });
    const { confirm, show } = openConfirm(ALONE, 'run-seed');
    await waitFor(() => expect(note(confirm)).toHaveTextContent(WITHDRAWS_ONLY));
    show({ ...ALONE, members: ALONE.members.map((m) => ({ ...m })) });
    show({ ...ALONE, members: ALONE.members.map((m) => ({ ...m })) });
    expect(press(confirm)).toBeEnabled();
    expect(note(confirm)).toHaveTextContent(WITHDRAWS_ONLY);
    expect(scope).toHaveBeenCalledTimes(1);
  });
});

describe('two open confirms on the campaign page', () => {
  /** A campaign of two investigations, and the same campaign after the exclude of the first. */
  const TWO: CampaignDetail = {
    ...CAMPAIGN_AUTHORIZED,
    members: CAMPAIGN_AUTHORIZED.members.filter((m) => m.runId === 'run-seed' || m.runId === 'run-shell'),
  };
  const ONE: CampaignDetail = { ...TWO, members: TWO.members.filter((m) => m.runId === 'run-shell') };
  const confirmOf = (runId: string) => screen.getByTestId(`member-${runId}`).nextElementSibling as HTMLElement;

  it('reads the scope of the second confirm again after the first exclude', async () => {
    // The page of the campaign, as the analyst has it: the answer of the
    // exclude replaces the campaign in place, and the second row stays.
    vi.mocked(getCampaign).mockResolvedValue(TWO);
    vi.mocked(excludeFromCampaign).mockResolvedValue(ONE);
    scope.mockResolvedValue({ withdraws: false, only: false });
    render(
      <MemoryRouter initialEntries={[`/campaigns/${TWO.id}`]}>
        <Routes>
          <Route path="/campaigns/:id" element={<CampaignScreen />} />
        </Routes>
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Investigations', expanded: false }));
    for (const runId of ['run-seed', 'run-shell']) {
      fireEvent.click(within(screen.getByTestId(`member-${runId}`)).getByRole('button', { name: /^Exclude/ }));
      fireEvent.change(within(confirmOf(runId)).getByLabelText('Reason'), { target: { value: 'A test.' } });
    }
    await waitFor(() => expect(press(confirmOf('run-shell'))).toBeEnabled());
    expect(scope).toHaveBeenCalledTimes(2);
    expect(note(confirmOf('run-shell'))).toBeNull();

    // The first exclude leaves the second investigation alone in the campaign.
    scope.mockResolvedValue({ withdraws: true, only: true });
    fireEvent.click(press(confirmOf('run-seed')));
    await waitFor(() => expect(screen.queryByTestId('member-run-seed')).toBeNull());
    await waitFor(() => expect(note(confirmOf('run-shell'))).toHaveTextContent(WITHDRAWS_ONLY));
    expect(scope).toHaveBeenCalledTimes(3);
    expect(scope).toHaveBeenLastCalledWith(TWO.id, 'run-shell');
    // The reason of the open confirm stays, and the press is enabled again.
    expect(within(confirmOf('run-shell')).getByLabelText('Reason')).toHaveValue('A test.');
    expect(press(confirmOf('run-shell'))).toBeEnabled();
  });
});
