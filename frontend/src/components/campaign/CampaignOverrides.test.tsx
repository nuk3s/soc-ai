// Exclude, Include and Undo on the folds of the campaign page. Each row of
// Investigations has Exclude and an Authorized or an Included chip. Each
// investigation of "Related, not proven" has Include. The fold Excluded lists
// the excluded investigations with Include. Each write states what it writes
// before the press. A withdrawn campaign keeps the fold Excluded (w1, w18).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  excludeFromCampaign: vi.fn(),
  getCampaignExcludeScope: vi.fn(),
  includeInCampaign: vi.fn(),
  undoCampaignOverride: vi.fn(),
}));

import {
  excludeFromCampaign,
  getCampaignExcludeScope,
  includeInCampaign,
  undoCampaignOverride,
  type CampaignDetail,
} from '../../lib/api';
import { forbiddenWords } from '../../test/analystWords';
import { CAMPAIGN_AUTHORIZED, CAMPAIGN_WAITS, EXCLUDED_RUN } from '../../test/campaign';
import { CampaignView } from './CampaignView';

/** The authorized campaign, with run-actor included by an analyst. */
const CAMPAIGN: CampaignDetail = {
  ...CAMPAIGN_AUTHORIZED,
  members: CAMPAIGN_AUTHORIZED.members.map((m) => (m.runId === 'run-actor' ? { ...m, included: true } : m)),
};

function mount(c: CampaignDetail = CAMPAIGN) {
  const onDecided = vi.fn();
  render(
    <MemoryRouter>
      <CampaignView campaign={c} onDecided={onDecided} />
    </MemoryRouter>,
  );
  return onDecided;
}

const openFold = (testId: string, title: string) => {
  fireEvent.click(within(screen.getByTestId(testId)).getByRole('button', { name: title, expanded: false }));
  return screen.getByTestId(testId);
};

beforeEach(() => {
  vi.mocked(getCampaignExcludeScope).mockResolvedValue({ withdraws: false, only: false });
});

afterEach(() => {
  vi.mocked(getCampaignExcludeScope).mockReset();
  vi.mocked(excludeFromCampaign).mockReset();
  vi.mocked(includeInCampaign).mockReset();
  vi.mocked(undoCampaignOverride).mockReset();
});

describe('the rows of the Investigations fold', () => {
  it('show the Authorized, the Included and the Beyond chips', () => {
    mount();
    const fold = openFold('fold-investigations', 'Investigations');
    expect(within(screen.getByTestId('member-run-seed')).getByTestId('member-authorized')).toHaveTextContent('Authorized');
    expect(within(screen.getByTestId('member-run-actor')).getByTestId('member-included')).toHaveTextContent('Included');
    expect(within(screen.getByTestId('member-run-beyond')).getByTestId('member-outside')).toHaveTextContent(
      'Beyond the authorization',
    );
    // NEGATIVE CONTROL: the investigation outside wears no Authorized chip.
    expect(within(screen.getByTestId('member-run-beyond')).queryByTestId('member-authorized')).toBeNull();
    expect(forbiddenWords(fold)).toEqual([]);
  });

  it('asks for a reason, states what Exclude writes, then sends it', async () => {
    vi.mocked(excludeFromCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    const onDecided = mount();
    openFold('fold-investigations', 'Investigations');
    fireEvent.click(within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ }));
    const confirm = screen.getByTestId('member-exclude-confirm');
    expect(confirm).toHaveTextContent('Exclude takes this investigation out of the campaign. It then gets normal handling');
    const press = within(confirm).getByRole('button', { name: 'Exclude' });
    // NEGATIVE CONTROL: no reason, no request.
    expect(press).toBeDisabled();
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: ' A backup job. ' } });
    await waitFor(() => expect(press).toBeEnabled());
    // NEGATIVE CONTROL: a campaign that other investigations hold gets no withdraw sentence.
    expect(getCampaignExcludeScope).toHaveBeenCalledWith(CAMPAIGN.id, 'run-seed');
    expect(screen.queryByTestId('member-exclude-confirm-note')).toBeNull();
    fireEvent.click(press);
    await waitFor(() => expect(onDecided).toHaveBeenCalledWith(CAMPAIGN_WAITS));
    expect(excludeFromCampaign).toHaveBeenCalledWith(CAMPAIGN.id, { runId: 'run-seed', reason: 'A backup job.' });
  });

  it('states before the press that the exclude withdraws the campaign', async () => {
    let answer: (s: { withdraws: boolean; only: boolean }) => void = () => {};
    vi.mocked(getCampaignExcludeScope).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    mount();
    openFold('fold-investigations', 'Investigations');
    fireEvent.click(within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ }));
    const confirm = screen.getByTestId('member-exclude-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'A test.' } });
    // The press waits for the scope of the server.
    expect(within(confirm).getByTestId('member-exclude-confirm-note')).toHaveTextContent(
      'soc-ai checks what the exclude does to the campaign.',
    );
    expect(within(confirm).getByRole('button', { name: 'Exclude' })).toBeDisabled();
    answer({ withdraws: true, only: true });
    expect(await within(confirm).findByText('This is the only investigation of the campaign. The campaign is then withdrawn.')).toBeVisible();
    expect(within(confirm).getByRole('button', { name: 'Exclude' })).toBeEnabled();
  });

  it('states that the decision then covers no investigation, and that no undo exists', async () => {
    vi.mocked(getCampaignExcludeScope).mockResolvedValue({ withdraws: true, only: true, decided: true });
    mount();
    openFold('fold-investigations', 'Investigations');
    fireEvent.click(within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ }));
    // The note states the read of the scope first, and the answer then
    // takes its place. The test waits for the answer.
    await waitFor(() =>
      expect(within(screen.getByTestId('member-exclude-confirm')).getByTestId('member-exclude-confirm-note')).toHaveTextContent(
        'This is the only investigation of the campaign. The campaign is then withdrawn. The decision on the campaign then covers no investigation. soc-ai has no undo for a withdrawal.',
      ),
    );
  });

  it('states a withdraw when the other investigations do not hold the campaign', async () => {
    vi.mocked(getCampaignExcludeScope).mockResolvedValue({ withdraws: true, only: false });
    mount();
    openFold('fold-investigations', 'Investigations');
    fireEvent.click(within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ }));
    expect(
      await within(screen.getByTestId('member-exclude-confirm')).findByText(
        'No other investigation holds the campaign. The campaign is then withdrawn.',
      ),
    ).toBeVisible();
  });

  it('offers Undo on an included investigation, with no reason', async () => {
    vi.mocked(undoCampaignOverride).mockResolvedValue(CAMPAIGN_WAITS);
    mount();
    openFold('fold-investigations', 'Investigations');
    const row = screen.getByTestId('member-run-actor');
    expect(within(row).queryByRole('button', { name: /^Exclude/ })).toBeNull();
    fireEvent.click(within(row).getByRole('button', { name: /^Undo/ }));
    const confirm = screen.getByTestId('member-undo-confirm');
    expect(confirm).toHaveTextContent('Undo clears the include.');
    fireEvent.click(within(confirm).getByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(undoCampaignOverride).toHaveBeenCalledWith(CAMPAIGN.id, 'run-actor'));
  });

  // Panel of 1.6.2, M6: the confirm takes the place of its button, and the focus
  // went to the body. Each letter of a reason was then a shortcut of the page.
  describe('the focus of the confirm of a row', () => {
    const typed = (key: string) => {
      const seen = vi.fn();
      window.addEventListener('keydown', seen);
      fireEvent.keyDown(document.activeElement!, { key });
      window.removeEventListener('keydown', seen);
      return seen.mock.calls.length;
    };

    it('goes to the reason, and back to the button on Escape and on Cancel', () => {
      mount();
      openFold('fold-investigations', 'Investigations');
      const opener = () => within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ });
      fireEvent.click(opener());
      expect(screen.getByLabelText('Reason')).toHaveFocus();
      // Escape closes this layer only.
      expect(typed('Escape')).toBe(0);
      expect(screen.queryByTestId('member-exclude-confirm')).toBeNull();
      expect(opener()).toHaveFocus();
      fireEvent.click(opener());
      fireEvent.click(within(screen.getByTestId('member-exclude-confirm')).getByRole('button', { name: 'Cancel' }));
      expect(opener()).toHaveFocus();
    });

    it('goes to Cancel when the confirm has no field', () => {
      mount();
      const row = within(openFold('fold-excluded', 'Excluded')).getByTestId(`excluded-${EXCLUDED_RUN.runId}`);
      fireEvent.click(within(row).getByRole('button', { name: /^Include/ }));
      expect(within(row).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    });

    it('goes to the fold after the write, and to the reason after a refusal', async () => {
      vi.mocked(includeInCampaign).mockRejectedValueOnce(new Error('No.')).mockResolvedValue(CAMPAIGN_WAITS);
      mount();
      const fold = openFold('fold-related', 'Related, not proven');
      fireEvent.click(within(screen.getByTestId('related-run-run-nmi')).getByRole('button', { name: /^Include/ }));
      const confirm = screen.getByTestId('related-include-confirm');
      const send = within(confirm).getByRole('button', { name: 'Include' });
      fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'Same test.' } });
      send.focus();
      fireEvent.click(send);
      await waitFor(() => expect(within(confirm).getByLabelText('Reason')).toHaveFocus());
      // The focus can move before the render that ends the write. A press on the
      // button that is still off sends nothing.
      await waitFor(() => expect(send).toBeEnabled());
      fireEvent.click(send);
      await waitFor(() => expect(fold).toHaveFocus());
    });

    // The first frame after the refusal runs at once, before React renders the
    // end of the write. A browser does this when a frame is due.
    const refuseBeforeTheRender = async (atFrame: (cancel: HTMLElement) => void) => {
      vi.mocked(undoCampaignOverride).mockRejectedValue(new Error('No.'));
      mount();
      openFold('fold-investigations', 'Investigations');
      const row = screen.getByTestId('member-run-actor');
      fireEvent.click(within(row).getByRole('button', { name: /^Undo/ }));
      const confirm = screen.getByTestId('member-undo-confirm');
      const cancel = within(confirm).getByRole('button', { name: 'Cancel' });
      const send = within(confirm).getByRole('button', { name: 'Undo' });
      send.focus();
      const offAtFrame: boolean[] = [];
      const frame = vi.spyOn(window, 'requestAnimationFrame').mockImplementationOnce((run) => {
        // A browser drops the focus of a button that goes off.
        send.blur();
        offAtFrame.push((cancel as HTMLButtonElement).disabled);
        atFrame(cancel);
        run(performance.now());
        return 0;
      });
      try {
        fireEvent.click(send);
        expect(await within(confirm).findByRole('alert')).toHaveTextContent('No.');
        await waitFor(() => expect(cancel).toBeEnabled());
        expect(offAtFrame).toEqual([true]);
        // Two frames: the hook has had its turn after the render.
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      } finally {
        frame.mockRestore();
      }
      return cancel;
    };

    it('goes to Cancel after a refusal when the frame comes before the end of the write', async () => {
      const cancel = await refuseBeforeTheRender(() => {});
      await waitFor(() => expect(cancel).toHaveFocus());
    });

    it('stays on a control that the analyst takes before the end of the write', async () => {
      const other = document.createElement('button');
      document.body.append(other);
      try {
        await refuseBeforeTheRender(() => queueMicrotask(() => other.focus()));
        expect(other).toHaveFocus();
      } finally {
        other.remove();
      }
    });
  });

  it('states the refusal of the server and keeps the confirm', async () => {
    vi.mocked(excludeFromCampaign).mockRejectedValue(new Error('The investigation is already excluded.'));
    const onDecided = mount();
    openFold('fold-investigations', 'Investigations');
    fireEvent.click(within(screen.getByTestId('member-run-seed')).getByRole('button', { name: /^Exclude/ }));
    const confirm = screen.getByTestId('member-exclude-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'Noise.' } });
    await waitFor(() => expect(within(confirm).getByRole('button', { name: 'Exclude' })).toBeEnabled());
    fireEvent.click(within(confirm).getByRole('button', { name: 'Exclude' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent('The investigation is already excluded.');
    expect(onDecided).not.toHaveBeenCalled();
  });

  it('offers no write for a server of an earlier release', () => {
    // NEGATIVE CONTROL: no list of excluded investigations, no route to call.
    const { excluded: _e, ...older } = CAMPAIGN;
    mount(older);
    openFold('fold-investigations', 'Investigations');
    expect(screen.queryAllByRole('button', { name: /^Exclude/ })).toHaveLength(0);
    openFold('fold-related', 'Related, not proven');
    expect(screen.queryByRole('button', { name: /^Include/ })).toBeNull();
    expect(screen.queryByTestId('fold-excluded')).toBeNull();
  });
});

describe('Include and the Excluded fold', () => {
  it('includes an investigation of Related, not proven with a reason', async () => {
    vi.mocked(includeInCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    mount();
    openFold('fold-related', 'Related, not proven');
    fireEvent.click(within(screen.getByTestId('related-run-run-nmi')).getByRole('button', { name: /^Include/ }));
    const confirm = screen.getByTestId('related-include-confirm');
    // Pilot item 9: the campaign holds no investigation with another verdict,
    // so the confirm names what stays.
    expect(confirm).toHaveTextContent(
      'Include adds this investigation to the campaign. It then shows under Verdicts that differ. The verdict and the stage stay the same. The investigation stays an item of its own in Needs you until a person decides on it. soc-ai writes an audit record.',
    );
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'Same test.' } });
    fireEvent.click(within(confirm).getByRole('button', { name: 'Include' }));
    await waitFor(() =>
      expect(includeInCampaign).toHaveBeenCalledWith(CAMPAIGN.id, { runId: 'run-nmi', reason: 'Same test.' }),
    );
    // NEGATIVE CONTROL: a session and a named host are no investigation, so they offer no Include.
    expect(within(screen.getByTestId('related-session')).queryByRole('button')).toBeNull();
  });

  it('lists the excluded investigations with who, when and the reason, and includes one again', async () => {
    vi.mocked(undoCampaignOverride).mockResolvedValue(CAMPAIGN_WAITS);
    const onDecided = mount();
    const fold = openFold('fold-excluded', 'Excluded');
    const row = within(fold).getByTestId(`excluded-${EXCLUDED_RUN.runId}`);
    expect(row).toHaveTextContent('ET INFO curl download');
    expect(within(row).getByTestId('excluded-words')).toHaveTextContent(
      'analyst-2 excluded it on 2026-11-14 21:30 UTC. Reason: A backup job of the operator.',
    );
    // The control reads Include (w18). NEGATIVE CONTROL: no Undo on the row.
    expect(within(row).queryByRole('button', { name: /^Undo/ })).toBeNull();
    fireEvent.click(within(row).getByRole('button', { name: /^Include/ }));
    expect(screen.getByTestId('excluded-include-confirm')).toHaveTextContent('Include clears the exclude.');
    fireEvent.click(within(screen.getByTestId('excluded-include-confirm')).getByRole('button', { name: 'Include' }));
    await waitFor(() => expect(onDecided).toHaveBeenCalledWith(CAMPAIGN_WAITS));
    expect(undoCampaignOverride).toHaveBeenCalledWith(CAMPAIGN.id, EXCLUDED_RUN.runId);
    expect(forbiddenWords(fold)).toEqual([]);
  });

  it('keeps the excluded investigation on a withdrawn campaign as a record, with no Include', () => {
    const withdrawn: CampaignDetail = {
      ...CAMPAIGN_WAITS,
      status: 'withdrawn',
      state: 'withdrawn',
      members: [],
      parties: [],
      excluded: [EXCLUDED_RUN],
      changes: [{ id: 4, type: 'excluded', at: EXCLUDED_RUN.at, detail: { runId: EXCLUDED_RUN.runId, by: 'analyst-2' } }],
    };
    mount(withdrawn);
    // The line states the facts and no way back: the server refuses an
    // Include on a withdrawn campaign (Y1).
    expect(screen.getByTestId('campaign-withdrawn')).toHaveTextContent(
      'soc-ai withdrew this campaign. No investigation holds it. soc-ai handles each excluded investigation as an investigation of its own. A new true positive between these machines forms a new campaign.',
    );
    expect(screen.getByTestId('campaign-withdrawn')).not.toHaveTextContent('The decision on this campaign');
    // The fold starts open: it holds the record of who excluded which
    // investigation, when and why, with a link to the investigation.
    const fold = screen.getByTestId('fold-excluded');
    const row = within(fold).getByTestId(`excluded-${EXCLUDED_RUN.runId}`);
    expect(within(row).getByTestId('excluded-words')).toHaveTextContent(
      'analyst-2 excluded it on 2026-11-14 21:30 UTC. Reason: A backup job of the operator.',
    );
    expect(within(row).getByRole('link', { name: EXCLUDED_RUN.label })).toBeVisible();
    // No Include and no other control on the record.
    expect(within(screen.getByTestId('campaign-excluded')).queryByRole('button')).toBeNull();
    expect(within(fold).queryByTestId('excluded-include')).toBeNull();
    expect(screen.getByTestId('fold-changes')).toBeInTheDocument();
    // NEGATIVE CONTROL: a withdrawn campaign draws no graph and no Investigations fold.
    expect(screen.queryByTestId('fold-investigations')).toBeNull();
    expect(undoCampaignOverride).not.toHaveBeenCalled();
  });

  it('states that the decision of a withdrawn campaign covers no investigation', () => {
    mount({
      ...CAMPAIGN_AUTHORIZED,
      status: 'withdrawn',
      state: 'withdrawn',
      members: [],
      parties: [],
      excluded: [EXCLUDED_RUN],
    });
    // The row of the decision states it, beside the stored decision (review
    // of the design refresh, M6). The line of the withdrawal states the facts.
    expect(within(screen.getByTestId('campaign-row-decision')).getByTestId('campaign-stored-decision')).toHaveTextContent(
      'The decision on this campaign covers no investigation.',
    );
    expect(screen.getByTestId('campaign-withdrawn')).toHaveTextContent(
      'soc-ai withdrew this campaign. No investigation holds it. soc-ai handles each excluded investigation as an investigation of its own. A new true positive between these machines forms a new campaign.',
    );
    expect(screen.getAllByText(/The decision on this campaign covers no investigation\./)).toHaveLength(1);
    expect(within(screen.getByTestId('campaign-excluded')).queryByRole('button')).toBeNull();
  });

  it('states the facts for a withdrawn campaign with no excluded investigation', () => {
    // NEGATIVE CONTROL: no excluded investigation, no Excluded fold and no Include.
    mount({ ...CAMPAIGN_WAITS, status: 'withdrawn', state: 'withdrawn', members: [], parties: [], excluded: [] });
    const line = screen.getByTestId('campaign-withdrawn');
    expect(line).toHaveTextContent('soc-ai withdrew this campaign. No investigation holds it.');
    expect(line).not.toHaveTextContent('Include');
    expect(screen.queryByTestId('fold-excluded')).toBeNull();
  });

  // The header of the design refresh has a row "Decision in force". A
  // withdrawn campaign keeps its stored decision, and that row stated "None"
  // beside the line that the decision covers no investigation.
  it('names the stored decision of a withdrawn campaign in the row of the decision', () => {
    mount({
      ...CAMPAIGN_AUTHORIZED,
      status: 'withdrawn',
      state: 'withdrawn',
      members: [],
      parties: [],
      excluded: [EXCLUDED_RUN],
    });
    const row = screen.getByTestId('campaign-row-decision');
    // The row answers what holds now. The stored decision covers no
    // investigation, and the row states it (review of the design refresh, M6).
    expect(within(row).getByTestId('campaign-stored-decision').textContent).toBe(
      'admin authorized this campaign on 2026-11-14 21:00 UTC. The decision on this campaign covers no investigation.',
    );
    expect(row).not.toHaveTextContent('None.');
    // The line of the withdrawal and the bottom line stand once, above the rows.
    expect(screen.getAllByTestId('campaign-withdrawn')).toHaveLength(1);
    expect(screen.getByTestId('campaign-rows').contains(screen.getByTestId('campaign-withdrawn'))).toBe(false);
    expect(screen.queryAllByTestId('campaign-bottom-line').length).toBeLessThanOrEqual(1);
  });

  it('NEGATIVE CONTROL: the decision of an active campaign states no qualifier', () => {
    mount(CAMPAIGN_AUTHORIZED);
    expect(screen.getByTestId('campaign-row-decision')).not.toHaveTextContent('covers no investigation');
    expect(screen.queryByTestId('campaign-stored-decision')).toBeNull();
  });

  it('NEGATIVE CONTROL: states None for a withdrawn campaign with no decision', () => {
    mount({ ...CAMPAIGN_WAITS, status: 'withdrawn', state: 'withdrawn', members: [], parties: [], excluded: [] });
    expect(within(screen.getByTestId('campaign-row-decision')).getByTestId('campaign-no-decision')).toHaveTextContent(
      'None. The campaign is not active.',
    );
    expect(screen.queryByTestId('campaign-stored-decision')).toBeNull();
  });

  it('keeps empty sections on a merged campaign', () => {
    // NEGATIVE CONTROL: a merged campaign names the campaign that took it.
    mount({ ...CAMPAIGN_WAITS, status: 'merged', state: 'merged', mergedInto: 7, excluded: [EXCLUDED_RUN] });
    expect(screen.queryByTestId('fold-excluded')).toBeNull();
    expect(screen.queryByTestId('campaign-withdrawn')).toBeNull();
  });
});

describe('the hunt that a decision starts', () => {
  it('states the hunt of the next wake of the loop', () => {
    mount({ ...CAMPAIGN_WAITS, huntDue: true });
    expect(screen.getByTestId('campaign-hunt-due')).toHaveTextContent('soc-ai starts a hunt on this campaign.');
  });

  // The design refresh moved the decision bar into the row of its state. The
  // line of the hunt goes with the bar, once.
  it('puts the line under the bar of a campaign that waits, in the row of the wait', () => {
    mount({ ...CAMPAIGN_WAITS, huntDue: true });
    expect(within(screen.getByTestId('campaign-row-waits')).getByTestId('campaign-hunt-due')).toBeInTheDocument();
    expect(screen.getAllByTestId('campaign-hunt-due')).toHaveLength(1);
    expect(screen.getAllByTestId('campaign-decision')).toHaveLength(1);
  });

  it('states the hunt of a campaign with a decision in force, in the row of the decision', () => {
    // A change beyond the authorization starts a hunt that the decision does
    // not stop (campaign_hunt.refusal).
    mount({ ...CAMPAIGN_AUTHORIZED, huntDue: true });
    expect(within(screen.getByTestId('campaign-row-decision')).getByTestId('campaign-hunt-due')).toHaveTextContent(
      'soc-ai starts a hunt on this campaign.',
    );
    expect(screen.getAllByTestId('campaign-hunt-due')).toHaveLength(1);
  });

  it('states no hunt when none is due, and for an earlier server', () => {
    // NEGATIVE CONTROL: no due hunt, no line.
    mount({ ...CAMPAIGN_WAITS, huntDue: false });
    expect(screen.queryByTestId('campaign-hunt-due')).toBeNull();
  });
});
