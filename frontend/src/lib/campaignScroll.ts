import { usePageScroll } from './pageScroll';

// ---------------------------------------------------------------------------
// The scroll place of a campaign page (review 2026-12-05, objects-5).
//
// The analyst opened the Investigations fold, scrolled to it, opened an
// investigation and pressed Back. The page came back at the top with every
// fold closed. The open folds are in the address now (`?open=`), and this
// hook puts the scroll place back on a Back or a Forward. A fresh open of the
// page starts at the top. The work is in the hook of every page
// (lib/pageScroll.ts). The campaign keeps its key by id, so a change of the
// open folds keeps the place.
// ---------------------------------------------------------------------------

export const campaignScrollKey = (id: number): string => `soc-ai.campaign.scroll.${id}`;

/** The ref goes on an element inside the scroll box of the page. `ready` is
 *  true once the campaign renders: before it the page is too short to hold
 *  the old place. */
export function useCampaignScroll(id: number, ready: boolean) {
  return usePageScroll(ready, campaignScrollKey(id));
}
