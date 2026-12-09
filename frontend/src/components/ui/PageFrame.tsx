import { cn } from '../../lib/cn';

/**
 * The frame of a page: the one left edge of the console (review
 * 2026-12-05, shell-f3).
 *
 * Every list page and every object page starts its content at the same x
 * under the top bar, with the same gutter and the same top offset. A list
 * page (Needs you, Alerts, Investigations, Hosts, Hunts, Campaigns,
 * Notifications) fills the width. An object page (an investigation, a hunt,
 * a lead, a host, a campaign, an entity) holds to the workstation width,
 * at the left and not centered, so the edge does not move on a click from a
 * list to an object at a wide window.
 *
 * Use `pageFrame()` on the root element of a screen. A class and not a
 * component, so a screen keeps its own root element, its ref and its test
 * ids.
 */
export type PageFrameKind = 'list' | 'object';

/** The gutter and the top offset of every page. */
export const PAGE_FRAME = 'px-6 pb-12 pt-5';

/**
 * `box-content` makes the workstation width the width of the content, so
 * the gutter sits outside it, as on a list page.
 */
export const OBJECT_FRAME = 'box-content max-w-workstation';

export function pageFrame(kind: PageFrameKind, className?: string): string {
  return cn(PAGE_FRAME, kind === 'object' && OBJECT_FRAME, className);
}
