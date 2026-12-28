import { seesAdminControls } from '../lib/adminRead';
import { useSession } from './Session';

/**
 * True when the page may link to Settings.
 *
 * Only an admin can open Settings, so a link there led an analyst to a refusal
 * (dogfood of 1.6.2, SS-01). An unknown role keeps the links: the server
 * refuses what it must. The demo role keeps them too.
 */
export function useSettingsLinks(): boolean {
  const { me } = useSession();
  return me == null || seesAdminControls(me.role);
}

/** True for a path of Settings that needs an admin. About opens for each role. */
export function needsAdmin(href: string | null | undefined): boolean {
  return /^\/config(?=$|[?#/])/.test(href ?? '') && !href!.endsWith('#about');
}
