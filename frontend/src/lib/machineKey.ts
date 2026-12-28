// The shell reads this check on every page. It is apart from lib/hostDossier.ts,
// which only some pages load (lib/entryBudget.ts).

/** A machine key as the API spells it: `agent:<id>`, `mac:<mac>`, `ip:<address>`.
 *  No address and no host name starts with one of these prefixes. */
export function isMachineKey(value: string): boolean {
  return /^(agent|mac|ip):./.test(value.trim());
}
