// ---------------------------------------------------------------------------
// The words of authorized activity.
//
// An analyst records that some activity is authorized: a label, a scope and
// an expiry. A run inside the scope keeps its true positive verdict. It
// carries the mark, requests no case and raises no notification of its own.
// The run page, the list rows, the cards and the dialog all say it with the
// sentences below, so the one term reads the same on every surface.
// ---------------------------------------------------------------------------
import { plural } from './plural';
import { utcStamp } from './timeRange';
import type { AuthorizationRef } from './types';
import type { AuthorizedActivity, AuthorizedMachine, AuthorizedParty } from './api';

/** The mark on a run and on a row. */
export const AUTHORIZED_MARK = 'Authorized activity';

/** The state word of a record. */
export const AUTHORIZED_STATE: Record<AuthorizedActivity['state'], string> = {
  active: 'Active',
  expired: 'Expired',
  revoked: 'Revoked',
};

/** True while the mark of a run holds. A revoke ends it. An expiry does not. */
export function markHolds(ref: AuthorizationRef | null | undefined): ref is AuthorizationRef {
  return !!ref && ref.state !== 'revoked';
}

/** The sentences of the run page for a run that matched an authorization. */
export function authorizedSentence(ref: AuthorizationRef): string {
  if (ref.state === 'revoked') {
    return `An analyst revoked the authorized activity "${ref.label}". This investigation gets normal handling.`;
  }
  const expiry =
    ref.state === 'expired'
      ? `It expired on ${utcStamp(ref.expiresAt)}. This investigation keeps the mark.`
      : `It expires on ${utcStamp(ref.expiresAt)}.`;
  return `${ref.label}. ${ref.by} recorded it. ${expiry} This investigation requests no case.`;
}

/** A machine in a sentence: its name and its address, or the address alone. */
export function machineWords(machine: AuthorizedMachine): string {
  return machine.name ? `${machine.name} at ${machine.address}` : machine.address;
}

/** What the record does with a source address, for the dialog. */
export const SOURCE_ADDRESS_NOTE =
  'The agent of this machine reports the address. The record holds this address only.';

/** What the record does with the target address, for the dialog. */
export function targetWords(hasAgent: boolean): string {
  return hasAgent
    ? 'The agent of this machine reports the address. The record holds this address only.'
    : 'The target has no agent. The record follows the address, so another device on ' +
        'this address is inside the scope until the expiry.';
}

/** The alert class of the rules of a scope in plain words. */
export function ruleClassWords(ruleClass: string | null | undefined): string {
  const words: Record<string, string> = {
    exploit_attempt: 'exploit attempt',
    post_compromise: 'post compromise',
    recon: 'recon',
    informational_visibility: 'informational',
    unknown: 'no class',
  };
  return words[ruleClass ?? ''] ?? (ruleClass ?? '').replace(/_/g, ' ');
}

/** "in 6 days", "in 5 hours", "in 12 minutes", for a time that lies ahead. */
function ahead(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60000));
  if (minutes < 60) return `in ${plural(minutes, 'minute')}`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `in ${plural(hours, 'hour')}`;
  return `in ${plural(Math.round(hours / 24), 'day')}`;
}

/** The time sentence of a card. */
export function recordTimeSentence(record: AuthorizedActivity, now = Date.now()): string {
  const recorded = `${record.created_by} recorded it on ${utcStamp(record.created_at)}.`;
  if (record.state === 'revoked') {
    const reason = record.revoke_reason ? ` Reason: ${record.revoke_reason}` : '';
    return (
      `${recorded} ${record.revoked_by ?? 'An analyst'} revoked it on ` +
      `${utcStamp(record.revoked_at)}.${reason}`
    );
  }
  if (record.state === 'expired') {
    return `${recorded} It expired on ${utcStamp(record.expires_at)}. New investigations get normal handling.`;
  }
  const left = new Date(record.expires_at).getTime() - now;
  return `${recorded} It expires ${ahead(left)}, on ${utcStamp(record.expires_at)}.`;
}

/** True for a campaign record: it lists the machines of a campaign and no rule. */
export function isCampaignRecord(record: Pick<AuthorizedActivity, 'campaign_id' | 'parties'>): boolean {
  return record.campaign_id != null || (record.parties?.length ?? 0) > 0;
}

const partyWords = (party: AuthorizedParty) => party.name?.trim() || party.addresses[0] || party.machine_key;
const partyFull = (party: AuthorizedParty) => {
  const name = party.name?.trim();
  const address = party.addresses[0];
  return name && address ? `${name} at ${address}` : name || address || party.machine_key;
};
const ofRole = (record: AuthorizedActivity, role: string) => (record.parties ?? []).filter((p) => p.role === role);

/** The scope of a card on one line: the sources by name, and the target. A
 *  machine with no name reads as its address. A campaign record states its
 *  actors and its targets. A record with no machine on a side states no
 *  scope: the line never reads "to" with an empty side. */
export function scopeWords(record: AuthorizedActivity): string {
  const name = (machine: AuthorizedMachine) => machine.name?.trim() || machine.address;
  const from = isCampaignRecord(record) ? ofRole(record, 'actor').map(partyWords) : record.sources.map(name);
  const to = isCampaignRecord(record) ? ofRole(record, 'target').map(partyWords) : [name(record.target)];
  const left = from.filter(Boolean).join(', ');
  const right = to.filter(Boolean).join(', ');
  return left && right ? `${left} to ${right}` : '';
}

/** The whole scope of a card, for the hover text of its one line. */
export function scopeTitle(record: AuthorizedActivity): string {
  if (isCampaignRecord(record)) {
    const actors = ofRole(record, 'actor').map(partyFull).join(', ');
    const targets = ofRole(record, 'target').map(partyFull).join(', ');
    return actors && targets ? `Actors: ${actors}. Targets: ${targets}.` : '';
  }
  if (record.sources.length === 0 || !record.target.address) return '';
  return `Sources: ${record.sources.map((source) => machineWords(source)).join(', ')}. Target: ${machineWords(record.target)}.`;
}

/** The words of a campaign record in the place of its rules. */
export const CAMPAIGN_RECORD_NOTE = 'This record lists the machines of a campaign and no rule.';
export const OPEN_RECORD_CAMPAIGN = 'Open the campaign';

/** The revoke control of a card: its label and what the revoke ends. Null
 *  when the card shows no control: a revoked record, and an expired record
 *  whose mark no investigation keeps. A mark holds after the expiry, so a
 *  revoke of an expired record ends the marks that hold. */
export function revokeControl(record: AuthorizedActivity): { label: string; note: string } | null {
  if (record.state === 'revoked') return null;
  const campaign = isCampaignRecord(record);
  const after = campaign
    ? 'The campaign then waits on your decision as one item.'
    : 'Each one gets normal handling again, and each case request waits for you.';
  if (record.state === 'expired') {
    if (record.runs_total <= 0) return null;
    const marks = `the mark of ${plural(record.runs_total, 'investigation')}`;
    return {
      label: `Revoke ${marks}`,
      note:
        `The record expired on ${utcStamp(record.expires_at)}, so it covers no new investigation. ` +
        `A revoke ends ${marks}. ${after}`,
    };
  }
  return {
    label: 'Revoke',
    note: campaign
      ? `A revoke ends the record now and clears the mark of each investigation inside. ${after}`
      : 'A revoke ends the record now. Its investigations get normal handling again: each case request waits for you.',
  };
}

/** The expiry of a card in a few words, for its one row. */
export function expiryWords(record: AuthorizedActivity, now = Date.now()): string {
  if (record.state === 'revoked') {
    return `Revoked by ${record.revoked_by ?? 'an analyst'} on ${utcStamp(record.revoked_at)}`;
  }
  if (record.state === 'expired') return `Expired on ${utcStamp(record.expires_at)}`;
  return `Expires ${ahead(new Date(record.expires_at).getTime() - now)}`;
}

/** The count line of a card: the runs since the decision, and the earlier runs. */
export function runCountWords(record: AuthorizedActivity): string {
  const since = `${plural(record.runs_since_decision, 'matching investigation')} since the decision`;
  return record.earlier_runs > 0
    ? `${since}, and ${plural(record.earlier_runs, 'earlier investigation')}`
    : since;
}

/** The rules of a card: the count, for the line above the list of names. */
export function ruleCountWords(record: AuthorizedActivity): string {
  return `${plural(record.rule_names.length, 'rule')}, class ${ruleClassWords(record.rule_class)}`;
}
