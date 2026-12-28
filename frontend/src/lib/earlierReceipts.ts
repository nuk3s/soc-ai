import type { EarlierReceipt } from './types';

/** The act of one press before a verdict of an analyst, with no person and no time: the
 *  receipt states them. It claims a write only when the record states one, as
 *  the change log of a campaign does (memberActionSentence). */
export function earlierReceiptWords(r: EarlierReceipt): string {
  const theCase = r.caseId?.trim() ? `the case ${r.caseId.trim()}` : 'a case';
  const campaign = r.campaignTitle?.trim();
  if (campaign) {
    return `opened ${theCase} for the campaign ${campaign}. The case holds this alert. The verdict does not close the case.`;
  }
  if (r.action === 'acknowledged') {
    if (r.already === null) {
      return 'pressed Acknowledge. The record does not state whether the press acknowledged the alert.';
    }
    return r.already
      ? 'pressed Acknowledge. The alert was acknowledged in Security Onion before the press.'
      : 'acknowledged the alert in Security Onion.';
  }
  if (r.action === 'commented') return `added a comment to ${theCase} in Security Onion.`;
  if (r.already === null) {
    return `pressed Escalate to case. The record does not state whether the press put the alert on ${theCase}.`;
  }
  const act = r.already
    ? `pressed Escalate to case. The alert was on ${theCase} before the press.`
    : `put the alert on ${theCase} in Security Onion.`;
  return `${act} The verdict does not close the case.`;
}
