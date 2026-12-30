// The sentence of a list row keeps the names that are evidence. The row named
// "an account" and dropped the account (second visual dogfood, review 1 of the
// lane action-cards, beside CI2-01).
import { describe, expect, it } from 'vitest';
import { plainReason } from './alertReason';

describe('the sentence of a list row', () => {
  it.each(['svc_backup', 'svc_sql_prod', 'sql_injection_attempt', 'update_svc.exe', 'cdn_sync.example.com', 'user.ps1'])(
    'NEGATIVE CONTROL: keeps (%s)',
    (name) => {
      const text = `The host used a name (${name}) of the network.`;
      expect(plainReason(text)).toBe(text);
    },
  );

  it.each(['host_dossier', 'host_alert_profile', 'community_id_events', 'zeek_dns_query', 'event_raw.signature_severity'])(
    'drops (%s)',
    (name) => {
      expect(plainReason(`The host used a name (${name}).`)).toBe('The host used a name.');
    },
  );

  it.each(['signature_severity', 'orig_bytes, resp_bytes', 'community_id', 'agent.ephemeral_id', 'kerberos.service_name'])(
    'drops the field name (%s)',
    (name) => {
      expect(plainReason(`The host used a name (${name}).`)).toBe('The host used a name.');
    },
  );

  it('keeps the result of a tool and a name with the root of a field', () => {
    expect(plainReason('The host is silent (tool t_query_zeek_logs:no DNS records).')).toBe(
      'The host is silent (the Zeek logs: no DNS records).',
    );
    expect(plainReason('The query for dns.google failed.')).toBe('The query for dns.google failed.');
    expect(plainReason('The query went to the server in dns.google today.')).toBe(
      'The query went to the server in dns.google today.',
    );
  });
});
