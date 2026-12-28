// A cited field in words (review 2026-11-12, console finding 6). The chips
// printed "alert.payload_printable" and "community_id_events.0.zeek_http_status".
import { describe, expect, it } from 'vitest';
import { fieldChipLabel, fieldChipTitle, fieldWords, findingCitation, isSenderText } from './citations';

describe('fieldChipLabel', () => {
  it('names a field in words with a short value', () => {
    expect(fieldChipLabel('community_id_events.0.zeek_http_status', '200')).toBe('HTTP status 200');
    expect(fieldChipLabel('alert.rule_metadata.signature_severity', 'Informational')).toBe(
      'Rule severity Informational',
    );
  });

  it('names the two severity fields apart, each with its source in the tooltip', () => {
    // Round 3 part 2, P4: a card showed "rule severity High" beside
    // "Signature severity Informational".
    expect(fieldChipLabel('alert.severity_label', 'High')).toBe('Alert severity High');
    expect(fieldChipTitle('alert.rule_metadata.signature_severity', { documentId: 'd1' })).toBe(
      'Field alert.rule_metadata.signature_severity. The author of the rule writes this level in the rule metadata. ' +
        'It can differ from the alert severity. Open the alert at this field.',
    );
    expect(fieldChipTitle('alert.severity_label', {})).toContain('Security Onion records this level on the alert.');
    // Negative control: a field with no note keeps the short tooltip.
    expect(fieldChipTitle('alert.source_port', { documentId: 'd1' })).toBe(
      'Field alert.source_port. Open the alert at this field.',
    );
  });

  it('drops a long value, a value of two lines and an object', () => {
    expect(fieldChipLabel('alert.payload_printable', 'POST /index.php HTTP/1.1\r\nHost: x')).toBe('Payload');
    expect(fieldChipLabel('alert.rule_name', 'ET EXPLOIT PHP php2shell Multipart Header Amplification')).toBe(
      'Rule name',
    );
    expect(fieldChipLabel('host_alert_profiles.0.as_source', '{"ET X":3}')).toBe('Alerts as source');
  });

  it('reads an unknown leaf as its words', () => {
    expect(fieldWords('alert.zeek_smb_share_name')).toBe('Smb share name');
    expect(fieldChipLabel('alert.rule_metadata.metadata_tags', null)).toBe('Rule tags');
  });
});

describe('fieldChipTitle', () => {
  it('keeps the raw path and names the document it opens', () => {
    expect(fieldChipTitle('community_id_events.1.zeek_http_status', { documentId: 'd1', value: '200' })).toBe(
      'Field community_id_events.1.zeek_http_status. Open session event 2 at this field.',
    );
    expect(fieldChipTitle('alert.payload_printable', { documentId: 'd1', value: 'x' })).toContain('Open the alert');
  });

  it('says why a chip opens nothing', () => {
    expect(fieldChipTitle('alert.alert.alert_action', {})).toBe(
      'Field alert.alert.alert_action. soc-ai cannot find this field in a stored document, so the chip opens nothing.',
    );
    expect(fieldChipTitle('host_coverage.0.coverage.planes', { value: '["network"]' })).toContain(
      'No grid document holds it',
    );
    expect(fieldChipTitle('alert.x', { documentId: 'd1', value: '1', resolved: false })).toContain(
      'This citation is not in the evidence of this investigation.',
    );
  });
});

describe('findingCitation', () => {
  it('reads a tool result in words', () => {
    expect(findingCitation('t_rule_prevalence ET CINS Poor Reputation IP group 148')).toEqual({
      kind: 'text',
      label: 'Rule history: ET CINS Poor Reputation IP group 148',
      title: expect.stringContaining('t_rule_prevalence ET CINS'),
    });
    expect(findingCitation('t_enrich_ip 10.20.30.5')).toMatchObject({ label: 'Address look-up: 10.20.30.5' });
  });

  it('keeps a query and a flow id as plain chips', () => {
    expect(findingCitation('suricata.alert rule aggregation for source.ip 10.20.30.5')).toMatchObject({
      kind: 'text',
    });
    expect(findingCitation('1:xkXJsXeXObIQS70E1UFF7IgxyTU=')).toMatchObject({
      kind: 'text',
      label: 'Connection 1:xkXJsXeXObIQS70E1UFF7IgxyTU=',
    });
  });

  it('control: a document id stays a document', () => {
    expect(findingCitation('v08vkqEB6RQ6BUvoLzu6')).toEqual({ kind: 'document', id: 'v08vkqEB6RQ6BUvoLzu6' });
  });
});

// Panel 1.6.2, L11: a false positive rested on the User-Agent of the request,
// and the chip read as a fact that a sensor measured.
describe('isSenderText', () => {
  it.each([
    'alert.payload',
    'alert.payload_printable',
    'alert.dns_query',
    'community_id_events.0.zeek_dns_query',
    'community_id_events.0.zeek_ssl_server_name',
    'community_id_events.1.zeek_http_host',
    'target_follow_on.events.0.zeek_http_uri',
    'community_id_events.1.zeek_http_user_agent',
    'community_id_events.2.zeek_smb_name',
    'host_events.0.zeek_kerberos_service',
    'host_events.0.zeek_dce_rpc_endpoint',
    'host_events.0.zeek_dce_rpc_operation',
    'host_events.0.zeek_ssh_client',
    'alert.message.http.http_user_agent',
    'alert.message.http.url',
    'alert.message.http.hostname',
    'alert.message.http.http_refer',
    'alert.message.tls.sni',
    'alert.message.dns.query.0.rrname',
    'alert.message.dns.rrname',
  ])('%s is text that the sender sets', (path) => {
    expect(isSenderText(path)).toBe(true);
    expect(fieldChipTitle(path, { documentId: 'd1' })).toContain(
      'The sender of the traffic sets this text. It does not prove who the sender is.',
    );
  });

  it.each([
    'community_id_events.0.zeek_ssl_ja3',
    'alert.rule_metadata.signature_severity',
    'community_id_events.0.zeek_http_status',
    'payload.0.source_ip',
    'alert.message.app_proto',
    'alert.message.http.status',
    'alert.rule_metadata.url',
  ])('NEGATIVE CONTROL: %s is not', (path) => {
    expect(isSenderText(path)).toBe(false);
    expect(fieldChipTitle(path, { documentId: 'd1' })).not.toContain('sender');
  });
});
