// The reason of an action holds no field name, tool id or document id in a
// bracket (second visual dogfood, CI2-01).
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { isContextKey, isFieldPath, plainHeadline, plainText, withoutDocIds } from './headline';

const A = 'fQ7cTp8BwxVkvmc70vqw';
const B = '3nBcTp8BwxVkvmc70vqd';

describe('a bracket that starts with the word of a citation', () => {
  it('goes when it holds citations alone', () => {
    expect(plainHeadline('The pair is first-seen in 90 days (tool t_prevalence).').text).toBe(
      'The pair is first-seen in 90 days.',
    );
    expect(plainHeadline(`The certificate names the server (id ${A}), and the rule agrees.`, [A]).text).toBe(
      'The certificate names the server, and the rule agrees.',
    );
    expect(plainHeadline(`The chain is complete (citations: ${A}, ${B}).`, [A, B]).text).toBe('The chain is complete.');
    const mixed = plainHeadline(
      'A blocked address sent a file (cites: alert.rule_name, tool t_enrich_ip:result, path community_id_events.2.zeek_files_mime_type).',
    );
    expect(mixed.text).toBe('A blocked address sent a file.');
    expect(mixed.paths).toEqual(['alert.rule_name', 'community_id_events.2.zeek_files_mime_type']);
  });

  it('NEGATIVE CONTROL: stays when it holds words, an event id or an id that the record does not cite', () => {
    for (const text of [
      'The source is known (the vulnerability scanner).',
      'The logon failed (id 4625).',
      'The host ran it (tool mimikatz).',
      'The host ran them (tools of the red team).',
      `The document agrees (id ${B}).`,
      'The files moved (path C:\\Temp).',
    ]) {
      expect(plainHeadline(text, [A]).text).toBe(text);
    }
  });
});

describe('withoutDocIds', () => {
  it('drops the field names and the tool id of a reason that names no document', () => {
    expect(
      withoutDocIds(
        'The rule fired at severity Major (alert.rule_name, event_raw.signature_severity); the pair is first-seen in 90 days (tool t_prevalence).',
      ),
    ).toBe('The rule fired at severity Major; the pair is first-seen in 90 days.');
  });

  it('drops the ids of a bracket with a word in front', () => {
    expect(withoutDocIds(`The certificate names the server (id ${A}). The chain holds (citations: ${A}, ${B}).`)).toBe(
      'The certificate names the server. The chain holds.',
    );
  });
});

describe('the result path after a tool id', () => {
  it('goes whole, and the full stop of the sentence stays', () => {
    expect(plainHeadline('The pair is new per tool t_prevalence:rarity=first-seen today.').text).toBe(
      'The pair is new per the prevalence check today.',
    );
    expect(plainHeadline('The address is clean per t_enrich_ip:ip=192.0.2.77.').text).toMatch(/[a-z]\.$/);
    expect(plainHeadline('The pair is new (tool t_prevalence:rarity=first-seen).').text).toBe('The pair is new.');
  });
});

// A file, a machine and an account are evidence. The rule for field names took
// "(update_svc.exe)" out of the reason of an action (review 1 of the lane).
describe('a bracket that holds a name of the evidence', () => {
  it.each([
    'update_svc.exe',
    'cdn_sync.example.com',
    'user.ps1',
    'file.exe',
    'File_Sync.EXE',
    'process.dmp',
    'network.pcap',
    'file.7z',
    'user.py',
    'report_v.1.pdf',
    'suricata.rules',
    'host.corp.local',
    'host.example.de',
    'mail_gw.lan',
    'log4j.2.14',
    'hr_db.pay_roll',
    'tool psexec_svc.exe',
    'file_sync.exe, host.corp.local',
    'alert.rule_name, update_svc.exe',
    'svc_sql_prod',
    'sql_injection_attempt',
    't_update.exe',
  ])('NEGATIVE CONTROL: stays with (%s)', (name) => {
    const text = `The host ran an unsigned program (${name}), and the rule agrees.`;
    expect(withoutDocIds(text)).toBe(text);
    expect(plainHeadline(text).text).toBe(text);
  });

  it.each([
    'alert.payload_printable',
    'event_raw.signature_severity',
    'community_id_events.0.zeek_conn_orig_bytes',
    'community_id_events.0.source_ip',
    'process_events.3.id',
    'host_alert_profiles.0.alert_count',
    'target_follow_on.events',
    'user.name',
    'host.os.name',
    'source.ip',
    'event.id',
    'dns.question.name',
    'file.hash.sha256',
    'winlog.event_data.TargetUserName',
    'prevalence.is_novel',
    'host_alert_profile',
    'community_id_events',
    'zeek_dns_query',
    'path alert.dns_query',
  ])('goes with (%s)', (name) => {
    expect(withoutDocIds(`The host ran an unsigned program (${name}).`)).toBe('The host ran an unsigned program.');
  });

  it('is no field path', () => {
    expect(isFieldPath('update_svc.exe')).toBe(false);
    expect(isFieldPath('host.corp.local')).toBe(false);
  });
});

describe('a file name with the form of a tool id', () => {
  it('NEGATIVE CONTROL: stays in a sentence', () => {
    expect(plainText('The host ran t_update.exe two times.')).toBe('The host ran t_update.exe two times.');
  });

  it('a tool id at the end of a sentence reads in words', () => {
    expect(plainText('See t_custom_probe. The pair is new per t_prevalence.')).toBe(
      'See the custom probe check. The pair is new per the prevalence check.',
    );
  });
});

// A result in plain words is a fact. "(tool t_query_zeek_logs:no DNS records)"
// read "(the Zeek logs DNS records)", which states the opposite (review 2 of
// the lane).
describe('the words after a tool id', () => {
  it.each([
    ['(tool t_query_zeek_logs:no DNS records)', '(the Zeek logs: no DNS records)'],
    ['(t_query_events_oql:0 hits)', '(the event search: 0 hits)'],
    ['(t_query_events_oql:0)', '(the event search: 0)'],
    ['(tool t_query_zeek_logs:none)', '(the Zeek logs: none)'],
    ['(tool t_query_zeek_logs:not_found)', '(the Zeek logs: not_found)'],
    ['(t_prevalence:first-seen peer)', '(the prevalence check: first-seen peer)'],
    ['(t_query_zeek_logs:clean)', '(the Zeek logs: clean)'],
    ['(t_query_events_oql:total=0 for zeek.dns)', '(the event search: total=0 for zeek.dns)'],
    ['(t_query_events_oql:hits=[] for the host)', '(the event search: hits=[] for the host)'],
    ['(t_prevalence:observed=false for both)', '(the prevalence check: observed=false for both)'],
    [
      '(tool t_query_zeek_logs:no DNS records, t_query_events_oql:total=0 for zeek.dns)',
      '(the Zeek logs: no DNS records, the event search: total=0 for zeek.dns)',
    ],
    ['(t_query_zeek_logs:cdn.example.com)', '(the Zeek logs: cdn.example.com)'],
    ['(tool t_query_zeek_logs: no DNS records)', '(the Zeek logs: no DNS records)'],
  ])('%s keeps its fact', (raw, words) => {
    const text = `The host is silent ${raw}.`;
    expect(withoutDocIds(text)).toBe(`The host is silent ${words}.`);
    expect(plainHeadline(text).text).toBe(`The host is silent ${words}.`);
  });

  it('keeps a zero in a sentence with no bracket', () => {
    expect(plainText('The host is silent per t_query_events_oql:total=0.')).toBe(
      'The host is silent per the event search: total=0.',
    );
  });

  it.each(['t_query_events_oql:total=0', 't_prevalence:rarity', 't_enrich_ip:blocklist_hits', 't_web_search:result.results'])(
    'a citation of a result field alone goes: (tool %s)',
    (cite) => {
      expect(withoutDocIds(`The pair is new (tool ${cite}).`)).toBe('The pair is new.');
    },
  );
});

// A name with the root of a field is evidence, unless its second part is a
// field too (review 2 of the lane).
describe('a name that starts with the root of a field', () => {
  it.each(['dns.google', 'user.smith', 'process.lsass', 'host.finance', 'agent.smith', 'file.server.finance'])(
    'NEGATIVE CONTROL: stays with (%s)',
    (name) => {
      const text = `The query (${name}) went out.`;
      expect(withoutDocIds(text)).toBe(text);
    },
  );

  it.each([
    'agent.ephemeral_id',
    'kerberos.service_name',
    'smb.mapping.service',
    'connection.local.originator',
    'data_stream.dataset',
    'destination.geo.country_name',
    'http.response.status_code',
    'process.parent.command_line',
    'rule.metadata.signature_severity',
    'zeek.conn',
  ])('goes with (%s)', (name) => {
    expect(withoutDocIds(`The query (${name}) went out.`)).toBe('The query went out.');
  });
});

describe('a field name with no path', () => {
  it.each(['signature_severity', 'orig_bytes, resp_bytes', 'payload_printable', 'community_id', 'signature_severity, t_prevalence'])(
    'goes with (%s)',
    (name) => {
      expect(withoutDocIds(`The rule fired (${name}).`)).toBe('The rule fired.');
    },
  );

  it('covers each field of the alert record of the server', () => {
    const models = readFileSync('../soc_ai/so_client/models.py', 'utf8');
    for (const name of ['RuleMetadata', 'SoAlert']) {
      const body = models.split(`class ${name}(BaseModel):`)[1].split(/\n(?:class |def | {4}def | {4}@)/)[0];
      const fields = [...body.matchAll(/^ {4}([a-z][a-z0-9]*(?:_[a-z0-9]+)+):/gm)].map((m) => m[1]);
      expect(fields.length).toBeGreaterThan(3);
      expect(fields.filter((f) => !isContextKey(f))).toEqual([]);
    }
  });
});
