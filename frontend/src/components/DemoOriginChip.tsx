// Where a record of the demo comes from, with private copies and without. The
// page of the record states it beside the verdict. The API sends no origin, because no real
// deployment has one, so the rule is here:
//
// - The sample data uses one prefix for the id of each investigation and hunt.
//   A new investigation of a visitor has a normal id.
// - The recordings are the investigations below. DemoOriginChip.test.tsx reads
//   soc_ai/demo/fixtures.json and fails when the lists differ.
// - The scripted model gives its name as the model that served the run.
// - In the replay demo, a press on Investigate plays the recording of an alert
//   that has one, so its alert decides. With private copies the script has an
//   entry for each sample alert (tests/test_demo_model.py), so no recording plays.
import { Bot, Disc, FileText } from 'lucide-react';
import { StateChip } from './ui/Chip';
import { useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';

export const SEED_PREFIX = '01DEMO';

export const RECORDED_INVESTIGATIONS: readonly string[] = [
  '01DEMOW495Q7GD3D8WTEJ934AY',
  '01DEMOJPTBNRKE8YPZR83GJQ1R',
  '01DEMOQ4AEYPXS2WFB1DGEAD7G',
  '01DEMOP0S0DBWC0EW342F59G08',
  '01DEMOPGZVMA2X3SZFE25S10GS',
  '01DEMOP3XD42HDDHRAK52AD0PH',
  '01DEMOMN84EQQ566EMY50AFMFS',
  '01DEMO8GD7CWRX6QSRMFWGQX8S',
];

/** The alerts whose new investigation is a replay, and the origin of the replay. */
export const REPLAYED_ALERTS: Readonly<Record<string, 'recorded' | 'sample'>> = {
  '9F4kTp8BwxVkvmc70zZ9': 'sample',
  '9N6cTp8BwxVkvmc70vrs': 'recorded',
  '8N6cTp8BwxVkvmc70vrZ': 'recorded',
};

/** soc_ai/demo/model.py MODEL_NAME. */
export const SCRIPT_MODEL = 'soc-ai-demo-script';

export type DemoOrigin = 'recorded' | 'sample' | 'scripted';

interface Named {
  type: 'investigation' | 'hunt';
  id: string;
  alertId?: string;
  servedModel?: string | null;
}

export function demoOrigin({ type, id, alertId, servedModel }: Named): DemoOrigin {
  if (type === 'hunt') return 'sample';
  if (servedModel === SCRIPT_MODEL) return 'scripted';
  if (id.startsWith(SEED_PREFIX)) return RECORDED_INVESTIGATIONS.includes(id) ? 'recorded' : 'sample';
  return (alertId && REPLAYED_ALERTS[alertId]) || 'scripted';
}

const LOOK = { recorded: Disc, sample: FileText, scripted: Bot } as const;

export function originWords(origin: DemoOrigin, type: 'investigation' | 'hunt'): { label: string; title: string } {
  if (origin === 'recorded') {
    return {
      label: `recorded ${type}`,
      title:
        `soc-ai did this ${type} on a test grid and recorded it. The demo replaced its names and its addresses. ` +
        'It also corrected the summary and the report where the sample data contradicts them. The model notes are unchanged.',
    };
  }
  if (origin === 'sample') {
    return { label: `sample ${type}`, title: 'A person or a script wrote this record. No model wrote it.' };
  }
  return {
    label: 'scripted model',
    title:
      'A person wrote the choice of tools, the summary, and the proposed verdict. ' +
      'The searches and the evidence checks ran on sample data.',
  };
}

/** The chip. No chip shows until the page knows which demo this is. The replay
 *  demo has no scripted model: a new investigation there plays a recording. With
 *  private copies the alert decides nothing, because the model has no name until
 *  the investigation ends. */
export function DemoOriginChip(record: Named) {
  const { type } = record;
  const demo = useDemo();
  const { mode } = useDemoCopy();
  if (!demo || mode === 'unknown') return null;
  const named = demoOrigin(mode === 'open' ? { ...record, alertId: undefined } : record);
  const origin = mode === 'closed' && named === 'scripted' ? 'recorded' : named;
  const { label, title } = originWords(origin, type);
  const Icon = LOOK[origin];
  return (
    <StateChip tone="neutral" className="whitespace-nowrap" title={title}>
      <span data-testid="demo-origin" className="inline-flex items-center gap-1">
        <Icon size={11} strokeWidth={2.25} aria-hidden />
        {label}
      </span>
    </StateChip>
  );
}
