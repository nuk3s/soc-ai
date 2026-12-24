// The origin of a record: a recording, a sample, or the scripted model. The
// lists of the component must equal the marks of the data of the demo.
import { existsSync, readFileSync } from 'node:fs';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { DemoProvider } from '../lib/demo';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { DemoOriginChip, RECORDED_INVESTIGATIONS, REPLAYED_ALERTS, SCRIPT_MODEL, SEED_PREFIX, demoOrigin } from './DemoOriginChip';

interface Row {
  id: string;
  origin: string;
  alert_es_id: string;
}
const DATA = JSON.parse(readFileSync('../soc_ai/demo/fixtures.json', 'utf8')) as Record<
  'investigations' | 'hunts' | 'replays',
  Row[]
>;

afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
});

describe('the origin of a record', () => {
  it('equals the mark of each record of the data of the demo', () => {
    expect(DATA.investigations.length).toBeGreaterThan(40);
    for (const r of DATA.investigations) expect([r.id, demoOrigin({ type: 'investigation', id: r.id })]).toEqual([r.id, r.origin]);
    for (const r of DATA.hunts) expect([r.id, demoOrigin({ type: 'hunt', id: r.id })]).toEqual([r.id, r.origin]);
    expect(Object.fromEntries(DATA.replays.map((r) => [r.alert_es_id, r.origin]))).toEqual(REPLAYED_ALERTS);
    expect(RECORDED_INVESTIGATIONS).toHaveLength(DATA.investigations.filter((r) => r.origin === 'recorded').length);
    expect(DATA.investigations.every((r) => r.id.startsWith(SEED_PREFIX))).toBe(true);
  });

  it('knows the scripted model by the name that the server gives', () => {
    expect(SCRIPT_MODEL).toBe('soc-ai-demo-script');
    // The backend is not in each checkout of the console.
    const backend = '../soc_ai/demo/model.py';
    if (existsSync(backend)) {
      expect(readFileSync(backend, 'utf8').match(/^MODEL_NAME = "(.+)"$/m)?.[1]).toBe(SCRIPT_MODEL);
    }
  });

  it('of a new investigation is the scripted model, or the replay of its alert', () => {
    const id = '01KD5W3N7M0000000000000000';
    const alertId = '9N6cTp8BwxVkvmc70vrs';
    expect(demoOrigin({ type: 'investigation', id, alertId: 'another-alert' })).toBe('scripted');
    expect(demoOrigin({ type: 'investigation', id, alertId })).toBe('recorded');
    // The model that served the run decides over the alert.
    expect(demoOrigin({ type: 'investigation', id, alertId, servedModel: SCRIPT_MODEL })).toBe('scripted');
  });
});

describe('the chip', () => {
  const chip = (demo: boolean) =>
    render(
      <DemoProvider demo={demo}>
        <DemoOriginChip type="investigation" id="01KD5W3N7M0000000000000000" alertId="x" />
      </DemoProvider>,
    );

  it('names the scripted model with copies', () => {
    setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });
    chip(true);
    expect(screen.getByText('scripted model')).toBeInTheDocument();
    expect(screen.getByTitle(/A person wrote the choice of tools/)).toBeInTheDocument();
  });

  it('names no scripted model in the demo with no copies', () => {
    chip(true);
    expect(screen.getByText('recorded investigation')).toBeInTheDocument();
  });

  // The first Investigate button of the tour. The alert has a recording, and the
  // server names no model until the investigation ends.
  describe('of a new investigation of an alert that has a recording', () => {
    const show = (demo: boolean, servedModel: string | null) =>
      render(
        <DemoProvider demo={demo}>
          <DemoOriginChip
            type="investigation"
            id="01KD5W3N7M0000000000000000"
            alertId="9N6cTp8BwxVkvmc70vrs"
            servedModel={servedModel}
          />
        </DemoProvider>,
      );

    it.each([null, SCRIPT_MODEL])('names the scripted model with copies (served model: %s)', (servedModel) => {
      setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });
      show(true, servedModel);
      expect(screen.getByText('scripted model')).toBeInTheDocument();
      expect(screen.queryByText('recorded investigation')).toBeNull();
    });

    it('names the recording in the replay demo', () => {
      show(true, null);
      expect(screen.getByText('recorded investigation')).toBeInTheDocument();
    });

    it('shows nothing outside the demo', () => {
      expect(show(false, null).container).toBeEmptyDOMElement();
    });
  });

  const RECORDED = '01DEMO8GD7CWRX6QSRMFWGQX8S';
  const WRITTEN = '01DEMOFA11BACKSYNTHERR0000';
  it.each(['closed', 'open'] as const)('is true for a recording and for a written record in the %s demo', (mode) => {
    setDemoCopy(mode === 'open' ? { mode, copy: 'active', endsAt: null } : NO_COPY);
    const show = (type: 'investigation' | 'hunt', id: string) => {
      cleanup();
      render(
        <DemoProvider demo>
          <DemoOriginChip type={type} id={id} />
        </DemoProvider>,
      );
    };
    show('investigation', RECORDED);
    expect(screen.getByText('recorded investigation')).toBeInTheDocument();
    expect(
      screen.getByTitle(
        'soc-ai did this investigation on a test grid and recorded it. The demo replaced its names and its addresses. ' +
          'It also corrected the summary and the report where the sample data contradicts them. The model notes are unchanged.',
      ),
    ).toBeInTheDocument();
    // No page says that soc-ai did a record that a person or a script wrote.
    for (const [type, id] of [['investigation', WRITTEN], ['hunt', DATA.hunts[0].id]] as const) {
      show(type, id);
      expect(screen.getByText(`sample ${type}`)).toBeInTheDocument();
      expect(screen.getByTitle('A person or a script wrote this record. No model wrote it.')).toBeInTheDocument();
      expect(screen.queryByTitle(/recorded it/)).toBeNull();
    }
  });

  it('shows nothing in a real deployment', () => {
    expect(chip(false).container).toBeEmptyDOMElement();
  });
});
