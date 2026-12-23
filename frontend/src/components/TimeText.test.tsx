// Walk 2026-12-22, held-flows-8: a sentence of the console held an absolute
// time with no tooltip. The guide states that the tooltip of each absolute
// time gives the local time with the zone.
import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { SECOND_CLOCK_OFF, setSecondClock } from '../lib/clock';
import { localTimesOf, splitUtcTimes, withLocalTime } from '../lib/timeRange';
import { Markdown } from './Markdown';
import { TimeText, TipTime } from './TimeText';

afterEach(() => act(() => setSecondClock(SECOND_CLOCK_OFF)));

const TOKYO = { timeZone: 'Asia/Tokyo' };

describe('splitUtcTimes', () => {
  it.each([
    ['It expires 2026-12-26 20:57 UTC.', ['2026-12-26 20:57 UTC'], ['2026-12-26T20:57Z'], [undefined]],
    ['At 2026-12-26 20:57:09 UTC', ['2026-12-26 20:57:09 UTC'], ['2026-12-26T20:57:09Z'], [undefined]],
    ['from 2026-10-05 04:00 to 05:00 UTC.', ['2026-10-05 04:00 to 05:00 UTC'], ['2026-10-05T04:00Z'], ['2026-10-05T05:00Z']],
    ['2026-10-05 23:00 to 2026-10-06 01:00 UTC', ['2026-10-05 23:00 to 2026-10-06 01:00 UTC'], ['2026-10-05T23:00Z'], ['2026-10-06T01:00Z']],
    ['from 2026-10-05 04:00 UTC to 2026-10-06 05:00 UTC', ['2026-10-05 04:00 UTC', '2026-10-06 05:00 UTC'], ['2026-10-05T04:00Z', '2026-10-06T05:00Z'], [undefined, undefined]],
  ])('finds the times of %j and keeps the words', (text, times, isos, tos) => {
    const parts = splitUtcTimes(text);
    expect(parts.map((p) => p.text).join('')).toBe(text);
    const found = parts.filter((p) => p.iso);
    expect(found.map((p) => p.text)).toEqual(times);
    expect(found.map((p) => p.iso)).toEqual(isos);
    expect(found.map((p) => p.to)).toEqual(tos);
  });

  it.each(['No time here.', '', 'at 14:32 UTC', '2026-12-26', '2026-13-45 20:57 UTC', '2026-12-26 20:57 EST'])(
    'NEGATIVE CONTROL: finds no time in %j',
    (text) => expect(splitUtcTimes(text).filter((p) => p.iso)).toEqual([]),
  );
});

describe('withLocalTime', () => {
  it('adds the local time after the words, with one stop between them', () => {
    expect(withLocalTime('Event 2026-10-05 20:12 UTC', TOKYO)).toBe(
      'Event 2026-10-05 20:12 UTC. Local time: 2026-10-06 05:12 GMT+9',
    );
    expect(withLocalTime('It ends 2026-10-05 20:12 UTC.', TOKYO)).toBe(
      'It ends 2026-10-05 20:12 UTC. Local time: 2026-10-06 05:12 GMT+9',
    );
  });

  it('states two times, a window, and each line apart', () => {
    expect(localTimesOf('2026-10-05 01:00 UTC and 2026-10-05 02:00 UTC', TOKYO)).toBe(
      'Local times: 2026-10-05 10:00 GMT+9, 2026-10-05 11:00 GMT+9',
    );
    expect(localTimesOf('2026-10-05 01:00 to 02:00 UTC', TOKYO)).toBe(
      'Local time: 2026-10-05 10:00 GMT+9 to 2026-10-05 11:00 GMT+9',
    );
    expect(withLocalTime('A 2026-10-05 01:00 UTC.\nB', TOKYO)).toBe(
      'A 2026-10-05 01:00 UTC. Local time: 2026-10-05 10:00 GMT+9\nB',
    );
  });

  it('NEGATIVE CONTROL: leaves words with no absolute time as they are', () => {
    expect(withLocalTime('Event time unknown')).toBe('Event time unknown');
    expect(localTimesOf('Event time unknown')).toBeUndefined();
  });
});

describe('TimeText', () => {
  it('keeps the sentence and gives each time in it the local time, which follows the second clock', () => {
    const text = 'Quiet since 2026-12-22 15:57 UTC. Ends after 2026-12-31 07:24 UTC with no new event.';
    render(<p data-testid="p"><TimeText text={text} /></p>);
    const times = () => [...screen.getByTestId('p').querySelectorAll('time')];
    expect(screen.getByTestId('p').textContent).toBe(text);
    expect(times().map((t) => t.dataset.time)).toEqual(['absolute', 'absolute']);
    for (const t of times()) expect(t.title).toMatch(/^Local time: \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+$/);
    act(() => setSecondClock({ mode: 'zone', zone: 'Asia/Tokyo' }));
    expect(times().map((t) => t.title)).toEqual([
      'Local time: 2026-12-23 00:57 GMT+9',
      'Local time: 2026-12-31 16:24 GMT+9',
    ]);
  });

  it('draws nothing for no text', () => {
    const { container } = render(<TimeText text={null} />);
    expect(container.innerHTML).toBe('');
  });

  it('states both clocks in a tooltip card, which no pointer reaches', () => {
    act(() => setSecondClock({ mode: 'zone', zone: 'Asia/Tokyo' }));
    const { container } = render(<TipTime text="2026-12-22 05:23 to 05:24 UTC" />);
    expect(container).toHaveTextContent('2026-12-22 05:23 to 05:24 UTC');
    // The card is 280 px wide, so the zone stays with its time.
    expect(screen.getByText('05:24 UTC')).toHaveClass('whitespace-nowrap');
    expect(screen.getByTestId('tip-local-time')).toHaveTextContent(
      'Local time: 2026-12-22 14:23 GMT+9 to 2026-12-22 14:24 GMT+9',
    );
  });
});

describe('a time in the text of a report', () => {
  it.each([
    ['a heading', '# At 2026-12-22 05:23 UTC'],
    ['a heading of level 2', '## At 2026-12-22 05:23 UTC'],
    ['a heading of level 3', '### At 2026-12-22 05:23 UTC'],
    ['a heading of level 4', '#### At 2026-12-22 05:23 UTC'],
    ['italic text', '*At 2026-12-22 05:23 UTC*'],
    ['a link', '[At 2026-12-22 05:23 UTC](https://example.com/)'],
    ['the header of a table', '| At 2026-12-22 05:23 UTC |\n| --- |\n| one |'],
  ])('has the local time in %s', async (_name, text) => {
    act(() => setSecondClock({ mode: 'zone', zone: 'Asia/Tokyo' }));
    render(<Markdown>{text}</Markdown>);
    const time = await screen.findByTitle('Local time: 2026-12-22 14:23 GMT+9');
    expect(time).toHaveTextContent('2026-12-22 05:23 UTC');
  });

  it('NEGATIVE CONTROL: a time in code stays plain', async () => {
    const { container } = render(<Markdown>{'*x* `2026-12-22 05:23 UTC`'}</Markdown>);
    await screen.findByText('x');
    expect(container.querySelector('code')).toHaveTextContent('2026-12-22 05:23 UTC');
    expect(container.querySelector('time')).toBeNull();
  });
});
