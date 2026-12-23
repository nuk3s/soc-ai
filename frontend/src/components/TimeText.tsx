import { Fragment, type ReactNode } from 'react';
import { useConsoleTimeZone } from '../lib/clock';
import { localTimesOf, splitUtcTimes } from '../lib/timeRange';
import { UtcWords } from './UtcWords';

// A date alone, "on 2026-12-22", and a clock time alone, "at 09:12 UTC".
const ALONE = /(\b\d{4}-\d{2}-\d{2}(?: UTC)?\b|\b\d{2}:\d{2}(?::\d{2})? UTC\b)/;

/** The words with each date alone and each clock time alone on one line. They
 *  name no instant, so they have no tooltip. */
function wholeDates(text: string): ReactNode {
  const parts = text.split(ALONE);
  if (parts.length === 1) return text;
  return parts.map((p, i) =>
    i % 2 ? (
      <span key={i} className="whitespace-nowrap">
        {p}
      </span>
    ) : (
      p
    ),
  );
}

/** A sentence of the console with an absolute time in it: "It expires
 *  2026-12-26 20:57 UTC." The words are the same. Each time in them has the
 *  tooltip of `UtcTime`, the local time with its zone.
 *
 *  A sentence comes from the word helpers as one string, so the times in it
 *  had no tooltip. The guide states that the tooltip of each absolute time
 *  gives the local time (walk 2026-12-22, held-flows-8). */
export function TimeText({ text }: { text: string | null | undefined }) {
  const timeZone = useConsoleTimeZone();
  if (!text) return null;
  return (
    <>
      {splitUtcTimes(text).map((part, i) =>
        part.iso ? (
          <time
            key={i}
            dateTime={part.iso}
            data-time="absolute"
            title={localTimesOf(part.text, { timeZone })}
          >
            <UtcWords text={part.text} />
          </time>
        ) : (
          <Fragment key={i}>{wholeDates(part.text)}</Fragment>
        ),
      )}
    </>
  );
}

/** The UTC time and the local time as two lines of a tooltip card. The
 *  pointer cannot reach a time in the card, so the card states both. */
export function TipTime({ text }: { text: string }) {
  const timeZone = useConsoleTimeZone();
  return (
    <div className="font-mono text-micro text-faint">
      <div>
        <UtcWords text={text} />
      </div>
      <div data-testid="tip-local-time">{localTimesOf(text, { timeZone })}</div>
    </div>
  );
}
