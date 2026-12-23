import { Fragment } from 'react';

/** The words of one absolute time, for the time components. A line can break
 *  after the date, "2026-12-22" and then "14:28 UTC", and around the "to" of
 *  a window. It never breaks inside the date or before the zone. At 390 px
 *  the date broke after a hyphen, and the zone stood alone on a second line
 *  (walk 2026-12-22, 390-12). The time as a whole can break, so it fits a
 *  narrow column. The spans keep the text plain, for a copy and for a test. */
export function UtcWords({ text }: { text: string }) {
  return (
    <>
      {text.split(/ (?!UTC$)/).map((word, i) => (
        <Fragment key={i}>
          {i > 0 && ' '}
          <span className="whitespace-nowrap">{word}</span>
        </Fragment>
      ))}
    </>
  );
}
