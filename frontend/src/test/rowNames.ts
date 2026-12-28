const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The accessible name of a control in a list row: its visible words, a colon
 *  and the name of the row (lib/rowName.ts). */
export const onRow = (words: string): RegExp => new RegExp(`^${escape(words)}: `);

/** For a check that a control is absent: the name with and without a row. */
export const anyRow = (words: string): RegExp => new RegExp(`^${escape(words)}(?:: |$)`);
