import { REASON_MARK } from '../../lib/campaignWords';

/** The mark "required · recorded" beside the label of a reason. The press of
 *  the form is off until the field holds a reason, and no text said why
 *  (CI-26). The mark is outside the label, and the field names it in
 *  `aria-describedby`, so the name of the field stays "Reason". */
export function ReasonMark({ id }: { id: string }) {
  return (
    <span id={id} className="ml-1.5 text-meta text-faint">
      {REASON_MARK}
    </span>
  );
}
