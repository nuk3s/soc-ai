import { DISMISS_REASON_EFFECT, dismissReasonEffect } from "../lib/tooltips";
import { type DismissThreat, dismissThreatText } from "../lib/leadState";
import { useLayoutEffect, useRef, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { dismissLead, type LeadDetail } from "../lib/api";
import { Link } from "react-router-dom";
import { CAMPAIGN_REASON_LABEL, REASON_LABEL } from "../lib/leadWords";
import { Button } from "./ui/Button";
import { PressError } from "./PressError";

// ---------------------------------------------------------------------------
// The reason form of one dismissal.
//
// Moved out of components/LeadsStrip.tsx (seams Y11), so Needs you and the
// lead queue import the lead state without the whole leads list.
// LeadsStrip.tsx re-exports every name.
// ---------------------------------------------------------------------------

/** The effect of a dismissal reason, under the reason select. The single
 *  form and the bulk confirm render this one line. */
export function DismissReasonEffect({ reason }: { reason: string }) {
  return (
    <div
      data-testid="dismiss-reason-effect"
      className="basis-full text-meta leading-[1.5] text-dim"
    >
      {dismissReasonEffect(reason)}
    </div>
  );
}

/** The most lines that the note shows before it scrolls. */
const NOTE_LINES = 4;

/** The note of a dismissal: a text area of one line that grows with its text.
 *  The field held one line, so a long note showed its last words only, and
 *  the analyst could not read it before the write (dogfood 2026-12-25,
 *  WK-21). An empty note keeps the 28 px of the other controls. */
function NoteField({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  const ref = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const fit = () => {
      el.style.height = "";
      if (!el.value) return;
      const css = getComputedStyle(el);
      const line = parseFloat(css.lineHeight) || 18;
      const pad = (parseFloat(css.paddingTop) || 0) + (parseFloat(css.paddingBottom) || 0);
      const edge = el.offsetHeight - el.clientHeight;
      el.style.height = `${Math.min(el.scrollHeight, NOTE_LINES * line + pad) + edge}px`;
    };
    fit();
    // A narrower window wraps the note again.
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, [value]);
  return (
    <textarea
      ref={ref}
      id={id}
      rows={1}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder="Optional"
      data-testid="dismiss-note-input"
      className="h-7 min-w-0 flex-1 resize-none overflow-y-auto rounded-control border border-border-strong bg-surface-3 px-2 py-1 text-meta"
    />
  );
}

/**
 * The reason form for a dismissal, in place.
 *
 * The strip sent the analyst to the lead page for this. Clearing three benign
 * leads then meant leaving the strip three times and coming back to it three
 * times. The lead page mounts the same form.
 */
export function DismissLeadForm({
  leadId,
  reasons,
  onDone,
  onCancel,
  threat,
  rowName,
}: {
  leadId: number;
  reasons: string[];
  /** Called after the dismiss, with the reason it sent and the record that the
   *  server answered: a colleague can have dismissed the lead first. */
  onDone: (reason: string, answer: LeadDetail) => void;
  /** Escape closes the form (R3-D14). */
  onCancel?: () => void;
  /** The threat the lead's hunt found. The form names it before the
   *  analyst confirms. */
  threat?: DismissThreat | null;
  /** The name of the row in a list, for the names of the two buttons. */
  rowName?: string;
}) {
  // No reason is chosen when the form opens. The form chose "A benign repeat"
  // after a clean hunt, and one click then dismissed a lead with a reason the
  // analyst had not read.
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const selectId = `dismiss-reason-${leadId}`;
  const noteId = `dismiss-note-${leadId}`;

  const confirm = async () => {
    setBusy(true);
    setFailed(null);
    try {
      onDone(reason, await dismissLead(leadId, reason, note.trim() || undefined));
    } catch (e) {
      setFailed(e instanceof Error ? e.message : "The lead was not dismissed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="flex flex-wrap items-start gap-2 text-body"
      onKeyDown={(e) => {
        if (e.key === "Escape" && onCancel) {
          e.stopPropagation();
          onCancel();
        }
      }}
    >
      {threat && (
        // A caution in a form is neutral text with a dim icon. Amber marks a
        // thing that waits on the analyst (walk 3 2026-12-06, decide-x13;
        // round 7, decide-triage-z8).
        <div
          data-testid="dismiss-threat-warning"
          className="flex basis-full items-start gap-1.5 text-meta text-text-2"
        >
          <AlertTriangle aria-hidden size={12} className="mt-0.5 flex-none text-dim" />
          <span>
          {dismissThreatText(threat)}{" "}
          {threat.huntId && (
            <Link
              to={`/hunts/${encodeURIComponent(threat.huntId)}`}
              className="font-semibold text-accent hover:underline"
            >
              Open the hunt
            </Link>
          )}
          </span>
        </div>
      )}
      <label htmlFor={selectId} className="flex h-7 items-center">
        Reason
      </label>
      <select
        id={selectId}
        // The form opens on a click, and the keyboard lands in it, so Escape
        // closes it at once.
        autoFocus
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        // The controls of the form are 28 px tall, as the buttons beside
        // them. The select was 34 px tall (walk 2 2026-12-06, decide-w14).
        data-testid="dismiss-reason-select"
        className="h-7 max-w-full rounded-control border border-border-strong bg-surface-3 px-2 text-meta"
      >
        <option value="">Choose a reason</option>
        {/* A campaign writes its own reasons. No analyst picks one. */}
        {reasons
          .filter((r) => !(r in CAMPAIGN_REASON_LABEL))
          .map((r) => (
            <option key={r} value={r} title={DISMISS_REASON_EFFECT[r]}>
              {REASON_LABEL[r] ?? r}
            </option>
          ))}
      </select>
      {/* The label and its field wrap as one. */}
      <span className="flex min-w-0 flex-[1_1_240px] items-start gap-2">
        <label htmlFor={noteId} className="flex h-7 items-center">
          Note
        </label>
        <NoteField id={noteId} value={note} onChange={setNote} />
      </span>
      {/* The two buttons of the one decision wrap as one: Cancel stood alone
          under the note (HHC-52). */}
      <span className="inline-flex flex-none items-center gap-2">
        <Button
          variant="primary"
          type="button"
          disabled={!reason}
          loading={busy}
          onClick={confirm}
          aria-label={rowName && `Confirm dismiss: ${rowName}`}
        >
          Confirm dismiss
        </Button>
        {onCancel && (
          <Button variant="quiet" onClick={onCancel} aria-label={rowName && `Cancel: ${rowName}`}>
            Cancel
          </Button>
        )}
      </span>
      {/* What the chosen reason records, and what every reason does. The
          form listed nine reasons and stated the effect of none. */}
      <DismissReasonEffect reason={reason} />
      {failed && <PressError as="span" text={failed} className="text-meta text-danger" />}
    </div>
  );
}
