// What the operator changes of an imported stream in the preview of the
// nginx import wizard (Story 12.17), kept apart from the drafts so a new
// run of the importer (after a certificate choice, or a stream left out)
// keeps it.

import { answeredDraft, type StreamImportAnswers, type StreamImportDraft } from '../../lib/nginx-stream-import';

/** The operator's answers to a stream's blockers, and whether the stream is applied at all. */
export interface StreamEdit extends StreamImportAnswers {
  /** False leaves the stream, and the backends only it links, out of the apply. */
  include: boolean;
}

export const DEFAULT_STREAM_EDIT: StreamEdit = { include: true };

/** Addresses or CIDRs as an operator types them: separated by commas, spaces or new lines. */
export function cidrList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean);
}

/** `draft` with `edit` written over its create body and its blockers recomputed (`answeredDraft`). */
export function editedDraft(draft: StreamImportDraft, edit: StreamEdit | undefined): StreamImportDraft {
  return edit ? answeredDraft(draft, edit) : draft;
}

/** The names of the streams the operator leaves out. */
export function excludedStreams(edits: Readonly<Record<string, StreamEdit>>): string[] {
  return Object.entries(edits)
    .filter(([, edit]) => !edit.include)
    .map(([name]) => name);
}

/** Whether every stream the operator keeps can be applied: none of them is blocked. */
export function streamsReady(drafts: readonly StreamImportDraft[], edits: Readonly<Record<string, StreamEdit>>): boolean {
  return drafts.every((draft) => (edits[draft.request.name] ?? DEFAULT_STREAM_EDIT).include === false || draft.blockers.length === 0);
}
