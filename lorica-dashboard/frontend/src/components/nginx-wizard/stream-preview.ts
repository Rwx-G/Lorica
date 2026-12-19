// What the operator changes of an imported stream in the preview of the
// nginx import wizard (Story 12.17), kept apart from the drafts so a new
// run of the importer (after a certificate choice) keeps it.

import type { CreateStreamRequest } from '../../lib/api';
import { streamBlockers, type StreamImportDraft } from '../../lib/nginx-stream-import';

/** The operator's answer to a stream's blockers, and whether the stream is applied at all. */
export interface StreamEdit {
  /** False leaves the stream, and the backends only it links, out of the apply. */
  include: boolean;
  /** The local backend acknowledged. */
  allow_local_backend?: boolean;
  /** D6: a source allowlist, or */
  source_allow_cidrs?: string[];
  /** D6: a per-source session cap. */
  source_session_cap?: number | null;
  /** The peers trusted to send the PROXY header. */
  proxy_protocol_trusted_cidrs?: string[];
}

export const DEFAULT_STREAM_EDIT: StreamEdit = { include: true };

/** Addresses or CIDRs as an operator types them: separated by commas, spaces or new lines. */
export function cidrList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean);
}

/** `draft` with `edit` written over its create body and its blockers recomputed. */
export function editedDraft(draft: StreamImportDraft, edit: StreamEdit | undefined): StreamImportDraft {
  if (!edit) return draft;
  const request: CreateStreamRequest = { ...draft.request };
  if (edit.allow_local_backend !== undefined) request.allow_local_backend = edit.allow_local_backend;
  if (edit.source_allow_cidrs !== undefined) request.source_allow_cidrs = edit.source_allow_cidrs;
  if (edit.proxy_protocol_trusted_cidrs !== undefined) request.proxy_protocol_trusted_cidrs = edit.proxy_protocol_trusted_cidrs;
  if (edit.source_session_cap !== undefined) request.udp = { ...request.udp, source_session_cap: edit.source_session_cap };
  return { ...draft, request, blockers: streamBlockers(request) };
}

/** Whether every stream the operator keeps can be applied: none of them is blocked. */
export function streamsReady(drafts: readonly StreamImportDraft[], edits: Readonly<Record<string, StreamEdit>>): boolean {
  return drafts.every((draft) => (edits[draft.request.name] ?? DEFAULT_STREAM_EDIT).include === false || draft.blockers.length === 0);
}
