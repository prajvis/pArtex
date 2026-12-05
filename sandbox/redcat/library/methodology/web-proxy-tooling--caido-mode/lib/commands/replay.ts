/** Replay, Edit, Sessions, Collections, Automate/Fuzz commands.
 *
 * Caido 0.57: the replay layer is hand-written GraphQL via client.graphql —
 * no released @caido/sdk-client supports 0.57's replay schema (ReplaySession
 * became an interface, `kind` is required on create, send is task-based). See
 * lib/graphql.ts for the documents and tasks/caido-mode-057-replay-port.md.
 */

import { getClient } from "../client";
import { decodeRaw, decodeBlob, formatHttpRaw } from "../output";
import {
  CREATE_AUTOMATE_SESSION,
  GET_AUTOMATE_SESSION,
  START_AUTOMATE_TASK,
  CREATE_REPLAY_SESSION,
  START_REPLAY_TASK,
  REPLAY_SESSION_WITH_ACTIVE,
  REPLAY_SESSION_ENTRIES,
  UPDATE_REPLAY_ENTRY_DRAFT,
  LIST_REPLAY_SESSIONS,
  RENAME_REPLAY_SESSION,
  MOVE_REPLAY_SESSION,
  DELETE_REPLAY_SESSIONS,
  LIST_REPLAY_COLLECTIONS,
  CREATE_REPLAY_COLLECTION,
  RENAME_REPLAY_COLLECTION,
  DELETE_REPLAY_COLLECTION,
} from "../graphql";
import type { OutputOpts } from "../types";
import type { ConnectionInfoInput } from "@caido/sdk-client";

export interface ConnectionOverrides {
  sni?: string;
  connectHost?: string;
  connectPort?: number;
  connectTls?: boolean;
}

interface RawEdits {
  method?: string;
  path?: string;
  setHeaders: string[];
  removeHeaders: string[];
  body?: string;
  replacements: string[];
}

function buildConnection(host: string, port: number, isTLS: boolean, overrides?: ConnectionOverrides): ConnectionInfoInput {
  const connection: ConnectionInfoInput = {
    host: overrides?.connectHost ?? host,
    port: overrides?.connectPort ?? port,
    isTLS: overrides?.connectTls ?? isTLS,
  };
  if (overrides?.sni) connection.SNI = overrides.sni;
  return connection;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf-8");
}

export async function resolveRaw(raw: string): Promise<string> {
  if (raw === "-") return readStdin();

  if (raw.startsWith("@")) {
    const { readFile } = await import("node:fs/promises");
    const { resolve } = await import("node:path");
    return readFile(resolve(raw.slice(1)), "utf-8");
  }

  return normalizeRaw(raw);
}

export function normalizeRaw(raw: string): string {
  if (raw.includes("\r\n")) return raw;
  return raw.replace(/\\([rnt\\])/g, (_, ch) => {
    switch (ch) {
      case "r": return "\r";
      case "n": return "\n";
      case "t": return "\t";
      case "\\": return "\\";
      default: return ch;
    }
  });
}

function applyRawEdits(raw: string, edits: RawEdits): string {
  for (const rep of edits.replacements) {
    const [from, to] = rep.split(":::");
    if (from && to !== undefined) raw = raw.replaceAll(from, to);
  }

  const lineEnd = raw.includes("\r\n") ? "\r\n" : "\n";
  const separator = lineEnd + lineEnd;
  const parts = raw.split(separator);
  const headerBlock = parts[0];
  let bodyPart = parts.slice(1).join(separator);

  const headerLines = headerBlock.split(lineEnd);
  let requestLine = headerLines[0];
  let headers = headerLines.slice(1);

  if (edits.method) {
    const spaceIdx = requestLine.indexOf(" ");
    if (spaceIdx > 0) requestLine = edits.method + requestLine.substring(spaceIdx);
  }

  if (edits.path) {
    const firstSpace = requestLine.indexOf(" ");
    const lastSpace = requestLine.lastIndexOf(" ");
    if (firstSpace > 0 && lastSpace > firstSpace) {
      requestLine = requestLine.substring(0, firstSpace + 1) + edits.path + requestLine.substring(lastSpace);
    }
  }

  for (const name of edits.removeHeaders) {
    headers = headers.filter(h => !h.toLowerCase().startsWith(name.toLowerCase() + ":"));
  }

  for (const header of edits.setHeaders) {
    const colonIdx = header.indexOf(":");
    if (colonIdx > 0) {
      const name = header.substring(0, colonIdx).trim();
      headers = headers.filter(h => !h.toLowerCase().startsWith(name.toLowerCase() + ":"));
      headers.push(header.trim());
    }
  }

  if (edits.body !== undefined) {
    bodyPart = edits.body;
    const clBytes = new TextEncoder().encode(bodyPart).length;
    headers = headers.filter(h => !h.toLowerCase().startsWith("content-length:"));
    headers.push(`Content-Length: ${clBytes}`);
  }

  return [requestLine, ...headers].join(lineEnd) + separator + bodyPart;
}

// ── 0.57 GraphQL helpers ─────────────────────────────────────────────────

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const toBlob = (s: string) => Buffer.from(s, "utf-8").toString("base64");

interface SessionMeta { id: string; name: string; collectionId?: string; activeEntryId?: string; }

function sessionMeta(node: any): SessionMeta {
  return {
    id: node.id,
    name: node.name,
    collectionId: node.collection?.id,
    activeEntryId: node.activeEntry?.id,
  };
}

async function createSessionFromRaw(client: any, raw: string, connection: ConnectionInfoInput, collectionId?: string): Promise<SessionMeta> {
  const input: Record<string, any> = {
    kind: "HTTP",
    requestSource: { raw: { connectionInfo: connection, raw: toBlob(raw) } },
  };
  if (collectionId) input.collectionId = collectionId;
  const r = await client.graphql.mutation(CREATE_REPLAY_SESSION, { input });
  const payload = r.createReplaySession;
  if (payload?.error) throw new Error(`createReplaySession: ${payload.error.code || payload.error.__typename}`);
  return sessionMeta(payload.session);
}

async function createSessionFromId(client: any, requestId: string, collectionId?: string): Promise<SessionMeta> {
  const input: Record<string, any> = { kind: "HTTP", requestSource: { id: requestId } };
  if (collectionId) input.collectionId = collectionId;
  const r = await client.graphql.mutation(CREATE_REPLAY_SESSION, { input });
  const payload = r.createReplaySession;
  if (payload?.error) throw new Error(`createReplaySession: ${payload.error.code || payload.error.__typename}`);
  return sessionMeta(payload.session);
}

async function updateEntryDraft(client: any, entryId: string, raw: string, connection: ConnectionInfoInput): Promise<void> {
  await client.graphql.mutation(UPDATE_REPLAY_ENTRY_DRAFT, {
    id: entryId,
    input: { http: { raw: toBlob(raw), connection, settings: { placeholders: [] }, editorState: toBlob("") } },
  });
}

interface ReplayResult { status: "DONE" | "ERROR" | "TIMEOUT"; entry?: any; error?: string; }

/**
 * Start the replay task and poll the session's active entry until its response
 * lands (or it errors / times out). 0.57 send is async: startReplayTask kicks a
 * task, the response shows up on activeEntry.request.response. We capture the
 * prior response id first so a reused session can't return a stale response.
 */
async function runReplayTask(client: any, sessionId: string, timeoutMs = 30000): Promise<ReplayResult> {
  let priorRespId: string | undefined;
  try {
    const pre = await client.graphql.query(REPLAY_SESSION_WITH_ACTIVE, { id: sessionId });
    priorRespId = pre?.replaySession?.activeEntry?.request?.response?.id;
  } catch {}

  const started = await client.graphql.mutation(START_REPLAY_TASK, { sessionId });
  const startErr = started?.startReplayTask?.error;
  if (startErr) return { status: "ERROR", error: startErr.code || startErr.__typename };

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await sleep(400);
    const r = await client.graphql.query(REPLAY_SESSION_WITH_ACTIVE, { id: sessionId });
    const ae = r?.replaySession?.activeEntry;
    const resp = ae?.request?.response;
    if (resp && resp.id !== priorRespId) return { status: "DONE", entry: ae };
    if (ae?.error) return { status: "ERROR", error: ae.error, entry: ae };
  }
  return { status: "TIMEOUT" };
}

async function resolveSession(client: any, idOrName: string): Promise<SessionMeta | undefined> {
  try {
    const r = await client.graphql.query(REPLAY_SESSION_WITH_ACTIVE, { id: idOrName });
    if (r?.replaySession) return sessionMeta(r.replaySession);
  } catch {}

  let after: string | undefined;
  while (true) {
    const r = await client.graphql.query(LIST_REPLAY_SESSIONS, { first: 100, after });
    const conn = r.replaySessions;
    for (const edge of conn.edges) {
      if (edge.node.name === idOrName) return sessionMeta(edge.node);
    }
    if (!conn.pageInfo.hasNextPage) break;
    after = conn.pageInfo.endCursor;
  }
  return undefined;
}

function buildReplayOutput(sessionId: string, result: ReplayResult, opts: OutputOpts, modifiedRaw?: string) {
  const output: Record<string, any> = { sessionId, status: result.status };
  if (result.error) output.error = result.error;

  if (modifiedRaw !== undefined && !opts.noRequest) {
    output.modifiedRequest = formatHttpRaw(modifiedRaw, opts);
  }

  const ae = result.entry;
  if (ae) {
    output.entryId = ae.id;
    if (ae.request) {
      output.requestId = ae.request.id;
      const resp = ae.request.response;
      if (resp) {
        output.response = {
          statusCode: resp.statusCode,
          roundtrip: resp.roundtripTime,
          length: resp.length,
        };
        if (resp.raw) output.response.raw = formatHttpRaw(decodeBlob(resp.raw), opts);
      }
    }
  }

  return output;
}

function formatReplayEntry(entry: any, opts: OutputOpts, includeRaw: boolean) {
  const output: Record<string, any> = {
    id: entry.id,
    createdAt: entry.createdAt,
    error: entry.error,
    connection: entry.connection ? {
      host: entry.connection.host,
      port: entry.connection.port,
      isTLS: entry.connection.isTLS,
      ...(entry.connection.SNI ? { SNI: entry.connection.SNI } : {}),
    } : undefined,
  };

  if (entry.request) {
    output.request = {
      id: entry.request.id,
      method: entry.request.method,
      host: entry.request.host,
      port: entry.request.port,
      path: entry.request.path,
      query: entry.request.query || undefined,
      isTls: entry.request.isTls,
    };
    if (entry.request.response) {
      output.response = {
        statusCode: entry.request.response.statusCode,
        roundtrip: entry.request.response.roundtripTime,
        length: entry.request.response.length,
      };
    }
  }

  if (includeRaw) {
    if (entry.raw) output.raw = formatHttpRaw(decodeBlob(entry.raw), opts);
    if (entry.request?.raw) output.request.raw = formatHttpRaw(decodeBlob(entry.request.raw), opts);
    if (entry.request?.response?.raw) output.response.raw = formatHttpRaw(decodeBlob(entry.request.response.raw), opts);
  }

  return output;
}

// -- Replay --

export async function cmdReplay(
  requestId: string,
  rawOverride: string | undefined,
  opts: OutputOpts,
  overrides?: ConnectionOverrides,
  collectionId?: string,
) {
  const client = await getClient();
  const original = await client.request.get(requestId, { raw: true });
  if (!original) {
    console.error(`Request ${requestId} not found`);
    process.exit(1);
  }

  const raw = rawOverride ? await resolveRaw(rawOverride) : decodeRaw(original.request.raw);
  if (!raw) {
    console.error("No raw data for this request");
    process.exit(1);
  }

  const connection = buildConnection(
    original.request.host,
    original.request.port,
    original.request.isTls,
    overrides,
  );

  const session = await createSessionFromRaw(client, raw, connection, collectionId);
  const result = await runReplayTask(client, session.id);
  console.log(JSON.stringify(buildReplayOutput(session.id, result, opts), null, 2));
}

export async function cmdSendRaw(
  host: string,
  port: number,
  tls: boolean,
  raw: string,
  opts: OutputOpts,
  overrides?: ConnectionOverrides,
  collectionId?: string,
  sessionName?: string,
) {
  const client = await getClient();
  raw = await resolveRaw(raw);

  const connection = buildConnection(host, port, tls, overrides);
  const session = await createSessionFromRaw(client, raw, connection, collectionId);

  if (sessionName) await client.graphql.mutation(RENAME_REPLAY_SESSION, { id: session.id, name: sessionName });

  const result = await runReplayTask(client, session.id);
  console.log(JSON.stringify(buildReplayOutput(session.id, result, opts), null, 2));
}

// -- Edit --

export async function cmdEdit(
  requestId: string,
  edits: RawEdits & { sessionId?: string },
  opts: OutputOpts,
  overrides?: ConnectionOverrides,
  collectionId?: string,
) {
  const client = await getClient();
  const original = await client.request.get(requestId, { raw: true });
  if (!original) {
    console.error(`Request ${requestId} not found`);
    process.exit(1);
  }

  const raw = decodeRaw(original.request.raw);
  if (!raw) {
    console.error("No raw data for this request");
    process.exit(1);
  }

  const modifiedRaw = applyRawEdits(raw, edits);
  const connection = buildConnection(
    original.request.host,
    original.request.port,
    original.request.isTls,
    overrides,
  );

  let sessionId: string;
  if (edits.sessionId) {
    const existing = await resolveSession(client, edits.sessionId);
    if (!existing) {
      console.error(`Replay session "${edits.sessionId}" not found`);
      process.exit(1);
    }
    if (!existing.activeEntryId) {
      console.error(`Session ${existing.id} has no active entry to edit`);
      process.exit(1);
    }
    await updateEntryDraft(client, existing.activeEntryId, modifiedRaw, connection);
    sessionId = existing.id;
  } else {
    const session = await createSessionFromRaw(client, modifiedRaw, connection, collectionId);
    sessionId = session.id;
  }

  const result = await runReplayTask(client, sessionId);
  console.log(JSON.stringify(buildReplayOutput(sessionId, result, opts, modifiedRaw), null, 2));
}

export async function cmdGetSession(sessionIdOrName: string, opts: OutputOpts) {
  const client = await getClient();
  const session = await resolveSession(client, sessionIdOrName);
  if (!session) {
    console.error(`Replay session "${sessionIdOrName}" not found`);
    process.exit(1);
  }

  const output: Record<string, any> = {
    id: session.id,
    name: session.name,
    collectionId: session.collectionId,
    activeEntryId: session.activeEntryId,
  };

  const detail = await client.graphql.query(REPLAY_SESSION_WITH_ACTIVE, { id: session.id });
  const activeEntry = detail?.replaySession?.activeEntry;
  if (activeEntry) output.activeEntry = formatReplayEntry(activeEntry, opts, true);

  console.log(JSON.stringify(output, null, 2));
}

export async function cmdReplayEntries(
  sessionIdOrName: string,
  limit: number,
  opts: OutputOpts,
  includeRaw: boolean,
) {
  const client = await getClient();
  const session = await resolveSession(client, sessionIdOrName);
  if (!session) {
    console.error(`Replay session "${sessionIdOrName}" not found`);
    process.exit(1);
  }

  const r = await client.graphql.query(REPLAY_SESSION_ENTRIES, { id: session.id, first: limit, after: undefined });
  const conn = r?.replaySession?.entries;
  const edges = conn?.edges ?? [];
  const results = edges.map((e: any) => formatReplayEntry(e.node, opts, includeRaw));

  console.log(JSON.stringify({
    sessionId: session.id,
    sessionName: session.name,
    activeEntryId: session.activeEntryId,
    results,
    count: results.length,
  }, null, 2));
}

export async function cmdEditSession(
  sessionIdOrName: string,
  edits: RawEdits,
  opts: OutputOpts,
  overrides?: ConnectionOverrides,
) {
  const client = await getClient();
  const session = await resolveSession(client, sessionIdOrName);
  if (!session) {
    console.error(`Replay session "${sessionIdOrName}" not found`);
    process.exit(1);
  }
  if (!session.activeEntryId) {
    console.error(`Session ${session.id} has no active entry`);
    process.exit(1);
  }

  const detail = await client.graphql.query(REPLAY_SESSION_WITH_ACTIVE, { id: session.id });
  const activeEntry = detail?.replaySession?.activeEntry;
  if (!activeEntry?.raw) {
    console.error(`Could not get raw data for active entry ${session.activeEntryId}`);
    process.exit(1);
  }

  const raw = decodeBlob(activeEntry.raw);
  if (!raw) {
    console.error("No raw data for the active entry");
    process.exit(1);
  }

  const modifiedRaw = applyRawEdits(raw, edits);
  const connection = buildConnection(
    activeEntry.connection.host,
    activeEntry.connection.port,
    activeEntry.connection.isTLS,
    overrides,
  );

  await updateEntryDraft(client, session.activeEntryId, modifiedRaw, connection);
  const result = await runReplayTask(client, session.id);
  console.log(JSON.stringify(buildReplayOutput(session.id, result, opts, modifiedRaw), null, 2));
}

// -- Sessions --

export async function cmdReplaySessions(limit: number) {
  const client = await getClient();
  const r = await client.graphql.query(LIST_REPLAY_SESSIONS, { first: limit, after: undefined });
  const results = (r?.replaySessions?.edges ?? []).map((e: any) => sessionMeta(e.node));
  console.log(JSON.stringify({ results, count: results.length }, null, 2));
}

export async function cmdCreateSession(requestId: string, collectionId?: string) {
  const client = await getClient();
  const session = await createSessionFromId(client, requestId, collectionId);
  console.log(JSON.stringify({
    id: session.id,
    name: session.name,
    collectionId: session.collectionId,
  }, null, 2));
}

export async function cmdRenameSession(sessionId: string, name: string) {
  const client = await getClient();
  await client.graphql.mutation(RENAME_REPLAY_SESSION, { id: sessionId, name });
  console.log(JSON.stringify({ id: sessionId, name, renamed: true }, null, 2));
}

export async function cmdMoveSession(sessionId: string, collectionId: string) {
  const client = await getClient();
  const r = await client.graphql.mutation(MOVE_REPLAY_SESSION, { id: sessionId, collectionId });
  const session = sessionMeta(r.moveReplaySession.session);
  console.log(JSON.stringify({
    id: session.id,
    name: session.name,
    collectionId: session.collectionId,
    moved: true,
  }, null, 2));
}

export async function cmdDeleteSessions(ids: string[]) {
  const client = await getClient();
  const r = await client.graphql.mutation(DELETE_REPLAY_SESSIONS, { ids });
  console.log(JSON.stringify({ deleted: r?.deleteReplaySessions?.deletedIds ?? ids }, null, 2));
}

// -- Collections --

export async function cmdReplayCollections(limit: number) {
  const client = await getClient();
  const r = await client.graphql.query(LIST_REPLAY_COLLECTIONS, { first: limit, after: undefined });
  const results = (r?.replaySessionCollections?.edges ?? []).map((e: any) => ({
    id: e.node.id,
    name: e.node.name,
  }));
  console.log(JSON.stringify({ results, count: results.length }, null, 2));
}

export async function cmdCreateCollection(name: string) {
  const client = await getClient();
  const r = await client.graphql.mutation(CREATE_REPLAY_COLLECTION, { input: { name } });
  const collection = r.createReplaySessionCollection.collection;
  console.log(JSON.stringify({ id: collection.id, name: collection.name }, null, 2));
}

export async function cmdRenameCollection(collectionId: string, name: string) {
  const client = await getClient();
  await client.graphql.mutation(RENAME_REPLAY_COLLECTION, { id: collectionId, name });
  console.log(JSON.stringify({ id: collectionId, name, renamed: true }, null, 2));
}

export async function cmdDeleteCollection(collectionId: string) {
  const client = await getClient();
  const r = await client.graphql.mutation(DELETE_REPLAY_COLLECTION, { id: collectionId });
  console.log(JSON.stringify({ deleted: r?.deleteReplaySessionCollection?.deletedId ?? collectionId }, null, 2));
}

// -- Automate / Fuzz --

export async function cmdCreateAutomateSession(requestId: string) {
  const client = await getClient();
  const result = await client.graphql.mutation(CREATE_AUTOMATE_SESSION, {
    input: { requestSource: { id: requestId } },
  });
  console.log(JSON.stringify((result as any).createAutomateSession.session, null, 2));
}

export async function cmdFuzz(sessionId: string, payloads: string[]) {
  const client = await getClient();

  const check = await client.graphql.query(GET_AUTOMATE_SESSION, { id: sessionId });
  const session = (check as any).automateSession;
  if (!session) {
    console.error(`Automate session ${sessionId} not found`);
    process.exit(1);
  }

  console.log(JSON.stringify({
    note: "Starting automate task with existing session settings. Configure payloads in Caido UI.",
    sessionId,
  }, null, 2));

  const startResult = await client.graphql.mutation(START_AUTOMATE_TASK, { automateSessionId: sessionId });
  const task = (startResult as any).startAutomateTask.automateTask;

  console.log(JSON.stringify({
    sessionId,
    taskId: task.id,
    status: "started",
  }, null, 2));
}
