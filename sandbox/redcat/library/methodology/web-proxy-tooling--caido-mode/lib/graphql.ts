/**
 * GraphQL documents for features not yet in the high-level SDK.
 * Uses gql tagged templates for proper TypedDocumentNode compatibility.
 */

import gql from "graphql-tag";

// ── Intercept ──
// Caido 0.56+: InterceptRequest/ResponseOptions.filter is now a Query union
// (HTTPQL | StreamQL) that needs subfields; Pause/ResumeInterceptPayload
// no longer have `request`/`response` fields, only `status`.

export const INTERCEPT_OPTIONS_QUERY = gql`
  query {
    interceptOptions {
      request {
        enabled
        filter {
          ... on HTTPQL { code }
          ... on StreamQL { code }
        }
      }
      response {
        enabled
        filter {
          ... on HTTPQL { code }
          ... on StreamQL { code }
        }
      }
      scope { scopeId }
    }
  }
`;

export const PAUSE_INTERCEPT = gql`
  mutation {
    pauseIntercept { status }
  }
`;

export const RESUME_INTERCEPT = gql`
  mutation {
    resumeIntercept { status }
  }
`;

// ── Automate / Fuzz ──

export const CREATE_AUTOMATE_SESSION = gql`
  mutation($input: CreateAutomateSessionInput!) {
    createAutomateSession(input: $input) {
      session {
        id
        name
        connection { host port isTLS }
        raw
      }
    }
  }
`;

export const GET_AUTOMATE_SESSION = gql`
  query($id: ID!) {
    automateSession(id: $id) {
      id
      name
      connection { host port isTLS }
      raw
      settings {
        payloads { options { ... on AutomateSimpleListPayload { list } } }
      }
    }
  }
`;

export const START_AUTOMATE_TASK = gql`
  mutation($automateSessionId: ID!) {
    startAutomateTask(automateSessionId: $automateSessionId) {
      automateTask { id paused }
    }
  }
`;

// ── Replay (Caido 0.57) ──
// Caido 0.57 made ReplaySession an interface (ReplaySessionHttp/ReplaySessionWs);
// `collection`/`activeEntry` moved to the concrete types, `kind: ReplaySessionKind!`
// is now required on create, and send is task-based (startReplayTask + poll).
// No released @caido/sdk-client supports this yet (0.3.1 still selects removed
// fields + omits kind), so the replay layer is hand-written against the live 0.57
// schema and routed through client.graphql. See lib/commands/replay.ts.

// Session identity used by list/create/rename/move (interface-safe).
export const REPLAY_SESSION_META = `
  id
  name
  ... on ReplaySessionHttp { collection { id } activeEntry { id } }
  ... on ReplaySessionWs   { collection { id } activeEntry { id } }
`;

// Full HTTP entry detail (request + response). Blob fields come back base64 —
// decode with decodeBlob().
const REPLAY_ENTRY_DETAIL = `
  id
  error
  createdAt
  ... on ReplayEntryHttp {
    connection { host port isTLS SNI }
    raw
    request {
      id method host port path query isTls createdAt raw
      response { id statusCode length roundtripTime raw }
    }
  }
`;

export const CREATE_REPLAY_SESSION = gql`
  mutation($input: CreateReplaySessionInput!) {
    createReplaySession(input: $input) {
      session { ${REPLAY_SESSION_META} }
      error { __typename ... on OtherUserError { code } }
    }
  }
`;

export const START_REPLAY_TASK = gql`
  mutation($sessionId: ID!) {
    startReplayTask(sessionId: $sessionId) {
      task { id }
      error { __typename ... on OtherUserError { code } }
    }
  }
`;

// Poll target after startReplayTask; also backs get-session active-entry view.
export const REPLAY_SESSION_WITH_ACTIVE = gql`
  query($id: ID!) {
    replaySession(id: $id) {
      id name
      ... on ReplaySessionHttp {
        collection { id }
        activeEntry { ${REPLAY_ENTRY_DETAIL} }
      }
      ... on ReplaySessionWs { collection { id } }
    }
  }
`;

export const REPLAY_SESSION_ENTRIES = gql`
  query($id: ID!, $first: Int!, $after: String) {
    replaySession(id: $id) {
      id name
      ... on ReplaySessionHttp {
        activeEntry { id }
        entries(first: $first, after: $after) {
          edges { cursor node { ${REPLAY_ENTRY_DETAIL} } }
          pageInfo { hasNextPage endCursor }
        }
      }
    }
  }
`;

export const UPDATE_REPLAY_ENTRY_DRAFT = gql`
  mutation($id: ID!, $input: UpdateReplayEntryDraftInput!) {
    updateReplayEntryDraft(id: $id, input: $input) { entry { id } }
  }
`;

export const LIST_REPLAY_SESSIONS = gql`
  query($first: Int!, $after: String) {
    replaySessions(first: $first, after: $after) {
      edges { cursor node { ${REPLAY_SESSION_META} } }
      pageInfo { hasNextPage endCursor }
    }
  }
`;

export const RENAME_REPLAY_SESSION = gql`
  mutation($id: ID!, $name: String!) {
    renameReplaySession(id: $id, name: $name) { session { ${REPLAY_SESSION_META} } }
  }
`;

export const MOVE_REPLAY_SESSION = gql`
  mutation($id: ID!, $collectionId: ID!) {
    moveReplaySession(id: $id, collectionId: $collectionId) { session { ${REPLAY_SESSION_META} } }
  }
`;

export const DELETE_REPLAY_SESSIONS = gql`
  mutation($ids: [ID!]!) {
    deleteReplaySessions(ids: $ids) { deletedIds }
  }
`;

export const LIST_REPLAY_COLLECTIONS = gql`
  query($first: Int!, $after: String) {
    replaySessionCollections(first: $first, after: $after) {
      edges { cursor node { id name } }
      pageInfo { hasNextPage endCursor }
    }
  }
`;

export const CREATE_REPLAY_COLLECTION = gql`
  mutation($input: CreateReplaySessionCollectionInput!) {
    createReplaySessionCollection(input: $input) { collection { id name } }
  }
`;

export const RENAME_REPLAY_COLLECTION = gql`
  mutation($id: ID!, $name: String!) {
    renameReplaySessionCollection(id: $id, name: $name) { collection { id name } }
  }
`;

export const DELETE_REPLAY_COLLECTION = gql`
  mutation($id: ID!) {
    deleteReplaySessionCollection(id: $id) { deletedId }
  }
`;

// ── Filter presets (Caido 0.57) ──
// SDK 0.3.1 filter.create/update omit the now-required `global: Boolean!` and
// expose no `global` option, and clause is now `QueryInput!` ({ HTTPQL: { code } }),
// so create/update are hand-written. list/get/delete still go through the SDK.

const FILTER_PRESET_FIELDS = `
  id name alias global
  clause { ... on HTTPQL { code } ... on StreamQL { code } }
`;

export const CREATE_FILTER_PRESET = gql`
  mutation($input: CreateFilterPresetInput!) {
    createFilterPreset(input: $input) {
      filter { ${FILTER_PRESET_FIELDS} }
      error { __typename ... on OtherUserError { code } }
    }
  }
`;

export const UPDATE_FILTER_PRESET = gql`
  mutation($id: ID!, $input: UpdateFilterPresetInput!) {
    updateFilterPreset(id: $id, input: $input) {
      filter { ${FILTER_PRESET_FIELDS} }
      error { __typename ... on OtherUserError { code } }
    }
  }
`;

// ── Plugins ──

export const PLUGIN_PACKAGES_QUERY = gql`
  query {
    pluginPackages {
      id
      manifestId
      name
      version
      plugins {
        ... on PluginBackend { id manifestId name enabled state { running error } }
        ... on PluginFrontend { id manifestId name enabled }
        ... on PluginWorkflow { id manifestId name enabled }
      }
    }
  }
`;
